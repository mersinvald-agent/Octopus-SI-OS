//! Persistent incremental Linux `inotify` directory watcher for fail-closed
//! snapshot freshness checks.
//!
//! Keeps one `inotify` descriptor and its watch map alive across generations:
//! - During a directory walk, `sync_dir` hits the existing watch map in O(1)
//!   and only adds watches for newly created directories; `finish_walk` prunes
//!   deleted directories.
//! - Non-directory file events (`CREATE | MODIFY | CLOSE_WRITE | ATTRIB | DELETE`
//!   without `ISDIR`) report exact dirty file paths so the caller can evict only
//!   those entries from its hash cache without tearing down watches.
//! - Any directory/structural event (`ISDIR`, `MOVED_FROM`, `MOVED_TO`,
//!   `MOVE_SELF`, `DELETE_SELF`, external `IGNORED`, `Q_OVERFLOW`, `UNMOUNT`),
//!   unknown watch descriptor, event-queue cap, or OS error reports
//!   `DrainOutcome::ResetRequired` so the caller fails closed.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::inotify::{self, CreateFlags, ReadFlags, Reader, WatchFlags};

const MAX_DRAIN_EVENTS: usize = 4096;
const MAX_PRUNED_WDS: usize = 256;

const WATCH_MASK: WatchFlags = WatchFlags::ONLYDIR
    .union(WatchFlags::DONT_FOLLOW)
    .union(WatchFlags::CREATE)
    .union(WatchFlags::MODIFY)
    .union(WatchFlags::ATTRIB)
    .union(WatchFlags::CLOSE_WRITE)
    .union(WatchFlags::DELETE)
    .union(WatchFlags::DELETE_SELF)
    .union(WatchFlags::MOVE_SELF)
    .union(WatchFlags::MOVED_FROM)
    .union(WatchFlags::MOVED_TO);

const FILE_ONLY_FLAGS: ReadFlags = ReadFlags::CREATE
    .union(ReadFlags::MODIFY)
    .union(ReadFlags::ATTRIB)
    .union(ReadFlags::CLOSE_WRITE)
    .union(ReadFlags::DELETE);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    PrunedIgnored,
    FileOnly,
    Structural,
}

pub fn classify_read_flags(events: ReadFlags, is_pruned: bool) -> EventKind {
    if is_pruned && events == ReadFlags::IGNORED {
        return EventKind::PrunedIgnored;
    }
    if !events.is_empty() && events.difference(FILE_ONLY_FLAGS).is_empty() {
        EventKind::FileOnly
    } else {
        EventKind::Structural
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum DrainOutcome {
    Clean,
    FileChanges(Vec<PathBuf>),
    ResetRequired,
}

pub struct PersistentDirWatch {
    fd: OwnedFd,
    by_wd: HashMap<i32, Arc<Path>>,
    by_dir: HashMap<Arc<Path>, (i32, u64)>,
    pruned_wds: HashSet<i32>,
    roots: Vec<(PathBuf, Option<(u64, u64)>)>,
    walk_epoch: u64,
    armed: bool,
}

impl PersistentDirWatch {
    pub fn new() -> io::Result<Self> {
        let fd = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)
            .map_err(io::Error::from)?;
        Ok(Self {
            fd,
            by_wd: HashMap::new(),
            by_dir: HashMap::new(),
            pruned_wds: HashSet::new(),
            roots: Vec::new(),
            walk_epoch: 0,
            armed: false,
        })
    }

    pub fn is_armed(&self) -> bool {
        self.armed
    }

    pub fn arm(&mut self) {
        self.armed = true;
    }

    pub fn disarm(&mut self) {
        self.armed = false;
    }

    pub fn watch_count(&self) -> usize {
        self.by_dir.len()
    }

    pub fn raw_fd(&self) -> i32 {
        self.fd.as_raw_fd()
    }

    pub fn begin_walk(&mut self, root_paths: &[&Path]) -> io::Result<()> {
        self.armed = false;
        self.walk_epoch = self.walk_epoch.wrapping_add(1);
        if self.walk_epoch == 0 {
            self.walk_epoch = 1;
            for (_, epoch) in self.by_dir.values_mut() {
                *epoch = 0;
            }
        }
        self.roots.clear();
        for root in root_paths {
            let clean: PathBuf = root.components().collect();
            match std::fs::symlink_metadata(&clean) {
                Ok(meta) if meta.is_dir() => {
                    self.roots.push((clean.clone(), Some((meta.dev(), meta.ino()))));
                    self.sync_dir(&clean)?;
                }
                Ok(_) => {
                    return Err(io::Error::other(format!(
                        "expected directory at '{}'",
                        root.display()
                    )));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    self.roots.push((clean, None));
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    pub fn sync_dir(&mut self, dir: &Path) -> io::Result<()> {
        if let Some((_, epoch)) = self.by_dir.get_mut(dir) {
            *epoch = self.walk_epoch;
            return Ok(());
        }
        let wd = inotify::add_watch(&self.fd, dir, WATCH_MASK).map_err(io::Error::from)?;
        if self.pruned_wds.contains(&wd) || self.by_wd.contains_key(&wd) {
            return Err(io::Error::other(
                "inotify watch descriptor collision; resetting watcher",
            ));
        }
        let key: Arc<Path> = Arc::from(dir);
        self.by_wd.insert(wd, key.clone());
        self.by_dir.insert(key, (wd, self.walk_epoch));
        Ok(())
    }

    pub fn finish_walk(&mut self) -> io::Result<()> {
        let stale: Vec<(Arc<Path>, i32)> = self
            .by_dir
            .iter()
            .filter_map(|(dir, &(wd, epoch))| (epoch != self.walk_epoch).then(|| (dir.clone(), wd)))
            .collect();
        if self.pruned_wds.len().saturating_add(stale.len()) > MAX_PRUNED_WDS {
            return Err(io::Error::other(
                "too many pruned directory watches; resetting watcher",
            ));
        }
        for (dir, wd) in stale {
            self.by_dir.remove(&dir);
            self.by_wd.remove(&wd);
            inotify::remove_watch(&self.fd, wd).map_err(io::Error::from)?;
            self.pruned_wds.insert(wd);
        }
        Ok(())
    }

    pub fn verify_roots(&self) -> bool {
        if self.roots.is_empty() {
            return false;
        }
        for (path, expected) in &self.roots {
            match (std::fs::symlink_metadata(path), expected) {
                (Ok(meta), Some((dev, ino))) if meta.is_dir() => {
                    if meta.dev() != *dev || meta.ino() != *ino {
                        return false;
                    }
                }
                (Err(error), None) if error.kind() == io::ErrorKind::NotFound => {}
                _ => return false,
            }
        }
        true
    }

    pub fn drain(&mut self) -> DrainOutcome {
        let mut buffer = [MaybeUninit::<u8>::uninit(); 8192];
        let mut dirty_set: HashSet<PathBuf> = HashSet::new();
        let mut events_seen: usize = 0;

        loop {
            let mut reader = Reader::new(&self.fd, &mut buffer);
            let mut any_in_batch = false;
            loop {
                match reader.next() {
                    Ok(event) => {
                        any_in_batch = true;
                        events_seen += 1;
                        if events_seen > MAX_DRAIN_EVENTS {
                            return DrainOutcome::ResetRequired;
                        }
                        let wd = event.wd();
                        let flags = event.events();
                        let is_pruned =
                            flags == ReadFlags::IGNORED && self.pruned_wds.remove(&wd);
                        match classify_read_flags(flags, is_pruned) {
                            EventKind::PrunedIgnored => {}
                            EventKind::Structural => return DrainOutcome::ResetRequired,
                            EventKind::FileOnly => {
                                let Some(dir) = self.by_wd.get(&wd) else {
                                    return DrainOutcome::ResetRequired;
                                };
                                let Some(name) = event.file_name() else {
                                    return DrainOutcome::ResetRequired;
                                };
                                let bytes = name.to_bytes();
                                if bytes.is_empty() {
                                    return DrainOutcome::ResetRequired;
                                }
                                dirty_set.insert(dir.join(OsStr::from_bytes(bytes)));
                            }
                        }
                    }
                    Err(errno) if errno == rustix::io::Errno::AGAIN => break,
                    Err(errno) if errno == rustix::io::Errno::INTR => continue,
                    Err(_) => return DrainOutcome::ResetRequired,
                }
            }
            if !any_in_batch {
                break;
            }
        }

        if dirty_set.is_empty() {
            DrainOutcome::Clean
        } else {
            let mut dirty: Vec<PathBuf> = dirty_set.into_iter().collect();
            dirty.sort();
            DrainOutcome::FileChanges(dirty)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_read_flags_fails_closed_on_structural_and_allows_file_only() {
        assert_eq!(
            classify_read_flags(ReadFlags::CREATE, false),
            EventKind::FileOnly
        );
        assert_eq!(
            classify_read_flags(
                ReadFlags::CREATE | ReadFlags::MODIFY | ReadFlags::CLOSE_WRITE | ReadFlags::ATTRIB | ReadFlags::DELETE,
                false,
            ),
            EventKind::FileOnly
        );
        assert_eq!(
            classify_read_flags(ReadFlags::CREATE | ReadFlags::ISDIR, false),
            EventKind::Structural
        );
        assert_eq!(
            classify_read_flags(ReadFlags::QUEUE_OVERFLOW, false),
            EventKind::Structural
        );
        assert_eq!(
            classify_read_flags(ReadFlags::UNMOUNT, false),
            EventKind::Structural
        );
        assert_eq!(
            classify_read_flags(ReadFlags::IGNORED, false),
            EventKind::Structural
        );
        assert_eq!(
            classify_read_flags(ReadFlags::IGNORED, true),
            EventKind::PrunedIgnored
        );
        assert_eq!(
            classify_read_flags(ReadFlags::MOVED_FROM, false),
            EventKind::Structural
        );
        assert_eq!(
            classify_read_flags(ReadFlags::MOVED_TO, false),
            EventKind::Structural
        );
        assert_eq!(
            classify_read_flags(ReadFlags::DELETE_SELF, false),
            EventKind::Structural
        );
        assert_eq!(
            classify_read_flags(ReadFlags::MOVE_SELF, false),
            EventKind::Structural
        );
        assert_eq!(
            classify_read_flags(ReadFlags::empty(), false),
            EventKind::Structural
        );
    }

    #[test]
    fn persistent_watch_reports_file_only_changes_without_losing_watches() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("pkg");
        std::fs::create_dir(&pkg).unwrap();

        let mut watch = PersistentDirWatch::new().unwrap();
        let fd_before = watch.raw_fd();
        watch.begin_walk(&[dir.path()]).unwrap();
        watch.sync_dir(&pkg).unwrap();
        watch.finish_walk().unwrap();
        watch.arm();
        assert_eq!(watch.watch_count(), 2);
        assert_eq!(watch.drain(), DrainOutcome::Clean);

        let side = pkg.join("side.json");
        std::fs::write(&side, "{}").unwrap();
        assert_eq!(watch.drain(), DrainOutcome::FileChanges(vec![side.clone()]));
        assert_eq!(watch.raw_fd(), fd_before);
        assert_eq!(watch.watch_count(), 2);

        // Next walk reuses existing watches without churn.
        watch.begin_walk(&[dir.path()]).unwrap();
        watch.sync_dir(&pkg).unwrap();
        watch.finish_walk().unwrap();
        watch.arm();
        assert_eq!(watch.drain(), DrainOutcome::Clean);

        // Removing the file is also a file-only event.
        std::fs::remove_file(&side).unwrap();
        assert_eq!(watch.drain(), DrainOutcome::FileChanges(vec![side]));
        assert_eq!(watch.watch_count(), 2);
    }

    #[test]
    fn persistent_watch_prunes_deleted_dirs_and_resets_on_structural_events() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_a = dir.path().join("a");
        let pkg_b = dir.path().join("b");
        std::fs::create_dir(&pkg_a).unwrap();
        std::fs::create_dir(&pkg_b).unwrap();

        let mut watch = PersistentDirWatch::new().unwrap();
        watch.begin_walk(&[dir.path()]).unwrap();
        watch.sync_dir(&pkg_a).unwrap();
        watch.sync_dir(&pkg_b).unwrap();
        watch.finish_walk().unwrap();
        assert_eq!(watch.watch_count(), 3);

        // Pruning a directory via finish_walk does not trigger ResetRequired on next drain.
        watch.begin_walk(&[dir.path()]).unwrap();
        watch.sync_dir(&pkg_a).unwrap();
        watch.finish_walk().unwrap();
        assert_eq!(watch.watch_count(), 2);
        assert_eq!(watch.drain(), DrainOutcome::Clean);

        // Creating a subdirectory triggers ISDIR -> ResetRequired.
        std::fs::create_dir(dir.path().join("c")).unwrap();
        assert_eq!(watch.drain(), DrainOutcome::ResetRequired);

        // External remove_watch produces unexpected IGNORED -> ResetRequired.
        let mut watch2 = PersistentDirWatch::new().unwrap();
        watch2.begin_walk(&[dir.path()]).unwrap();
        watch2.sync_dir(&pkg_a).unwrap();
        watch2.finish_walk().unwrap();
        let wd = *watch2.by_wd.keys().next().unwrap();
        inotify::remove_watch(&watch2.fd, wd).unwrap();
        assert_eq!(watch2.drain(), DrainOutcome::ResetRequired);
    }

    #[test]
    fn persistent_watch_verifies_root_identity_and_absence() {
        let dir = tempfile::tempdir().unwrap();
        let root_a = dir.path().join("reg");
        let root_b = dir.path().join("ee");
        std::fs::create_dir(&root_a).unwrap();

        let mut watch = PersistentDirWatch::new().unwrap();
        watch.begin_walk(&[&root_a, &root_b]).unwrap();
        watch.finish_walk().unwrap();
        assert!(watch.verify_roots());

        // Creating previously absent optional root fails verify_roots.
        std::fs::create_dir(&root_b).unwrap();
        assert!(!watch.verify_roots());

        // Re-walking picks up root_b.
        watch.begin_walk(&[&root_a, &root_b]).unwrap();
        watch.finish_walk().unwrap();
        assert!(watch.verify_roots());

        // Swapping root_b with a symlink fails verify_roots.
        let moved = dir.path().join("ee_moved");
        std::fs::rename(&root_b, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &root_b).unwrap();
        assert!(!watch.verify_roots());
    }
}
