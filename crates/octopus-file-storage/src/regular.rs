//! Reads of authority-bearing inputs must not resolve a link between
//! inspecting a directory entry and opening its contents.
//!
//! Aliases *above* the declared root (such as `/tmp -> /private/tmp` or a
//! symlinked home directory) are permitted. The root directory itself and
//! every inspected directory or file beneath it must be an actual directory
//! or regular file — never a symbolic link, reparse point, or special file.
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

#[cfg(unix)]
fn open_root_dir(root: &Path) -> io::Result<File> {
    use rustix::fs::{CWD, Mode, OFlags, openat};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Component, PathBuf};

    let clean_root: PathBuf = root.components().collect();
    match clean_root.components().next_back() {
        None => return Err(io::Error::other("empty root path")),
        Some(Component::ParentDir) => {
            return Err(io::Error::other(
                "root path cannot end with parent traversal",
            ));
        }
        _ => {}
    }
    let observed = std::fs::symlink_metadata(&clean_root)?;
    if !observed.is_dir() {
        return Err(io::Error::other(format!(
            "expected directory at '{}'",
            root.display()
        )));
    }
    let file = File::from(openat(
        CWD,
        &clean_root,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        Mode::empty(),
    )?);
    let opened = file.metadata()?;
    if !opened.is_dir() || opened.dev() != observed.dev() || opened.ino() != observed.ino() {
        return Err(io::Error::other(format!(
            "root directory '{}' changed while opening",
            root.display()
        )));
    }
    Ok(file)
}

#[cfg(unix)]
fn split_relative_components(relative: &Path) -> io::Result<(std::path::PathBuf, Vec<&std::ffi::OsStr>)> {
    use std::path::{Component, PathBuf};

    let mut clean_rel = PathBuf::new();
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(name) => {
                clean_rel.push(name);
                parts.push(name);
            }
            Component::ParentDir => {
                return Err(io::Error::other("parent traversal in descriptor path"));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(io::Error::other("expected relative path under root"));
            }
            Component::CurDir => {
                return Err(io::Error::other("current-dir component in descriptor path"));
            }
        }
    }
    if parts.is_empty() {
        return Err(io::Error::other("empty descriptor path"));
    }
    Ok((clean_rel, parts))
}

#[cfg(unix)]
fn open_under_fd_fallback(
    root: std::os::fd::BorrowedFd<'_>,
    parts: &[&std::ffi::OsStr],
) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags, openat};
    use std::os::fd::AsFd;

    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let Some((last, parents)) = parts.split_last() else {
        return Err(io::Error::other("empty descriptor path"));
    };
    let Some((&first_parent, rest_parents)) = parents.split_first() else {
        return Ok(openat(
            root,
            *last,
            flags | OFlags::NONBLOCK,
            Mode::empty(),
        )?
        .into());
    };
    let mut dir = File::from(openat(
        root,
        first_parent,
        flags | OFlags::DIRECTORY,
        Mode::empty(),
    )?);
    for &parent in rest_parents {
        dir = File::from(openat(
            dir.as_fd(),
            parent,
            flags | OFlags::DIRECTORY,
            Mode::empty(),
        )?);
    }
    Ok(openat(
        dir.as_fd(),
        *last,
        flags | OFlags::NONBLOCK,
        Mode::empty(),
    )?
    .into())
}

#[cfg(unix)]
fn open_under_fd_unix(root: std::os::fd::BorrowedFd<'_>, relative: &Path) -> io::Result<File> {
    #[cfg(target_os = "linux")]
    use rustix::fs::{Mode, OFlags, ResolveFlags};

    let (clean_rel, parts) = split_relative_components(relative)?;

    #[cfg(target_os = "linux")]
    {
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        match rustix::fs::openat2(
            root,
            &clean_rel,
            flags,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
        ) {
            Ok(fd) => return Ok(fd.into()),
            Err(rustix::io::Errno::NOSYS) => {}
            Err(error) => return Err(error.into()),
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = clean_rel;

    open_under_fd_fallback(root, &parts)
}

#[cfg(windows)]
fn open_under_windows(root: &Path, relative: &Path) -> io::Result<File> {
    use std::path::Component;

    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(name) => parts.push(name),
            Component::ParentDir => {
                return Err(io::Error::other("parent traversal in descriptor path"));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(io::Error::other("expected relative path under root"));
            }
            Component::CurDir => {
                return Err(io::Error::other("current-dir component in descriptor path"));
            }
        }
    }
    let Some((last, parents)) = parts.split_last() else {
        return Err(io::Error::other("empty descriptor path"));
    };
    let mut dir = crate::windows::open_directory(root)?;
    for &parent in parents {
        dir = crate::windows::open_child(&dir, parent, true)?;
    }
    crate::windows::open_child(&dir, *last, false)
}

/// Verified directory handle rooted at an actual directory (allowing symlink
/// aliases *above* the root, rejecting symlinks *at* the root).
///
/// Reusing a `RootDir` across multiple relative reads beneath the same root
/// preserves the exact `openat2(BENEATH | NO_SYMLINKS)` / component-wise
/// `openat(NOFOLLOW)` and `FileStamp` checks of [`read_under`] without
/// reopening the root directory for every file.
pub struct RootDir {
    #[cfg(unix)]
    dir: File,
    #[cfg(windows)]
    root: std::path::PathBuf,
}

impl RootDir {
    /// Open and verify `root` as an actual directory (never a symlink).
    pub fn open(root: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        {
            Ok(Self {
                dir: open_root_dir(root)?,
            })
        }
        #[cfg(windows)]
        {
            let _ = crate::windows::open_directory(root)?;
            Ok(Self {
                root: root.to_path_buf(),
            })
        }
    }

    /// Open a regular file at `relative` beneath this verified root directory.
    pub fn open_regular(&self, relative: &Path) -> io::Result<File> {
        #[cfg(unix)]
        let file = {
            use std::os::fd::AsFd;
            open_under_fd_unix(self.dir.as_fd(), relative)?
        };
        #[cfg(windows)]
        let file = open_under_windows(&self.root, relative)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("expected regular input"));
        }
        Ok(file)
    }

    /// Read a regular file at `relative` beneath this verified root directory,
    /// rejecting symlinks beneath the root and verifying that its `FileStamp`
    /// did not change during the read.
    pub fn read(&self, relative: &Path) -> io::Result<Vec<u8>> {
        read_open(self.open_regular(relative)?)
    }
}

/// Open a regular file at `relative` beneath `root`, verifying that `root`
/// itself is an actual directory (allowing symlink aliases *above* `root`) and
/// that neither any intermediate directory beneath `root` nor the target file
/// itself is a symbolic link, reparse point, or special file.
pub fn open_regular_under(root: &Path, relative: &Path) -> io::Result<File> {
    RootDir::open(root)?.open_regular(relative)
}

fn read_open(mut file: File) -> io::Result<Vec<u8>> {
    let before = crate::metadata::FileStamp::from_file(&file)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    if before != crate::metadata::FileStamp::from_file(&file)? {
        return Err(io::Error::other("input changed during read"));
    }
    Ok(bytes)
}

/// Read a regular file at `relative` beneath `root`, rejecting symlinks at or
/// beneath `root` and verifying that the file's `FileStamp` did not change
/// during the read.
pub fn read_under(root: &Path, relative: &Path) -> io::Result<Vec<u8>> {
    read_open(open_regular_under(root, relative)?)
}

/// Open a regular file relative to its immediate parent directory, verifying
/// that neither its parent directory nor the file itself is a symbolic link.
/// Prefer [`open_regular_under`] whenever the enclosing root is known.
pub fn open_regular(path: &Path) -> io::Result<File> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("descriptor path has no file name"))?;
    open_regular_under(parent, Path::new(name))
}

/// Read a regular file relative to its immediate parent directory.
/// Prefer [`read_under`] whenever the enclosing root is known.
pub fn read(path: &Path) -> io::Result<Vec<u8>> {
    read_open(open_regular(path)?)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    fn read_via_fallback(root: &Path, relative: &Path) -> io::Result<Vec<u8>> {
        use std::os::fd::AsFd;
        let (_clean_rel, parts) = split_relative_components(relative)?;
        let root_fd = open_root_dir(root)?;
        let file = open_under_fd_fallback(root_fd.as_fd(), &parts)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("expected regular input"));
        }
        read_open(file)
    }

    #[test]
    fn allows_symlink_alias_above_root_and_rejects_symlinks_at_or_under_root() {
        let temp = tempfile::tempdir().unwrap();
        let real_parent = temp.path().join("real");
        let real_root = real_parent.join("registry");
        let pkg_dir = real_root.join("interface/world_probe");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(pkg_dir.join("interface.json"), br#"{"ok":true}"#).unwrap();

        let alias_parent = temp.path().join("alias");
        symlink(&real_parent, &alias_parent).unwrap();
        let aliased_root = alias_parent.join("registry");
        let rel = Path::new("interface/world_probe/interface.json");

        // Symlink above root MUST succeed for both openat2 and fallback paths.
        assert_eq!(read_under(&aliased_root, rel).unwrap(), br#"{"ok":true}"#);
        assert_eq!(
            read_via_fallback(&aliased_root, rel).unwrap(),
            br#"{"ok":true}"#
        );

        // Trailing slash on real root behind alias also succeeds.
        let trailing_root = PathBuf::from(format!("{}/", aliased_root.display()));
        assert_eq!(read_under(&trailing_root, rel).unwrap(), br#"{"ok":true}"#);

        // Root itself being a symlink MUST fail (both with and without trailing slash).
        let linked_root = temp.path().join("linked_registry");
        symlink(&real_root, &linked_root).unwrap();
        assert!(read_under(&linked_root, rel).is_err());
        assert!(read_via_fallback(&linked_root, rel).is_err());
        let linked_root_slash = PathBuf::from(format!("{}/", linked_root.display()));
        assert!(read_under(&linked_root_slash, rel).is_err());
        assert!(read_via_fallback(&linked_root_slash, rel).is_err());

        // Intermediate directory under root being a symlink MUST fail.
        let outside_pkg = temp.path().join("outside_pkg");
        std::fs::create_dir_all(&outside_pkg).unwrap();
        std::fs::write(outside_pkg.join("interface.json"), br#"{"outside":true}"#).unwrap();
        symlink(&outside_pkg, real_root.join("interface/linked_pkg")).unwrap();
        let linked_pkg_rel = Path::new("interface/linked_pkg/interface.json");
        assert!(read_under(&aliased_root, linked_pkg_rel).is_err());
        assert!(read_via_fallback(&aliased_root, linked_pkg_rel).is_err());

        // File under root being a symlink MUST fail.
        let outside_file = temp.path().join("outside.json");
        std::fs::write(&outside_file, br#"{"outside":true}"#).unwrap();
        symlink(&outside_file, pkg_dir.join("policy.json")).unwrap();
        let linked_file_rel = Path::new("interface/world_probe/policy.json");
        assert!(read_under(&aliased_root, linked_file_rel).is_err());
        assert!(read_via_fallback(&aliased_root, linked_file_rel).is_err());

        // Dangling symlink under root MUST fail with non-NotFound error.
        symlink(
            temp.path().join("does-not-exist.json"),
            pkg_dir.join("dangling.json"),
        )
        .unwrap();
        let dangling_rel = Path::new("interface/world_probe/dangling.json");
        let err = read_under(&aliased_root, dangling_rel).unwrap_err();
        assert_ne!(err.kind(), io::ErrorKind::NotFound);
        let fallback_err = read_via_fallback(&aliased_root, dangling_rel).unwrap_err();
        assert_ne!(fallback_err.kind(), io::ErrorKind::NotFound);

        // Truly absent file returns ErrorKind::NotFound.
        let absent_rel = Path::new("interface/world_probe/absent.json");
        assert_eq!(
            read_under(&aliased_root, absent_rel).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            read_via_fallback(&aliased_root, absent_rel)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );

        // Parent traversal and absolute relative paths MUST fail.
        assert!(read_under(&aliased_root, Path::new("../outside.json")).is_err());
        assert!(read_under(&aliased_root, &outside_file).is_err());

        // Directory target MUST fail.
        assert!(read_under(&aliased_root, Path::new("interface/world_probe")).is_err());
        assert!(read_via_fallback(&aliased_root, Path::new("interface/world_probe")).is_err());

        // Reusable RootDir must preserve the exact same contract across multiple reads.
        let root_dir = RootDir::open(&aliased_root).unwrap();
        assert_eq!(root_dir.read(rel).unwrap(), br#"{"ok":true}"#);
        assert!(root_dir.read(linked_pkg_rel).is_err());
        assert!(root_dir.read(linked_file_rel).is_err());
        assert_ne!(root_dir.read(dangling_rel).unwrap_err().kind(), io::ErrorKind::NotFound);
        assert_eq!(root_dir.read(absent_rel).unwrap_err().kind(), io::ErrorKind::NotFound);
        assert!(root_dir.read(Path::new("../outside.json")).is_err());
        assert!(root_dir.read(Path::new("interface/world_probe")).is_err());
        assert!(RootDir::open(&linked_root).is_err());
    }
}
