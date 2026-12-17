//! Append-only supervisor high-water journal. Its directory is a distinct
//! trust domain from both the replaceable seal and the provider's VAR. A
//! full-machine restore including this directory still needs an external
//! rollback guard. Never auto-repair a torn publication by accepting either side.
use super::*;
use octopus_ledger::ContentHash;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

const WIDTH: usize = 128;
const MAX: u64 = 8 << 20;

fn directory(root: &Path, create: bool) -> Result<Option<std::path::PathBuf>, String> {
    let dir = root.join(".life-frontiers");
    if create {
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => octopus_file_storage::sync_directory_all(root).map_err(|e| e.to_string())?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.to_string()),
        }
    }
    let m = match std::fs::symlink_metadata(&dir) {
        Err(e) if !create && e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        r => r.map_err(|e| e.to_string())?,
    };
    if !m.is_dir() || m.mode() & 0o077 != 0 || m.uid() != unsafe { libc::geteuid() } {
        return Err("invalid supervisor frontier directory".into());
    }
    Ok(Some(dir))
}

fn key(id: &InterfaceId) -> String {
    ContentHash::of_bytes(id.as_str().as_bytes()).to_hex()
}

fn link(id: &InterfaceId, index: usize, prev: &str, pin: &str) -> String {
    ContentHash::of_bytes(format!("life-frontier-v1:{}:{index}:{prev}:{pin}", key(id)).as_bytes())
        .to_hex()
}

pub(super) fn check(
    root: &Path,
    id: &InterfaceId,
    seal: Option<&str>,
    next: Option<&str>,
) -> Result<(), String> {
    use std::io::Write;
    let dir = directory(root, next.is_some())?;
    let path = dir.as_ref().map(|p| p.join(key(id)));
    let missing = || {
        if seal.is_some() {
            Err("missing supervisor frontier".to_string())
        } else {
            Ok(Vec::new())
        }
    };
    let data = match path.as_ref().map(std::fs::symlink_metadata) {
        None => missing()?,
        Some(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => missing()?,
        Some(meta) => {
            let m = meta.map_err(|e| e.to_string())?;
            if !m.is_file()
                || m.nlink() != 1
                || m.uid() != unsafe { libc::geteuid() }
                || m.mode() & 0o077 != 0
                || m.len() == 0
                || m.len() % WIDTH as u64 != 0
                || m.len() > MAX
            {
                return Err("invalid supervisor frontier".into());
            }
            let data =
                octopus_interfaces::read_artifact_carrier_file_bounded(path.as_ref().unwrap(), MAX)
                    .map_err(|e| e.to_string())?;
            if data.len() as u64 != m.len() || !data.iter().all(u8::is_ascii_hexdigit) {
                return Err("malformed supervisor frontier".into());
            }
            data
        }
    };
    let mut prev = "";
    let mut latest = None;
    for (i, row) in data.chunks_exact(WIDTH).enumerate() {
        let (pin, hash) = std::str::from_utf8(row)
            .map_err(|_| "invalid frontier")?
            .split_at(64);
        if link(id, i, prev, pin) != hash {
            return Err("broken supervisor frontier".into());
        }
        prev = hash;
        latest = Some(pin);
    }

    if latest != seal {
        return Err("life recovery anchor disagrees with supervisor frontier".into());
    }
    if let Some(pin) = next {
        if latest == Some(pin) {
            return Ok(());
        }
        if data.len() + WIDTH > MAX as usize {
            return Err("supervisor frontier full".into());
        }
        let entry = format!("{}{}", pin, link(id, data.len() / WIDTH, prev, pin));
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .create_new(data.is_empty())
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path.unwrap())
            .map_err(|e| e.to_string())?;
        file.write_all(entry.as_bytes())
            .and_then(|_| file.sync_all())
            .and_then(|_| octopus_file_storage::sync_directory_all(&dir.unwrap()))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn supervisor_rejects_old_pair_and_torn_or_missing_witness() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let id = InterfaceId::new("test");
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let read = || InterfaceLifeOwnership::read_anchor(root, &id);
        let issue = |old: Option<&str>, s: &String| {
            InterfaceLifeOwnership::issue_anchor(root, &id, old, || Ok(s.clone())).unwrap()
        };
        assert_eq!(read().unwrap(), None);
        issue(None, &a);
        let journal = root.join(".life-frontiers").join(key(&id));
        let seal = InterfaceLifeOwnership::anchor(root, &id);
        let old = std::fs::read(&journal).unwrap();
        issue(Some(&a), &b);
        let current = std::fs::read(&journal).unwrap();
        assert_eq!(read().unwrap().as_ref(), Some(&b));
        std::fs::write(&seal, &a).unwrap();
        assert!(read().is_err());
        std::fs::remove_file(&seal).unwrap();
        assert!(read().is_err());
        assert!(InterfaceLifeOwnership::issue_anchor(root, &id, None, || panic!()).is_err());
        std::fs::write(&seal, &b).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&seal, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read().is_ok());

        let mut forged = current.clone();
        forged[0] = b'f';
        for bytes in [&old[..], &forged[..], &current[..current.len() - 1], &[]] {
            std::fs::write(&journal, bytes).unwrap();
            assert!(read().is_err());
        }
        std::fs::remove_file(&journal).unwrap();
        assert!(read().is_err());
    }
}
