use super::*;
use octopus_ledger::frontier::{self, Authority, Cut};

pub(super) struct State {
    path: PathBuf,
    boot: [u8; 32],
    hash: blake3::Hasher,
    chain: [u8; 32],
    // Prefix digests are retained in owner memory, never read back from SQLite.
    cuts: Vec<(u64, [u8; 32], [u8; 32])>,
    generation: MetadataFileFingerprint,
    boot_rows: u64,
    boot_max_row: u64,
    boot_readers: std::collections::BTreeSet<String>,
}
struct Handle(std::sync::Weak<Mutex<State>>);
impl std::fmt::Debug for Handle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LedgerAuthority")
    }
}

fn stamp(path: &Path) -> LedgerResult<MetadataFileFingerprint> {
    let m = std::fs::symlink_metadata(path).map_err(|e| io_err(path, &e))?;
    if !m.is_file() {
        return Err(invalid(path));
    }
    MetadataFileFingerprint::from_metadata(path, &m)
}
fn invalid(path: &Path) -> LedgerError {
    LedgerError::Io {
        path: path.display().to_string(),
        message: "ledger owner generation changed".into(),
    }
}

impl State {
    fn push(&mut self, row: &[u8], end: u64) {
        self.chain = frontier::extend(self.chain, self.cuts.len() as u64, row);
        self.hash.update(row);
        self.cuts
            .push((end, *self.hash.finalize().as_bytes(), self.chain));
    }
    pub(super) fn verify(&self) -> LedgerResult<()> {
        if stamp(&self.path)? != self.generation {
            return Err(invalid(&self.path));
        }
        Ok(())
    }
    pub(super) fn publish(&mut self, row: &[u8]) -> LedgerResult<()> {
        let g = stamp(&self.path)?;
        let old = self.generation.identity;
        if g.identity.device != old.device
            || g.identity.inode != old.inode
            || old.len.checked_add(row.len() as u64) != Some(g.identity.len)
        {
            return Err(invalid(&self.path));
        }
        self.push(row, g.identity.len);
        self.generation = g;
        Ok(())
    }
    fn cut(&self, rows: u64) -> Result<Cut, String> {
        let (end, prefix, chain) = if rows == 0 {
            (0, *blake3::hash(b"").as_bytes(), [0; 32])
        } else {
            *self
                .cuts
                .get(usize::try_from(rows - 1).map_err(|_| "row overflow")?)
                .ok_or("ledger cursor ahead of owner")?
        };
        Ok(Cut {
            boot: self.boot,
            device: self.generation.identity.device,
            inode: self.generation.identity.inode,
            rows,
            end,
            prefix,
            chain,
        })
    }
}
impl Handle {
    fn with<T>(&self, f: impl FnOnce(&State) -> Result<T, String>) -> Result<T, String> {
        let state = self.0.upgrade().ok_or("retired ledger boot")?;
        let lock = state.lock().map_err(|_| "ledger frontier poisoned")?;
        lock.verify().map_err(|e| e.to_string())?;
        f(&lock)
    }
}
impl Authority for Handle {
    fn empty_delivery_prefix(&self, interface: &str, max_row: u64) -> Result<Option<(Cut, Cut)>, String> {
        self.with(|s| {
            if s.boot_rows == 0 || s.boot_max_row > max_row || s.boot_readers.contains(interface) {
                return Ok(None);
            }
            Ok(Some((s.cut(s.boot_rows)?, s.cut(s.cuts.len() as u64)?)))
        })
    }

    fn head(&self, previous: Option<&Cut>) -> Result<Cut, String> {
        self.with(|s| {
            if let Some(p) = previous {
                if s.cut(p.rows)? != *p {
                    return Err("unknown ledger frontier".into());
                }
            }
            s.cut(s.cuts.len() as u64)
        })
    }
    fn check_prefix(&self, rows: u64, end: u64, digest: [u8; 32]) -> Result<Cut, String> {
        self.with(|s| {
            let cut = s.cut(rows)?;
            if cut.end != end || cut.prefix != digest {
                return Err("unverified historical ledger boundary".into());
            }
            Ok(cut)
        })
    }
}

impl DurableLog {
    /// Activate before publishing the daemon boot fold. Only the single
    /// writer owns State. All outstanding handles expire with this log.
    pub fn start_frontier(&mut self) -> LedgerResult<Arc<dyn Authority>> {
        self.require_same_ledger()?;
        if self.owner.is_some() {
            return Err(invalid(&self.path));
        }
        let generation = stamp(&self.path)?;
        let mut boot = [0; 32];
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut boot))
            .map_err(|e| io_err(&self.path, &e))?;
        let mut state = State {
            path: self.path.clone(),
            boot,
            hash: blake3::Hasher::new(),
            chain: [0; 32],
            cuts: Vec::with_capacity(self.offsets.len()),
            generation,
            boot_rows: self.offsets.len() as u64,
            boot_max_row: 0,
            boot_readers: Default::default(),
        };
        let file = open_regular(&self.path).map_err(|e| io_err(&self.path, &e))?;
        if LedgerIdentity::from_metadata(&file.metadata().map_err(|e| io_err(&self.path, &e))?)
            != self.identity
        {
            return Err(invalid(&self.path));
        }
        let mut r = BufReader::with_capacity(1 << 20, file);
        let mut row = Vec::new();
        let mut pos = 0;
        for (seq, &start) in self.offsets.iter().enumerate() {
            let end = self
                .offsets
                .get(seq + 1)
                .copied()
                .unwrap_or(self.end_offset);
            if start != pos || end <= start {
                return Err(invalid(&self.path));
            }
            row.resize(
                usize::try_from(end - start).map_err(|_| invalid(&self.path))?,
                0,
            );
            r.read_exact(&mut row).map_err(|e| io_err(&self.path, &e))?;
            let route = octopus_ledger::decode_durable_movement_route(&row, seq)?;
            if row.last() != Some(&b'\n') || row[..row.len() - 1].contains(&b'\n')
                || route.seq.0 != seq as u64
            {
                return Err(invalid(&self.path));
            }
            state.boot_max_row = state.boot_max_row.max(end - start);
            let reader = match route.kind {
                octopus_ledger::MovementKind::InterfaceOutbound => Some(route.to),
                octopus_ledger::MovementKind::DeliveryRefused => Some(route.from),
                _ => None,
            };
            if let Some(octopus_ledger::Endpoint::Interface(id)) = reader {
                state.boot_readers.insert(id.as_str().to_owned());
            }
            state.push(&row, end);
            pos = end;
        }
        if pos != generation.identity.len || generation.identity != self.identity {
            return Err(invalid(&self.path));
        }
        state.verify()?;
        let state = Arc::new(Mutex::new(state));
        let handle = Arc::new(Handle(Arc::downgrade(&state)));
        self.owner = Some(state);
        Ok(handle)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn draft() -> MovementDraft {
        MovementDraft {
            trace: octopus_ledger::TraceId("trace".to_string()),
            kind: octopus_ledger::MovementKind::ArtifactMoved,
            from: octopus_ledger::Endpoint::Interface("one".into()),
            to: octopus_ledger::Endpoint::Interface("two".into()),
            artifact: Some(octopus_ledger::ArtifactRef {
                id: "a".into(),
                content: ContentHash::of_bytes(b"fixture"),
            }),
            invocation_metadata: None,
            causal_floor: None,
        }
    }
    #[test]
    fn empty_prefix_never_skips_a_refusal_or_a_live_append() {
        let d = tempfile::tempdir().unwrap();
        let mut log = DurableLog::open(d.path().join("log")).unwrap();
        for kind in [octopus_ledger::MovementKind::DeliveryRefused, octopus_ledger::MovementKind::InterfaceOutbound] {
            let mut row = draft();
            row.kind = kind;
            log.try_append(row).unwrap();
        }
        let owner = log.start_frontier().unwrap();
        for id in ["one", "two"] {
            assert!(owner.empty_delivery_prefix(id, 65536).unwrap().is_none());
        }
        assert!(owner.empty_delivery_prefix("new", 1).unwrap().is_none());
        let (start, head) = owner.empty_delivery_prefix("new", 65536).unwrap().unwrap();
        assert_eq!(start, head);
        let mut row = draft();
        row.kind = octopus_ledger::MovementKind::InterfaceOutbound;
        row.to = octopus_ledger::Endpoint::Interface("new".into());
        log.try_append(row).unwrap();
        let (again, head) = owner.empty_delivery_prefix("new", 65536).unwrap().unwrap();
        assert_eq!(again, start);
        assert_eq!(head.rows, start.rows + 1);
    }
    #[test]
    fn boot_bound_channel_rejects_forgery_replay_and_delta_corruption() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("ledger");
        let mut log = DurableLog::open(&p).unwrap();
        log.try_append(draft()).unwrap();
        let owner = log.start_frontier().unwrap();
        let mut reader = frontier::Channel::new(owner.clone());
        let first = reader.request(1, None).unwrap();
        assert_eq!(
            first.prefix,
            *blake3::hash(&std::fs::read(&p).unwrap()).as_bytes()
        );
        assert!(reader.request(1, None).is_err());
        let mut forged = first.clone();
        forged.prefix[0] ^= 1;
        assert!(reader.request(2, Some(&forged)).is_err());
        assert!(owner.head(Some(&forged)).is_err());
        assert!(owner.check_prefix(1, first.end, forged.prefix).is_err());
        log.try_append(draft()).unwrap();
        log.try_append(draft()).unwrap();
        let last = reader.request(2, Some(&first)).unwrap();
        assert!(reader.request(3, Some(&first)).is_err());
        assert!(last.check_extension(&first).is_err());
        let bytes = std::fs::read(&p).unwrap();
        assert_eq!(last.prefix, *blake3::hash(&bytes).as_bytes());
        let mut delta = bytes[first.end as usize..].to_vec();
        first.verify_delta(&last, &delta, 65536).unwrap();

        let i = delta.windows(5).position(|v| v == b"trace").unwrap();
        delta[i] = b'X';
        assert!(first.verify_delta(&last, &delta, 65536).is_err());
        assert!(first.verify_delta(&last, &delta[1..], 65536).is_err());
        drop(log);
        assert!(owner.head(None).is_err());
        let mut reopened = DurableLog::open(&p).unwrap();
        let new = reopened.start_frontier().unwrap();
        assert!(new.head(Some(&last)).is_err());
        assert_eq!(
            new.check_prefix(first.rows, first.end, first.prefix)
                .unwrap()
                .prefix,
            first.prefix
        );
    }
    #[test]
    fn authority_refuses_replacement_truncation_and_in_place_rewrite() {
        for i in 0..3 {
            let d = tempfile::tempdir().unwrap();
            let p = d.path().join("ledger");
            let mut log = DurableLog::open(&p).unwrap();
            log.try_append(draft()).unwrap();
            let owner = log.start_frontier().unwrap();
            let mut bytes = std::fs::read(&p).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(5));
            match i {
                0 => {
                    let q = d.path().join("q");
                    std::fs::write(&q, &bytes).unwrap();
                    std::fs::rename(q, &p).unwrap();
                }
                1 => std::fs::write(&p, b"").unwrap(),
                _ => {
                    bytes[0] ^= 1;
                    std::fs::write(&p, bytes).unwrap();
                }
            }
            assert!(owner.head(None).is_err());
            assert!(log.try_append(draft()).is_err());
        }
    }
}
