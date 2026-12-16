use super::*;

// Only pure computations over exact inputs. Never cache admission, evidence reads,
// branch selection, or the current tip. All of those precede this lookup.
#[derive(Default)]
pub(crate) struct Replay {
    parsed: std::collections::VecDeque<(ContentHash, usize, Arc<RunRecord>)>,
    bytes: usize,
    valid: std::collections::VecDeque<(Key, CheckedRunWriter)>,
}

type Key = (
    ContentHash,
    ContentHash,
    ContentHash,
    ContentHash,
    Option<ContentHash>,
);

#[derive(Default)]
pub(crate) struct Cache {
    replay: Mutex<Replay>,
}

impl Cache {
    pub(crate) fn parsed(&self, bytes: &[u8]) -> Result<Arc<RunRecord>, String> {
        let hash = ContentHash::of_bytes(bytes);
        let lock = || {
            self.replay
                .lock()
                .map_err(|_| "poisoned replay cache".to_string())
        };
        if let Some((_, _, record)) = lock()?.parsed.iter().find(|r| r.0 == hash) {
            return Ok(record.clone());
        }
        let record = Arc::new(RunRecord::from_bytes(bytes).map_err(|e| e.to_string())?);
        const LIMIT: usize = 48 * 1024 * 1024;
        if bytes.len() <= LIMIT {
            let mut cache = lock()?;
            while cache.bytes + bytes.len() > LIMIT || cache.parsed.len() >= 128 {
                let (_, size, _) = cache.parsed.pop_front().ok_or("invalid replay budget")?;
                cache.bytes -= size;
            }
            cache.bytes += bytes.len();
            cache.parsed.push_back((hash, bytes.len(), record.clone()));
        }
        Ok(record)
    }

    pub(crate) fn validate_provider(&self, t: &CheckedRunTransition) -> Result<(), String> {
        if t.foreign {
            return validate_checked_provider_transition(t);
        }
        let digest = |m: &Movement| {
            serde_json::to_vec(m)
                .map(|v| ContentHash::of_bytes(&v))
                .map_err(|e| e.to_string())
        };
        let key = (
            ContentHash::of_bytes(&t.before),
            ContentHash::of_bytes(&t.after),
            digest(&t.call)?,
            digest(&t.result)?,
            t.capability_payload.as_deref().map(ContentHash::of_bytes),
        );
        let lock = || {
            self.replay
                .lock()
                .map_err(|_| "poisoned replay cache".to_string())
        };
        if lock()?
            .valid
            .iter()
            .any(|(k, w)| k == &key && w == &t.writer)
        {
            return Ok(());
        }
        validate_checked_provider_transition(t)?;
        let mut cache = lock()?;
        if cache.valid.len() >= 512 {
            cache.valid.pop_front();
        }
        cache.valid.push_back((key, t.writer.clone()));
        Ok(())
    }
}
