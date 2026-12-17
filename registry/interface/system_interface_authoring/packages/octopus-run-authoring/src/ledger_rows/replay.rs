use super::*;
pub(crate) mod proof;

// Only pure computations over exact inputs. Never cache admission, evidence reads,
// branch selection, or the current tip. All of those precede this lookup.
#[derive(Default)]
pub(crate) struct Replay {
    parsed: std::collections::VecDeque<(ContentHash, usize, Arc<RunRecord>)>,
    bytes: usize,
    proofs: proof::Proofs,
    ancestors: std::collections::VecDeque<(ContentHash, usize, Arc<SessionContextSnapshot>)>,
    ancestor_cost: usize,
    conflicts: Option<Arc<super::conflicts::Index>>,
    snapshots: std::collections::VecDeque<(ContentHash, InterfaceId, Arc<Coverage>)>,
    valid: std::collections::VecDeque<(Key, CheckedRunWriter)>,
}

type Key = (
    ContentHash,
    ContentHash,
    ContentHash,
    ContentHash,
    Option<ContentHash>,
);

#[derive(Default, Clone)]
pub(crate) struct Cache {
    pub(crate) snapshot_cut: Option<octopus_ledger::frontier::Cut>,
    parents: Arc<Mutex<crate::session_context::parents::Parents>>,
    pub(crate) resident: Arc<Mutex<Option<crate::session_context::resident::Tip>>>,
    replay: Arc<Mutex<Replay>>,
}

impl Cache {
    pub(crate) fn parsed(&self, bytes: &[u8]) -> Result<Arc<RunRecord>, String> {
        let hash = ContentHash::of_bytes(bytes);
        let lock = || {
            self.replay
                .lock()
                .map_err(|_| "poisoned replay cache".to_string())
        };
        {
            let mut cache = lock()?;
            if let Some(i) = cache.parsed.iter().position(|r| r.0 == hash) {
                let item = cache.parsed.remove(i).ok_or("invalid replay slot")?;
                let record = item.2.clone();
                cache.parsed.push_back(item);
                return Ok(record);
            }
        }
        let record = Arc::new(RunRecord::from_bytes(bytes).map_err(|e| e.to_string())?);
        // The JSON DOM dominates storage. Charge an estimate, not raw bytes;
        // the independent entry limit keeps long histories out of the LRU.
        const LIMIT: usize = 32 * 1024 * 1024;
        let cost = bytes.len().saturating_mul(12);
        if cost <= LIMIT {
            let mut cache = lock()?;
            while cache.bytes + cost > LIMIT || cache.parsed.len() >= 4 {
                let (_, size, _) = cache.parsed.pop_front().ok_or("invalid replay budget")?;
                cache.bytes -= size;
            }
            cache.bytes += cost;
            cache.parsed.push_back((hash, cost, record.clone()));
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

// The synchronous proof stack can recurse (e.g. input rearm). Scope the
// parsed-value memo to the owning session; no reader or authority is retained.
thread_local! {
    static ACTIVE: std::cell::RefCell<Option<Cache>> = const { std::cell::RefCell::new(None) };
}

struct Scope(Option<Cache>, std::marker::PhantomData<std::rc::Rc<()>>);
impl Drop for Scope {
    fn drop(&mut self) {
        ACTIVE.with(|slot| slot.replace(self.0.take()));
    }
}
impl Cache {
    pub(crate) fn enter(&self) -> impl Drop + use<> {
        Scope(
            ACTIVE.with(|slot| slot.replace(Some(self.clone()))),
            Default::default(),
        )
    }
}
pub(crate) fn record(bytes: &[u8]) -> Result<Arc<RunRecord>, String> {
    match ACTIVE.with(|slot| slot.borrow().clone()) {
        Some(cache) => cache.parsed(bytes),
        None => RunRecord::from_bytes(bytes)
            .map(Arc::new)
            .map_err(|e| e.to_string()),
    }
}

pub(crate) struct Coverage {
    pub(crate) included: Vec<ArtifactId>,
    pub(crate) parent: Option<ArtifactRef>,
}

// Only the schema/owner check and extraction are pure. Every edge of the
// parent chain must still be loaded through the evidence reader on each visit.
pub(crate) fn coverage(
    bytes: &[u8],
    provider: &InterfaceId,
) -> Result<Option<Arc<Coverage>>, String> {
    let hash = ContentHash::of_bytes(bytes);
    let active = ACTIVE.with(|slot| slot.borrow().clone());
    if let Some(cache) = &active {
        let replay = cache.replay.lock().map_err(|_| "poisoned replay cache")?;
        if let Some((_, _, hits)) = replay
            .snapshots
            .iter()
            .find(|(h, p, _)| *h == hash && p == provider)
        {
            return Ok(Some(hits.clone()));
        }
    }
    let mut value: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let Some(raw) = value.get_mut(SESSION_CONTEXT_FIELD) else {
        return Ok(None);
    };
    let snapshot: SessionContextSnapshot =
        serde_json::from_value(raw.take()).map_err(|e| e.to_string())?;
    validate_session_snapshot(&snapshot, "result continuation", provider)?;
    let hits = Arc::new(Coverage {
        included: snapshot
            .artifacts
            .into_iter()
            .map(|item| item.source_artifact.id)
            .collect(),
        parent: snapshot.parent,
    });
    if let Some(cache) = active {
        let size = hits
            .included
            .iter()
            .map(|id| id.as_str().len() + std::mem::size_of::<ArtifactId>())
            .sum::<usize>()
            + hits.parent.as_ref().map_or(0, |r| r.id.as_str().len());
        if size <= 32768 {
            let mut replay = cache.replay.lock().map_err(|_| "poisoned replay cache")?;
            if replay.snapshots.len() >= 512 {
                replay.snapshots.pop_front();
            }
            replay
                .snapshots
                .push_back((hash, provider.clone(), hits.clone()));
        }
    }
    Ok(Some(hits))
}

#[cfg(test)]
#[test]
fn coverage_is_scoped_and_never_authorizes_a_mutated_parent() {
    let cache = Cache::default();
    let owner = InterfaceId::new("provider");
    let good = br#"{"session_context":{"schema_version":3,"provider_interface":"provider","artifacts":[]}}"#;
    let bad = br#"{"session_context":{"schema_version":2,"provider_interface":"provider","artifacts":[]}}"#;
    let _scope = cache.enter();
    let first = coverage(good, &owner).unwrap().unwrap();
    assert!(Arc::ptr_eq(
        &first,
        &coverage(good, &owner).unwrap().unwrap()
    ));
    assert!(coverage(good, &InterfaceId::new("other")).is_err());
    assert!(coverage(bad, &owner).is_err());
    {
        let other = Cache::default();
        let _nested = other.enter();
        assert!(!Arc::ptr_eq(
            &first,
            &coverage(good, &owner).unwrap().unwrap()
        ));
    }
    assert!(Arc::ptr_eq(
        &first,
        &coverage(good, &owner).unwrap().unwrap()
    ));
}

// Only immutable decoded deltas are shared. Every parent blob has already
// passed through the bounded pinned-artifact reader on this traversal.
// Do not retain the carrier payload or a flattened copy of the whole prefix.
pub(crate) fn ancestor(
    artifact: &ArtifactRef,
    bytes: &[u8],
    label: &str,
    labels: &BTreeSet<String>,
    owner: &InterfaceId,
) -> Result<Arc<SessionContextSnapshot>, String> {
    let decode = || {
        crate::session_context::decode_session_snapshot_carrier(
            artifact,
            bytes,
            Some(label),
            labels,
            owner,
        )
        .map(|c| Arc::new(c.snapshot))
    };
    let Some(cache) = ACTIVE.with(|a| a.borrow().clone()) else {
        return decode();
    };
    let key = proof::digest(&(artifact, ContentHash::of_bytes(bytes), label, labels, owner))?;
    {
        let state = cache.replay.lock().map_err(|_| "poisoned replay cache")?;
        if let Some((_, _, delta)) = state.ancestors.iter().find(|x| x.0 == key) {
            return Ok(delta.clone());
        }
    }
    let value = decode()?;
    // Cache immutable deltas, never a flattened chain. A cyclic scan of
    // a chain larger than a FIFO evicts every entry before reuse. Keep the
    // first hot window instead, falling back to uncached decoding beyond it.
    // Charge estimated DOM storage, not just bytes on disk.
    const LIMIT: usize = 192 << 20;
    let cost = bytes.len().saturating_mul(12);
    let mut state = cache.replay.lock().map_err(|_| "poisoned replay cache")?;
    if state.ancestors.len() < 4096 && state.ancestor_cost.saturating_add(cost) <= LIMIT {
        if let Some((_, _, hit)) = state.ancestors.iter().find(|x| x.0 == key) {
            return Ok(hit.clone());
        }
        state.ancestor_cost += cost;
        state.ancestors.push_back((key, cost, value.clone()));
    }
    Ok(value)
}

#[cfg(test)]
#[test]
fn decoded_ancestor_does_not_authorize_a_different_owner_label_or_payload() {
    let cache = Cache::default();
    let _scope = cache.enter();
    let bytes=br#"{"label":"snapshot","session_context":{"schema_version":3,"provider_interface":"provider","artifacts":[]}}"#;
    let a = ArtifactRef {
        id: "snapshot".into(),
        content: ContentHash::of_bytes(bytes),
    };
    let labels = BTreeSet::from(["snapshot".to_owned()]);
    let owner = InterfaceId::new("provider");
    let read = |bytes: &[u8], labels: &BTreeSet<String>, p: &InterfaceId| {
        ancestor(&a, bytes, "snapshot", labels, p)
    };
    let first = read(bytes, &labels, &owner).unwrap();
    assert!(Arc::ptr_eq(&first, &read(bytes, &labels, &owner).unwrap()));
    assert!(read(bytes, &labels, &InterfaceId::new("other")).is_err());
    assert!(read(bytes, &BTreeSet::new(), &owner).is_err());
    assert!(read(b"{}", &labels, &owner).is_err());
}


impl Cache {
    pub(crate) fn install_conflicts(&self, calls: BTreeMap<String, String>) -> Result<(), String> {
        let index = super::conflicts::Index::new(calls)?;
        self.replay.lock().map_err(|_| "poisoned replay cache")?.conflicts = Some(Arc::new(index));
        Ok(())
    }
}

pub(super) fn conflicts() -> Result<Option<Arc<super::conflicts::Index>>, String> {
    let Some(cache) = ACTIVE.with(|a| a.borrow().clone()) else { return Ok(None); };
    let replay = cache.replay.lock().map_err(|_| "poisoned replay cache")?;
    Ok(replay.conflicts.clone())
}

pub(crate) fn parent_store()->Option<(octopus_ledger::frontier::Cut,Arc<Mutex<crate::session_context::parents::Parents>>)> {
    ACTIVE.with(|slot|{
        let active=slot.borrow();
        let cache=active.as_ref()?;
        Some((cache.snapshot_cut.clone()?,cache.parents.clone()))
    })
}
