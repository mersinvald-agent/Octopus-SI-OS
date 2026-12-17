//! One session, one attested file. No durable or cross-owner authority.
use super::*;
use octopus_ledger::frontier::Cut;
use std::sync::OnceLock;

pub(crate) type Generations = Arc<Verdicts>;

// Memoize only the two deterministic classifiers. Selection of this slot
// still requires the exact checked chain and every dynamic read in select().
#[derive(Default)]
pub(crate) struct Verdicts {
    attempts: OnceLock<BTreeMap<u64, String>>,
    topology: OnceLock<(ContentHash, bool, bool)>,
}
impl std::ops::Deref for Verdicts {
    type Target = OnceLock<BTreeMap<u64, String>>;
    fn deref(&self) -> &Self::Target {
        &self.attempts
    }
}
impl Verdicts {
    pub(crate) fn classify(
        &self,
        key: ContentHash,
        prove: impl FnOnce() -> Result<(bool, bool), String>,
    ) -> Result<(bool, bool), String> {
        if let Some((bound, payload, amended)) = self.topology.get() {
            if *bound == key {
                return Ok((*payload, *amended));
            }
        }
        let (payload, amended) = prove()?;
        let _ = self.topology.set((key, payload, amended));
        Ok((payload, amended))
    }
}

#[test]
fn topology_verdict_is_local_success_only_and_keyed() {
    let cache = Verdicts::default();
    let key = ContentHash::of_bytes(b"input");
    assert!(cache.classify(key, || Err("missing".into())).is_err());
    assert_eq!(
        cache.classify(key, || Ok((false, true))).unwrap(),
        (false, true)
    );
    assert_eq!(
        cache.classify(key, || panic!("proof replayed")).unwrap(),
        (false, true)
    );
    assert!(cache
        .classify(ContentHash::of_bytes(b"changed"), || Err("changed".into()))
        .is_err());
    assert!(Verdicts::default()
        .classify(key, || Err("new chain".into()))
        .is_err());
}

#[derive(Default)]
pub(crate) struct Store {
    slots: Vec<Arc<Entry>>,
}
struct Entry {
    key: ContentHash,
    cut: Cut,
    writers: Vec<CheckedRunWriter>,
    direct: bool,
    cost: usize,
    chain: Vec<CheckedRunTransition>,
    inputs: Vec<proof::Read>,
    generations: Generations,
}
fn unaffected(direct: bool, writers: &[CheckedRunWriter], from: &Endpoint, to: &Endpoint) -> bool {
    // A foreign edit may supply a missing link, but cannot participate
    // in a completely joined chain with no implicit bridges.
    let (Endpoint::Interface(a), Endpoint::Interface(b)) = (from, to);
    direct
        && !writers
            .iter()
            .any(|w| (a == &w.source && b == &w.door) || (a == &w.door && b == &w.owner))
}
impl Store {
    pub(crate) fn outbound(&mut self, from: &Endpoint, to: &Endpoint) {
        self.slots
            .retain(|v| unaffected(v.direct, &v.writers, from, to));
    }
    fn install(&mut self, entry: Entry) {
        self.slots.retain(|v| v.key != entry.key);
        self.slots.insert(0, Arc::new(entry));
        let mut used = 0usize;
        self.slots.truncate(3);
        self.slots.retain(|v| {
            used = used.saturating_add(v.cost);
            used <= 12 << 20
        });
    }
}
fn covered(path: &Path, cut: &Cut) -> Result<bool, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
        if !m.is_file() || (m.dev(), m.ino()) != (cut.device, cut.inode) || m.len() < cut.end {
            return Err("attested chain ledger replaced or truncated".into());
        }
        return Ok(m.len() == cut.end);
    }
    #[cfg(not(unix))]
    {
        let _ = (path, cut);
        Ok(false)
    }
}

pub(crate) fn select(
    session: Option<&ProviderHandoffSession>,
    ctx: &InterfaceLiftContext,
    evidence: &CheckedRunEvidence<'_>,
    path: &Path,
    record: &RunRecord,
    before: &[u8],
    after: &[u8],
    source: u64,
    writers: &[CheckedRunWriter],
    config: &RunAuthoringConfig,
    mut generations: Option<&mut Generations>,
) -> Result<Vec<CheckedRunTransition>, CheckedRunError> {
    let cut = match session {
        Some(s) => {
            s.validate_context(ctx)?;
            s.current_verified_cut()?.filter(|c| source < c.rows)
        }
        None => None,
    };
    let active = match (session, cut) {
        (Some(s), Some(cut)) if covered(evidence.movements_path, &cut)? => {
            let key = proof::digest(&(
                path,
                source,
                ContentHash::of_bytes(before),
                ContentHash::of_bytes(after),
                config,
                writers,
                &ctx.interface,
                &ctx.movements_path,
                &ctx.ledger_index_path,
                &ctx.blobs_dir,
                ctx.interface_var_dir(),
                ctx.required_host_io_limits()?,
            ))?;
            let prior = s
                .index()?
                .chains
                .slots
                .iter()
                .find(|e| e.key == key)
                .cloned();
            if let Some(entry) = prior {
                entry.cut.check_extension(&cut)?;
                // Only content-addressed artifacts and already verified rows
                // below the owner cut are immutable. Private files, capability
                // proofs and dynamic predicates still go through the live reader.
                let mut reader =
                    FileCheckedRunReader::open(evidence, None)?.with_provider_context(ctx);
                for dep in &entry.inputs {
                    match dep {
                        proof::Read::Artifact(..) => {}
                        proof::Read::Snapshot(h, d) if h == d => {}
                        proof::Read::Row(seq, _) if *seq < entry.cut.rows => {}
                        _ => dep.check(&mut reader)?,
                    }
                }
                if covered(evidence.movements_path, &cut)?
                    && s.current_verified_cut()?.as_ref() == Some(&cut)
                {
                    if let Some(slot) = generations.as_deref_mut() {
                        *slot = entry.generations.clone();
                    }
                    return Ok(entry.chain.clone());
                }
            }
            Some((key, cut, s))
        }
        _ => None,
    };
    let start = concurrent_writer_evidence_start(evidence, path, record, before, source, writers)?;
    let mut reader = FileCheckedRunReader::open(evidence, Some(start))?.with_provider_context(ctx);
    let scan = reader.next_sequence();
    let Some((key, cut, session)) = active else {
        return checked_run_file_chain_with_reader(
            &mut reader,
            path,
            before,
            CheckedRunTarget::Snapshot(after),
            start,
            scan,
            None,
            writers,
            &[],
            Some(config),
            None,
        );
    };
    let mut trace = proof::Trace {
        bound: Some(cut.rows),
        live: Some(2 << 20),
        limit: 2048,
        inner: &mut reader,
        reads: Some(Vec::new()),
    };
    let chain = checked_run_file_chain_with_reader(
        &mut trace,
        path,
        before,
        CheckedRunTarget::Snapshot(after),
        start,
        scan,
        None,
        writers,
        &[],
        Some(config),
        None,
    )?;
    if let Some(inputs) = trace.reads {
        let cost = chain.iter().fold(0usize, |n, t| {
            n.saturating_add(t.before.len())
                .saturating_add(t.after.len())
                .saturating_add(t.capability_payload.as_ref().map_or(0, |p| p.len()))
        });
        if cost <= 8 << 20 && chain.len() <= 16 && covered(evidence.movements_path, &cut)? {
            let direct = chain.first().is_some_and(|t| t.before == before)
                && chain.last().is_some_and(|t| t.after == after)
                && chain.iter().all(|t| !t.foreign)
                && chain.windows(2).all(|w| w[0].after == w[1].before);
            let mut index = session.index()?;
            if index.verified.as_ref().is_some_and(|(c, _)| *c == cut) && index.next_seq == cut.rows
            {
                let slot = Generations::default();
                if let Some(out) = generations {
                    *out = slot.clone();
                }
                index.chains.install(Entry {
                    key,
                    cut,
                    writers: writers.to_vec(),
                    direct,
                    cost,
                    chain: chain.clone(),
                    inputs,
                    generations: slot,
                });
            }
        }
    }
    Ok(chain)
}

#[test]
fn only_complete_chains_survive_unrelated_outbound() {
    let writer = CheckedRunWriter {
        owner: InterfaceId::new("owner"),
        source: InterfaceId::new("source"),
        door: InterfaceId::new("door"),
        tool: "write".into(),
        call_label: "call".into(),
        result_label: "result".into(),
    };
    let e = |s| Endpoint::Interface(InterfaceId::new(s));
    let w = &[writer];
    assert!(!unaffected(true, w, &e("source"), &e("door")));
    assert!(!unaffected(true, w, &e("door"), &e("owner")));
    assert!(!unaffected(false, w, &e("tool"), &e("owner")));
    assert!(unaffected(true, w, &e("tool"), &e("owner")));
}
