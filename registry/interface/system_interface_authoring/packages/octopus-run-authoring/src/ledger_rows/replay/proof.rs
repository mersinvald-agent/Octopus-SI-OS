use super::*;
use std::collections::VecDeque;

// Proofs are local to a Cache. The caller still folds every movement, re-joins
// calls and results, rechecks writer grants, scope, branches and the target.
// No proof may supply a missing row, snapshot or authorization.
#[derive(Default)]
pub(super) struct Proofs {
    calls: VecDeque<ContentHash>,
    applied: VecDeque<(ContentHash, ContentHash)>,
    edges: VecDeque<(ContentHash, Arc<Vec<Read>>)>,
    selections: VecDeque<ContentHash>,
}

fn push<T>(q: &mut VecDeque<T>, value: T) {
    if q.len() >= 256 {
        q.pop_front();
    }
    q.push_back(value);
}

pub(crate) fn digest(v: &impl serde::Serialize) -> Result<ContentHash, String> {
    serde_json::to_vec(v)
        .map(|b| ContentHash::of_bytes(&b))
        .map_err(|e| e.to_string())
}

pub(crate) struct ScopeKey {
    cache: Cache,
    config: ContentHash,
    path: PathBuf,
    max: u64,
}

impl ScopeKey {
    pub(crate) fn new(
        config: Option<&RunAuthoringConfig>,
        path: &Path,
        max: u64,
    ) -> Result<Option<Self>, String> {
        let Some(cache) = ACTIVE.with(|a| a.borrow().clone()) else {
            return Ok(None);
        };
        let Some(config) = config else {
            return Ok(None);
        };
        Ok(Some(Self {
            cache,
            config: digest(config)?,
            path: path.to_owned(),
            max,
        }))
    }
    fn with<T>(&self, f: impl FnOnce(&mut Proofs) -> T) -> Result<T, String> {
        let mut lock = self
            .cache
            .replay
            .lock()
            .map_err(|_| "poisoned replay cache")?;
        Ok(f(&mut lock.proofs))
    }
    pub(crate) fn call_key(
        &self,
        writer: &CheckedRunWriter,
        m: &Movement,
        payload: &[u8],
        snapshot: ContentHash,
    ) -> Result<ContentHash, String> {
        digest(&(
            &self.path,
            self.config,
            self.max,
            writer,
            m,
            ContentHash::of_bytes(payload),
            snapshot,
        ))
    }
    pub(crate) fn checked_call(&self, key: ContentHash) -> Result<bool, String> {
        self.with(|p| p.calls.contains(&key))
    }
    pub(crate) fn remember_call(&self, key: ContentHash) -> Result<(), String> {
        self.with(|p| push(&mut p.calls, key))
    }
    pub(crate) fn applied(&self, key: ContentHash) -> Result<Option<ContentHash>, String> {
        self.with(|p| p.applied.iter().find(|x| x.0 == key).map(|x| x.1))
    }
    pub(crate) fn remember_applied(&self, key: ContentHash, after: &[u8]) -> Result<(), String> {
        let hash = ContentHash::of_bytes(after);
        self.with(|p| push(&mut p.applied, (key, hash)))
    }
    fn key(&self, t: &CheckedRunTransition) -> Result<ContentHash, String> {
        digest(&(
            &self.path,
            self.config,
            self.max,
            &t.writer,
            &t.call,
            &t.result,
            t.foreign,
            ContentHash::of_bytes(&t.before),
            ContentHash::of_bytes(&t.after),
            t.capability_payload.as_deref().map(ContentHash::of_bytes),
        ))
    }
    pub(crate) fn selection(
        &self,
        t: &CheckedRunTransition,
        f: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        let key = self.key(t)?;
        if self.with(|p| p.selections.contains(&key))? {
            return Ok(());
        }
        f()?;
        self.with(|p| push(&mut p.selections, key))
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) enum Read {
    // Local to a live reader; never serializable in the supervisor checkpoint.
    #[serde(skip)]
    Predicate(Box<Predicate>),
    Artifact(ArtifactRef, ContentHash),
    Snapshot(ContentHash, ContentHash),
    Row(u64, ContentHash),
    Pending(InterfaceId, ArtifactRef, PathBuf, ContentHash),
    Capability(
        InterfaceId,
        capability_amendment::EffectPayloadRef,
        ContentHash,
    ),
}

// Canonical typed arguments, not closure captures or a borrowed provider.
// Re-evaluate against the *current* reader (including the current provider
// descriptor, mutable private paths and the exact before-sequence bound).
pub(crate) enum Predicate {
    Source(Vec<u8>, u64, ContentHash),
    Rearm(Vec<u8>, u64, bool),
    Payloads(PathBuf, Vec<u8>, CheckedRunWriter, InterfaceId, u64, bool),
}
impl Predicate {
    fn check(&self, r: &mut dyn CheckedRunEvidenceReader) -> Result<bool, String> {
        Ok(match self {
            Self::Source(bytes, seq, expected) => {
                let (record, config, rebase): (RunRecord, RunAuthoringConfig, Vec<ArtifactRef>) =
                    serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
                digest(&r.source_context_snapshot(&record, &config, *seq, &rebase)?)? == *expected
            }
            Self::Rearm(bytes, seq, expected) => {
                let (record, provider): (RunRecord, InterfaceId) =
                    serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
                r.input_rearm_ready(&record, &provider, *seq)? == *expected
            }
            Self::Payloads(path, bytes, writer, source, seq, expected) => {
                r.input_payloads_ready(path, bytes, writer, source, *seq)? == *expected
            }
        })
    }
    fn size(&self) -> usize {
        match self {
            Self::Source(v, ..) | Self::Rearm(v, ..) => v.capacity(),
            Self::Payloads(p, v, ..) => v.capacity().saturating_add(p.as_os_str().len()),
        }
    }
}
fn artifact_digest(v: &(InterfaceArtifactManifest, Vec<u8>)) -> Result<ContentHash, String> {
    digest(&(&v.0, ContentHash::of_bytes(&v.1)))
}
impl Read {
    pub(crate) fn check(&self, r: &mut dyn CheckedRunEvidenceReader) -> Result<(), String> {
        let valid = match self {
            Self::Predicate(predicate) => predicate.check(r)?,
            Self::Artifact(a, d) => artifact_digest(&r.artifact(a)?)? == *d,
            Self::Snapshot(h, d) => ContentHash::of_bytes(&r.snapshot(h)?) == *d,
            Self::Pending(p, a, path, d) => {
                ContentHash::of_bytes(&r.pending_output_payload(p, a, path)?) == *d
            }
            Self::Capability(p, a, d) => {
                ContentHash::of_bytes(&r.capability_payload_proof(p, a)?) == *d
            }
            Self::Row(s, d) => digest(&r.admitted_movement(*s)?)? == *d,
        };
        if !valid {
            return Err("checked transition proof dependency changed".into());
        }
        Ok(())
    }
}

pub(crate) struct Trace<'a> {
    pub(crate) bound: Option<u64>,
    pub(crate) live: Option<usize>,
    pub(crate) limit: usize,
    pub(crate) inner: &'a mut dyn CheckedRunEvidenceReader,
    pub(crate) reads: Option<Vec<Read>>,
}
impl Trace<'_> {
    fn capture(&mut self, predicate: Predicate) {
        if let Some(remaining) = self
            .live
            .and_then(|limit| limit.checked_sub(predicate.size()))
        {
            self.live = Some(remaining);
            self.note(Read::Predicate(Box::new(predicate)));
        } else {
            self.reads = None;
        }
    }

    fn note(&mut self, r: Read) {
        if let Some(v) = self.reads.as_mut() {
            if v.len() >= self.limit || matches!(&r,Read::Artifact(a,_) if a.id.as_str().len()>256)
            {
                self.reads = None
            } else {
                v.push(r)
            }
        }
    }
    fn dynamic(&mut self) -> &mut dyn CheckedRunEvidenceReader {
        self.reads = None;
        self.inner
    }
}
impl CheckedRunEvidenceReader for Trace<'_> {
    fn max_payload_bytes(&self) -> u64 {
        self.inner.max_payload_bytes()
    }
    fn artifact(
        &mut self,
        a: &ArtifactRef,
    ) -> Result<(InterfaceArtifactManifest, Vec<u8>), String> {
        let v = self.inner.artifact(a)?;
        self.note(Read::Artifact(a.clone(), artifact_digest(&v)?));
        Ok(v)
    }
    fn snapshot(&mut self, h: &ContentHash) -> Result<Vec<u8>, String> {
        let v = self.inner.snapshot(h)?;
        self.note(Read::Snapshot(*h, ContentHash::of_bytes(&v)));
        Ok(v)
    }
    fn admitted_candidates(&mut self, sequences: &[u64]) -> Result<Vec<Movement>, String> {
        let rows = self.inner.admitted_candidates(sequences)?;
        for row in &rows {
            self.note(Read::Row(row.seq.0, digest(&Some(row))?));
        }
        Ok(rows)
    }
    fn admitted_movement(&mut self, s: u64) -> Result<Option<Movement>, String> {
        let v = self.inner.admitted_movement(s)?;
        self.note(Read::Row(s, digest(&v)?));
        Ok(v)
    }
    fn movement(&mut self, s: u64) -> Result<Option<Movement>, String> {
        self.dynamic().movement(s)
    }
    fn movement_for_chain(
        &mut self,
        s: u64,
        w: &[CheckedRunWriter],
        r: Option<&RunId>,
    ) -> Result<Option<Movement>, String> {
        // Only the outer revision observer may rely on the owner cut for
        // row completeness. All hydrated writer grants remain dependencies.
        let Some(end) = self.bound else {
            return self.dynamic().movement_for_chain(s, w, r);
        };
        let row = self.inner.movement_for_chain(s, w, r)?;
        if r.is_some() || row.is_some() != (s < end) {
            self.reads = None;
        } else if let Some(m) = &row {
            if m.kind == MovementKind::InterfaceOutbound
                && w.iter().any(|writer| {
                    (m.from == Endpoint::Interface(writer.source.clone())
                        && m.to == Endpoint::Interface(writer.door.clone()))
                        || (m.from == Endpoint::Interface(writer.door.clone())
                            && m.to == Endpoint::Interface(writer.owner.clone()))
                })
            {
                self.note(Read::Row(s, digest(&row)?));
            }
        }
        Ok(row)
    }
    fn capability_payload_proof(
        &mut self,
        p: &InterfaceId,
        r: &capability_amendment::EffectPayloadRef,
    ) -> Result<Vec<u8>, String> {
        let value = self.inner.capability_payload_proof(p, r)?;
        self.note(Read::Capability(
            p.clone(),
            r.clone(),
            ContentHash::of_bytes(&value),
        ));
        Ok(value)
    }
    fn pending_output_payload(
        &mut self,
        p: &InterfaceId,
        a: &ArtifactRef,
        r: &Path,
    ) -> Result<Vec<u8>, String> {
        let value = self.inner.pending_output_payload(p, a, r)?;
        if r.as_os_str().len() > 1024 || a.id.as_str().len() > 256 {
            self.reads = None;
        }
        self.note(Read::Pending(
            p.clone(),
            a.clone(),
            r.to_owned(),
            ContentHash::of_bytes(&value),
        ));
        Ok(value)
    }
    fn source_context_snapshot(
        &mut self,
        r: &RunRecord,
        c: &RunAuthoringConfig,
        s: u64,
        b: &[ArtifactRef],
    ) -> Result<(serde_json::Value, Vec<(ArtifactRef, u64)>), String> {
        if self.live.is_none() {
            return self.dynamic().source_context_snapshot(r, c, s, b);
        }
        let value = self.inner.source_context_snapshot(r, c, s, b)?;
        let args = serde_json::to_vec(&(r, c, b)).map_err(|e| e.to_string())?;
        self.capture(Predicate::Source(args, s, digest(&value)?));
        Ok(value)
    }
    fn visit_admitted_prefix(
        &mut self,
        s: u64,
        v: &mut dyn FnMut(&Movement) -> Result<(), String>,
    ) -> Result<(), String> {
        self.dynamic().visit_admitted_prefix(s, v)
    }
    fn concurrent_writer_start(
        &mut self,
        p: &Path,
        r: &RunRecord,
        b: &[u8],
        s: u64,
        w: &[CheckedRunWriter],
    ) -> Result<u64, String> {
        self.dynamic().concurrent_writer_start(p, r, b, s, w)
    }
    fn input_rearm_ready(
        &mut self,
        r: &RunRecord,
        p: &InterfaceId,
        s: u64,
    ) -> Result<bool, String> {
        if self.live.is_none() {
            return self.dynamic().input_rearm_ready(r, p, s);
        }
        let ready = self.inner.input_rearm_ready(r, p, s)?;
        self.capture(Predicate::Rearm(
            serde_json::to_vec(&(r, p)).map_err(|e| e.to_string())?,
            s,
            ready,
        ));
        Ok(ready)
    }
    fn input_payloads_ready(
        &mut self,
        p: &Path,
        c: &[u8],
        w: &CheckedRunWriter,
        i: &InterfaceId,
        s: u64,
    ) -> Result<bool, String> {
        if self.live.is_none() || c.len() > self.live.unwrap_or_default() {
            return self.dynamic().input_payloads_ready(p, c, w, i, s);
        }
        let ready = self.inner.input_payloads_ready(p, c, w, i, s)?;
        self.capture(Predicate::Payloads(
            p.to_owned(),
            c.to_vec(),
            w.clone(),
            i.clone(),
            s,
            ready,
        ));
        Ok(ready)
    }
}

fn validate(
    r: &mut impl CheckedRunEvidenceReader,
    t: &CheckedRunTransition,
    path: &Path,
) -> Result<(), String> {
    generated_artifacts::validate_generated_transition(r, t)?;
    input_artifacts::validate_input_transition(r, t)?;
    validate_verified_input_transition(r, t)?;
    input_revision::validate_rearm_evidence(r, t, path)?;
    source_withdrawal::validate_evidence(r, t)?;
    rejected_final::validate_evidence(r, t)
}

pub(crate) fn prove(
    scope: Option<&ScopeKey>,
    reader: &mut impl CheckedRunEvidenceReader,
    t: &CheckedRunTransition,
    path: &Path,
) -> Result<(), String> {
    let Some(scope) = scope else {
        return validate(reader, t, path);
    };
    let key = scope.key(t)?;
    if let Some(reads) = scope.with(|p| p.edges.iter().find(|x| x.0 == key).map(|x| x.1.clone()))? {
        for read in reads.iter() {
            read.check(reader)?
        }
        return Ok(());
    }
    let mut trace = Trace {
        bound: None,
        live: Some(2 << 20),
        limit: 64,
        inner: reader,
        reads: Some(Vec::new()),
    };
    validate(&mut trace, t, path)?;
    if let Some(reads) = trace.reads {
        scope.with(|p| {
            push(&mut p.edges, (key, Arc::new(reads)));
            let mut total = 0usize;
            let mut keep = 0;
            for (_, deps) in p.edges.iter().rev() {
                for dep in deps.iter() {
                    if let Read::Predicate(predicate) = dep {
                        total = total.saturating_add(predicate.size());
                    }
                }
                if total > 8 << 20 {
                    break;
                }
                keep += 1;
            }
            p.edges.drain(..p.edges.len() - keep);
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Reader(bool);
    impl CheckedRunEvidenceReader for Reader {
        fn max_payload_bytes(&self) -> u64 {
            1000
        }
        fn artifact(
            &mut self,
            _: &ArtifactRef,
        ) -> Result<(InterfaceArtifactManifest, Vec<u8>), String> {
            unreachable!()
        }
        fn snapshot(&mut self, _: &ContentHash) -> Result<Vec<u8>, String> {
            unreachable!()
        }
        fn movement(&mut self, _: u64) -> Result<Option<Movement>, String> {
            unreachable!()
        }
        fn input_payloads_ready(
            &mut self,
            path: &Path,
            current: &[u8],
            writer: &CheckedRunWriter,
            source: &InterfaceId,
            seq: u64,
        ) -> Result<bool, String> {
            assert_eq!(path, Path::new("target"));
            assert_eq!(current, b"record");
            assert_eq!(writer.owner.as_str(), "owner");
            assert_eq!(source.as_str(), "input");
            assert_eq!(seq, 7);
            Ok(self.0)
        }
    }
    #[test]
    fn exact_dynamic_arguments_are_rechecked_and_never_exported() {
        let writer = CheckedRunWriter {
            owner: InterfaceId::new("owner"),
            source: InterfaceId::new("from"),
            door: InterfaceId::new("door"),
            tool: "write".into(),
            call_label: "call".into(),
            result_label: "result".into(),
        };
        let mut reader = Reader(true);
        for live in [None, Some(1), Some(1024)] {
            let mut trace = Trace {
                inner: &mut reader,
                bound: None,
                live,
                limit: 10,
                reads: Some(vec![]),
            };
            assert!(
                trace
                    .input_payloads_ready(
                        Path::new("target"),
                        b"record",
                        &writer,
                        &InterfaceId::new("input"),
                        7
                    )
                    .unwrap()
            );
            if live != Some(1024) {
                assert!(trace.reads.is_none());
                continue;
            }
            let reads = trace.reads.unwrap();
            assert_eq!(reads.len(), 1);
            assert!(serde_json::to_vec(&reads).is_err());
            reads[0].check(&mut Reader(true)).unwrap();
            assert!(reads[0].check(&mut Reader(false)).is_err());
        }
    }
}
