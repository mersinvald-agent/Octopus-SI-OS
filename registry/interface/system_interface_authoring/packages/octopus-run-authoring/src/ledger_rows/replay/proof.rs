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

fn artifact_digest(v: &(InterfaceArtifactManifest, Vec<u8>)) -> Result<ContentHash, String> {
    digest(&(&v.0, ContentHash::of_bytes(&v.1)))
}
impl Read {
    pub(crate) fn check(&self, r: &mut dyn CheckedRunEvidenceReader) -> Result<(), String> {
        let valid = match self {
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
    pub(crate) limit: usize,
    pub(crate) inner: &'a mut dyn CheckedRunEvidenceReader,
    pub(crate) reads: Option<Vec<Read>>,
}
impl Trace<'_> {
    fn note(&mut self, r: Read) {
        if let Some(v) = self.reads.as_mut() {
            if v.len() >= self.limit || matches!(&r,Read::Artifact(a,_) if a.id.as_str().len()>256) {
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
        self.dynamic().movement_for_chain(s, w, r)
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
        self.dynamic().source_context_snapshot(r, c, s, b)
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
        self.dynamic().input_rearm_ready(r, p, s)
    }
    fn input_payloads_ready(
        &mut self,
        p: &Path,
        c: &[u8],
        w: &CheckedRunWriter,
        i: &InterfaceId,
        s: u64,
    ) -> Result<bool, String> {
        self.dynamic().input_payloads_ready(p, c, w, i, s)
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
        limit: 64,
        inner: reader,
        reads: Some(Vec::new()),
    };
    validate(&mut trace, t, path)?;
    if let Some(reads) = trace.reads {
        scope.with(|p| push(&mut p.edges, (key, Arc::new(reads))))?;
    }
    Ok(())
}
