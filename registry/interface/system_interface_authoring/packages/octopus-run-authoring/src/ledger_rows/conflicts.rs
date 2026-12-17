//! A conflict is never ruled out by absence. Only an explicitly proved
//! ordered preimage that differs from the queried one can exclude a call.
//! The sparse route proof still certifies completeness including other writers.
use super::*;

pub(super) struct Index {
    calls: BTreeMap<String, String>,
    // Same file-generation contract as writer_call_facts, session-local only.
    checked: Mutex<HashMap<String, (PathBuf, BlobFingerprint, PathBuf, BlobFingerprint)>>,
}

impl Index {
    pub(super) fn new(calls: BTreeMap<String, String>) -> Result<Self, String> {
        if calls.len() > 32768
            || calls.iter().any(|(key, value)| {
                ContentHash::from_hex(key).is_none() || ContentHash::from_hex(value).is_none()
            })
        {
            return Err("invalid checkpoint writer preimage index".into());
        }
        Ok(Self {
            calls,
            checked: Default::default(),
        })
    }

    pub(super) fn excludes(
        &self,
        evidence: &CheckedRunEvidence<'_>,
        artifact: &ArtifactRef,
        before: &str,
    ) -> Result<bool, String> {
        let key = artifact.content.to_hex();
        let Some(expected) = self.calls.get(&key) else {
            return Ok(false);
        };
        if expected == before {
            return Ok(false);
        }
        let path = evidence.blobs_dir.join(&key);
        let identity = artifact_ref_key(artifact);
        let lock = || {
            self.checked
                .lock()
                .map_err(|_| "poisoned checkpoint conflict index".to_string())
        };
        if let Some((p, a, q, b)) = lock()?.get(&identity) {
            if p == &path
                && a.len <= evidence.max_manifest_bytes
                && b.len <= evidence.max_payload_bytes
                && blob_fingerprint(p) == Some(*a)
                && blob_fingerprint(q) == Some(*b)
            {
                return Ok(true);
            }
        }
        let original = blob_fingerprint(&path);
        let (_, bytes) = read_pinned_artifact_with_bounds(
            evidence.blobs_dir,
            evidence.max_manifest_bytes,
            evidence.max_payload_bytes,
            artifact,
        )?;
        let payload = evidence
            .blobs_dir
            .join(ContentHash::of_bytes(&bytes).to_hex());

        if let (Some(a), Some(b)) = (original, blob_fingerprint(&payload)) {
            let again = octopus_interfaces::read_artifact_carrier_file_bounded(
                &payload,
                evidence.max_payload_bytes,
            )
            .map_err(|e| e.to_string())?;
            if again != bytes
                || blob_fingerprint(&path) != Some(a)
                || blob_fingerprint(&payload) != Some(b)
            {
                return Err("writer preimage evidence changed".into());
            }
            lock()?.insert(identity, (path, a, payload, b));
        }
        Ok(true)
    }
}
