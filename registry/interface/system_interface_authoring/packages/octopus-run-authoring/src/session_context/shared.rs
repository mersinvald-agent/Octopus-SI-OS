use super::*;
#[derive(Clone, Default)]
pub(crate) struct Entries(pub(crate) Arc<Vec<SessionContextArtifact>>);
impl From<Vec<SessionContextArtifact>> for Entries {
    fn from(v: Vec<SessionContextArtifact>) -> Self {
        Self(Arc::new(v))
    }
}
impl std::ops::Deref for Entries {
    type Target = Vec<SessionContextArtifact>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl std::ops::DerefMut for Entries {
    fn deref_mut(&mut self) -> &mut Self::Target {
        Arc::make_mut(&mut self.0)
    }
}
impl IntoIterator for Entries {
    type Item = SessionContextArtifact;
    type IntoIter = std::vec::IntoIter<Self::Item>;
    fn into_iter(self) -> Self::IntoIter {
        Arc::unwrap_or_clone(self.0).into_iter()
    }
}
impl<'a> IntoIterator for &'a Entries {
    type Item = &'a SessionContextArtifact;
    type IntoIter = std::slice::Iter<'a, SessionContextArtifact>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}
impl<'a> IntoIterator for &'a mut Entries {
    type Item = &'a mut SessionContextArtifact;
    type IntoIter = std::slice::IterMut<'a, SessionContextArtifact>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}
#[test]
fn shared_entries_detach_only_on_write() {
    let mut a = Entries::default();
    let b = a.clone();
    assert!(Arc::ptr_eq(&a.0, &b.0));
    a.push(SessionContextArtifact {
        label: "x".into(),
        payload: serde_json::Value::Null.into(),
        source_artifact: ArtifactRef {
            id: "x".into(),
            content: ContentHash::of_bytes(b"x"),
        },
        source_movement_seq: None,
    });
    assert!(b.is_empty());
    assert!(!Arc::ptr_eq(&a.0, &b.0));
}
impl serde::Serialize for Entries {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.as_ref().serialize(s)
    }
}

// Only installed after grounding and payload validation. Store the post-append
// immutable vector so repeated delivery does not COW the same 3000 items.
#[derive(Clone)]
pub(crate) struct Frame {
    pub key: ContentHash,
    pub context: ResolvedSessionContext,
    pub head: Option<SessionSnapshotHead>,
}
#[derive(Clone)]
pub(crate) struct Bound {
    pub frame: Frame,
    pub invocation: Option<ProviderInvocationSessionSnapshot>,
    pub consumed: bool,
    pub static_ids: Vec<ArtifactId>,
    pub ids: Vec<ArtifactId>,
}
#[derive(Default)]
pub(crate) struct Frames {
    pub bound: Option<Bound>,
    pub pending: Option<(Entries, Frame, Option<ContentHash>)>,
}
impl ProviderHandoffSession {
    pub(crate) fn current_verified_cut(
        &self,
    ) -> Result<Option<octopus_ledger::frontier::Cut>, String> {
        let mut index = self.index()?;
        if index.verified.is_none() {
            return Ok(None);
        }
        index.catch_up()?;
        Ok(index
            .verified
            .as_ref()
            .filter(|(cut, _)| cut.rows == index.next_seq && cut.end == index.byte_offset)
            .map(|(cut, _)| cut.clone()))
    }
    pub(crate) fn frames(&self) -> Result<std::sync::MutexGuard<'_, Frames>, String> {
        self.replay
            .frames
            .lock()
            .map_err(|_| "context projection poisoned".into())
    }
}

impl Entries {
    pub(crate) fn exact_base(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
            || (self.len() == other.len()
                && self.iter().zip(other.iter()).all(|(a, b)| {
                    a.source_movement_seq == b.source_movement_seq
                        && a.source_artifact == b.source_artifact
                        && a.label == b.label
                        && (Arc::ptr_eq(&a.payload.0, &b.payload.0) || a.payload == b.payload)
                }))
    }
}
