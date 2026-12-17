use super::*;
use octopus_ledger::frontier::Cut;

// Two hot validated parent prefixes (typically bound and pending). Never
// install the mutable head as an ancestor. It must first be obtained via
// read_pinned_artifact_from_cache on an actual parent edge.
#[derive(Default)]
pub(crate) struct Parents(std::collections::VecDeque<Arc<Prefix>>);
pub(crate) struct Prefix {
    scope: ContentHash,
    cut: Cut,
    pub refs: Vec<ArtifactRef>,
    pub entries: Vec<SessionContextArtifact>,
    pub cost: usize,
}
type Store = Arc<Mutex<Parents>>;
pub(super) struct Window {
    cut: Cut,
    scope: ContentHash,
    store: Store,
    tips: Vec<Arc<Prefix>>,
}
impl ProviderHandoffSession {
    pub(crate) fn snapshot_scope(&self) -> Result<impl Drop + use<>, String> {
        let index = self.index()?;
        let mut scoped = (*self.replay).clone();
        scoped.snapshot_cut = index
            .verified
            .as_ref()
            .filter(|(cut, _)| cut.rows == index.next_seq && cut.end == index.byte_offset)
            .map(|(cut, _)| cut.clone());
        Ok(scoped.enter())
    }
}

impl Window {
    pub fn current(
        blobs: &Path,
        limits: InterfaceHostIoLimits,
        labels: &BTreeSet<String>,
        provider: &InterfaceId,
    ) -> Result<Option<Self>, String> {
        let Some((cut, store)) = ledger_rows::replay::parent_store() else {
            return Ok(None);
        };
        let scope = ledger_rows::replay::proof::digest(&(blobs, limits, labels, provider))?;
        let tips = store
            .lock()
            .map_err(|_| "parent cache poisoned")?
            .0
            .iter()
            .filter(|tip| tip.scope == scope && tip.cut.check_extension(&cut).is_ok())
            .cloned()
            .collect();
        Ok(Some(Self {
            cut,
            scope,
            store,
            tips,
        }))
    }
    pub fn parent(&self, a: &ArtifactRef) -> Option<&Prefix> {
        self.tips
            .iter()
            .find(|p| p.refs.first() == Some(a))
            .map(AsRef::as_ref)
    }
    pub fn save(
        &self,
        refs: Vec<ArtifactRef>,
        entries: &[SessionContextArtifact],
        cost: usize,
    ) -> Result<(), String> {
        if refs.is_empty() || refs.len() > 4096 || entries.len() > 8192 || cost > 96 << 20 {
            return Ok(());
        }
        let mut store = self.store.lock().map_err(|_| "parent cache poisoned")?;
        if store.0.len() >= 2 {
            store.0.pop_front();
        }
        store.0.push_back(Arc::new(Prefix {
            scope: self.scope.clone(),
            cut: self.cut.clone(),
            refs,
            entries: entries.to_vec(),
            cost,
        }));
        Ok(())
    }
}
#[test]
fn binds_parent_to_content_and_monotonic_boot() {
    let cache = ledger_rows::replay::Cache::default();
    let limits = InterfaceHostIoLimits {
        max_control_frame_bytes: 65536,
        max_payload_bytes: 65536,
        max_manifest_bytes: 65536,
        max_stderr_bytes: 65536,
    };
    let root = Path::new("blobs");
    let labels = BTreeSet::from(["snapshot".to_string()]);
    let provider = InterfaceId::new("provider");
    let lookup = || Window::current(root, limits, &labels, &provider).unwrap();
    let mut tip = Cut {
        boot: [1; 32],
        device: 1,
        inode: 1,
        rows: 5,
        end: 100,
        prefix: [1; 32],
        chain: [2; 32],
    };
    let parent = ArtifactRef {
        id: "parent".into(),
        content: ContentHash::of_bytes(b"first"),
    };
    let scope = |cut: &Cut| {
        let mut scoped = cache.clone();
        scoped.snapshot_cut = Some(cut.clone());
        scoped.enter()
    };
    assert!(lookup().is_none());
    {
        let _scope = scope(&tip);
        lookup()
            .unwrap()
            .save(vec![parent.clone()], &[], 100)
            .unwrap();
        assert!(lookup().unwrap().parent(&parent).is_some());
        let mut different = parent.clone();
        different.content = ContentHash::of_bytes(b"second");
        assert!(lookup().unwrap().parent(&different).is_none());
        assert!(
            Window::current(root, limits, &labels, &InterfaceId::new("other"))
                .unwrap()
                .unwrap()
                .parent(&parent)
                .is_none()
        );
    }
    for item in 0..3 {
        let mut changed = tip.clone();
        match item {
            0 => changed.boot[0] ^= 1,
            1 => changed.prefix[0] ^= 1,
            _ => {
                changed.rows -= 1;
                changed.end -= 1;
            }
        }
        let _scope = scope(&changed);
        assert!(lookup().unwrap().parent(&parent).is_none());
    }
    tip.rows += 1;
    tip.end += 1;
    tip.prefix[1] ^= 1;
    tip.chain[1] ^= 1;
    let _scope = scope(&tip);
    assert!(lookup().unwrap().parent(&parent).is_some());
}
