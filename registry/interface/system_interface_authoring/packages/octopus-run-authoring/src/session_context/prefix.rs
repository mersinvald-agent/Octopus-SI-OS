use super::*;

// Reuse only the exact immutable serialization inputs, never an admission or
// an evidence check. Holding a Weak prevents ABA and forces Arc::make_mut to
// detach even for a single remaining strong owner. No JSON tree is retained.
struct Entry {
    label: String,
    source: ArtifactRef,
    payload: std::sync::Weak<serde_json::Value>,
}
impl Entry {
    fn matches(&self, item: &SessionContextArtifact) -> bool {
        self.label == item.label
            && self.source == item.source_artifact
            && self.payload.ptr_eq(&Arc::downgrade(&item.payload.0))
    }
}

const STEP: usize = 128;
const LIMIT: usize = 8192;
#[derive(Default)]
struct Prefix {
    entries: Vec<Entry>,
    blocks: Vec<blake3::Hasher>,
}
thread_local! { static LAST: std::cell::RefCell<Prefix> = Default::default(); }

pub(super) fn digest(items: &[SessionContextArtifact]) -> Result<ContentHash, String> {
    LAST.with_borrow_mut(|cache| cache.compute(items))
}

impl Prefix {
    fn compute(&mut self, items: &[SessionContextArtifact]) -> Result<ContentHash, String> {
        use std::io::Write;
        let common = self
            .entries
            .iter()
            .zip(items)
            .take_while(|(entry, item)| entry.matches(item))
            .count()
            / STEP;
        self.entries.truncate(common * STEP);
        self.blocks.truncate(common);
        let mut hash = self.blocks.last().cloned().unwrap_or_else(|| {
            let mut hash = blake3::Hasher::new();
            hash.update(b"[");
            hash
        });
        let mut included = common * STEP;
        for chunk in items[included..].chunks(STEP) {
            let mut out = std::io::BufWriter::with_capacity(32768, &mut hash);
            for entry in chunk {
                if included != 0 {
                    out.write_all(b",").map_err(|e| e.to_string())?;
                }
                serde_json::to_writer(
                    &mut out,
                    &(&entry.label, &entry.payload, &entry.source_artifact),
                )
                .map_err(|e| e.to_string())?;
                included += 1;
            }
            out.flush().map_err(|e| e.to_string())?;
            drop(out);
            if included == self.entries.len() + STEP
                && included <= LIMIT
                && chunk
                    .iter()
                    .all(|a| a.label.len() <= 128 && a.source_artifact.id.as_str().len() <= 256)
            {
                self.entries.extend(chunk.iter().map(|a| Entry {
                    label: a.label.clone(),
                    source: a.source_artifact.clone(),
                    payload: Arc::downgrade(&a.payload.0),
                }));
                self.blocks.push(hash.clone());
            }
        }
        hash.update(b"]");
        ContentHash::from_hex(blake3::Hasher::finalize(&hash).to_hex().as_str())
            .ok_or_else(|| "invalid prefix digest".into())
    }
}

#[test]
fn exact_across_extension_truncation_and_single_owner_mutation() {
    let mut v = (0..STEP * 3 + 1)
        .map(|i| SessionContextArtifact {
            label: format!("label{i}"),
            payload: serde_json::json!({"k": i, "s":"λ"}).into(),
            source_artifact: ArtifactRef {
                id: "a".into(),
                content: ContentHash::of_bytes(&i.to_le_bytes()),
            },
            source_movement_seq: None,
        })
        .collect::<Vec<_>>();
    let check = |items: &[SessionContextArtifact]| {
        let tuples = items
            .iter()
            .map(|a| (&a.label, &a.payload, &a.source_artifact))
            .collect::<Vec<_>>();
        assert_eq!(
            digest(items).unwrap(),
            ContentHash::of_bytes(&serde_json::to_vec(&tuples).unwrap())
        );
    };
    for n in [0, STEP, STEP + 1, v.len(), STEP * 2, v.len()] {
        check(&v[..n]);
    }
    v[STEP].payload["k"] = serde_json::json!(false);
    check(&v);
    v[0].label.push('!');
    check(&v);
    v[STEP * 2].source_artifact.id = "changed".into();
    check(&v);
    v.swap(0, 1);
    check(&v);
}
