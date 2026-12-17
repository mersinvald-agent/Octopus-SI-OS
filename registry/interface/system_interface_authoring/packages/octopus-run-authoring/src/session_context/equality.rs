use super::*;
// Memoize only equality of a decoded, verified payload with an immutable
// context entry. Both bounded reads (including external payloads), content
// hashes, manifest identity and ledger evidence remain mandatory on hits.
type Value = serde_json::Value;
type Key = (ContentHash, bool);
thread_local! {
    static EQUAL: std::cell::RefCell<BTreeMap<Key, (InterfaceId, std::sync::Weak<Value>)>> = Default::default();
}

pub(super) fn compare(
    entry: &SessionContextArtifact,
    payload: &[u8],
    snapshot: bool,
    provider: &InterfaceId,
    index: usize,
) -> Result<(), String> {
    let key = (entry.source_artifact.content, snapshot);
    let weak = Arc::downgrade(&entry.payload.0);
    if EQUAL.with_borrow(|c| {
        c.get(&key)
            .is_some_and(|(owner, value)| owner == provider && weak.ptr_eq(value))
    }) {
        return Ok(());
    }
    let mut value: Value = serde_json::from_slice(payload).map_err(|error| {
        format!("session context artifact[{index}] source payload is not JSON: {error}")
    })?;
    if snapshot {
        let owner = value
            .get(SESSION_CONTEXT_FIELD)
            .and_then(|snapshot| snapshot.get("provider_interface"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                format!(
                    "session context artifact[{index}] snapshot source has no provider identity"
                )
            })?;
        if owner == provider.as_str() {
            value
                .as_object_mut()
                .ok_or("invalid snapshot object")?
                .remove(SESSION_CONTEXT_FIELD);
        } else if value != entry.payload {
            return Err(format!(
                "session context artifact[{index}] foreign snapshot differs from its pinned source artifact"
            ));
        }
    }
    if value != entry.payload {
        return Err(format!(
            "session context artifact[{index}] payload differs from its pinned source artifact"
        ));
    }
    if provider.as_str().len() <= 256 {
        EQUAL.with_borrow_mut(|c| {
            if c.len() >= 8192 {
                c.clear();
            }
            c.insert(key, (provider.clone(), weak));
        });
    }
    Ok(())
}

#[test]
fn cached_equality_detaches_on_mutation_and_checks_owner_kind_and_disk() {
    let dir = tempfile::tempdir().unwrap();
    let provider = InterfaceId::new("provider");
    let other = InterfaceId::new("other");
    let labels = BTreeSet::from(["s".to_owned()]);
    let input = serde_json::json!({"session_context":{"provider_interface":"provider"},"data":1});
    let bytes = serde_json::to_vec(&input).unwrap();
    let content = ContentHash::of_bytes(&bytes);
    let file = dir.path().join(content.to_hex());
    std::fs::write(&file, &bytes).unwrap();
    let mut item = SessionContextArtifact {
        label: "s".into(),
        payload: serde_json::json!({"data":1}).into(),
        source_artifact: ArtifactRef {
            id: "source".into(),
            content,
        },
        source_movement_seq: None,
    };
    let limits = InterfaceHostIoLimits {
        max_control_frame_bytes: 1024,
        max_stderr_bytes: 1024,
        max_manifest_bytes: 1024,
        max_payload_bytes: 1024,
    };
    let check = |a: &SessionContextArtifact, p: &InterfaceId, l: &BTreeSet<String>| {
        validate_session_source_payload(a, dir.path(), limits.clone(), l, 0, p)
    };
    for _ in 0..2 {
        check(&item, &provider, &labels).unwrap();
    }
    assert!(check(&item, &other, &labels).is_err());
    assert!(check(&item, &provider, &BTreeSet::new()).is_err());
    std::fs::write(&file, b"tampered").unwrap();
    assert!(check(&item, &provider, &labels).is_err());
    std::fs::write(&file, bytes).unwrap();
    item.payload["data"] = serde_json::json!(2);
    assert!(check(&item, &provider, &labels).is_err());
}
