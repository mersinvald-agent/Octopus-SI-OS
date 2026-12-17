use super::*;
use octopus_ledger::frontier::Cut;

// Not an admission cache. Only immutable, previously validated payloads
// are shared. Grants, writer-chain selection and mutable records stay live.
pub(crate) struct Tip {
    cut: Cut,
    scope: ContentHash,
    record: ContentHash,
    snapshot: Option<ArtifactRef>,
    entries: Vec<SessionContextArtifact>,
}

pub(crate) fn validate(
    context: &mut ResolvedSessionContext,
    scope: SessionContextEvidenceScope<'_>,
    session: &ProviderHandoffSession,
    record: &[u8],
) -> Result<(), String> {
    if !(128..=8192).contains(&context.artifacts.len()) {
        return validate_session_context_evidence(context, scope, session);
    }
    let mut guard = session
        .replay
        .resident
        .lock()
        .map_err(|_| "resident context poisoned")?;
    let mut index = session.index()?;
    index.require_interface(scope.provider)?;
    index.catch_up()?;
    let Some((cut, _)) = index
        .verified
        .as_ref()
        .filter(|(cut, _)| cut.rows == index.next_seq && cut.end == index.byte_offset)
    else {
        drop(index);
        drop(guard);
        return validate_session_context_evidence(context, scope, session);
    };
    let cut = cut.clone();
    validate_resolved_session_context(context, "resident provider history", scope.provider)?;
    let binding = ledger_rows::replay::proof::digest(&(
        scope.provider,
        scope.run,
        scope.blobs_dir,
        scope.limits,
        scope.context_output_labels,
        scope.session_snapshot_labels,
    ))?;
    let record = ContentHash::of_bytes(record);
    let snapshot = context
        .artifacts
        .iter()
        .rev()
        .find(|e| scope.session_snapshot_labels.contains(&e.label))
        .map(|e| e.source_artifact.clone());
    let mut offset = 0;
    if let Some(prior) = guard.as_ref().filter(|p| p.scope == binding) {
        prior.cut.check_extension(&cut)?;
        let same = prior.record == record && prior.snapshot == snapshot && prior.cut == cut;
        for (a, b) in prior.entries.iter().zip(&context.artifacts) {
            if a.label != b.label
                || a.source_artifact != b.source_artifact
                || a.source_movement_seq != b.source_movement_seq
                || (!Arc::ptr_eq(&a.payload.0, &b.payload.0) && a.payload != b.payload)
            {
                break;
            }
            if !same {
                let key = (
                    artifact_ref_key(&a.source_artifact),
                    scope.run.as_str().to_string(),
                );
                if index.session_metadata_poison.contains_key(&key)
                    || index
                        .latest_run_movement
                        .get(&key)
                        .is_none_or(|seq| *seq >= prior.cut.rows)
                {
                    break;
                }
            }
            offset += 1;
        }
    }
    drop(index);
    validate_suffix(context, &scope, session, offset)?;
    let index = session.index()?;
    if index.next_seq == cut.rows
        && index.byte_offset == cut.end
        && index.verified.as_ref().is_some_and(|(v, _)| v == &cut)
    {
        *guard = Some(Tip {
            cut,
            scope: binding,
            record,
            snapshot,
            entries: context.artifacts.clone(),
        });
    }
    Ok(())
}
