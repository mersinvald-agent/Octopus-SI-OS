#[test]
fn inbound_artifact_defers_against_current_admitted_pending_call() {
    let temp = tempfile::tempdir().unwrap();
    let descriptor = descriptor();
    let ctx = context(temp.path(), &descriptor);
    let run = RunId::new("run-a");
    let settled = artifact(&temp.path().join("settled"), "turn.agent_message", json!({
        "label":"turn.agent_message", "codex_continuity":continuity(8, None),
    }));
    let settled_ref = cache_artifact(&ctx, &settled);
    let pending = artifact(&temp.path().join("pending"), "tool.call", json!({
        "label":"tool.call", "codex_continuity":continuity(9, Some("pending")),
    }));
    let pending_ref = cache_artifact(&ctx, &pending);
    let inbound = artifact(&temp.path().join("input"), "tool.call", json!({
        "tool":"another.operation", "arguments":{}, "correlation_id":"peer-call",
    }));
    let inbound_ref = cache_artifact(&ctx, &inbound);
    let mut metadata = runtime_metadata();
    metadata.artifact_binding_refs = vec![settled_ref.clone()];
    let turn = QueuedTurn {
        envelope: InterfaceInvocationEnvelope {
            artifact:inbound_ref.clone(), artifact_file:inbound,
            artifact_binding_payloads:vec![octopus_interfaces::ArtifactBindingPayload::new(
                settled_ref.clone(), settled.read_payload_bytes().unwrap(),
            )],
            metadata:Some(metadata.clone()),
        },
        seq:2,
    };
    let mut source = movement(2, MovementKind::InterfaceOutbound,
        Endpoint::Interface(InterfaceId::new("world_operator")),
        Endpoint::Interface(descriptor.id.clone()), inbound_ref);
    source.invocation_metadata = Some(metadata.into());
    write_movements(&ctx.movements_path, &[
        movement(0, MovementKind::InterfaceArrival, Endpoint::Interface(descriptor.id.clone()),
            Endpoint::Interface(InterfaceId::new("system_worker_test")), settled_ref.clone()),
        movement(1, MovementKind::InterfaceArrival, Endpoint::Interface(descriptor.id.clone()),
            Endpoint::Interface(InterfaceId::new("system_worker_test")), pending_ref.clone()),
        source,
    ]);
    assert!(is_provider_turn_input(&descriptor, &turn.envelope).unwrap());
    assert!(!operator_turn_requires_deferral(&ctx, &descriptor, &run, &turn, &[]).unwrap());
    let mut current = vec![
        serde_json::from_value(session_entry("turn.agent_message",
            serde_json::from_slice(&settled.read_payload_bytes().unwrap()).unwrap(), settled_ref, 0)).unwrap(),
        serde_json::from_value(session_entry("tool.call",
            serde_json::from_slice(&pending.read_payload_bytes().unwrap()).unwrap(), pending_ref, 1)).unwrap(),
    ];
    assert!(operator_turn_requires_deferral(&ctx, &descriptor, &run, &turn, &current).unwrap());
    let ended = artifact(&temp.path().join("ended"), "turn.agent_message", json!({
        "label":"turn.agent_message", "codex_continuity":continuity(10, None),
    }));
    let ended_ref = cache_artifact(&ctx, &ended);
    let mut after_turn = current.clone();
    after_turn.push(serde_json::from_value(session_entry("turn.agent_message",
        serde_json::from_slice(&ended.read_payload_bytes().unwrap()).unwrap(), ended_ref, 3)).unwrap());
    assert!(!operator_turn_requires_deferral(&ctx, &descriptor, &run, &turn, &after_turn).unwrap(),
        "an input deferred behind a call no longer waits once that turn has ended in the session");
    current[1].payload["codex_continuity"]["run"] = json!("unrelated-run");
    assert!(operator_turn_requires_deferral(&ctx, &descriptor, &run, &turn, &current).is_err());
}

#[tokio::test]
async fn deferred_message_uses_the_same_snapshot_chain_after_restart() {
    let temp = tempfile::tempdir().unwrap();
    let descriptor = descriptor();
    let ctx = context(temp.path(), &descriptor);
    let run = RunId::new("run-a");
    let provider = Endpoint::Interface(descriptor.id.clone());
    let worker = Endpoint::Interface(InterfaceId::new("system_worker_test"));
    let snapshot = |label: &str, generation, pending, seq, parent: Option<&octopus_run_authoring::SessionContextArtifact>| {
        let mut body = json!({"label":label, "codex_continuity":continuity(generation, pending)});
        if label == "turn.error" { body["will_retry"] = json!(false); }
        let mut payload = body.clone();
        payload["session_context"] = json!({"schema_version":3, "provider_interface":descriptor.id,
            "parent":parent.map(|entry| &entry.source_artifact), "artifacts":parent.into_iter().collect::<Vec<_>>()});
        let file = artifact(&temp.path().join("carriers"), label, payload);
        octopus_run_authoring::SessionContextArtifact { label:label.into(), payload:body.into(),
            source_artifact:cache_artifact(&ctx, &file), source_movement_seq:Some(seq) }
    };
    let label = "interface.artifact.output";
    let parent = snapshot(label, 5, None, 0, None);
    let bound = snapshot(label, 7, Some("pending"), 1, Some(&parent));
    let stale = snapshot("turn.error", 6, None, 3, None);
    let message = artifact(&temp.path().join("input"), "operator.message", json!({"prompt":"continue"}));
    let mut metadata = runtime_metadata();
    metadata.artifact_binding_refs = vec![bound.source_artifact.clone(), parent.source_artifact.clone()];
    let bindings = metadata.artifact_binding_refs.iter().map(|reference| {
        let bytes = read_deferred_artifact_payload(&ctx, reference).unwrap();
        octopus_interfaces::ArtifactBindingPayload::new(reference.clone(), bytes)
    }).collect();
    let turn = QueuedTurn { seq:2, envelope:InterfaceInvocationEnvelope {
        artifact:cache_artifact(&ctx, &message), artifact_file:message, metadata:Some(metadata.clone()),
        artifact_binding_payloads:bindings,
    }};
    let mut source = movement(turn.seq, MovementKind::InterfaceOutbound,
        Endpoint::Interface(InterfaceId::new("world_operator")), provider.clone(), turn.envelope.artifact.clone());
    source.invocation_metadata = Some(metadata.into());
    let arrival = |seq, entry: &octopus_run_authoring::SessionContextArtifact| {
        movement(seq, MovementKind::InterfaceArrival, provider.clone(), worker.clone(), entry.source_artifact.clone())
    };
    write_movements(&ctx.movements_path, &[arrival(0, &parent), arrival(1, &bound), source, arrival(3, &stale)]);
    let mut reversed = turn.clone();
    reversed.envelope.artifact_binding_payloads.reverse();
    reversed.envelope.metadata.as_mut().unwrap().artifact_binding_refs.reverse();
    for input in [&turn, &reversed] {
        assert!(operator_turn_requires_deferral(&ctx, &descriptor, &run, input, &[]).unwrap());
    }
    persist_deferred_provider_turn(&ctx, &run, &turn).unwrap();
    let deferred = DeferredProviderTurn {run:run.clone(), turn, release:None};
    let controls = ActiveTurnControls::default();
    let check = |deferred| prepare_deferred_provider_turn(&ctx, &descriptor, &run, deferred, &controls);
    let scan = latest_provider_session_carrier(&ctx, &run, deferred.turn.seq, &codex_session_snapshot_labels(&descriptor).unwrap(), None).unwrap();
    let candidate = scan.latest.expect("the failed turn has an admitted session carrier");
    assert_eq!(candidate.artifact, stale.source_artifact);
    assert!(matches!(check(&deferred).await.unwrap(), DeferredTurnReadiness::AwaitingSessionSettlement));
    assert!(load_deferred_provider_turns(&ctx, &descriptor).unwrap()[&deferred.turn.seq].release.is_none());
    let invalid = DeferredProviderTurn {run:run.clone(),turn:deferred.turn.clone(),
        release:Some(DeferredProviderTurnRelease::SessionRebase {
            source_session_carrier:Some(bound.source_artifact.clone()), rebased_session_carrier:candidate,
        })};
    assert!(check(&invalid).await.err().unwrap().contains("not a monotonic successor"));

    let current = snapshot(label, 8, None, 4, Some(&bound));
    append_movement(&ctx.movements_path, &arrival(4, &current));
    for _ in 0..2 {
        let restored = load_deferred_provider_turns(&ctx, &descriptor).unwrap();
        let DeferredTurnReadiness::Ready(ready) = prepare_deferred_provider_turn(
            &ctx, &descriptor, &run, &restored[&deferred.turn.seq], &controls,
        ).await.unwrap()
            else { panic!("settled history did not release the queued input") };
        assert_eq!(ready.seq, deferred.turn.seq);
        assert_eq!(ready.envelope.artifact, deferred.turn.envelope.artifact);
        assert_eq!(ready.envelope.metadata().unwrap().artifact_binding_refs, vec![current.source_artifact.clone()]);
    }
}

fn journal_test_message(ctx: &InterfaceLiftContext, seq: u64) {
    let file = artifact(&ctx.var_dir.join("input"), "operator.message", json!({"prompt":format!("input {seq}")}));
    let turn = QueuedTurn { seq, envelope: InterfaceInvocationEnvelope {
        artifact: cache_artifact(ctx, &file), artifact_file: file,
        artifact_binding_payloads: vec![], metadata: Some(runtime_metadata()),
    }};
    let row = movement(seq, MovementKind::InterfaceOutbound,
        Endpoint::Interface(InterfaceId::new("world_operator")),
        Endpoint::Interface(ctx.interface.clone()), turn.envelope.artifact.clone());
    if seq == 0 { write_movements(&ctx.movements_path, &[row]); }
    else { append_movement(&ctx.movements_path, &row); }
    persist_deferred_provider_turn(ctx, &RunId::new("run-a"), &turn).unwrap();
}

#[tokio::test]
async fn deferred_refusal_retires_only_after_admission_and_allows_next_input() {
    let root = tempfile::tempdir().unwrap();
    let descriptor = descriptor();
    let mut ctx = context(root.path(), &descriptor);
    let mut record: serde_json::Value = serde_json::from_slice(&pinned_test_run_record()).unwrap();
    record["checkpoints"][0]["interface_binding"] = json!({
        "interface":descriptor.id, "config":{"artifact_policy":{"mode":"allow","names":["turn.error"],"namespaces":[]}}
    });
    record["checkpoints"][0]["outbound_interface_bindings"] = json!([]);
    ctx.root_slots.insert("run_records_root".into(), root.path().into());
    std::fs::write(root.path().join("run-a.json"), serde_json::to_vec(&record).unwrap()).unwrap();
    journal_test_message(&ctx, 0);
    let mut turns = load_deferred_provider_turns(&ctx, &descriptor).unwrap();
    turns.get_mut(&0).unwrap().release = Some(DeferredProviderTurnRelease::SettledEnvelope { observed_ledger_next_seq: 0 });
    let controls = ActiveTurnControls::default();
    assert!(prepare_or_close_deferred(&ctx, &descriptor, &turns[&0], &controls).await.is_err());
    assert!(deferred_provider_turn_path(&ctx, 0).exists());

    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    ctx.arrivals = tx;
    let verify = async {
        let arrival = rx.recv().await.unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&arrival.artifact.read_payload_bytes().unwrap()).unwrap();
        assert_eq!(payload["label"], "turn.error");
        assert_eq!(payload["additional_details"]["source_movement_seq"], 0);
        assert_eq!(payload["will_retry"], false);
        assert!(deferred_provider_turn_path(&ctx, 0).exists());
        append_movement(&ctx.movements_path, &movement(1, MovementKind::InterfaceArrival,
            Endpoint::Interface(descriptor.id.clone()), Endpoint::Interface(InterfaceId::new("system_worker_test")),
            cache_artifact(&ctx, &arrival.artifact)));
        arrival.verdict_tx.unwrap().send(octopus_ledger::DeliveryVerdict::Admitted {seq: 1}).unwrap();
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(prepare_or_close_deferred(&ctx, &descriptor, &turns[&0], &controls), verify)
    }).await.unwrap();
    assert!(result.unwrap().is_none());
    assert!(!deferred_provider_turn_path(&ctx, 0).exists());

    journal_test_message(&ctx, 2);
    let completed = artifact(&root.path().join("completed"), "interface.artifact.output", json!({
        "label":"interface.artifact.output", "codex_continuity":continuity(1, None),
        "session_context":{"schema_version":3,"provider_interface":descriptor.id,"artifacts":[]},
    }));
    append_movement(&ctx.movements_path, &movement(3, MovementKind::InterfaceArrival,
        Endpoint::Interface(descriptor.id.clone()), Endpoint::Interface(InterfaceId::new("system_worker_test")),
        cache_artifact(&ctx, &completed)));
    let remaining = load_deferred_provider_turns(&ctx, &descriptor).unwrap();
    assert_eq!(remaining.keys().copied().collect::<Vec<_>>(), vec![2]);
    assert!(matches!(prepare_or_close_deferred(&ctx, &descriptor, &remaining[&2], &controls).await.unwrap(),
        Some(DeferredTurnReadiness::Ready(turn)) if turn.seq == 2));
}

#[test]
fn deferred_restart_retires_exact_terminal_failure_without_resubmission() {
    let root = tempfile::tempdir().unwrap();
    let descriptor = descriptor();
    let ctx = context(root.path(), &descriptor);
    journal_test_message(&ctx, 0);
    journal_test_message(&ctx, 1);
    let error = materialize_failed_source_error(&ctx, 0, "original failure before restart").unwrap();
    append_movement(&ctx.movements_path, &movement(2, MovementKind::InterfaceArrival,
        Endpoint::Interface(descriptor.id.clone()), Endpoint::Interface(InterfaceId::new("system_worker_test")),
        cache_artifact(&ctx, &error)));
    let mut turns = load_deferred_provider_turns(&ctx, &descriptor).unwrap();
    recover_failed_deferred_turns(&ctx, &mut turns, 3).unwrap();
    assert_eq!(turns.keys().copied().collect::<Vec<_>>(), vec![1]);
    assert!(!deferred_provider_turn_path(&ctx, 0).exists());
    assert_eq!(load_deferred_provider_turns(&ctx, &descriptor).unwrap().len(), 1);
}
