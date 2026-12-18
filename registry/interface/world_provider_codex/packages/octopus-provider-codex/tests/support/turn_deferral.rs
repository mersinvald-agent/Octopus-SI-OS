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

#[tokio::test]
async fn poll_deferred_provider_turns_retires_terminal_failure_and_serves_next_turn() {
    let temp = tempfile::tempdir().unwrap();
    let descriptor = descriptor();
    let run = RunId::new("run-a");
    let provider = Endpoint::Interface(descriptor.id.clone());
    let worker = Endpoint::Interface(InterfaceId::new("system_worker_test"));
    let make_ctx = |cancel: tokio_util::sync::CancellationToken| {
        let (arrivals, receiver) = tokio::sync::mpsc::channel(4);
        let record = pinned_test_run_record();
        let blobs = temp.path().join("ledger/blobs");
        std::fs::create_dir_all(&blobs).unwrap();
        std::fs::write(blobs.join(ContentHash::of_bytes(&record).to_hex()), record).unwrap();
        let ctx = InterfaceLiftContext::unprivileged(
            descriptor.id.clone(),
            temp.path().join("registry/interface/world_provider_codex"),
            Some(descriptor.clone()),
            temp.path().join("var/provider"),
            temp.path().join("ledger/movements.jsonl"),
            temp.path().join("ledger/blobs"),
            temp.path().join("ledger/ledger-index.sqlite"),
            BTreeMap::new(),
            arrivals,
            cancel,
        )
        .with_host_io_limits(InterfaceHostIoLimits {
            max_control_frame_bytes: 1_048_576,
            max_stderr_bytes: 262_144,
            max_manifest_bytes: 1_048_576,
            max_payload_bytes: 1_048_576,
        })
        .unwrap();
        (ctx, receiver)
    };
    let (ctx, mut receiver) = make_ctx(tokio_util::sync::CancellationToken::new());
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
    let settled = snapshot(label, 8, None, 5, Some(&bound));

    let make_turn = |seq, prompt: &str| {
        let message = artifact(&temp.path().join("input"), "operator.message", json!({"prompt":prompt}));
        let mut metadata = runtime_metadata();
        metadata.artifact_binding_refs = vec![bound.source_artifact.clone(), parent.source_artifact.clone()];
        let bindings = metadata.artifact_binding_refs.iter().map(|reference| {
            let bytes = read_deferred_artifact_payload(&ctx, reference).unwrap();
            octopus_interfaces::ArtifactBindingPayload::new(reference.clone(), bytes)
        }).collect();
        let turn = QueuedTurn {
            seq,
            envelope: InterfaceInvocationEnvelope {
                artifact: cache_artifact(&ctx, &message),
                artifact_file: message,
                metadata: Some(metadata.clone()),
                artifact_binding_payloads: bindings,
            },
        };
        let mut source = movement(
            seq,
            MovementKind::InterfaceOutbound,
            Endpoint::Interface(InterfaceId::new("world_operator")),
            provider.clone(),
            turn.envelope.artifact.clone(),
        );
        source.invocation_metadata = Some(metadata.into());
        (turn, source)
    };
    let (poison_turn, poison_source) = make_turn(2, "poison");
    let (healthy_turn, healthy_source) = make_turn(4, "healthy");
    let arrival = |seq, entry: &octopus_run_authoring::SessionContextArtifact| {
        movement(seq, MovementKind::InterfaceArrival, provider.clone(), worker.clone(), entry.source_artifact.clone())
    };
    write_movements(
        &ctx.movements_path,
        &[
            arrival(0, &parent),
            arrival(1, &bound),
            poison_source,
            arrival(3, &stale),
        ],
    );
    let stale_candidate = latest_provider_session_carrier(
        &ctx,
        &run,
        poison_turn.seq,
        &codex_session_snapshot_labels(&descriptor).unwrap(),
        None,
    )
    .unwrap()
    .latest
    .expect("the failed turn has an admitted session carrier");
    assert_eq!(stale_candidate.artifact, stale.source_artifact);
    append_movement(&ctx.movements_path, &healthy_source);
    append_movement(&ctx.movements_path, &arrival(5, &settled));
    persist_deferred_provider_turn(&ctx, &run, &poison_turn).unwrap();
    persist_deferred_provider_turn(&ctx, &run, &healthy_turn).unwrap();
    let stale_release = DeferredProviderTurnRelease::SessionRebase {
        source_session_carrier: Some(bound.source_artifact.clone()),
        rebased_session_carrier: stale_candidate,
    };
    let poison_deferred = DeferredProviderTurn {
        run: run.clone(),
        turn: poison_turn.clone(),
        release: Some(stale_release),
    };
    let healthy_deferred = DeferredProviderTurn {
        run: run.clone(),
        turn: healthy_turn.clone(),
        release: None,
    };
    let controls = ActiveTurnControls::default();

    // 1. Cancellation returns Cancelled without reporting failure or deleting the deferred journal.
    let cancelled = tokio_util::sync::CancellationToken::new();
    cancelled.cancel();
    let (cancelled_ctx, mut cancelled_rx) = make_ctx(cancelled);
    let mut cancelled_map = BTreeMap::from([(2, poison_deferred.clone()), (4, healthy_deferred.clone())]);
    let cancelled_arbiter = InterruptedEffectArbiter::new(cancelled_ctx.clone());
    assert!(matches!(
        poll_deferred_provider_turns(
            &cancelled_ctx,
            &descriptor,
            &mut cancelled_map,
            &cancelled_arbiter,
            None,
            &controls,
            6,
        )
        .await
        .unwrap(),
        DeferredTurnPoll::Cancelled
    ));
    assert!(cancelled_map.contains_key(&2));
    assert!(load_deferred_provider_turns(&cancelled_ctx, &descriptor).unwrap().contains_key(&2));
    assert!(cancelled_rx.try_recv().is_err());

    // 2. If recording the terminal failure itself fails, return Err and keep the journal intact.
    let (closed_ctx, closed_rx) = make_ctx(tokio_util::sync::CancellationToken::new());
    drop(closed_rx);
    let mut closed_map = BTreeMap::from([(2, poison_deferred.clone()), (4, healthy_deferred.clone())]);
    let closed_arbiter = InterruptedEffectArbiter::new(closed_ctx.clone());
    let err = poll_deferred_provider_turns(
        &closed_ctx,
        &descriptor,
        &mut closed_map,
        &closed_arbiter,
        None,
        &controls,
        6,
    )
    .await
    .err()
    .expect("closed arrival channel must fail closed without dropping the deferred turn");
    assert!(err.contains("recording the failure also failed"));
    assert!(closed_map.contains_key(&2));
    assert!(load_deferred_provider_turns(&closed_ctx, &descriptor).unwrap().contains_key(&2));

    // 3. Once the terminal failure is durably recorded, retire the poison-pill journal and
    // keep serving subsequent deferred turns without crashing.
    let mut deferred_turns = BTreeMap::from([(2, poison_deferred), (4, healthy_deferred)]);
    let arbiter = InterruptedEffectArbiter::new(ctx.clone());
    let poll = poll_deferred_provider_turns(
        &ctx,
        &descriptor,
        &mut deferred_turns,
        &arbiter,
        None,
        &controls,
        6,
    );
    let answer = async {
        let arrival = receiver
            .recv()
            .await
            .expect("terminal deferred-turn failure must be reported before retirement");
        let payload: serde_json::Value =
            serde_json::from_slice(&arrival.artifact.read_payload_bytes().unwrap()).unwrap();
        assert_eq!(payload["source_movement_seq"], 2);
        assert_eq!(payload["failure_class"], "provider_source_unroutable");
        assert!(payload["details"]["error"]
            .as_str()
            .unwrap()
            .contains("provider could not resume queued movement 2"));
        arrival
            .verdict_tx
            .unwrap()
            .send(octopus_interfaces::DeliveryVerdict::Admitted { seq: 10 })
            .unwrap();
    };
    let (polled, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(poll, answer)
    })
    .await
    .expect("deferred failure reporting timed out");
    assert!(matches!(polled.unwrap(), DeferredTurnPoll::RetiredFailed));
    assert!(!deferred_turns.contains_key(&2));
    assert!(!load_deferred_provider_turns(&ctx, &descriptor).unwrap().contains_key(&2));
    assert!(load_deferred_provider_turns(&ctx, &descriptor).unwrap().contains_key(&4));

    let next = poll_deferred_provider_turns(
        &ctx,
        &descriptor,
        &mut deferred_turns,
        &arbiter,
        None,
        &controls,
        6,
    )
    .await
    .unwrap();
    let DeferredTurnPoll::Ready(seq, ready) = next else {
        panic!("subsequent healthy deferred turn should become ready after poison pill retirement");
    };
    assert_eq!(seq, 4);
    assert_eq!(ready.seq, 4);
    assert_eq!(ready.envelope.artifact, healthy_turn.envelope.artifact);
}
