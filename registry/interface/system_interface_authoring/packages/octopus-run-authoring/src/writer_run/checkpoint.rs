use super::*;
use crate::ledger_rows::replay::proof::{Read as Dependency, Trace};

// The verifier revision is part of the external pin policy. A digest in the
// checkpoint directory (or computed from the candidate) is NOT a trust root.
const VERSION: u32 = 4;
const MAX_IMAGE_BYTES: usize = 256 << 20;
const MAX_ENVELOPE_BYTES: usize = 256 << 20;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    version: u32,
    scope: ContentHash,
    prefix: String,
    dependencies: Dependencies,
    state: WriterHistory,
}

#[derive(Default, Serialize, Deserialize)]
struct Dependencies {
    // Authoritative byte positions recorded during a *sequential* fold.
    edges: Vec<(u64, u64, ContentHash)>,
    metadata: BTreeSet<ContentHash>,
    snapshots: BTreeSet<ContentHash>,
    artifacts: Vec<ArtifactRef>,
    reads: Vec<Dependency>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    recheck: Vec<(u64, u64, bool)>,
}

pub(super) struct Capture {
    seen: BTreeSet<ContentHash>,
    pub(super) hasher: blake3::Hasher,
    dependencies: Dependencies,
}

impl Capture {
    pub(super) fn finish(&mut self, hasher: blake3::Hasher, metadata: BTreeSet<ContentHash>) {
        self.hasher = hasher;
        self.dependencies.metadata.extend(metadata);
    }
    pub(super) fn edge(&mut self, seq: u64, offset: u64, m: &Movement) -> Result<(), String> {
        let snapshot = m
            .runtime()
            .and_then(|r| r.run_record_hash.as_deref())
            .and_then(ContentHash::from_hex)
            .ok_or("writer checkpoint snapshot missing")?;
        self.dependencies.snapshots.insert(snapshot);
        self.dependencies.artifacts.push(
            m.artifact
                .clone()
                .ok_or("writer checkpoint artifact missing")?,
        );
        self.dependencies
            .edges
            .push((seq, offset, result_transit::stamp(m)?));
        Ok(())
    }
    pub(super) fn extend(&mut self, trace: Trace<'_>, call: u64, result: u64, link: bool) -> Result<(), String> {
        // A long static dependency list is not a dynamic effect. Keep the
        // same first-occurrence order and exact digest as verify_dependencies.
        // On budget pressure redo settlement instead of dropping any read.
        if let Some(reads) = trace.reads {
            if self.dependencies.reads.len().saturating_add(reads.len()) <= 65536 {
                for read in reads {
                    if self.seen.insert(ledger_rows::replay::proof::digest(&read)?) {
                        self.dependencies.reads.push(read);
                    }
                }
                return Ok(());
            }
        }
        self.dependencies.recheck.push((call, result, link));
        Ok(())
    }
}

fn pin(bytes: &[u8]) -> String {
    let mut h = blake3::Hasher::new_derive_key("octopus verified detached writer checkpoint v3");
    blake3::Hasher::finalize(h.update(bytes))
        .to_hex()
        .to_string()
}

fn prefix(path: &Path, end: u64) -> Result<blake3::Hasher, String> {
    let mut h = blake3::Hasher::new();
    let mut f = std::io::Read::take(std::fs::File::open(path).map_err(|e| e.to_string())?, end);
    let n = std::io::copy(&mut f, &mut h).map_err(|e| e.to_string())?;
    if n != end {
        return Err("writer checkpoint prefix truncated".into());
    }
    Ok(h)
}

fn checkpoint_verify_workers(len: usize) -> usize {
    if len < 32 {
        return 1;
    }
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .clamp(1, 8)
        .min(len)
}

fn verify_blobs_parallel(dir: &Path, hashes: &[&ContentHash], limit: u64) -> Result<(), String> {
    let workers = checkpoint_verify_workers(hashes.len());
    if workers <= 1 {
        for hash in hashes {
            verify_blob(dir, hash, limit)?;
        }
        return Ok(());
    }
    let chunk_size = hashes.len().div_ceil(workers);
    std::thread::scope(|scope| {
        let handles: Vec<_> = hashes
            .chunks(chunk_size)
            .map(|chunk| {
                scope.spawn(move || -> Result<(), String> {
                    for hash in chunk {
                        verify_blob(dir, hash, limit)?;
                    }
                    Ok(())
                })
            })
            .collect();
        for handle in handles {
            handle.join().map_err(|_| "writer checkpoint verifier thread panicked".to_string())??;
        }
        Ok(())
    })
}

pub(super) fn scope(ctx: &InterfaceLiftContext, c: &RunAuthoringConfig) -> Result<ContentHash, String> {
    let l = ctx.required_host_io_limits()?;
    let root = octopus_file_storage::canonicalize(ctx.root_slot("run_records_root")?)
        .map_err(|e| e.to_string())?;
    ledger_rows::replay::proof::digest(&(
        // The detached fold uses the call template and writer(c)'s result
        // door, not evolving delivery routes or the provider's payloads.
        &c.run,
        &c.worker,
        &c.provider_interface,
        &c.authoring_source_interface,
        &c.file_write_tool,
        &c.file_write_label,
        &c.file_write_result_label,
        &c.writer_run,
        c.checkpoint_for_role(RunAuthoringCheckpointRole::AuthoringCall)?,
        c.checkpoint_for_role(RunAuthoringCheckpointRole::AuthoringResult)?.interface(),
        &ctx.interface,
        root,
        l.max_payload_bytes,
        l.max_manifest_bytes,
        l.max_control_frame_bytes,
    ))
}

pub(crate) fn verify_blob(dir: &Path, hash: &ContentHash, limit: u64) -> Result<(), String> {
    let bytes =
        octopus_interfaces::read_artifact_carrier_file_bounded(&dir.join(hash.to_hex()), limit)
            .map_err(|e| e.to_string())?;
    if ContentHash::of_bytes(&bytes) != *hash {
        return Err("writer checkpoint dependency changed".into());
    }
    Ok(())
}

fn verify_dependencies(
    c: &RunAuthoringConfig,
    ctx: &InterfaceLiftContext,
    d: &Dependencies,
    end: u64,
) -> Result<(), String> {
    let l = ctx.required_host_io_limits()?;
    let evidence = CheckedRunEvidence {
        movements_path: &ctx.movements_path,
        ledger_index_path: &ctx.ledger_index_path,
        blobs_dir: &ctx.blobs_dir,
        max_manifest_bytes: l.max_manifest_bytes,
        max_payload_bytes: l.max_payload_bytes,
        max_control_frame_bytes: l.max_control_frame_bytes,
    };
    let mut reader = FileCheckedRunReader::open(&evidence, None)?.with_provider_context(ctx);
    // The independent pin covers the projection and the BLAKE3 digest of
    // every raw ledger byte. External content still needs fresh verification.
    if d.artifacts.len() != d.edges.len() || d.edges.iter().any(|(_, pos, _)| *pos >= end) {
        return Err("writer checkpoint edge coverage mismatch".into());
    }
    {
        let _phase = crate::HandoffTimer::start("checkpoint_metadata_hashes");
        let metadata = ctx
            .movements_path
            .parent()
            .ok_or("missing ledger parent")?
            .join("metadata");
        let hashes: Vec<&ContentHash> = d.metadata.iter().collect();
        verify_blobs_parallel(&metadata, &hashes, l.max_payload_bytes)?;
    }
    {
        let _phase = crate::HandoffTimer::start("checkpoint_artifacts");
        let mut seen = BTreeSet::new();
        let mut unique = Vec::with_capacity(d.artifacts.len());
        for reference in &d.artifacts {
            if seen.insert((reference.id.as_str(), reference.content)) {
                unique.push(reference);
            }
        }
        let workers = checkpoint_verify_workers(unique.len());
        if workers <= 1 {
            for reference in unique {
                reader.artifact(reference)?;
            }
        } else {
            let chunk_size = unique.len().div_ceil(workers);
            let blobs_dir = &ctx.blobs_dir;
            let max_manifest = l.max_manifest_bytes;
            let max_payload = l.max_payload_bytes;
            std::thread::scope(|scope| -> Result<(), String> {
                let handles: Vec<_> = unique
                    .chunks(chunk_size)
                    .map(|chunk| {
                        scope.spawn(move || -> Result<(), String> {
                            for reference in chunk {
                                read_pinned_artifact_with_bounds(
                                    blobs_dir,
                                    max_manifest,
                                    max_payload,
                                    reference,
                                )?;
                            }
                            Ok(())
                        })
                    })
                    .collect();
                for handle in handles {
                    handle
                        .join()
                        .map_err(|_| "writer checkpoint artifact verifier thread panicked".to_string())??;
                }
                Ok(())
            })?;
        }
    }
    {
        let _phase = crate::HandoffTimer::start("checkpoint_snapshots");
        let hashes: Vec<&ContentHash> = d.snapshots.iter().collect();
        verify_blobs_parallel(&ctx.blobs_dir, &hashes, l.max_payload_bytes)?;
    }
    let phase = crate::HandoffTimer::start("checkpoint_pinned_dependencies");
    // Never reopen SQLite per dependency. A hint supplies a byte position
    // only. Check the fully hydrated movement against the authenticated read;
    // missing/stale hints fall back to the original checked reader.
    let mut checked = BTreeSet::new();
    let index = LedgerSqliteReader::open(&ctx.ledger_index_path).ok();
    for dep in &d.reads {
        if !checked.insert(ledger_rows::replay::proof::digest(dep)?) {
            continue;
        }
        if let Dependency::Row(seq, expected) = dep {
            let matched = (|| {
                let row = index.as_ref()?.movement_row_range(*seq).ok()??;
                if row.seq != *seq || row.start_offset >= row.end_offset || row.end_offset > end
                {
                    return None;
                }
                reader
                    .reader
                    .seek(std::io::SeekFrom::Start(row.start_offset))
                    .ok()?;
                let BoundedLedgerRow::Complete(bytes) = read_bounded_ledger_row(
                    &mut reader.reader,
                    l.max_control_frame_bytes,
                )
                .ok()?
                else {
                    return None;
                };
                if reader.reader.stream_position().ok()? != row.end_offset {
                    return None;
                }
                let m = reader
                    .rows
                    .decoder
                    .decode(&bytes, *seq as usize)
                    .ok()?;
                (m.seq.0 == *seq
                    && ledger_rows::replay::proof::digest(&Some(m)).ok()? == *expected)
                    .then_some(())
            })();
            if matched.is_some() {
                continue;
            }
        }
        reader.snapshot_bytes = 0;
        dep.check(&mut reader)?;
    }
    drop(phase);
    let _timer = crate::HandoffTimer::start("checkpoint_dynamic_settlements");
    let parsed = ledger_rows::replay::Cache::default();
    let _scope = parsed.enter();
    // Dynamic reads (including rearm readiness) cannot be summarized by
    // content pins. Recreate exactly those transitions from authenticated calls.
    let path = octopus_file_storage::canonicalize(ctx.root_slot("run_records_root")?)
        .map_err(|e| e.to_string())?
        .join(format!("{}.json", c.run));
    for &(cs, rs, linked) in &d.recheck {
        reader.snapshot_bytes = 0;
        let mut load = |seq| -> Result<Movement, String> {
            let i = d
                .edges
                .binary_search_by_key(&seq, |v| v.0)
                .map_err(|_| "checkpoint missing dynamic edge")?;
            // The external pin commits to the exact offset. Rehydrate at that
            // offset and compare against the original stamp; never seek via
            // an unverified index or rescan the prefix for each recheck.
            let (_, pos, stamp) = d.edges[i];
            reader
                .reader
                .seek(std::io::SeekFrom::Start(pos))
                .map_err(|e| e.to_string())?;
            let BoundedLedgerRow::Complete(row) =
                read_bounded_ledger_row(&mut reader.reader, l.max_control_frame_bytes)?
            else {
                return Err("checkpoint dynamic edge missing".into());
            };
            if reader.reader.stream_position().map_err(|e| e.to_string())? > end {
                return Err("checkpoint dynamic edge past prefix".into());
            }
            let m = reader
                .rows
                .decoder
                .decode(&row, seq as usize)
                .map_err(|e| e.to_string())?;
            if m.seq.0 != seq || result_transit::stamp(&m)? != stamp {
                return Err("dynamic writer evidence changed".into());
            }
            Ok(m)
        };
        let call = load(cs)?;
        let result = load(rs)?;
        let (_, bytes) =
            reader.artifact(call.artifact.as_ref().ok_or("checkpoint call absent")?)?;
        let body: octopus_tool_handlers::ToolCallArtifact =
            serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        let args: OrderedArguments =
            serde_json::from_value(body.arguments).map_err(|e| e.to_string())?;
        let target = args.writes.get(1).ok_or("checkpoint lost its target")?;
        let mut t = CheckedRunTransition {
            writer: writer(c)?,
            before: target.before(l.max_payload_bytes)?.into_bytes(),
            after: target.content(l.max_payload_bytes)?.into_bytes(),
            call,
            result,
            capability_payload: None,
            foreign: false,
        };
        if check_settlement(&mut reader, &mut t, &path, &target.after_hash(), linked)?.is_some()
            != linked
        {
            return Err("checkpoint lost dynamic link proof".into());
        }
    }
    Ok(())
}

fn decode_with_projection<'a>(
    bytes: &'a [u8],
    trusted: &str,
) -> Result<(Envelope, Option<&'a [u8]>), String> {
    let (body, projection) = authenticated(bytes, trusted)?;
    let e: Envelope = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    if !matches!(e.version, 3 | VERSION) || e.state.pending.is_some() || e.state.unresolved.is_some() {
        return Err("unsupported or unsettled writer checkpoint".into());
    }
    Ok((e, projection))
}

fn decode(bytes: &[u8], trusted: &str) -> Result<Envelope, String> {
    decode_with_projection(bytes, trusted).map(|(e, _)| e)
}

fn check_prefix(ctx: &InterfaceLiftContext, end: u64, expected: &str) -> Result<blake3::Hasher, String> {
    let hasher = prefix(&ctx.movements_path, end)?;
    if blake3::Hasher::finalize(&hasher).to_hex().as_str() != expected {
        return Err("writer checkpoint prefix changed".into());
    }
    Ok(hasher)
}

fn compatible(ctx: &InterfaceLiftContext, c: &RunAuthoringConfig, e: &Envelope) -> Result<bool, String> {
    Ok(e.version == VERSION && e.scope == scope(ctx, c)?)
}

fn resume(
    ctx: &InterfaceLiftContext,
    c: &RunAuthoringConfig,
    e: Envelope,
    end: u64,
    hasher: blake3::Hasher,
) -> Result<(WriterHistory, Capture), String> {
    verify_dependencies(c, ctx, &e.dependencies, end)?;
    Ok((
        e.state,
        Capture {
            seen: e.dependencies.reads.iter().map(ledger_rows::replay::proof::digest).collect::<Result<_, _>>()?,
            hasher,
            dependencies: e.dependencies,
        },
    ))
}

impl ProviderHandoffSession {
    /// Explicit offline/bootstrap boundary. Supply only a pin obtained from an
    /// independent trusted owner for this verifier version and writer, never a
    /// checksum adjacent to the candidate. None performs a full canonical fold.
    /// The returned bytes contain private history and must remain private.
    /// No state is installed on error. Only use before serving this writer.
    pub fn bootstrap_writer_history(
        &self,
        ctx: &InterfaceLiftContext,
        c: &RunAuthoringConfig,
        prior: Option<(&[u8], &str)>,
    ) -> Result<(Vec<u8>, String), String> {
        let _timer = crate::HandoffTimer::start("bootstrap_writer_history");
        if self.interface != ctx.interface
            || ctx.interface != c.provider_interface
            || self.movements_path
                != octopus_file_storage::canonicalize(&ctx.movements_path)
                    .map_err(|e| e.to_string())?
        {
            return Err("writer checkpoint session mismatch".into());
        }
        let run = c
            .writer_run
            .as_ref()
            .ok_or("missing detached writer")?
            .run
            .clone();
        let mut states = BTreeMap::new();
        let mut capture = Capture {
            seen: BTreeSet::new(),
            hasher: blake3::Hasher::new(),
            dependencies: Dependencies::default(),
        };
        let mut migrating = None;
        #[cfg(unix)]
        let mut projection = None;
        if let Some((bytes, digest)) = prior {
            let (e, prior_image) = decode_with_projection(bytes, digest)?;
            let (_, end, _) = e.state.cursor.ok_or("writer checkpoint lacks cursor")?;
            let hasher = check_prefix(ctx, end, &e.prefix)?;
            if compatible(ctx, c, &e)? {
                #[cfg(unix)]
                if let Some(image) = prior_image {
                    projection = Some((image, e.prefix.clone(), end));
                }
                let (state, cap) = resume(ctx, c, e, end, hasher)?;
                states.insert(run.clone(), state);
                capture = cap;
            } else {
                // Offline rotation only. The old pin constrains the ledger
                // prefix but supplies no state or dependencies to the fold.
                migrating = Some((end, e.prefix));
            }
        }
        let cache = Mutex::new(states);
        fold_history(ctx, &cache, c, |_| (), Some(&mut capture))?;
        let state = cache
            .into_inner()
            .map_err(|_| "writer checkpoint poisoned")?
            .remove(&run)
            .ok_or("missing folded writer")?;
        if state.pending.is_some() || state.unresolved.is_some() {
            return Err("writer checkpoint requires closed receipts".into());
        }
        let (_, end, _) = state.cursor.ok_or("writer checkpoint lacks evidence")?;
        if let Some((old_end, expected)) = migrating {
            if end < old_end {
                return Err("writer migration lost the prior boundary".into());
            }
            check_prefix(ctx, old_end, &expected)?;
        }
        let root = blake3::Hasher::finalize(&capture.hasher);
        if blake3::Hasher::finalize(&prefix(&ctx.movements_path, end)?) != root {
            return Err("writer checkpoint unstable ledger".into());
        }
        let envelope = Envelope {
            version: VERSION,
            scope: scope(ctx, c)?,
            prefix: root.to_hex().to_string(),
            dependencies: capture.dependencies,
            state,
        };
        let bytes = serde_json::to_vec(&envelope).map_err(|e| e.to_string())?;
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(format!(
                "writer checkpoint over budget (writer_raw_bytes={}, budget_bytes={MAX_ENVELOPE_BYTES})",
                bytes.len()
            ));
        }
        #[cfg(unix)]
        let (bytes, digest) = package(ctx, bytes, end, &envelope.prefix, projection)?;
        #[cfg(not(unix))]
        let digest=pin(&bytes);
        let mut destination = self
            .writer_history
            .lock()
            .map_err(|_| "writer history poisoned")?;
        if destination.contains_key(&run) {
            return Err("cannot replace active writer history".into());
        }
        destination.insert(run, envelope.state);
        Ok((bytes, digest))
    }
}

// Experimental: the supervisor opens a fresh handle for each slot per process.
// Never queue while holding a run mutex, nor keep a slot during a peer/RPC wait.
#[cfg(unix)]
fn try_slot(slots: &[std::fs::File]) -> Result<Option<Slot<'_>>, String> {
    if !(2..=4).contains(&slots.len()) {
        return Err("expected two to four recovery slots".into());
    }
    for file in slots {
        match file.try_lock() {
            Ok(()) => return Ok(Some(Slot(file))),
            Err(std::fs::TryLockError::WouldBlock) => continue,
            Err(std::fs::TryLockError::Error(e)) => return Err(e.to_string()),
        }
    }
    Ok(None)
}
#[cfg(unix)]
struct Slot<'a>(&'a std::fs::File);
#[cfg(unix)]
impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

#[cfg(unix)]
impl ProviderHandoffSession {
    /// Nonblocking admission for offline cold proof only. None means defer
    /// and let the scheduler continue serving active turns and peer returns.
    /// Supply independently opened, supervisor-owned local slot files.
    pub fn try_cold_writer_history(
        &self,
        ctx: &InterfaceLiftContext,
        c: &RunAuthoringConfig,
        slots: &[std::fs::File],
    ) -> Result<Option<(Vec<u8>, String)>, String> {
        let Some(_lease) = try_slot(slots)? else {
            return Ok(None);
        };
        self.bootstrap_writer_history(ctx, c, None).map(Some)
    }
}

#[cfg(all(test, unix))]
#[test]
fn two_cold_peers_never_wait_for_a_slot_while_holding_their_own() {
    let path = tempfile::tempdir().unwrap();
    let open = || {
        (0..2)
            .map(|i| {
                std::fs::OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .write(true)
                    .open(path.path().join(i.to_string()))
                    .unwrap()
            })
            .collect::<Vec<_>>()
    };
    let (a, b, retry) = (open(), open(), open());
    let first = try_slot(&a).unwrap().unwrap();
    let second = try_slot(&b).unwrap().unwrap();
    // Simultaneous A->B and B->A must both return to the event loop.
    assert!(try_slot(&open()).unwrap().is_none());
    assert!(try_slot(&retry).unwrap().is_none());
    drop(first);
    assert!(try_slot(&retry).unwrap().is_some());
    drop(second);
}

#[cfg(all(test, unix))]
#[test]
fn cold_slot_process_peer() {
    let Some(root) = std::env::var_os("OCTOPUS_TEST_RECOVERY_SLOTS") else {
        return;
    };
    let root = std::path::PathBuf::from(root);
    let slots = (0..2)
        .map(|n| {
            std::fs::OpenOptions::new()
                .write(true)
                .open(root.join(n.to_string()))
                .unwrap()
        })
        .collect::<Vec<_>>();
    // While the parent holds both leases the peer must still answer.
    assert!(try_slot(&slots).unwrap().is_none());
    std::fs::write(root.join("answered"), b"busy").unwrap();
}

#[cfg(all(test, unix))]
#[test]
fn cold_slots_do_not_block_peer_process_response() {
    let tmp = tempfile::tempdir().unwrap();
    let open = || {
        (0..2)
            .map(|n| {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(tmp.path().join(n.to_string()))
                    .unwrap()
            })
            .collect::<Vec<_>>()
    };
    let a = open();
    let b = open();
    let first = try_slot(&a).unwrap().unwrap();
    let second = try_slot(&b).unwrap().unwrap();
    let mut peer = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "writer_run::checkpoint::cold_slot_process_peer"])
        .env("OCTOPUS_TEST_RECOVERY_SLOTS", tmp.path())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if let Some(status) = peer.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        if std::time::Instant::now() > deadline {
            let _ = peer.kill();
            let _ = peer.wait();
            panic!("peer blocked while the caller held both leases");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(std::fs::read(tmp.path().join("answered")).unwrap(), b"busy");
    drop((first, second));
    assert!(try_slot(&open()).unwrap().is_some());
}

#[test]
fn metadata_sidecars_are_hashed_even_after_warm_restore() {
    let root = tempfile::tempdir().unwrap();
    let hash = ContentHash::of_bytes(b"grant");
    let path = root.path().join(hash.to_hex());
    std::fs::write(&path, b"grant").unwrap();
    verify_blob(root.path(), &hash, 5).unwrap();
    std::fs::write(&path, b"other").unwrap();
    assert!(verify_blob(root.path(), &hash, 5).is_err());
    std::fs::remove_file(&path).unwrap();
    assert!(verify_blob(root.path(), &hash, 5).is_err());
}

fn carrier(ctx: &InterfaceLiftContext, digest: &str) -> Result<PathBuf, String> {
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid checkpoint address".into());
    }
    Ok(ctx
        .interface_var_dir()
        .join(format!("writer-history-{digest}.proof")))
}

impl ProviderHandoffSession {
    /// Called by the offline owner with a quiescent ledger. The private
    /// carrier is made durable before the supervisor's compare-and-swap.
    #[cfg(unix)]
    pub fn issue_writer_anchor(
        ctx: &InterfaceLiftContext,
        c: &RunAuthoringConfig,
        prior: Option<&str>,
    ) -> Result<String, String> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let root = ctx.var_dir.parent().ok_or("missing private root")?;
        octopus_interface_transport::InterfaceLifeOwnership::issue_anchor(
            root,
            &ctx.interface,
            prior,
            || {
                let session = Self::new(ctx)?;
                // CAS checks ownership, not the integrity of the old carrier.
                // Rotation must extend the attested prefix, never re-bless a fork.
                let old = prior
                    .map(|pin| {
                        let path = carrier(ctx, pin)?;
                        let data = octopus_interfaces::read_artifact_carrier_file_bounded(
                            path,
                            MAX_IMAGE_BYTES as u64,
                        )
                        .map_err(|e| e.to_string())?;
                        Ok::<_, String>((data, pin))
                    })
                    .transpose()?;
                let (bytes, digest) = session.bootstrap_writer_history(
                    ctx,
                    c,
                    old.as_ref().map(|(data, pin)| (data.as_slice(), *pin)),
                )?;

                let path = carrier(ctx, &digest)?;
                match std::fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&path)
                {
                    Ok(mut f) => f
                        .write_all(&bytes)
                        .and_then(|_| f.sync_all())
                        .map_err(|e| e.to_string())?,
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        if octopus_interfaces::read_artifact_carrier_file_bounded(
                            &path,
                            MAX_IMAGE_BYTES as u64,
                        )
                        .map_err(|e| e.to_string())?
                            != bytes
                        {
                            return Err("conflicting writer proof carrier".into());
                        }
                    }
                    Err(e) => return Err(e.to_string()),
                }
                octopus_file_storage::sync_directory_all(&ctx.var_dir)
                    .map_err(|e| e.to_string())?;
                Ok(digest)
            },
        )
    }
}

pub(super) fn restore_anchored(
    ctx: &InterfaceLiftContext,
    c: &RunAuthoringConfig,
    digest: &str,
) -> Result<(WriterHistory, Capture), String> {
    let _timer = crate::HandoffTimer::start("bootstrap_writer_history");
    let bytes = octopus_interfaces::read_artifact_carrier_file_bounded(
        carrier(ctx, digest)?,
        MAX_IMAGE_BYTES as u64,
    )
    .map_err(|e| e.to_string())?;
    let e = decode(&bytes, digest)?;
    if !compatible(ctx, c, &e)? {
        return Err("writer checkpoint incompatible with current declaration".into());
    }
    let (_, end, _) = e.state.cursor.ok_or("writer checkpoint lacks cursor")?;
    let hasher = check_prefix(ctx, end, &e.prefix)?;
    resume(ctx, c, e, end, hasher)
}

impl Capture {
    pub(super) fn check_end(
        self,
        ctx: &InterfaceLiftContext,
        state: &WriterHistory,
    ) -> Result<(), String> {
        let (_, end, _) = state.cursor.ok_or("missing anchored writer cursor")?;
        if self.hasher.finalize() != prefix(&ctx.movements_path, end)?.finalize() {
            return Err("writer checkpoint unstable ledger".into());
        }
        Ok(())
    }
}

#[test]
fn extended_trace_preserves_every_distinct_dependency_or_rechecks() {
    struct Reader;
    impl CheckedRunEvidenceReader for Reader {
        fn max_payload_bytes(&self) -> u64 { 1024 }
        fn movement(&mut self, _: u64) -> Result<Option<Movement>, String> { Ok(None) }
        fn artifact(&mut self, _: &ArtifactRef) -> Result<(InterfaceArtifactManifest, Vec<u8>), String> { unreachable!() }
        fn snapshot(&mut self, h: &ContentHash) -> Result<Vec<u8>, String> { Ok(h.to_hex().into_bytes()) }
    }
    let mut reader = Reader;
    let mut capture = Capture {
        seen: Default::default(),
        hasher: blake3::Hasher::new(),
        dependencies: Dependencies::default(),
    };
    for (i, limit) in [4096, 64, 4096].into_iter().enumerate() {
        let mut trace = Trace { bound: None, live: None, inner: &mut reader, reads: Some(Vec::new()), limit };
        for n in 0..130u64 {
            trace.snapshot(&ContentHash::of_bytes(&(n % 65).to_le_bytes())).unwrap();
        }
        if i == 2 { trace.movement(7).unwrap(); }
        let seq = i as u64 * 2;
        capture.extend(trace, seq, seq + 1, true).unwrap();
    }
    assert_eq!(capture.dependencies.reads.len(), 65);
    assert_eq!(capture.dependencies.recheck, [(2, 3, true), (4, 5, true)]);
}

// One independently pinned byte string. The writer proof and projection
// cannot be mixed, even across two valid generations for the same interface.
const FORMAT_LEGACY: &[u8; 8] = b"OCTP4901";
const FORMAT_COMPACT: &[u8; 8] = b"OCTP4902";

fn compress_envelope(writer: &[u8]) -> Result<Vec<u8>, String> {
    use std::io::Write;
    let mut encoder = flate2::write::DeflateEncoder::new(
        Vec::with_capacity(writer.len() / 3),
        flate2::Compression::default(),
    );
    encoder.write_all(writer).map_err(|e| e.to_string())?;
    encoder.finish().map_err(|e| e.to_string())
}

fn decompress_envelope(bytes: &[u8]) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut dec = flate2::read::DeflateDecoder::new(bytes);
    let mut out = Vec::new();
    (&mut dec)
        .take(MAX_ENVELOPE_BYTES as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| e.to_string())?;
    if out.len() > MAX_ENVELOPE_BYTES {
        return Err(format!(
            "writer envelope bounds exceeded (decoded_bytes>{MAX_ENVELOPE_BYTES}, compressed_bytes={}, budget_bytes={MAX_ENVELOPE_BYTES})",
            bytes.len()
        ));
    }
    if dec.total_in() != bytes.len() as u64 {
        return Err("trailing writer envelope bytes".into());
    }
    Ok(out)
}

pub(crate) fn split(bytes: &[u8]) -> Result<(std::borrow::Cow<'_, [u8]>, Option<&[u8]>), String> {
    if bytes.first() == Some(&b'{') {
        return Ok((std::borrow::Cow::Borrowed(bytes), None));
    }
    if bytes.len() < 16 {
        return Err("unknown writer proof format".into());
    }
    let compressed = if bytes.starts_with(FORMAT_COMPACT) {
        true
    } else if bytes.starts_with(FORMAT_LEGACY) {
        false
    } else {
        return Err("unknown writer proof format".into());
    };
    let n = usize::try_from(u64::from_le_bytes(bytes[8..16].try_into().unwrap()))
        .map_err(|_| "oversized writer proof")?;
    if n == 0 || n >= bytes.len() - 16 {
        return Err("truncated writer image".into());
    }
    let (a, b) = bytes[16..].split_at(n);
    if compressed {
        let writer = decompress_envelope(a)?;
        Ok((std::borrow::Cow::Owned(writer), Some(b)))
    } else {
        Ok((std::borrow::Cow::Borrowed(a), Some(b)))
    }
}

fn authenticated<'a>(
    bytes: &'a [u8],
    trusted: &str,
) -> Result<(std::borrow::Cow<'a, [u8]>, Option<&'a [u8]>), String> {
    if bytes.len() > MAX_IMAGE_BYTES {
        return Err(format!(
            "pinned writer image over budget (total_bytes={}, budget_bytes={MAX_IMAGE_BYTES})",
            bytes.len()
        ));
    }
    if pin(bytes) != trusted {
        return Err("invalid pinned writer image".into());
    }
    split(bytes)
}

#[cfg(unix)]
fn package(
    ctx: &InterfaceLiftContext,
    writer: Vec<u8>,
    end: u64,
    prefix: &str,
    prior: Option<(&[u8], String, u64)>,
) -> Result<(Vec<u8>, String), String> {
    let writer_raw_bytes = writer.len();
    let compressed_writer = compress_envelope(&writer)?;
    let writer_bytes = compressed_writer.len();
    let mut bytes = Vec::with_capacity(16 + writer_bytes);
    bytes.extend_from_slice(FORMAT_COMPACT);
    bytes.extend_from_slice(&(writer_bytes as u64).to_le_bytes());
    bytes.extend_from_slice(&compressed_writer);
    let header_and_writer_bytes = bytes.len();
    let max_row = ctx
        .required_host_io_limits()?
        .max_control_frame_bytes
        .max(1024);
    let bytes = crate::checkpoint_image::issue(ctx, end, prefix, max_row, bytes, prior)?;
    let image_bytes = bytes.len().saturating_sub(header_and_writer_bytes);
    if bytes.len() > MAX_IMAGE_BYTES {
        return Err(format!(
            "writer image over budget (total_bytes={}, writer_bytes={writer_bytes}, writer_raw_bytes={writer_raw_bytes}, image_bytes={image_bytes}, budget_bytes={MAX_IMAGE_BYTES})",
            bytes.len()
        ));
    }
    let digest = pin(&bytes);
    Ok((bytes, digest))
}
#[cfg(unix)]
pub(crate) fn load_projection(
    ctx: &InterfaceLiftContext,
    trusted: &str,
    head: &octopus_ledger::frontier::Cut,
    index: &mut crate::ProviderLedgerEvidenceIndex,
) -> Result<bool, String> {
    let data = octopus_interfaces::read_artifact_carrier_file_bounded(
        carrier(ctx, trusted)?,
        MAX_IMAGE_BYTES as u64,
    )
    .map_err(|e| e.to_string())?;
    let (e, projection) = decode_with_projection(&data, trusted)?;
    if e.version != VERSION {
        return Err("writer image version mismatch".into());
    }
    // The authenticated initial writer declaration identifies its target;
    // only the current run and resolved descriptor supply the live scope.
    let initial = RunRecord::from_bytes(&e.state.binding.initial_bytes()?).map_err(|e| e.to_string())?;
    let owner = target(&initial, &ctx.interface)?;
    let identity = RunAuthoringResultIdentity::from_descriptor(&ctx.resolved_interface_descriptor()?)?;
    let config = identity.current_writer_config(ctx, owner.run.as_str())?;
    if !compatible(ctx, &config, &e)? {
        return Err("writer image incompatible with current declaration".into());
    }
    let bytes = projection.ok_or("writer image missing projection")?;
    let expected = e.prefix;
    let dir = ctx
        .movements_path
        .parent()
        .ok_or("ledger parent absent")?
        .join("metadata");
    let limit = ctx.required_host_io_limits()?.max_payload_bytes;
    let hashes: Vec<&ContentHash> = e.dependencies.metadata.iter().collect();
    verify_blobs_parallel(&dir, &hashes, limit)?;
    crate::checkpoint_image::restore(index, head, &expected, bytes)?;
    Ok(true)
}

#[test]
fn image_requires_exact_independent_pin_and_complete_frame() {
    let mut legacy = FORMAT_LEGACY.to_vec();
    legacy.extend_from_slice(&2u64.to_le_bytes());
    legacy.extend_from_slice(b"{}data");
    let prior = pin(&legacy);
    let (body, proj) = authenticated(&legacy, &prior).unwrap();
    assert_eq!(body.as_ref(), b"{}");
    assert_eq!(proj.unwrap(), b"data");
    for i in 0..legacy.len() {
        assert!(authenticated(&legacy[..i], &prior).is_err());
        let mut bad = legacy.clone();
        bad[i] ^= 1;
        assert!(authenticated(&bad, &prior).is_err());
    }
    legacy.push(0);
    assert!(authenticated(&legacy, &prior).is_err());
    assert!(authenticated(&legacy[..legacy.len() - 1], &pin(&legacy)).is_err());
    legacy[8..16].fill(255);
    assert!(split(&legacy).is_err());
    assert!(authenticated(b"{}", &pin(b"{}")).unwrap().1.is_none());

    let compressed = compress_envelope(br#"{"version":4,"ok":true}"#).unwrap();
    let mut compact = FORMAT_COMPACT.to_vec();
    compact.extend_from_slice(&(compressed.len() as u64).to_le_bytes());
    compact.extend_from_slice(&compressed);
    compact.extend_from_slice(b"proj");
    let compact_pin = pin(&compact);
    let (body, proj) = authenticated(&compact, &compact_pin).unwrap();
    assert_eq!(body.as_ref(), br#"{"version":4,"ok":true}"#);
    assert_eq!(proj.unwrap(), b"proj");
    for i in 0..compact.len() {
        assert!(authenticated(&compact[..i], &compact_pin).is_err());
        let mut bad = compact.clone();
        bad[i] ^= 1;
        assert!(authenticated(&bad, &compact_pin).is_err());
    }
    let mut trailing = FORMAT_COMPACT.to_vec();
    trailing.extend_from_slice(&((compressed.len() + 1) as u64).to_le_bytes());
    trailing.extend_from_slice(&compressed);
    trailing.push(0);
    trailing.extend_from_slice(b"proj");
    assert!(
        split(&trailing)
            .unwrap_err()
            .contains("trailing writer envelope bytes")
    );
}
