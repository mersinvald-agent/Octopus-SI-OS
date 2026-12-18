use super::*;

impl ProviderHandoffSession {
    pub fn new(ctx: &InterfaceLiftContext) -> Result<Self, String> {
        let limits = ctx.required_host_io_limits()?;
        let movements_path = octopus_file_storage::canonicalize(&ctx.movements_path).map_err(|error| {
            format!(
                "provider ledger '{}' cannot be canonicalized: {error}",
                ctx.movements_path.display()
            )
        })?;
        let session = Self {
            interface: ctx.interface.clone(),
            movements_path: movements_path.clone(),
            writer_history: Arc::new(Mutex::new(BTreeMap::new())),
            writer_call_generations: Arc::new(Mutex::new(writer_run::WriterCallIndex::default())),
            evidence: ProviderLedgerEvidenceIndex::shared(
                ctx.interface.clone(),
                movements_path,
                limits.max_control_frame_bytes.max(1024),
                &ctx.ledger_index_path,
            ),
        };
        session.index()?.retained_delivery.set_boot_prefix(ctx);
        Ok(session)
    }

    /// Prepare local recovery evidence before publishing life readiness. This
    /// performs no authoring and does not wait for another interface to start.
    pub fn prepare_recovery(&self) -> Result<(), String> {
        self.index()?.catch_up()
    }

    pub fn from_invocation(
        &self,
        ctx: &InterfaceLiftContext,
        descriptor: &InterfaceDescriptor,
        run: &RunId,
        input: &InterfaceInvocationEnvelope,
        source_movement_seq: u64,
        pinned_run_record: &[u8],
    ) -> Result<ProviderOutputHandoff, String> {
        self.from_invocation_state(ctx, descriptor, run, input, source_movement_seq, pinned_run_record).map_err(Into::into)
    }

    pub async fn from_invocation_when_ready(
        &self, ctx: &InterfaceLiftContext, descriptor: &InterfaceDescriptor, run: &RunId,
        input: &InterfaceInvocationEnvelope, source_movement_seq: u64, pinned_run_record: &[u8],
    ) -> Result<ProviderOutputHandoff, CheckedRunError> {
        run_authoring_profile(descriptor)?;
        await_checked_evidence(ctx, || {
            self.from_invocation_state(ctx, descriptor, run, input, source_movement_seq, pinned_run_record)
        }).await
    }

    pub(crate) fn from_invocation_state(
        &self, ctx: &InterfaceLiftContext, descriptor: &InterfaceDescriptor, run: &RunId,
        input: &InterfaceInvocationEnvelope, source_movement_seq: u64, pinned_run_record: &[u8],
    ) -> Result<ProviderOutputHandoff, CheckedRunError> {
        self.validate_context(ctx)?;
        ProviderOutputHandoff::from_invocation_with_session(
            self.clone(),
            ctx,
            descriptor,
            run,
            input,
            source_movement_seq,
            pinned_run_record,
        )
    }

    pub(crate) fn validate_context(&self, ctx: &InterfaceLiftContext) -> Result<(), String> {
        let movements_path = octopus_file_storage::canonicalize(&ctx.movements_path).map_err(|error| {
            format!(
                "provider ledger '{}' cannot be canonicalized: {error}",
                ctx.movements_path.display()
            )
        })?;
        if self.interface != ctx.interface || self.movements_path != movements_path {
            return Err(format!(
                "provider handoff session belongs to interface '{}' ledger '{}', invocation uses interface '{}' ledger '{}'",
                self.interface.as_str(),
                self.movements_path.display(),
                ctx.interface.as_str(),
                movements_path.display()
            ));
        }
        Ok(())
    }

    pub(crate) fn index(&self) -> Result<std::sync::MutexGuard<'_, ProviderLedgerEvidenceIndex>, String> {
        self.evidence
            .lock()
            .map_err(|_| "provider handoff ledger index lock is poisoned".to_string())
    }

    /// POLICY.md §5: a run's place changes only through a write by another run whose
    /// grant covers its record. An input whose pinned record names any other place fails
    /// closed while that edit stands; restoring the place heals the run.
    pub fn validate_run_placement(
        &self, ctx: &InterfaceLiftContext, run: &RunId, pinned_run_record: &[u8], source_movement_seq: u64,
    ) -> Result<(), String> {
        let record = RunRecord::from_bytes(pinned_run_record).map_err(|error| error.to_string())?;
        if record.id != *run {
            return Err(format!("provider input for run '{}' pins run '{}'", run.as_str(), record.id.as_str()));
        }
        let receipts = ctx.interface_var_dir().join("placements");
        let proven = match placement::read_receipt(&receipts, run)? {
            Some(proven) => Some(proven),
            None => self.index()?.first_run_placement(run)?,
        };
        let Some((proven_seq, proven_ee)) = proven else { return Ok(()); };
        if proven_ee == record.ee.as_str() {
            return Ok(());
        }
        let limits = ctx.required_host_io_limits()?;
        let evidence = CheckedRunEvidence {
            movements_path: &ctx.movements_path, ledger_index_path: &ctx.ledger_index_path, blobs_dir: &ctx.blobs_dir,
            max_control_frame_bytes: limits.max_control_frame_bytes, max_manifest_bytes: limits.max_manifest_bytes,
            max_payload_bytes: limits.max_payload_bytes,
        };
        let path = ctx.root_slot("run_records_root")?.join(format!("{}.json", run.as_str()));
        placement::prove_move(&evidence, &path, &record, &proven_ee, proven_seq, source_movement_seq)?;
        placement::write_receipt(&receipts, run, &record.ee, source_movement_seq)
    }
}

impl ProviderLedgerEvidenceIndex {
    pub(crate) fn new(interface: InterfaceId, movements_path: PathBuf, max_row_bytes: u64) -> Self {
        let retained_delivery = pending_delivery::Ledger::new(interface.clone(), movements_path.clone(), max_row_bytes);
        Self {
            interface,
            ledger: if movements_path.as_os_str().is_empty() { ledger_rows::LedgerRows::detached(&movements_path) } else { ledger_rows::LedgerRows::shared(&movements_path) },
            movements_path,
            max_row_bytes,
            spotlight: None,
            byte_offset: 0,
            observed_len: 0,
            next_seq: 0,
            through_seq: None,
            poison: None,
            handoff_metadata_poison: HashMap::new(),
            session_metadata_poison: HashMap::new(),
            context_metadata_poison: HashMap::new(),
            latest_run_movement: HashMap::new(),
            first_run_placements: HashMap::new(),
            provider_run_arrivals: HashMap::new(),
            session_run_movements: HashMap::new(),
            session_provider_arrivals: HashMap::new(),
            session_provider_inputs: HashMap::new(),
            coordinate_arrivals: HashMap::new(),
            pending_arrival_proofs: HashMap::new(),
            mark_arrival_coordinates: HashMap::new(),
            coordinate_artifacts: HashMap::new(),
            coordinate_outbounds: HashMap::new(),
            pending_outbound_grants: HashMap::new(),
            readable_artifact_sets: Default::default(),
            last_read_authority: None,
            coordinate_marks: HashMap::new(),
            retained_delivery,
            ledger_file: None,
            tail: None,
        }
    }

    pub(crate) fn shared(
        interface: InterfaceId,
        movements_path: PathBuf,
        max_row_bytes: u64,
        ledger_index_path: &Path,
    ) -> Arc<Mutex<Self>> {
        type Shared = Vec<((InterfaceId, PathBuf, PathBuf, u64), Arc<Mutex<ProviderLedgerEvidenceIndex>>)>;
        static SHARED: std::sync::OnceLock<Mutex<Shared>> = std::sync::OnceLock::new();
        let movements_path = normalize_shared_path(&movements_path);
        let ledger_index_path = normalize_shared_path(ledger_index_path);
        let max_row_bytes = max_row_bytes.max(1024);
        let key = (interface.clone(), movements_path.clone(), ledger_index_path.clone(), max_row_bytes);
        let mut shared = SHARED.get_or_init(Default::default).lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(position) = shared.iter().position(|(known, _)| *known == key) {
            let reusable = match shared[position].1.try_lock() {
                Ok(guard) => Some(guard.reusable()),
                Err(std::sync::TryLockError::WouldBlock) => None,
                Err(std::sync::TryLockError::Poisoned(_)) => Some(false),
            };
            match reusable {
                Some(true) => {
                    let (known, index) = shared.remove(position);
                    shared.push((known, index.clone()));
                    return index;
                }
                Some(false) => {
                    shared.remove(position);
                }
                None => {
                    return Arc::new(Mutex::new(Self::with_spotlight(
                        interface,
                        movements_path,
                        max_row_bytes,
                        &ledger_index_path,
                    )));
                }
            }
        }
        let index = Arc::new(Mutex::new(Self::with_spotlight(interface, movements_path, max_row_bytes, &ledger_index_path)));
        shared.push((key, index.clone()));
        if shared.len() > 16 { shared.remove(0); }
        index
    }

    fn reusable(&self) -> bool {
        if self.poison.is_some() || self.through_seq.is_some() { return false; }
        let Ok((mut file, identity, length)) = ledger_rows::LedgerFile::open(&self.movements_path) else { return false; };
        if length < self.byte_offset.max(self.observed_len)
            || self.ledger_file.is_some_and(|known| known != identity) {
            return false;
        }
        if self.byte_offset == 0 { return true; }
        let Some((start, digest)) = self.tail else { return false; };
        let Ok(length) = usize::try_from(self.byte_offset - start) else { return false; };
        let mut row = vec![0; length];
        file.seek(std::io::SeekFrom::Start(start))
            .and_then(|_| file.read_exact(&mut row))
            .is_ok_and(|_| ContentHash::of_bytes(&row) == digest)
    }

    pub(crate) fn with_spotlight(
        interface: InterfaceId,
        movements_path: PathBuf,
        max_row_bytes: u64,
        ledger_index_path: &Path,
    ) -> Self {
        let mut index = Self::new(interface, movements_path, max_row_bytes);
        index.spotlight = LedgerSqliteReader::open(ledger_index_path).ok();
        index
    }

    pub(crate) fn first_run_placement(&mut self, run: &RunId) -> Result<Option<(u64, String)>, String> {
        self.catch_up()?;
        Ok(self.first_run_placements.get(run.as_str()).cloned())
    }

    pub(crate) fn catch_up(&mut self) -> Result<(), String> {
        if let Some(error) = &self.poison {
            return Err(error.clone());
        }
        if let Err(error) = self.catch_up_unpoisoned() {
            self.poison = Some(error.clone());
            return Err(error);
        }
        Ok(())
    }

    pub(crate) fn catch_up_unpoisoned(&mut self) -> Result<(), String> {
        let (mut file, identity, length) = ledger_rows::LedgerFile::open(&self.movements_path)?;
        if *self.ledger_file.get_or_insert(identity) != identity {
            return Err(format!("provider ledger '{}' changed file identity", self.movements_path.display()));
        }
        let watermark = self.byte_offset.max(self.observed_len);
        if length < watermark {
            return Err(format!(
                "provider ledger '{}' shrank behind observed watermark {} to {}",
                self.movements_path.display(),
                watermark,
                length
            ));
        }
        self.observed_len = length;
        if length == self.byte_offset {
            return Ok(());
        }
        if self.through_seq.is_none() && self.catch_up_spotlight_prefix(&mut file, length)? && length == self.byte_offset {
            return Ok(());
        }
        self.catch_up_full_tail(file, identity)
    }

    fn catch_up_spotlight_prefix(&mut self, file: &mut std::fs::File, length: u64) -> Result<bool, String> {
        let Some(spotlight) = &self.spotlight else {
            return Ok(false);
        };
        let progress = match spotlight.progress() {
            Ok(progress) => progress,
            Err(_) => {
                self.spotlight = None;
                return Ok(false);
            }
        };
        if progress.watermark <= self.next_seq {
            return Ok(false);
        }
        if progress.durable_end_offset < self.byte_offset || progress.durable_end_offset > length {
            self.spotlight = None;
            return Ok(false);
        }
        let indexed_rows = match spotlight.movement_rows_for_runtime_interface(
            self.interface.as_str(),
            self.next_seq,
            progress.watermark,
        ) {
            Ok(Some(rows)) => rows,
            Ok(None) => return Ok(false),
            Err(_) => {
                self.spotlight = None;
                return Ok(false);
            }
        };
        let tail_seq = progress.watermark - 1;
        let tail_range = match spotlight.movement_row_range(tail_seq) {
            Ok(Some(range)) => range,
            Ok(None) => return Ok(false),
            Err(_) => {
                self.spotlight = None;
                return Ok(false);
            }
        };
        if tail_range.seq != tail_seq
            || tail_range.start_offset < self.byte_offset
            || tail_range.end_offset != progress.durable_end_offset
            || tail_range.end_offset <= tail_range.start_offset
        {
            return Ok(false);
        }
        let tail_len = tail_range.end_offset - tail_range.start_offset;
        if tail_len > self.max_row_bytes {
            return Ok(false);
        }
        let Ok(tail_len) = usize::try_from(tail_len) else {
            return Ok(false);
        };
        if file.seek(std::io::SeekFrom::Start(tail_range.start_offset)).is_err() {
            return Ok(false);
        }
        let mut tail_row = vec![0; tail_len];
        if file.read_exact(&mut tail_row).is_err() || tail_row.last() != Some(&b'\n') {
            return Ok(false);
        }
        let Ok((tail_movement, _)) = self.ledger.decode_projected_preserving_inline_grant(&tail_row, tail_seq) else {
            return Ok(false);
        };
        if tail_movement.seq.0 != tail_seq {
            return Ok(false);
        }
        let tail_digest = ContentHash::of_bytes(&tail_row);
        let bounds = SpotlightBounds {
            ledger: self.ledger.clone(),
            max_row_bytes: self.max_row_bytes,
            byte_offset: self.byte_offset,
            next_seq: self.next_seq,
            watermark: progress.watermark,
            durable_end_offset: progress.durable_end_offset,
        };
        let Some(movements) = bounds.read_all(file, &indexed_rows)? else {
            return Ok(false);
        };
        for (movement, pinned_grant) in movements {
            self.note_projected(&movement, pinned_grant)?;
        }
        self.byte_offset = progress.durable_end_offset;
        self.observed_len = self.observed_len.max(progress.durable_end_offset);
        self.next_seq = progress.watermark;
        self.tail = Some((tail_range.start_offset, tail_digest));
        Ok(true)
    }

    fn catch_up_full_tail(&mut self, mut file: std::fs::File, ledger_file: ledger_rows::LedgerFile) -> Result<(), String> {
        file.seek(std::io::SeekFrom::Start(self.byte_offset))
            .map_err(|error| format!("provider ledger index seek failed: {error}"))?;
        let mut reader = std::io::BufReader::new(file);
        loop {
            if self.through_seq.is_some_and(|last| self.next_seq > last) { return Ok(()); }
            match read_bounded_ledger_row(&mut reader, self.max_row_bytes)? {
                BoundedLedgerRow::Complete(row) => {
                    let (movement, pinned_grant) = self
                        .ledger
                        .decode_projected_preserving_inline_grant(&row, self.next_seq)
                        .map_err(|error| {
                        format!(
                            "provider ledger index encountered malformed movement at byte {}: {error}",
                            self.byte_offset
                        )
                    })?;
                    if movement.seq.0 != self.next_seq {
                        return Err(format!(
                            "provider ledger index expected movement seq {}, found {}",
                            self.next_seq, movement.seq.0
                        ));
                    }
                    self.note_projected(&movement, pinned_grant)?;
                    let start = self.byte_offset;
                    self.byte_offset = self
                        .byte_offset
                        .checked_add(row.len() as u64)
                        .ok_or_else(|| "provider ledger byte watermark overflowed".to_string())?;
                    let digest = ContentHash::of_bytes(&row);
                    self.tail = Some((start, digest));
                    self.ledger.note(ledger_file, self.next_seq, ledger_rows::LedgerRow {
                        start, end: self.byte_offset, digest, outbound: ledger_rows::OutboundRow::of(&movement),
                    })?;
                    self.observed_len = self.observed_len.max(self.byte_offset);
                    self.next_seq = self.next_seq.checked_add(1).ok_or_else(|| {
                        "provider ledger sequence watermark overflowed".to_string()
                    })?;
                }
                BoundedLedgerRow::Partial | BoundedLedgerRow::Eof => return Ok(()),
            }
        }
    }

    fn owns_interface_movement(&self, movement: &Movement) -> bool {
        match (&movement.kind, &movement.from, &movement.to) {
            (MovementKind::InterfaceArrival, Endpoint::Interface(interface), Endpoint::Interface(_))
            | (MovementKind::InterfaceOutbound, Endpoint::Interface(_), Endpoint::Interface(interface)) => interface == &self.interface,
            _ => false,
        }
    }

    pub(crate) fn note(&mut self, movement: &Movement) -> Result<(), String> {
        self.note_projected(movement, None)
    }

    fn materialize_grant_if_pinned<'a>(
        &self,
        movement: &'a Movement,
        pinned_grant: Option<ContentHash>,
    ) -> Result<std::borrow::Cow<'a, Movement>, String> {
        let Some(grant_hash) = pinned_grant else {
            return Ok(std::borrow::Cow::Borrowed(movement));
        };
        let grant = self.ledger.grant(grant_hash)?.ok_or_else(|| {
            format!(
                "provider ledger grant metadata '{}' for movement {} is unavailable or corrupt",
                grant_hash.to_hex(),
                movement.seq.0
            )
        })?;
        let mut full = movement.clone();
        if let Some(octopus_ledger::MovementMetadata::Invocation(metadata)) = full.invocation_metadata.as_mut() {
            metadata.grant = (*grant).clone();
        }
        Ok(std::borrow::Cow::Owned(full))
    }

    fn replaces_pending_arrival(
        &self,
        prior: &PendingArrivalProof,
        replacement: &Movement,
        replacement_pinned_grant: Option<ContentHash>,
    ) -> Result<bool, String> {
        if prior.pinned_grant == replacement_pinned_grant {
            return Ok(octopus_ledger::replaces_pending_interface_arrival(&prior.movement, replacement));
        }
        let prior_full = self.materialize_grant_if_pinned(&prior.movement, prior.pinned_grant)?;
        let replacement_full = self.materialize_grant_if_pinned(replacement, replacement_pinned_grant)?;
        Ok(octopus_ledger::replaces_pending_interface_arrival(&prior_full, &replacement_full))
    }

    fn intern_readable_artifacts(
        &mut self,
        artifact_access: &BTreeMap<String, octopus_policy::ArtifactAccess>,
    ) -> Arc<BTreeSet<ArtifactId>> {
        if let Some((_, readable)) = self
            .last_read_authority
            .as_ref()
            .filter(|(access, _)| access == artifact_access)
        {
            return readable.clone();
        }
        let readable = Arc::new(
            artifact_access
                .iter()
                .filter(|(_, access)| access.read)
                .map(|(id, _)| ArtifactId::new(id))
                .collect::<BTreeSet<_>>(),
        );
        let readable = self
            .readable_artifact_sets
            .get(&readable)
            .cloned()
            .unwrap_or_else(|| {
                self.readable_artifact_sets.insert(readable.clone());
                readable
            });
        self.last_read_authority = Some((artifact_access.clone(), readable.clone()));
        readable
    }

    fn hydrate_outbound_at(
        &mut self,
        coordinate: &RuntimeCoordinateKey,
        idx: usize,
    ) -> Result<IndexedOutboundArtifact, String> {
        let seq = self.coordinate_outbounds[coordinate][idx].seq;
        if let Some(grant_hash) = self.pending_outbound_grants.get(&seq).copied() {
            let grant = self.ledger.grant(grant_hash)?.ok_or_else(|| {
                format!(
                    "provider ledger grant metadata '{}' for outbound movement {seq} is unavailable or corrupt",
                    grant_hash.to_hex()
                )
            })?;
            let readable_artifacts = self.intern_readable_artifacts(&grant.artifact_access);
            let role_artifacts = grant.role_artifacts.clone();
            if let Some(entry) = self.coordinate_outbounds.get_mut(coordinate).and_then(|items| items.get_mut(idx)) {
                entry.readable_artifacts = readable_artifacts;
                entry.role_artifacts = role_artifacts;
            }
            self.pending_outbound_grants.remove(&seq);
        }
        Ok(self.coordinate_outbounds[coordinate][idx].clone())
    }

    pub(crate) fn note_projected(&mut self, movement: &Movement, pinned_grant: Option<ContentHash>) -> Result<(), String> {
        let Some(artifact) = movement.artifact.as_ref() else {
            if movement.kind == MovementKind::InterfaceArrival
                && movement.from == Endpoint::Interface(self.interface.clone())
                && movement.invocation_metadata.as_ref().and_then(|metadata| metadata.invocation())
                    .is_some_and(|metadata| metadata.replaces_arrival_seq.is_some())
            {
                return Err("provider replacement arrival has no exact artifact".into());
            }
            return Ok(());
        };
        let artifact_key = artifact_ref_key(artifact);
        if let MovementKind::MarkOutcomeAdmitted(mark) = &movement.kind {
            if let Some(run) = self.related_mark_run(movement, artifact) {
                self.note_admitted_mark(movement, artifact, mark, &run);
            }
            return Ok(());
        }
        if !self.owns_interface_movement(movement) {
            return Ok(());
        }
        let metadata = movement
            .invocation_metadata
            .as_ref()
            .ok_or_else(|| {
                format!(
                    "provider exact-interface movement {} carries no invocation metadata",
                    movement.seq.0
                )
            })?
            .invocation()
            .ok_or_else(|| {
                format!(
                    "provider exact-interface movement {} carries non-invocation metadata",
                    movement.seq.0
                )
            })?;
        let Some(runtime) = valid_interface_movement_runtime(movement, metadata) else {
            return Err(format!(
                "provider exact-interface movement {} carries mismatched runtime coordinates",
                movement.seq.0
            ));
        };
        if runtime.interface != self.interface {
            return Err(format!(
                "provider exact-interface movement {} names interface '{}' instead of '{}'",
                movement.seq.0,
                runtime.interface.as_str(),
                self.interface.as_str()
            ));
        }
        let run_key = runtime.run.as_str().to_string();
        self.first_run_placements
            .entry(run_key.clone())
            .or_insert_with(|| (movement.seq.0, runtime.ee.as_str().to_string()));
        self.latest_run_movement
            .insert((artifact_key.clone(), run_key.clone()), movement.seq.0);
        self.session_run_movements
            .entry((artifact_key.clone(), run_key.clone()))
            .or_default()
            .insert(movement.seq.0);
        let coordinate = RuntimeCoordinateKey::from_runtime(runtime);
        if movement.kind == MovementKind::InterfaceArrival {
            let coordinate_key = (artifact_key.clone(), coordinate.clone());
            let replaced = match metadata.replaces_arrival_seq {
                Some(sequence) => {
                    let prior_seq = match self.pending_arrival_proofs.get(&coordinate_key) {
                        Some(prior)
                            if prior.movement.seq.0 == sequence
                                && matches!(self.coordinate_arrivals.get(&coordinate_key),
                                    Some(UniqueEvidence::One(seq)) if *seq == prior.movement.seq.0)
                                && self.replaces_pending_arrival(prior, movement, pinned_grant)? =>
                        {
                            prior.movement.seq.0
                        }
                        _ => return Err("provider replacement arrival has no unique exact unmarked predecessor".into()),
                    };
                    let label = &metadata.checkpoint_admission.as_ref().unwrap().artifact_label;
                    let candidates = self.coordinate_artifacts.get(&coordinate).into_iter().flatten()
                        .filter_map(|(artifact, _)| self.pending_arrival_proofs.get(&(artifact_ref_key(artifact), coordinate.clone())))
                        .filter(|arrival| arrival.movement.invocation_metadata.as_ref().and_then(|metadata| metadata.invocation())
                            .and_then(|metadata| metadata.checkpoint_admission.as_ref())
                            .is_some_and(|admission| &admission.artifact_label == label)).count();
                    if candidates != 1 || !matches!(self.mark_arrival_coordinates.get(&(
                        artifact_key.clone(), run_key.clone(), coordinate.checkpoint.clone(), coordinate.epoch)),
                        Some(UniqueArrivalCoordinate::One(existing)) if existing == &coordinate)
                    {
                        return Err("provider replacement arrival has ambiguous pending requirement evidence".into());
                    }
                    Some(prior_seq)
                }
                None => None,
            };
            let context_key = (
                artifact_key.clone(),
                run_key.clone(),
                runtime.interface.as_str().to_string(),
            );
            if let Some(sequence) = replaced {
                for sequences in [self.provider_run_arrivals.get_mut(&context_key),
                    self.session_provider_arrivals.get_mut(&context_key),
                    self.session_run_movements.get_mut(&(artifact_key.clone(), run_key.clone()))]
                    .into_iter().flatten()
                {
                    sequences.remove(&sequence);
                }
                if let Some(artifacts) = self.coordinate_artifacts.get_mut(&coordinate) {
                    artifacts.retain(|(_, seq)| *seq != sequence);
                }
            }
            self.provider_run_arrivals
                .entry(context_key.clone())
                .or_default()
                .insert(movement.seq.0);
            self.session_provider_arrivals
                .entry(context_key)
                .or_default()
                .insert(movement.seq.0);
            match self.coordinate_arrivals.entry(coordinate_key.clone()) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(UniqueEvidence::One(movement.seq.0));
                }
                std::collections::hash_map::Entry::Occupied(mut entry) => {
                    entry.insert(if replaced.is_some() { UniqueEvidence::One(movement.seq.0) }
                        else { UniqueEvidence::Repeated });
                }
            }
            if octopus_ledger::interface_arrival_mark_proof_key(movement).is_some()
                && matches!(self.coordinate_arrivals.get(&coordinate_key),
                    Some(UniqueEvidence::One(seq)) if *seq == movement.seq.0)
            {
                self.pending_arrival_proofs.insert(
                    coordinate_key,
                    PendingArrivalProof {
                        movement: movement.clone(),
                        pinned_grant,
                    },
                );
            } else {
                self.pending_arrival_proofs.remove(&coordinate_key);
            }
            let mark_coordinate_key = (
                artifact_key.clone(),
                run_key,
                coordinate.checkpoint.clone(),
                coordinate.epoch,
            );
            match self.mark_arrival_coordinates.entry(mark_coordinate_key) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(UniqueArrivalCoordinate::One(coordinate.clone()));
                }
                std::collections::hash_map::Entry::Occupied(mut entry) => {
                    if !matches!(
                        entry.get(),
                        UniqueArrivalCoordinate::One(existing) if existing == &coordinate
                    ) {
                        entry.insert(UniqueArrivalCoordinate::Repeated);
                    }
                }
            }
            self.coordinate_artifacts
                .entry(coordinate.clone())
                .or_default()
                .push((artifact.clone(), movement.seq.0));
        } else {
            let Endpoint::Interface(source) = &movement.from;
            if let (Some(admission), Some(binding)) = (
                metadata.checkpoint_admission.as_ref(),
                metadata.checkpoint_binding_policy.as_ref(),
            ) {
                if source != &self.interface
                    && admission.complete
                    && metadata.verification_failure.is_none()
                    && binding.inbound.interface == *source
                    && binding.inbound.admits(&admission.artifact_label)
                    && metadata.outbound_interface_bindings.contains(&self.interface)
                    && binding.outbound.iter().any(|target| {
                        target.interface == self.interface
                            && target.admits(&admission.artifact_label)
                    })
                    && admission.required_artifact_labels == metadata.required_verified_artifacts
                        .iter().map(|required| required.artifact_label.clone()).collect::<Vec<_>>()
                {
                    self.session_provider_inputs
                        .entry((artifact_key, run_key))
                        .or_default()
                        .insert(movement.seq.0, admission.artifact_label.clone());
                }
            }
            // The same authority commonly accompanies thousands of inputs. Keep
            // one immutable set per distinct read authority, not a deep copy per
            // historical source. Equality is exact; no permissions are merged.
            let (readable_artifacts, role_artifacts) = if let Some(grant_hash) = pinned_grant {
                self.pending_outbound_grants.insert(movement.seq.0, grant_hash);
                (Arc::default(), Vec::new())
            } else {
                self.pending_outbound_grants.remove(&movement.seq.0);
                (
                    self.intern_readable_artifacts(&metadata.grant.artifact_access),
                    metadata.grant.role_artifacts.clone(),
                )
            };
            self.coordinate_outbounds
                .entry(coordinate)
                .or_default()
                .push(IndexedOutboundArtifact {
                    source: source.clone(),
                    worker: runtime.worker.clone(),
                    artifact: artifact.clone(),
                    seq: movement.seq.0,
                    run_record_hash: runtime.run_record_hash.clone(),
                    outbound_interface_bindings: metadata.outbound_interface_bindings.clone(),
                    checkpoint_binding_policy: metadata.checkpoint_binding_policy.clone(),
                    required_verified_artifacts: metadata.required_verified_artifacts.clone(),
                    artifact_binding_refs: metadata.artifact_binding_refs.clone(),
                    readable_artifacts,
                    role_artifacts,
                });
        }
        Ok(())
    }

    pub(crate) fn related_mark_run(&self, movement: &Movement, artifact: &ArtifactRef) -> Option<String> {
        let artifact_key = artifact_ref_key(artifact);
        if let Some(mark) = movement
            .invocation_metadata
            .as_ref()
            .and_then(|metadata| metadata.mark_outcome())
        {
            let key = (
                artifact_key,
                mark.run.as_str().to_string(),
                mark.subject.as_str().to_string(),
                mark.run_epoch,
            );
            return self
                .mark_arrival_coordinates
                .contains_key(&key)
                .then(|| mark.run.as_str().to_string());
        }
        None
    }

    pub(crate) fn note_admitted_mark(
        &mut self,
        movement: &Movement,
        artifact: &ArtifactRef,
        admitted_mark: &octopus_descriptors::MarkId,
        related_run: &str,
    ) {
        let artifact_key = artifact_ref_key(artifact);
        let result = (|| -> Result<(RuntimeCoordinateKey, String), String> {
            let raw = movement.invocation_metadata.as_ref().ok_or_else(|| {
                format!(
                    "provider recovery admitted mark movement {} has no metadata",
                    movement.seq.0
                )
            })?;
            let mark = raw.mark_outcome().ok_or_else(|| {
                format!(
                    "provider recovery admitted mark movement {} metadata is not a Mark outcome",
                    movement.seq.0
                )
            })?;
            if mark.name != *admitted_mark {
                return Err(format!(
                    "provider recovery admitted mark movement {} kind differs from its metadata",
                    movement.seq.0
                ));
            }
            if mark.evidence.as_ref() != Some(artifact) {
                return Err(format!(
                    "provider recovery admitted mark movement {} evidence differs from its artifact",
                    movement.seq.0
                ));
            }
            if mark.verifier.as_str().is_empty()
                || mark.verifier.as_str().trim() != mark.verifier.as_str()
            {
                return Err(format!(
                    "provider recovery admitted mark movement {} has no canonical verifier id",
                    movement.seq.0
                ));
            }
            let mark_coordinate_key = (
                artifact_key.clone(),
                mark.run.as_str().to_string(),
                mark.subject.as_str().to_string(),
                mark.run_epoch,
            );
            let coordinate = match self.mark_arrival_coordinates.get(&mark_coordinate_key) {
                Some(UniqueArrivalCoordinate::One(coordinate)) => coordinate,
                Some(UniqueArrivalCoordinate::Repeated) => {
                    return Err(format!(
                        "provider recovery admitted mark movement {} matches multiple arrival coordinates",
                        movement.seq.0
                    ));
                }
                None => {
                    return Err(format!(
                        "provider recovery admitted mark movement {} has no exact preceding arrival",
                        movement.seq.0
                    ));
                }
            };
            if movement.from != Endpoint::Interface(InterfaceId::new(&coordinate.interface))
                || movement.to != Endpoint::Interface(InterfaceId::new(&coordinate.worker))
            {
                return Err(format!(
                    "provider recovery admitted mark movement {} endpoints differ from its proving arrival",
                    movement.seq.0
                ));
            }
            let arrival = self
                .coordinate_arrivals
                .get(&(artifact_key.clone(), coordinate.clone()))
                .ok_or_else(|| {
                    format!(
                        "provider recovery admitted mark movement {} has no exact preceding arrival",
                        movement.seq.0
                    )
                })?;
            let verifier = mark.verifier.as_str().to_string();
            match arrival {
                UniqueEvidence::One(seq) if *seq < movement.seq.0 => {
                    let pending = self.pending_arrival_proofs.get(&(artifact_key.clone(), coordinate.clone()));
                    if mark.arrival_seq.is_some() || pending.is_some() {
                        if !pending.is_some_and(|arrival| octopus_ledger::mark_outcome_proves_interface_arrival(&arrival.movement, movement)) {
                            return Err("provider recovery mark does not prove the exact current arrival prefix".into());
                        }
                    }
                    Ok((coordinate.clone(), verifier))
                }
                UniqueEvidence::One(_) => Err(format!(
                    "provider recovery admitted mark movement {} does not follow its exact arrival",
                    movement.seq.0
                )),
                UniqueEvidence::Repeated => Err(format!(
                    "provider recovery admitted mark movement {} follows repeated arrival evidence",
                    movement.seq.0
                )),
            }
        })();
        let (coordinate, verifier) = match result {
            Ok(evidence) => evidence,
            Err(error) => {
                if !related_run.is_empty() && related_run.trim() == related_run {
                    self.handoff_metadata_poison
                        .entry((artifact_key, related_run.to_string()))
                        .or_insert(error);
                }
                return;
            }
        };
        self.pending_arrival_proofs.remove(&(artifact_key.clone(), coordinate.clone()));
        let mark_key = (
            artifact_key,
            coordinate,
            admitted_mark.as_str().to_string(),
            verifier,
        );
        match self.coordinate_marks.entry(mark_key) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(UniqueEvidence::One(movement.seq.0));
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                entry.insert(UniqueEvidence::Repeated);
            }
        }
    }

    pub(crate) fn require_interface(&self, interface: &InterfaceId) -> Result<(), String> {
        if interface != &self.interface {
            return Err(format!(
                "provider ledger evidence index belongs to exact interface '{}', requested '{}'",
                self.interface.as_str(),
                interface.as_str()
            ));
        }
        Ok(())
    }

    pub(crate) fn require_coordinate_interface(
        &self,
        coordinate: &RuntimeCoordinateKey,
    ) -> Result<(), String> {
        if coordinate.interface != self.interface.as_str() {
            return Err(format!(
                "provider ledger evidence index belongs to exact interface '{}', coordinate names '{}'",
                self.interface.as_str(),
                coordinate.interface
            ));
        }
        Ok(())
    }

    pub(crate) fn bound_provenance<'a>(
        &mut self,
        run: &RunId,
        provider: &InterfaceId,
        artifacts: impl Iterator<Item = &'a ArtifactRef>,
    ) -> Result<BTreeMap<String, BoundArtifactProvenance>, String> {
        self.require_interface(provider)?;
        self.catch_up()?;
        let mut result = BTreeMap::new();
        for artifact in artifacts {
            let artifact_key = artifact_ref_key(artifact);
            let context_key = (
                artifact_key.clone(),
                run.as_str().to_string(),
                provider.as_str().to_string(),
            );
            if let Some(error) = self.context_metadata_poison.get(&context_key) {
                return Err(error.clone());
            }
            result.insert(
                artifact_key.clone(),
                BoundArtifactProvenance {
                    movement_seq: self
                        .latest_run_movement
                        .get(&(artifact_key.clone(), run.as_str().to_string()))
                        .copied(),
                    provider_arrival_seq: self
                        .provider_run_arrivals
                        .get(&context_key)
                        .and_then(|seqs| seqs.iter().next_back().copied()),
                },
            );
        }
        Ok(result)
    }

    pub(crate) fn session_evidence(
        &mut self,
        run: &RunId,
        provider: &InterfaceId,
        artifacts: impl Iterator<Item = String>,
    ) -> Result<BTreeMap<String, SessionSourceLedgerEvidence>, String> {
        self.require_interface(provider)?;
        self.catch_up()?;
        let mut result = BTreeMap::new();
        for artifact_key in artifacts {
            if let Some(error) = self
                .session_metadata_poison
                .get(&(artifact_key.clone(), run.as_str().to_string()))
            {
                return Err(error.clone());
            }
            result.insert(
                artifact_key.clone(),
                SessionSourceLedgerEvidence {
                    movements: self
                        .session_run_movements
                        .get(&(artifact_key.clone(), run.as_str().to_string()))
                        .cloned()
                        .unwrap_or_default(),
                    provider_inputs: self
                        .session_provider_inputs
                        .get(&(artifact_key.clone(), run.as_str().to_string()))
                        .cloned()
                        .unwrap_or_default(),
                    provider_arrivals: self
                        .session_provider_arrivals
                        .get(&(
                            artifact_key,
                            run.as_str().to_string(),
                            provider.as_str().to_string(),
                        ))
                        .cloned()
                        .unwrap_or_default(),
                },
            );
        }
        Ok(result)
    }

    pub(crate) fn admitted_handoff_seq(
        &mut self,
        coordinate: PendingHandoffLedgerCoordinate<'_>,
    ) -> Result<Option<u64>, String> {
        self.require_interface(coordinate.interface)?;
        self.catch_up()?;
        self.indexed_handoff_seq(coordinate, u64::MAX)
    }

    pub(crate) fn indexed_handoff_seq(&self, coordinate: PendingHandoffLedgerCoordinate<'_>, before_seq: u64) -> Result<Option<u64>, String> {
        let artifact_key = artifact_ref_key(coordinate.artifact);
        if let Some(error) = self
            .handoff_metadata_poison
            .get(&(artifact_key.clone(), coordinate.run.as_str().to_string()))
        {
            return Err(error.clone());
        }
        let runtime = RuntimeCoordinateKey::new(
            coordinate.run,
            coordinate.worker,
            coordinate.interface,
            coordinate.checkpoint,
            coordinate.epoch,
        );
        let arrival = match self
            .coordinate_arrivals
            .get(&(artifact_key.clone(), runtime.clone()))
        {
            None => return Ok(None),
            Some(UniqueEvidence::One(seq)) => *seq,
            Some(UniqueEvidence::Repeated) => {
                return Err(format!(
                    "provider recovery found repeated admitted arrival evidence for artifact '{}' at checkpoint '{}'",
                    coordinate.artifact.id.as_str(),
                    coordinate.checkpoint.as_str()
                ));
            }
        };
        if arrival >= before_seq { return Ok(None); }
        if let Some((mark, verifier)) = coordinate.required_evidence {
            let mark_seq = match self.coordinate_marks.get(&(
                artifact_key,
                runtime,
                mark.to_string(),
                verifier.to_string(),
            )) {
                None => return Ok(None),
                Some(UniqueEvidence::One(seq)) => *seq,
                Some(UniqueEvidence::Repeated) => {
                    return Err(format!(
                        "provider recovery found repeated admitted mark '{}' for artifact '{}' at checkpoint '{}'",
                        mark,
                        coordinate.artifact.id.as_str(),
                        coordinate.checkpoint.as_str()
                    ));
                }
            };
            if mark_seq <= arrival {
                return Err(format!(
                    "provider recovery mark '{}' for artifact '{}' does not follow its arrival at checkpoint '{}'",
                    mark,
                    coordinate.artifact.id.as_str(),
                    coordinate.checkpoint.as_str()
                ));
            }
            if mark_seq >= before_seq { return Ok(None); }
        }
        Ok(Some(arrival))
    }

    pub(crate) fn admitted_slot_artifacts(
        &mut self,
        coordinate: &RuntimeCoordinateKey,
        required_mark: &str,
        required_verifier: &str,
    ) -> Result<Vec<OneShotAdmittedArtifact>, String> {
        self.require_coordinate_interface(coordinate)?;
        self.catch_up()?;
        let mut admitted = Vec::new();
        for (artifact, seq) in self
            .coordinate_artifacts
            .get(coordinate)
            .into_iter()
            .flatten()
        {
            let artifact_key = artifact_ref_key(artifact);
            if let Some(error) = self
                .handoff_metadata_poison
                .get(&(artifact_key.clone(), coordinate.run.clone()))
            {
                return Err(error.clone());
            }
            match self
                .coordinate_arrivals
                .get(&(artifact_key.clone(), coordinate.clone()))
            {
                Some(UniqueEvidence::Repeated) => {
                    return Err(format!(
                        "provider one-shot checkpoint '{}' has repeated arrival evidence for artifact '{}'",
                        coordinate.checkpoint,
                        artifact.id.as_str()
                    ));
                }
                Some(UniqueEvidence::One(_)) => {}
                None => continue,
            }
            let mark_seq = match self.coordinate_marks.get(&(
                artifact_key,
                coordinate.clone(),
                required_mark.to_string(),
                required_verifier.to_string(),
            )) {
                None => continue,
                Some(UniqueEvidence::One(mark_seq)) => *mark_seq,
                Some(UniqueEvidence::Repeated) => {
                    return Err(format!(
                        "provider one-shot checkpoint '{}' has repeated mark '{}' for artifact '{}'",
                        coordinate.checkpoint,
                        required_mark,
                        artifact.id.as_str()
                    ));
                }
            };
            if mark_seq <= *seq {
                return Err(format!(
                    "provider one-shot checkpoint '{}' mark '{}' for artifact '{}' does not follow its arrival",
                    coordinate.checkpoint,
                    required_mark,
                    artifact.id.as_str()
                ));
            }
            admitted.push(OneShotAdmittedArtifact {
                artifact: artifact.clone(),
                arrival_seq: *seq,
                mark_seq,
            });
        }
        if admitted.len() > 1 {
            return Err(format!(
                "provider one-shot checkpoint '{}' has {} admitted artifacts",
                coordinate.checkpoint,
                admitted.len()
            ));
        }
        Ok(admitted)
    }

    pub(crate) fn outbound_artifacts(
        &mut self, coordinate: &RuntimeCoordinateKey, source: &InterfaceId, after_seq: Option<u64>,
    ) -> Result<Vec<IndexedOutboundArtifact>, String> {
        self.require_coordinate_interface(coordinate)?;
        self.catch_up()?;
        let indices: Vec<usize> = self
            .coordinate_outbounds
            .get(coordinate)
            .into_iter()
            .flatten()
            .enumerate()
            .filter(|(_, evidence)| evidence.source == *source && after_seq.is_none_or(|after| evidence.seq > after))
            .map(|(idx, _)| idx)
            .collect();
        let mut result = Vec::with_capacity(indices.len());
        for idx in indices {
            result.push(self.hydrate_outbound_at(coordinate, idx)?);
        }
        Ok(result)
    }

    pub(crate) fn unique_outbound_artifact(
        &mut self,
        coordinate: &RuntimeCoordinateKey,
        source: &InterfaceId,
        after_seq: Option<u64>,
    ) -> Result<Option<IndexedOutboundArtifact>, String> {
        self.require_coordinate_interface(coordinate)?;
        self.catch_up()?;
        let mut matches = self
            .coordinate_outbounds
            .get(coordinate)
            .into_iter()
            .flatten()
            .enumerate()
            .filter(|(_, evidence)| {
                evidence.source == *source && after_seq.map_or(true, |after| evidence.seq > after)
            })
            .map(|(idx, _)| idx);
        let matched = matches.next();
        if matches.next().is_some() {
            return Err(format!(
                "provider checkpoint '{}' has repeated outbound artifact evidence from '{}'",
                coordinate.checkpoint,
                source.as_str()
            ));
        }
        match matched {
            Some(idx) => self.hydrate_outbound_at(coordinate, idx).map(Some),
            None => Ok(None),
        }
    }

    pub(crate) fn exact_provider_source_outbound(
        &mut self,
        run: &RunId,
        provider: &InterfaceId,
        sequence: u64,
    ) -> Result<(RuntimeCoordinateKey, IndexedOutboundArtifact), String> {
        self.require_interface(provider)?;
        self.catch_up()?;
        let mut matches = self
            .coordinate_outbounds
            .iter()
            .filter(|(coordinate, _)| {
                coordinate.run == run.as_str()
                    && coordinate.interface == provider.as_str()
            })
            .flat_map(|(coordinate, evidence)| {
                evidence
                    .iter()
                    .enumerate()
                    .filter(move |(_, item)| item.seq == sequence)
                    .map(move |(idx, _)| (coordinate.clone(), idx))
            });
        let (coordinate, idx) = matches.next().ok_or_else(|| {
            format!(
                "provider source movement {sequence} has no exact outbound evidence for run '{}' and interface '{}'",
                run.as_str(),
                provider.as_str()
            )
        })?;
        if matches.next().is_some() {
            return Err(format!(
                "provider source movement {sequence} has repeated exact outbound evidence for run '{}' and interface '{}'",
                run.as_str(),
                provider.as_str()
            ));
        }
        let hydrated = self.hydrate_outbound_at(&coordinate, idx)?;
        Ok((coordinate, hydrated))
    }
}

fn normalize_shared_path(path: &Path) -> PathBuf {
    if let Ok(canonical) = octopus_file_storage::canonicalize(path) {
        return canonical;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        if let Ok(canonical_parent) = octopus_file_storage::canonicalize(parent) {
            return canonical_parent.join(name);
        }
    }
    path.to_path_buf()
}

pub(crate) fn valid_interface_movement_runtime<'a>(
    movement: &Movement,
    metadata: &'a InvocationMetadata,
) -> Option<&'a octopus_interfaces::RuntimeInvocationMetadata> {
    let runtime = metadata.runtime()?;
    match (&movement.kind, &movement.from, &movement.to) {
        (MovementKind::InterfaceArrival, Endpoint::Interface(source), Endpoint::Interface(worker))
            if source == &runtime.interface && worker == &runtime.worker =>
        {
            Some(runtime)
        }
        (MovementKind::InterfaceOutbound, Endpoint::Interface(_), Endpoint::Interface(target))
            if target == &runtime.interface =>
        {
            Some(runtime)
        }
        _ => None,
    }
}

impl RuntimeCoordinateKey {
    pub(crate) fn new(
        run: &RunId,
        worker: &InterfaceId,
        interface: &InterfaceId,
        checkpoint: &CheckpointId,
        epoch: u64,
    ) -> Self {
        Self {
            run: run.as_str().to_string(),
            worker: worker.as_str().to_string(),
            interface: interface.as_str().to_string(),
            checkpoint: checkpoint.as_str().to_string(),
            epoch,
        }
    }

    pub(crate) fn from_runtime(runtime: &octopus_interfaces::RuntimeInvocationMetadata) -> Self {
        Self::new(
            &runtime.run,
            &runtime.worker,
            &runtime.interface,
            &runtime.checkpoint,
            runtime.epoch,
        )
    }
}

pub(crate) fn read_bounded_ledger_row(
    reader: &mut impl BufRead,
    max_row_bytes: u64,
) -> Result<BoundedLedgerRow, String> {
    let mut row = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .map_err(|error| format!("provider ledger index read failed: {error}"))?;
        if available.is_empty() {
            return Ok(if row.is_empty() {
                BoundedLedgerRow::Eof
            } else {
                BoundedLedgerRow::Partial
            });
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(available.len(), |index| index + 1);
        if row.len() as u64 + take as u64 > max_row_bytes {
            return Err(format!(
                "provider ledger row exceeds the declared {} byte limit",
                max_row_bytes
            ));
        }
        row.extend_from_slice(&available[..take]);
        reader.consume(take);
        if newline.is_some() {
            return Ok(BoundedLedgerRow::Complete(row));
        }
    }
}

struct SpotlightBounds {
    ledger: std::sync::Arc<ledger_rows::LedgerRows>,
    max_row_bytes: u64,
    byte_offset: u64,
    next_seq: u64,
    watermark: u64,
    durable_end_offset: u64,
}

impl SpotlightBounds {
    fn read_all(
        &self,
        file: &mut std::fs::File,
        rows: &[octopus_ledger_index::IndexedMovementRowRange],
    ) -> Result<Option<Vec<(Movement, Option<ContentHash>)>>, String> {
        if rows.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let mut previous_seq = None;
        let mut previous_end = self.byte_offset;
        let mut row = Vec::new();
        let mut decoded = Vec::with_capacity(rows.len());
        for indexed in rows {
            if indexed.seq < self.next_seq
                || indexed.seq >= self.watermark
                || indexed.start_offset < self.byte_offset
                || indexed.end_offset > self.durable_end_offset
                || indexed.end_offset <= indexed.start_offset
                || previous_seq.is_some_and(|seq| indexed.seq <= seq)
                || indexed.start_offset < previous_end
            {
                return Ok(None);
            }
            let row_len = indexed.end_offset - indexed.start_offset;
            if row_len > self.max_row_bytes {
                return Ok(None);
            }
            let Ok(row_len) = usize::try_from(row_len) else { return Ok(None); };
            if file.seek(std::io::SeekFrom::Start(indexed.start_offset)).is_err() {
                return Ok(None);
            }
            row.resize(row_len, 0);
            if file.read_exact(&mut row).is_err() || row.last() != Some(&b'\n') {
                return Ok(None);
            }
            let Ok((movement, pinned_grant)) = self.ledger.decode_projected_preserving_inline_grant(&row, indexed.seq) else { return Ok(None); };
            if movement.seq.0 != indexed.seq {
                return Ok(None);
            }
            previous_seq = Some(indexed.seq);
            previous_end = indexed.end_offset;
            decoded.push((movement, pinned_grant));
        }
        Ok(Some(decoded))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use octopus_ledger::{Lamport, MovementDraft, MovementLog, Seq, TraceId};
    use octopus_ledger_index::LedgerSqliteIndex;

    struct TestMovementLog {
        rows: Vec<Movement>,
        durable_end_offset: u64,
        row_ranges: Vec<(u64, u64)>,
    }

    impl MovementLog for TestMovementLog {
        fn append(&mut self, _draft: MovementDraft) -> Movement {
            unreachable!()
        }
        fn read_from(&self, from: Seq) -> Vec<Movement> {
            self.rows
                .iter()
                .filter(|movement| movement.seq >= from)
                .cloned()
                .collect()
        }
        fn len(&self) -> usize {
            self.rows.len()
        }
        fn durable_end_offset(&self) -> Option<u64> {
            Some(self.durable_end_offset)
        }
        fn durable_row_byte_range(&self, seq: Seq) -> Option<(u64, u64)> {
            self.row_ranges.get(seq.0 as usize).copied()
        }
    }

    #[test]
    fn shared_spotlight_index_reuses_caught_up_instance_and_invalidates_on_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("movements.jsonl");
        let spotlight_path = dir.path().join("ledger-index.sqlite");
        let provider = InterfaceId::new("world_provider_shared_spotlight");
        let artifact = ArtifactRef {
            id: ArtifactId::new("operator.message:2"),
            content: ContentHash::of_bytes(b"hello"),
        };
        let mut grant = octopus_ledger::GrantProjection::default();
        grant
            .artifact_access
            .insert("readable".into(), Default::default());
        let own_meta = octopus_ledger::InvocationMetadata::new(grant).with_runtime(
            octopus_ledger::RuntimeInvocationMetadata {
                run: "run_shared".into(),
                ee: "ee_shared".into(),
                worker: "worker_shared".into(),
                checkpoint: "cp_shared".into(),
                interface: provider.clone(),
                epoch: 0,
                run_record_hash: None,
            },
        );
        let rows = vec![
            Movement {
                seq: Seq(0),
                lamport: Lamport(1),
                recorded_at_unix_ms: 1,
                trace: TraceId("trace-0".into()),
                kind: MovementKind::InterfaceOutbound,
                from: Endpoint::Interface("world_foreign_a".into()),
                to: Endpoint::Interface("world_foreign_b".into()),
                artifact: Some(artifact.clone()),
                invocation_metadata: None,
            },
            Movement {
                seq: Seq(1),
                lamport: Lamport(2),
                recorded_at_unix_ms: 2,
                trace: TraceId("trace-1".into()),
                kind: MovementKind::InterfaceOutbound,
                from: Endpoint::Interface("world_client".into()),
                to: Endpoint::Interface(provider.clone()),
                artifact: Some(artifact.clone()),
                invocation_metadata: Some(own_meta.into()),
            },
            Movement {
                seq: Seq(2),
                lamport: Lamport(3),
                recorded_at_unix_ms: 3,
                trace: TraceId("trace-2".into()),
                kind: MovementKind::InterfaceOutbound,
                from: Endpoint::Interface("world_foreign_c".into()),
                to: Endpoint::Interface("world_foreign_d".into()),
                artifact: Some(artifact.clone()),
                invocation_metadata: None,
            },
        ];
        let mut ledger = String::new();
        let mut row_ranges = Vec::new();
        for row in &rows {
            let start = ledger.len() as u64;
            ledger.push_str(&serde_json::to_string(row).unwrap());
            ledger.push('\n');
            row_ranges.push((start, ledger.len() as u64));
        }
        std::fs::write(&path, &ledger).unwrap();
        let mut spotlight = LedgerSqliteIndex::open(&spotlight_path).unwrap();
        spotlight
            .ingest_from(&TestMovementLog {
                rows: rows.clone(),
                durable_end_offset: ledger.len() as u64,
                row_ranges: row_ranges.clone(),
            })
            .unwrap();
        drop(spotlight);

        let first = ProviderLedgerEvidenceIndex::shared(
            provider.clone(),
            path.clone(),
            1_048_576,
            &spotlight_path,
        );
        {
            let mut guard = first.lock().unwrap();
            guard.catch_up().unwrap();
            assert_eq!(guard.next_seq, 3);
            assert_eq!(guard.byte_offset, ledger.len() as u64);
            assert!(guard.tail.is_some());
            // While locked, shared() returns an independent instance instead of blocking/failing.
            let concurrent = ProviderLedgerEvidenceIndex::shared(
                provider.clone(),
                path.clone(),
                1_048_576,
                &spotlight_path,
            );
            assert!(!Arc::ptr_eq(&first, &concurrent));
        }
        let second = ProviderLedgerEvidenceIndex::shared(
            provider.clone(),
            path.clone(),
            1_048_576,
            &spotlight_path,
        );
        assert!(Arc::ptr_eq(&first, &second));

        // Tampering with the tail row invalidates reuse in shared().
        let mut tampered_rows = rows.clone();
        tampered_rows[2].trace = TraceId("trace-tampered".into());
        let tampered_ledger = tampered_rows
            .iter()
            .map(|row| format!("{}\n", serde_json::to_string(row).unwrap()))
            .collect::<String>();
        std::fs::write(&path, &tampered_ledger).unwrap();
        let after_tamper = ProviderLedgerEvidenceIndex::shared(
            provider.clone(),
            path.clone(),
            1_048_576,
            &spotlight_path,
        );
        assert!(!Arc::ptr_eq(&first, &after_tamper));

        // Truncating behind the observed watermark also invalidates reuse.
        {
            let mut guard = after_tamper.lock().unwrap();
            guard.catch_up().unwrap();
        }
        std::fs::write(&path, &ledger[..row_ranges[0].1 as usize]).unwrap();
        let after_truncate = ProviderLedgerEvidenceIndex::shared(
            provider,
            path,
            1_048_576,
            &spotlight_path,
        );
        assert!(!Arc::ptr_eq(&after_tamper, &after_truncate));
    }
}
