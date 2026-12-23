use super::*;
use octopus_ledger::frontier::Cut;
use std::io::Read;

const COMPACT_FORMAT_VERSION: u32 = 2;
const MAX_PROJECTION_JSON_BYTES: u64 = 512 << 20;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Outbound {
    source: InterfaceId,
    worker: InterfaceId,
    artifact: ArtifactRef,
    seq: u64,
    run_record_hash: Option<String>,
    outbound_interface_bindings: Vec<InterfaceId>,
    checkpoint_binding_policy: Option<CheckpointBindingPolicySnapshot>,
    required_verified_artifacts: Vec<RequiredVerifiedArtifact>,
    artifact_binding_refs: Vec<ArtifactRef>,
    readable_artifacts: usize,
    role_artifacts: Vec<String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Image {
    metadata: BTreeSet<ContentHash>,
    owner: InterfaceId,
    max_row: u64,
    rows: u64,
    end: u64,
    prefix: [u8; 32],
    chain: [u8; 32],
    tail: Option<(u64, ContentHash)>,
    delivery: pending_delivery::Image,
    sets: Vec<Arc<BTreeSet<ArtifactId>>>,
    handoff_metadata_poison: Vec<((String, String), String)>,
    session_metadata_poison: Vec<((String, String), String)>,
    context_metadata_poison: Vec<((String, String, String), String)>,
    latest_run_movement: Vec<((String, String), u64)>,
    first_run_placements: Vec<(String, (u64, String))>,
    provider_run_arrivals: Vec<((String, String, String), BTreeSet<u64>)>,
    session_run_movements: Vec<((String, String), BTreeSet<u64>)>,
    session_provider_arrivals: Vec<((String, String, String), BTreeSet<u64>)>,
    session_provider_inputs: Vec<((String, String), BTreeMap<u64, String>)>,
    coordinate_arrivals: Vec<((String, RuntimeCoordinateKey), UniqueEvidence)>,
    pending_arrival_proofs: Vec<((String, RuntimeCoordinateKey), Movement)>,
    mark_arrival_coordinates: Vec<((String, String, String, u64), UniqueArrivalCoordinate)>,
    coordinate_artifacts: Vec<(RuntimeCoordinateKey, Vec<(ArtifactRef, u64)>)>,
    coordinate_outbounds: Vec<(RuntimeCoordinateKey, Vec<Outbound>)>,
    coordinate_marks: Vec<(
        (String, RuntimeCoordinateKey, String, String),
        UniqueEvidence,
    )>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CompactOutbound {
    source: InterfaceId,
    worker: InterfaceId,
    artifact: usize,
    seq: u64,
    run_record_hash: Option<String>,
    outbound_interface_bindings: usize,
    checkpoint_binding_policy: usize,
    required_verified_artifacts: usize,
    artifact_binding_refs: usize,
    readable_artifacts: usize,
    role_artifacts: usize,
}

#[derive(serde::Serialize, serde::Deserialize)]
enum CompactUniqueArrivalCoordinate {
    One(usize),
    Repeated,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CompactDeliveryImage {
    index: octopus_ledger_index::InterfaceArrivalProjection,
    submitted: Vec<(usize, usize, bool)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    extra_scoped: Vec<(usize, usize)>,
    unattributed: BTreeSet<String>,
    arrival_scopes: BTreeMap<u64, (u64, usize, usize)>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CompactImage {
    format: u32,
    metadata: Vec<String>,
    owner: InterfaceId,
    max_row: u64,
    rows: u64,
    end: u64,
    prefix: [u8; 32],
    chain: [u8; 32],
    tail: Option<(u64, ContentHash)>,
    artifact_ids: Vec<ArtifactId>,
    artifact_keys: Vec<String>,
    artifact_refs: Vec<(usize, String)>,
    coordinates: Vec<RuntimeCoordinateKey>,
    binding_ref_lists: Vec<Vec<usize>>,
    role_artifact_lists: Vec<Vec<String>>,
    binding_policies: Vec<Option<CheckpointBindingPolicySnapshot>>,
    outbound_binding_lists: Vec<Vec<InterfaceId>>,
    required_verified_lists: Vec<Vec<RequiredVerifiedArtifact>>,
    sets: Vec<Vec<usize>>,
    delivery: CompactDeliveryImage,
    handoff_metadata_poison: Vec<((String, String), String)>,
    session_metadata_poison: Vec<((String, String), String)>,
    context_metadata_poison: Vec<((String, String, String), String)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    latest_run_movement_overrides: Vec<((usize, String), u64)>,
    first_run_placements: Vec<(String, (u64, String))>,
    provider_run_arrivals: Vec<((usize, String, String), BTreeSet<u64>)>,
    session_run_movements: Vec<((usize, String), BTreeSet<u64>)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_provider_arrivals_override: Option<Vec<((usize, String, String), BTreeSet<u64>)>>,
    session_provider_inputs: Vec<((usize, String), BTreeMap<u64, String>)>,
    coordinate_arrivals: Vec<((usize, usize), UniqueEvidence)>,
    pending_arrival_proofs: Vec<((String, RuntimeCoordinateKey), Movement)>,
    mark_arrival_coordinates: Vec<((usize, String, String, u64), CompactUniqueArrivalCoordinate)>,
    coordinate_artifacts: Vec<(usize, Vec<(usize, u64)>)>,
    coordinate_outbounds: Vec<(usize, Vec<CompactOutbound>)>,
    coordinate_marks: Vec<((usize, usize, String, String), UniqueEvidence)>,
}

enum DecodedImage {
    Legacy(Box<Image>),
    Compact(Box<CompactImage>),
}

struct ImageHeader<'a> {
    owner: &'a InterfaceId,
    max_row: u64,
    rows: u64,
    end: u64,
    prefix: [u8; 32],
    chain: [u8; 32],
}

fn ordered<K: serde::Serialize, V>(map: HashMap<K, V>) -> Vec<(K, V)> {
    let mut entries: Vec<_> = map.into_iter().collect();
    // These keys are plain string tuples and RuntimeCoordinateKey; no
    // payloads or hash maps. Preserve the original order within each key.
    entries.sort_by_cached_key(|(key, _)| serde_json::to_vec(key).expect("coordinate key"));
    entries
}

type ExactCoordinateKey = (String, String, String, String, u64);

fn exact_coord_key(c: &RuntimeCoordinateKey) -> ExactCoordinateKey {
    (
        c.run.clone(),
        c.worker.clone(),
        c.interface.clone(),
        c.checkpoint.clone(),
        c.epoch,
    )
}

#[derive(Default)]
struct CompactInterner {
    artifact_id_map: HashMap<ArtifactId, usize>,
    artifact_ids: Vec<ArtifactId>,
    artifact_key_map: HashMap<String, usize>,
    artifact_keys: Vec<String>,
    artifact_ref_map: HashMap<(ArtifactId, ContentHash), usize>,
    artifact_refs: Vec<(usize, String)>,
    coord_map: HashMap<ExactCoordinateKey, usize>,
    coordinates: Vec<RuntimeCoordinateKey>,
    binding_ref_list_map: HashMap<Vec<usize>, usize>,
    binding_ref_lists: Vec<Vec<usize>>,
    role_artifact_list_map: HashMap<Vec<String>, usize>,
    role_artifact_lists: Vec<Vec<String>>,
    binding_policy_map: HashMap<Vec<u8>, usize>,
    binding_policies: Vec<Option<CheckpointBindingPolicySnapshot>>,
    outbound_binding_list_map: HashMap<Vec<InterfaceId>, usize>,
    outbound_binding_lists: Vec<Vec<InterfaceId>>,
    required_verified_list_map: HashMap<Vec<u8>, usize>,
    required_verified_lists: Vec<Vec<RequiredVerifiedArtifact>>,
    set_map: HashMap<Vec<usize>, usize>,
    sets: Vec<Vec<usize>>,
}

impl CompactInterner {
    fn intern_artifact_id(&mut self, id: ArtifactId) -> usize {
        if let Some(&idx) = self.artifact_id_map.get(&id) {
            return idx;
        }
        let idx = self.artifact_ids.len();
        self.artifact_id_map.insert(id.clone(), idx);
        self.artifact_ids.push(id);
        idx
    }

    fn intern_artifact_key(&mut self, key: String) -> usize {
        if let Some(&idx) = self.artifact_key_map.get(&key) {
            return idx;
        }
        let idx = self.artifact_keys.len();
        self.artifact_key_map.insert(key.clone(), idx);
        self.artifact_keys.push(key);
        idx
    }

    fn intern_artifact_ref(&mut self, reference: ArtifactRef) -> usize {
        let key = (reference.id.clone(), reference.content);
        if let Some(&idx) = self.artifact_ref_map.get(&key) {
            return idx;
        }
        let id_idx = self.intern_artifact_id(reference.id);
        let idx = self.artifact_refs.len();
        self.artifact_ref_map.insert(key, idx);
        self.artifact_refs.push((id_idx, reference.content.to_hex()));
        idx
    }

    fn intern_coord(&mut self, coord: RuntimeCoordinateKey) -> usize {
        let key = exact_coord_key(&coord);
        if let Some(&idx) = self.coord_map.get(&key) {
            return idx;
        }
        let idx = self.coordinates.len();
        self.coord_map.insert(key, idx);
        self.coordinates.push(coord);
        idx
    }

    fn intern_binding_ref_list(&mut self, refs: Vec<ArtifactRef>) -> usize {
        let indices: Vec<usize> = refs
            .into_iter()
            .map(|r| self.intern_artifact_ref(r))
            .collect();
        if let Some(&idx) = self.binding_ref_list_map.get(&indices) {
            return idx;
        }
        let idx = self.binding_ref_lists.len();
        self.binding_ref_list_map.insert(indices.clone(), idx);
        self.binding_ref_lists.push(indices);
        idx
    }

    fn intern_role_artifact_list(&mut self, roles: Vec<String>) -> usize {
        if let Some(&idx) = self.role_artifact_list_map.get(&roles) {
            return idx;
        }
        let idx = self.role_artifact_lists.len();
        self.role_artifact_list_map.insert(roles.clone(), idx);
        self.role_artifact_lists.push(roles);
        idx
    }

    fn intern_binding_policy(
        &mut self,
        policy: Option<CheckpointBindingPolicySnapshot>,
    ) -> Result<usize, String> {
        let key = serde_json::to_vec(&policy).map_err(|e| e.to_string())?;
        if let Some(&idx) = self.binding_policy_map.get(&key) {
            return Ok(idx);
        }
        let idx = self.binding_policies.len();
        self.binding_policy_map.insert(key, idx);
        self.binding_policies.push(policy);
        Ok(idx)
    }

    fn intern_outbound_binding_list(&mut self, bindings: Vec<InterfaceId>) -> usize {
        if let Some(&idx) = self.outbound_binding_list_map.get(&bindings) {
            return idx;
        }
        let idx = self.outbound_binding_lists.len();
        self.outbound_binding_list_map.insert(bindings.clone(), idx);
        self.outbound_binding_lists.push(bindings);
        idx
    }

    fn intern_required_verified_list(
        &mut self,
        required: Vec<RequiredVerifiedArtifact>,
    ) -> Result<usize, String> {
        let key = serde_json::to_vec(&required).map_err(|e| e.to_string())?;
        if let Some(&idx) = self.required_verified_list_map.get(&key) {
            return Ok(idx);
        }
        let idx = self.required_verified_lists.len();
        self.required_verified_list_map.insert(key, idx);
        self.required_verified_lists.push(required);
        Ok(idx)
    }

    fn intern_readable_set(&mut self, set: &BTreeSet<ArtifactId>) -> usize {
        let indices: Vec<usize> = set
            .iter()
            .map(|id| self.intern_artifact_id(id.clone()))
            .collect();
        if let Some(&idx) = self.set_map.get(&indices) {
            return idx;
        }
        let idx = self.sets.len();
        self.set_map.insert(indices.clone(), idx);
        self.sets.push(indices);
        idx
    }
}

impl CompactImage {
    fn capture(
        index: ProviderLedgerEvidenceIndex,
        cut: &Cut,
        metadata: BTreeSet<ContentHash>,
    ) -> Result<Self, String> {
        let mut intern = CompactInterner::default();
        let mut readable_ptr_cache: HashMap<*const BTreeSet<ArtifactId>, usize> = HashMap::new();

        let coordinate_outbounds = ordered(index.coordinate_outbounds)
            .into_iter()
            .map(|(coord, values)| -> Result<_, String> {
                let coord_idx = intern.intern_coord(coord);
                let mut compact_values = Vec::with_capacity(values.len());
                for v in values {
                    let readable_idx = *readable_ptr_cache
                        .entry(Arc::as_ptr(&v.readable_artifacts))
                        .or_insert_with(|| intern.intern_readable_set(&v.readable_artifacts));
                    compact_values.push(CompactOutbound {
                        source: v.source,
                        worker: v.worker,
                        artifact: intern.intern_artifact_ref(v.artifact),
                        seq: v.seq,
                        run_record_hash: v.run_record_hash,
                        outbound_interface_bindings: intern
                            .intern_outbound_binding_list(v.outbound_interface_bindings),
                        checkpoint_binding_policy: intern
                            .intern_binding_policy(v.checkpoint_binding_policy)?,
                        required_verified_artifacts: intern
                            .intern_required_verified_list(v.required_verified_artifacts)?,
                        artifact_binding_refs: intern
                            .intern_binding_ref_list(v.artifact_binding_refs),
                        readable_artifacts: readable_idx,
                        role_artifacts: intern.intern_role_artifact_list(v.role_artifacts),
                    });
                }
                Ok((coord_idx, compact_values))
            })
            .collect::<Result<Vec<_>, String>>()?;

        let coordinate_artifacts = ordered(index.coordinate_artifacts)
            .into_iter()
            .map(|(coord, items)| {
                let coord_idx = intern.intern_coord(coord);
                let compact_items = items
                    .into_iter()
                    .map(|(reference, seq)| (intern.intern_artifact_ref(reference), seq))
                    .collect();
                (coord_idx, compact_items)
            })
            .collect();

        let coordinate_arrivals = ordered(index.coordinate_arrivals)
            .into_iter()
            .map(|((artifact_key, coord), ev)| {
                let key_idx = intern.intern_artifact_key(artifact_key);
                let coord_idx = intern.intern_coord(coord);
                ((key_idx, coord_idx), ev)
            })
            .collect();

        let mark_arrival_coordinates = ordered(index.mark_arrival_coordinates)
            .into_iter()
            .map(|((artifact_key, run, cp, epoch), coord)| {
                let key_idx = intern.intern_artifact_key(artifact_key);
                let compact = match coord {
                    UniqueArrivalCoordinate::One(c) => {
                        CompactUniqueArrivalCoordinate::One(intern.intern_coord(c))
                    }
                    UniqueArrivalCoordinate::Repeated => CompactUniqueArrivalCoordinate::Repeated,
                };
                ((key_idx, run, cp, epoch), compact)
            })
            .collect();

        let coordinate_marks = ordered(index.coordinate_marks)
            .into_iter()
            .map(|((artifact_key, coord, mark, verifier), ev)| {
                let key_idx = intern.intern_artifact_key(artifact_key);
                let coord_idx = intern.intern_coord(coord);
                ((key_idx, coord_idx, mark, verifier), ev)
            })
            .collect();

        let latest_run_movement_overrides = ordered(index.latest_run_movement)
            .into_iter()
            .filter_map(|(k, seq)| {
                let derived = index
                    .session_run_movements
                    .get(&k)
                    .and_then(|seqs| seqs.iter().next_back().copied());
                (derived != Some(seq)).then(|| {
                    let key_idx = intern.intern_artifact_key(k.0);
                    ((key_idx, k.1), seq)
                })
            })
            .collect();

        let session_run_movements = ordered(index.session_run_movements)
            .into_iter()
            .map(|((artifact_key, run), seqs)| {
                let key_idx = intern.intern_artifact_key(artifact_key);
                ((key_idx, run), seqs)
            })
            .collect();

        let session_provider_arrivals_differs =
            index.session_provider_arrivals != index.provider_run_arrivals;
        let provider_run_arrivals = ordered(index.provider_run_arrivals)
            .into_iter()
            .map(|((artifact_key, run, iface), seqs)| {
                let key_idx = intern.intern_artifact_key(artifact_key);
                ((key_idx, run, iface), seqs)
            })
            .collect();
        let session_provider_arrivals_override = if session_provider_arrivals_differs {
            Some(
                ordered(index.session_provider_arrivals)
                    .into_iter()
                    .map(|((artifact_key, run, iface), seqs)| {
                        let key_idx = intern.intern_artifact_key(artifact_key);
                        ((key_idx, run, iface), seqs)
                    })
                    .collect(),
            )
        } else {
            None
        };

        let session_provider_inputs = ordered(index.session_provider_inputs)
            .into_iter()
            .map(|((artifact_key, run), inputs)| {
                let key_idx = intern.intern_artifact_key(artifact_key);
                ((key_idx, run), inputs)
            })
            .collect();

        let delivery_raw = index.retained_delivery.into_image();
        let mut scoped_remaining: HashSet<(String, ExactCoordinateKey)> = delivery_raw
            .scoped
            .iter()
            .map(|(a, c)| (a.clone(), exact_coord_key(c)))
            .collect();
        let submitted = delivery_raw
            .submitted
            .into_iter()
            .map(|(artifact_key, coord)| {
                let exact = (artifact_key.clone(), exact_coord_key(&coord));
                let is_scoped = scoped_remaining.remove(&exact);
                let key_idx = intern.intern_artifact_key(artifact_key);
                let coord_idx = intern.intern_coord(coord);
                (key_idx, coord_idx, is_scoped)
            })
            .collect();
        let extra_scoped = delivery_raw
            .scoped
            .into_iter()
            .filter_map(|(artifact_key, coord)| {
                let exact = (artifact_key.clone(), exact_coord_key(&coord));
                scoped_remaining.contains(&exact).then(|| {
                    let key_idx = intern.intern_artifact_key(artifact_key);
                    let coord_idx = intern.intern_coord(coord);
                    (key_idx, coord_idx)
                })
            })
            .collect();
        let arrival_scopes = delivery_raw
            .arrival_scopes
            .into_iter()
            .map(|(seq, (scope_seq, artifact_key, coord))| {
                let key_idx = intern.intern_artifact_key(artifact_key);
                let coord_idx = intern.intern_coord(coord);
                (seq, (scope_seq, key_idx, coord_idx))
            })
            .collect();
        let delivery = CompactDeliveryImage {
            index: delivery_raw.index,
            submitted,
            extra_scoped,
            unattributed: delivery_raw.unattributed,
            arrival_scopes,
        };

        Ok(Self {
            format: COMPACT_FORMAT_VERSION,
            metadata: metadata.iter().map(ContentHash::to_hex).collect(),
            owner: index.interface,
            max_row: index.max_row_bytes,
            rows: cut.rows,
            end: cut.end,
            prefix: cut.prefix,
            chain: cut.chain,
            tail: index.tail,
            artifact_ids: intern.artifact_ids,
            artifact_keys: intern.artifact_keys,
            artifact_refs: intern.artifact_refs,
            coordinates: intern.coordinates,
            binding_ref_lists: intern.binding_ref_lists,
            role_artifact_lists: intern.role_artifact_lists,
            binding_policies: intern.binding_policies,
            outbound_binding_lists: intern.outbound_binding_lists,
            required_verified_lists: intern.required_verified_lists,
            sets: intern.sets,
            delivery,
            handoff_metadata_poison: ordered(index.handoff_metadata_poison),
            session_metadata_poison: ordered(index.session_metadata_poison),
            context_metadata_poison: ordered(index.context_metadata_poison),
            latest_run_movement_overrides,
            first_run_placements: ordered(index.first_run_placements),
            provider_run_arrivals,
            session_run_movements,
            session_provider_arrivals_override,
            session_provider_inputs,
            coordinate_arrivals,
            pending_arrival_proofs: ordered(index.pending_arrival_proofs),
            mark_arrival_coordinates,
            coordinate_artifacts,
            coordinate_outbounds,
            coordinate_marks,
        })
    }

    fn metadata_hashes(&self) -> Result<BTreeSet<ContentHash>, String> {
        let mut set = BTreeSet::new();
        for hex in &self.metadata {
            let hash = ContentHash::from_hex(hex)
                .ok_or_else(|| "invalid metadata hash in compact writer image".to_string())?;
            if hash.to_hex() != *hex || !set.insert(hash) {
                return Err("non-canonical or duplicate metadata hash in compact writer image".into());
            }
        }
        Ok(set)
    }

    fn unpack(
        self,
        mut index: ProviderLedgerEvidenceIndex,
    ) -> Result<ProviderLedgerEvidenceIndex, String> {
        if self.format != COMPACT_FORMAT_VERSION {
            return Err(format!("unsupported compact writer image format {}", self.format));
        }
        let artifact_ids = self.artifact_ids;
        let artifact_keys = self.artifact_keys;
        let coordinates = self.coordinates;

        let mut artifact_refs = Vec::with_capacity(self.artifact_refs.len());
        for (id_idx, content_hex) in self.artifact_refs {
            let id = artifact_ids
                .get(id_idx)
                .ok_or("invalid artifact_id index in compact writer image")?
                .clone();
            let content = ContentHash::from_hex(&content_hex)
                .ok_or("invalid artifact_ref content hash in compact writer image")?;
            artifact_refs.push(ArtifactRef { id, content });
        }

        let mut binding_ref_lists = Vec::with_capacity(self.binding_ref_lists.len());
        for list in self.binding_ref_lists {
            let mut refs = Vec::with_capacity(list.len());
            for ref_idx in list {
                let reference = artifact_refs
                    .get(ref_idx)
                    .ok_or("invalid artifact_ref index in compact binding_ref_list")?
                    .clone();
                refs.push(reference);
            }
            binding_ref_lists.push(refs);
        }

        let mut sets = Vec::with_capacity(self.sets.len());
        for raw_set in self.sets {
            let mut set = BTreeSet::new();
            for id_idx in raw_set {
                let id = artifact_ids
                    .get(id_idx)
                    .ok_or("invalid artifact_id index in compact authority set")?
                    .clone();
                set.insert(id);
            }
            sets.push(Arc::new(set));
        }

        index.tail = self.tail;

        let mut submitted = Vec::with_capacity(self.delivery.submitted.len());
        let mut scoped = Vec::with_capacity(self.delivery.submitted.len() + self.delivery.extra_scoped.len());
        for (key_idx, coord_idx, is_scoped) in self.delivery.submitted {
            let key = artifact_keys
                .get(key_idx)
                .ok_or("invalid artifact_key index in compact delivery.submitted")?
                .clone();
            let coord = coordinates
                .get(coord_idx)
                .ok_or("invalid coordinate index in compact delivery.submitted")?
                .clone();
            if is_scoped {
                scoped.push((key.clone(), coord.clone()));
            }
            submitted.push((key, coord));
        }
        for (key_idx, coord_idx) in self.delivery.extra_scoped {
            let key = artifact_keys
                .get(key_idx)
                .ok_or("invalid artifact_key index in compact delivery.extra_scoped")?
                .clone();
            let coord = coordinates
                .get(coord_idx)
                .ok_or("invalid coordinate index in compact delivery.extra_scoped")?
                .clone();
            scoped.push((key, coord));
        }
        let mut arrival_scopes = BTreeMap::new();
        for (seq, (scope_seq, key_idx, coord_idx)) in self.delivery.arrival_scopes {
            let key = artifact_keys
                .get(key_idx)
                .ok_or("invalid artifact_key index in compact delivery.arrival_scopes")?
                .clone();
            let coord = coordinates
                .get(coord_idx)
                .ok_or("invalid coordinate index in compact delivery.arrival_scopes")?
                .clone();
            arrival_scopes.insert(seq, (scope_seq, key, coord));
        }
        index.retained_delivery.install(
            pending_delivery::Image {
                index: self.delivery.index,
                submitted,
                scoped,
                unattributed: self.delivery.unattributed,
                arrival_scopes,
            },
            self.rows,
            self.end,
            self.chain,
        );

        index.readable_artifact_sets = sets.iter().cloned().collect();
        for (coord_idx, out) in self.coordinate_outbounds {
            let coord = coordinates
                .get(coord_idx)
                .ok_or("invalid coordinate index in compact coordinate_outbounds")?
                .clone();
            let mut values = Vec::with_capacity(out.len());
            for v in out {
                let set = sets
                    .get(v.readable_artifacts)
                    .ok_or("invalid authority set id")?
                    .clone();
                let artifact = artifact_refs
                    .get(v.artifact)
                    .ok_or("invalid artifact_ref id in compact outbound")?
                    .clone();
                let outbound_interface_bindings = self
                    .outbound_binding_lists
                    .get(v.outbound_interface_bindings)
                    .ok_or("invalid outbound_interface_bindings id")?
                    .clone();
                let checkpoint_binding_policy = self
                    .binding_policies
                    .get(v.checkpoint_binding_policy)
                    .ok_or("invalid checkpoint_binding_policy id")?
                    .clone();
                let required_verified_artifacts = self
                    .required_verified_lists
                    .get(v.required_verified_artifacts)
                    .ok_or("invalid required_verified_artifacts id")?
                    .clone();
                let artifact_binding_refs = binding_ref_lists
                    .get(v.artifact_binding_refs)
                    .ok_or("invalid artifact_binding_refs id")?
                    .clone();
                let role_artifacts = self
                    .role_artifact_lists
                    .get(v.role_artifacts)
                    .ok_or("invalid role_artifacts id")?
                    .clone();
                values.push(IndexedOutboundArtifact {
                    readable_artifacts: set,
                    source: v.source,
                    worker: v.worker,
                    artifact,
                    seq: v.seq,
                    run_record_hash: v.run_record_hash,
                    outbound_interface_bindings,
                    checkpoint_binding_policy,
                    required_verified_artifacts,
                    artifact_binding_refs,
                    role_artifacts,
                });
            }
            if index.coordinate_outbounds.insert(coord, values).is_some() {
                return Err("repeated image coordinate".into());
            }
        }

        for (coord_idx, items) in self.coordinate_artifacts {
            let coord = coordinates
                .get(coord_idx)
                .ok_or("invalid coordinate index in compact coordinate_artifacts")?
                .clone();
            let mut restored = Vec::with_capacity(items.len());
            for (ref_idx, seq) in items {
                let reference = artifact_refs
                    .get(ref_idx)
                    .ok_or("invalid artifact_ref index in compact coordinate_artifacts")?
                    .clone();
                restored.push((reference, seq));
            }
            index.coordinate_artifacts.insert(coord, restored);
        }

        for ((key_idx, coord_idx), ev) in self.coordinate_arrivals {
            let key = artifact_keys
                .get(key_idx)
                .ok_or("invalid artifact_key index in compact coordinate_arrivals")?
                .clone();
            let coord = coordinates
                .get(coord_idx)
                .ok_or("invalid coordinate index in compact coordinate_arrivals")?
                .clone();
            index.coordinate_arrivals.insert((key, coord), ev);
        }

        for ((key_idx, run, cp, epoch), coord) in self.mark_arrival_coordinates {
            let key = artifact_keys
                .get(key_idx)
                .ok_or("invalid artifact_key index in compact mark_arrival_coordinates")?
                .clone();
            let restored = match coord {
                CompactUniqueArrivalCoordinate::One(coord_idx) => UniqueArrivalCoordinate::One(
                    coordinates
                        .get(coord_idx)
                        .ok_or("invalid coordinate index in compact mark_arrival_coordinates")?
                        .clone(),
                ),
                CompactUniqueArrivalCoordinate::Repeated => UniqueArrivalCoordinate::Repeated,
            };
            index
                .mark_arrival_coordinates
                .insert((key, run, cp, epoch), restored);
        }

        for ((key_idx, coord_idx, mark, verifier), ev) in self.coordinate_marks {
            let key = artifact_keys
                .get(key_idx)
                .ok_or("invalid artifact_key index in compact coordinate_marks")?
                .clone();
            let coord = coordinates
                .get(coord_idx)
                .ok_or("invalid coordinate index in compact coordinate_marks")?
                .clone();
            index
                .coordinate_marks
                .insert((key, coord, mark, verifier), ev);
        }

        for ((key_idx, run), seqs) in self.session_run_movements {
            let key = artifact_keys
                .get(key_idx)
                .ok_or("invalid artifact_key index in compact session_run_movements")?
                .clone();
            if let Some(&latest) = seqs.iter().next_back() {
                index
                    .latest_run_movement
                    .insert((key.clone(), run.clone()), latest);
            }
            index.session_run_movements.insert((key, run), seqs);
        }
        for ((key_idx, run), seq) in self.latest_run_movement_overrides {
            let key = artifact_keys
                .get(key_idx)
                .ok_or("invalid artifact_key index in compact latest_run_movement_overrides")?
                .clone();
            index.latest_run_movement.insert((key, run), seq);
        }

        for ((key_idx, run, iface), seqs) in self.provider_run_arrivals {
            let key = artifact_keys
                .get(key_idx)
                .ok_or("invalid artifact_key index in compact provider_run_arrivals")?
                .clone();
            index
                .provider_run_arrivals
                .insert((key, run, iface), seqs);
        }
        if let Some(overrides) = self.session_provider_arrivals_override {
            for ((key_idx, run, iface), seqs) in overrides {
                let key = artifact_keys
                    .get(key_idx)
                    .ok_or("invalid artifact_key index in compact session_provider_arrivals")?
                    .clone();
                index
                    .session_provider_arrivals
                    .insert((key, run, iface), seqs);
            }
        } else {
            index.session_provider_arrivals = index.provider_run_arrivals.clone();
        }

        for ((key_idx, run), inputs) in self.session_provider_inputs {
            let key = artifact_keys
                .get(key_idx)
                .ok_or("invalid artifact_key index in compact session_provider_inputs")?
                .clone();
            index.session_provider_inputs.insert((key, run), inputs);
        }

        index.handoff_metadata_poison = self.handoff_metadata_poison.into_iter().collect();
        index.session_metadata_poison = self.session_metadata_poison.into_iter().collect();
        index.context_metadata_poison = self.context_metadata_poison.into_iter().collect();
        index.first_run_placements = self.first_run_placements.into_iter().collect();
        index.pending_arrival_proofs = self.pending_arrival_proofs.into_iter().collect();
        Ok(index)
    }
}

impl Image {
    #[cfg(test)]
    fn capture(index: ProviderLedgerEvidenceIndex, cut: &Cut) -> Self {
        let mut ids = HashMap::new();
        let mut sets = Vec::new();
        let outbounds = ordered(index.coordinate_outbounds)
            .into_iter()
            .map(|(k, values)| {
                let values = values
                    .into_iter()
                    .map(|v| {
                        let id = *ids
                            .entry(Arc::as_ptr(&v.readable_artifacts))
                            .or_insert_with(|| {
                                let id = sets.len();
                                sets.push(v.readable_artifacts.clone());
                                id
                            });
                        Outbound {
                            readable_artifacts: id,
                            source: v.source,
                            worker: v.worker,
                            artifact: v.artifact,
                            seq: v.seq,
                            run_record_hash: v.run_record_hash,
                            outbound_interface_bindings: v.outbound_interface_bindings,
                            checkpoint_binding_policy: v.checkpoint_binding_policy,
                            required_verified_artifacts: v.required_verified_artifacts,
                            artifact_binding_refs: v.artifact_binding_refs,
                            role_artifacts: v.role_artifacts,
                        }
                    })
                    .collect();
                (k, values)
            })
            .collect();
        Self {
            metadata: BTreeSet::new(),
            owner: index.interface,
            max_row: index.max_row_bytes,
            rows: cut.rows,
            end: cut.end,
            prefix: cut.prefix,
            chain: cut.chain,
            tail: index.tail,
            delivery: index.retained_delivery.into_image(),
            sets,
            coordinate_outbounds: outbounds,
            handoff_metadata_poison: ordered(index.handoff_metadata_poison),
            session_metadata_poison: ordered(index.session_metadata_poison),
            context_metadata_poison: ordered(index.context_metadata_poison),
            latest_run_movement: ordered(index.latest_run_movement),
            first_run_placements: ordered(index.first_run_placements),
            provider_run_arrivals: ordered(index.provider_run_arrivals),
            session_run_movements: ordered(index.session_run_movements),
            session_provider_arrivals: ordered(index.session_provider_arrivals),
            session_provider_inputs: ordered(index.session_provider_inputs),
            coordinate_arrivals: ordered(index.coordinate_arrivals),
            pending_arrival_proofs: ordered(index.pending_arrival_proofs),
            mark_arrival_coordinates: ordered(index.mark_arrival_coordinates),
            coordinate_artifacts: ordered(index.coordinate_artifacts),
            coordinate_marks: ordered(index.coordinate_marks),
        }
    }

    fn unpack(
        self,
        mut index: ProviderLedgerEvidenceIndex,
    ) -> Result<ProviderLedgerEvidenceIndex, String> {
        index.tail = self.tail;
        index
            .retained_delivery
            .install(self.delivery, self.rows, self.end, self.chain);
        index.readable_artifact_sets = self.sets.iter().cloned().collect();
        for (k, out) in self.coordinate_outbounds {
            let mut values = Vec::with_capacity(out.len());
            for v in out {
                let set = self
                    .sets
                    .get(v.readable_artifacts)
                    .ok_or("invalid authority set id")?
                    .clone();
                values.push(IndexedOutboundArtifact {
                    readable_artifacts: set,
                    source: v.source,
                    worker: v.worker,
                    artifact: v.artifact,
                    seq: v.seq,
                    run_record_hash: v.run_record_hash,
                    outbound_interface_bindings: v.outbound_interface_bindings,
                    checkpoint_binding_policy: v.checkpoint_binding_policy,
                    required_verified_artifacts: v.required_verified_artifacts,
                    artifact_binding_refs: v.artifact_binding_refs,
                    role_artifacts: v.role_artifacts,
                });
            }
            if index.coordinate_outbounds.insert(k, values).is_some() {
                return Err("repeated image coordinate".into());
            }
        }
        index.handoff_metadata_poison = self.handoff_metadata_poison.into_iter().collect();
        index.session_metadata_poison = self.session_metadata_poison.into_iter().collect();
        index.context_metadata_poison = self.context_metadata_poison.into_iter().collect();
        index.latest_run_movement = self.latest_run_movement.into_iter().collect();
        index.first_run_placements = self.first_run_placements.into_iter().collect();
        index.provider_run_arrivals = self.provider_run_arrivals.into_iter().collect();
        index.session_run_movements = self.session_run_movements.into_iter().collect();
        index.session_provider_arrivals = self.session_provider_arrivals.into_iter().collect();
        index.session_provider_inputs = self.session_provider_inputs.into_iter().collect();
        index.coordinate_arrivals = self.coordinate_arrivals.into_iter().collect();
        index.pending_arrival_proofs = self.pending_arrival_proofs.into_iter().collect();
        index.mark_arrival_coordinates = self.mark_arrival_coordinates.into_iter().collect();
        index.coordinate_artifacts = self.coordinate_artifacts.into_iter().collect();
        index.coordinate_marks = self.coordinate_marks.into_iter().collect();
        Ok(index)
    }
}

impl DecodedImage {
    fn header(&self) -> ImageHeader<'_> {
        match self {
            Self::Legacy(img) => ImageHeader {
                owner: &img.owner,
                max_row: img.max_row,
                rows: img.rows,
                end: img.end,
                prefix: img.prefix,
                chain: img.chain,
            },
            Self::Compact(img) => ImageHeader {
                owner: &img.owner,
                max_row: img.max_row,
                rows: img.rows,
                end: img.end,
                prefix: img.prefix,
                chain: img.chain,
            },
        }
    }

    fn metadata_hashes(&self) -> Result<BTreeSet<ContentHash>, String> {
        match self {
            Self::Legacy(img) => Ok(img.metadata.clone()),
            Self::Compact(img) => img.metadata_hashes(),
        }
    }

    fn unpack(
        self,
        index: ProviderLedgerEvidenceIndex,
    ) -> Result<ProviderLedgerEvidenceIndex, String> {
        match self {
            Self::Legacy(img) => img.unpack(index),
            Self::Compact(img) => img.unpack(index),
        }
    }
}

#[cfg(unix)]
pub(crate) fn issue(
    ctx: &InterfaceLiftContext,
    end: u64,
    prefix: &str,
    max_row: u64,
    bytes: Vec<u8>,
    prior: Option<(&[u8], String, u64)>,
) -> Result<Vec<u8>, String> {
    use std::io::Seek;
    use std::os::unix::fs::MetadataExt;
    let (file, _, len) = ledger_rows::LedgerFile::open(&ctx.movements_path)?;
    if len < end {
        return Err("ledger shorter than writer image".into());
    }
    let m = file.metadata().map_err(|e| e.to_string())?;
    let mut input = std::io::BufReader::with_capacity(256 * 1024, file);
    let rows_decoder = ledger_rows::LedgerRows::shared(&ctx.movements_path);
    let mut metadata = BTreeSet::new();
    let source = Endpoint::Interface(ctx.interface.clone());
    let mut hash = blake3::Hasher::new();
    let (mut chain, mut rows, mut pos) = ([0; 32], 0u64, 0u64);
    let mut index = ProviderLedgerEvidenceIndex::new(
        ctx.interface.clone(),
        ctx.movements_path.clone(),
        max_row,
    );
    // Offline v4 rotation. Only the prior independently authenticated
    // image is eligible. Reverify its bytes and external dependencies,
    // then extend both the dependency inventory and the delivery fold.
    if let Some((data, expected, old_end)) = prior {
        let image = decode_image(data)?;
        let header = image.header();
        if header.end != old_end || old_end > end {
            return Err("projection does not match writer boundary".into());
        }
        let old = Cut {
            rows: header.rows,
            end: old_end,
            prefix: header.prefix,
            chain: header.chain,
            device: m.dev(),
            inode: m.ino(),
            boot: Default::default(),
        };
        metadata = image.metadata_hashes()?;
        restore_image(&mut index, &old, &expected, image)?;
        hash = index
            .verified
            .as_ref()
            .ok_or("unverified projection")?
            .1
            .clone();
        (chain, rows, pos) = (old.chain, old.rows, old.end);
        input
            .seek(std::io::SeekFrom::Start(pos))
            .map_err(|e| e.to_string())?;
    }
    while pos < end {
        let BoundedLedgerRow::Complete(row) = read_bounded_ledger_row(&mut input, max_row)? else {
            return Err("missing ledger row".into());
        };
        let route = octopus_ledger::decode_durable_movement_route(&row, rows as usize)
            .map_err(|e| e.to_string())?;
        if route.from == source
            || matches!(route.kind, MovementKind::MarkOutcomeAdmitted(_))
            || (route.kind == MovementKind::InterfaceOutbound && route.to == source)
        {
            rows_decoder
                .decoder
                .decode_observing_metadata(&row, rows as usize, |h| {
                    metadata.insert(h);
                })
                .map_err(|e| e.to_string())?;
        }
        chain = octopus_ledger::frontier::extend(chain, rows, &row);
        hash.update(&row);
        rows += 1;
        pos += row.len() as u64;
    }
    let digest = blake3::Hasher::finalize(&hash);
    if pos != end || digest.to_hex().as_str() != prefix {
        return Err("writer image prefix mismatch".into());
    }
    let cut = Cut {
        rows,
        end,
        prefix: *digest.as_bytes(),
        chain,
        device: m.dev(),
        inode: m.ino(),
        boot: Default::default(),
    };
    index.accept_cut(cut.clone())?;
    let image = CompactImage::capture(index, &cut, metadata)?;
    encode_compact_image(&image, bytes)
}

#[cfg(test)]
pub(super) fn encode(
    index: ProviderLedgerEvidenceIndex,
    cut: &Cut,
    bytes: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let image = CompactImage::capture(index, cut, BTreeSet::new())?;
    encode_compact_image(&image, bytes)
}

#[cfg(test)]
pub(super) fn encode_legacy(
    index: ProviderLedgerEvidenceIndex,
    cut: &Cut,
    bytes: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let image = Image::capture(index, cut);
    use flate2::{write::DeflateEncoder, Compression};
    let mut enc = DeflateEncoder::new(bytes, Compression::fast());
    serde_json::to_writer(&mut enc, &image).map_err(|e| e.to_string())?;
    enc.finish().map_err(|e| e.to_string())
}

fn encode_compact_image(image: &CompactImage, bytes: Vec<u8>) -> Result<Vec<u8>, String> {
    use flate2::{write::DeflateEncoder, Compression};
    let mut enc = DeflateEncoder::new(bytes, Compression::default());
    serde_json::to_writer(&mut enc, image).map_err(|e| e.to_string())?;
    enc.finish().map_err(|e| e.to_string())
}

pub(super) fn restore(
    index: &mut ProviderLedgerEvidenceIndex,
    head: &Cut,
    expected: &str,
    bytes: &[u8],
) -> Result<(), String> {
    restore_image(index, head, expected, decode_image(bytes)?)
}

fn is_compact_image_json(buf: &[u8]) -> bool {
    let trimmed = buf
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(&[][..], |i| &buf[i..]);
    let Some(rest) = trimmed.strip_prefix(b"{") else {
        return false;
    };
    let rest = rest
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(&[][..], |i| &rest[i..]);
    rest.starts_with(b"\"format\"")
}

fn decode_image(bytes: &[u8]) -> Result<DecodedImage, String> {
    let mut dec = flate2::read::DeflateDecoder::new(bytes);
    let mut buf = Vec::new();
    Read::by_ref(&mut dec)
        .take(MAX_PROJECTION_JSON_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > MAX_PROJECTION_JSON_BYTES {
        return Err(format!(
            "projection bounds exceeded (decoded_bytes>{MAX_PROJECTION_JSON_BYTES}, compressed_bytes={}, budget_bytes={MAX_PROJECTION_JSON_BYTES})",
            bytes.len()
        ));
    }
    if dec.total_in() != bytes.len() as u64 {
        return Err("projection bounds".into());
    }
    if is_compact_image_json(&buf) {
        let image: CompactImage = serde_json::from_slice(&buf).map_err(|e| e.to_string())?;
        if image.format != COMPACT_FORMAT_VERSION {
            return Err(format!(
                "unsupported compact writer image format {}",
                image.format
            ));
        }
        Ok(DecodedImage::Compact(Box::new(image)))
    } else {
        let image: Image = serde_json::from_slice(&buf).map_err(|e| e.to_string())?;
        Ok(DecodedImage::Legacy(Box::new(image)))
    }
}

fn restore_image(
    index: &mut ProviderLedgerEvidenceIndex,
    head: &Cut,
    expected: &str,
    image: DecodedImage,
) -> Result<(), String> {
    let dir = index
        .movements_path
        .parent()
        .ok_or("ledger parent absent")?
        .join("metadata");
    for h in &image.metadata_hashes()? {
        writer_run::checkpoint::verify_blob(&dir, h, 256 << 20)?;
    }
    let header = image.header();
    if *header.owner != index.interface
        || header.max_row != index.max_row_bytes
        || expected != blake3::Hash::from_bytes(header.prefix).to_hex().as_str()
    {
        return Err("writer image binding mismatch".into());
    }
    let cut = Cut {
        rows: header.rows,
        end: header.end,
        chain: header.chain,
        prefix: header.prefix,
        ..head.clone()
    };
    cut.check_extension(head)?;
    let (file, id, len) = ledger_rows::LedgerFile::open(&index.movements_path)?;
    let mut hash = blake3::Hasher::new();
    if len < head.end
        || std::io::copy(&mut Read::take(file, cut.end), &mut hash).map_err(|e| e.to_string())?
            != cut.end
        || blake3::Hasher::finalize(&hash).as_bytes() != &cut.prefix
    {
        return Err("changed ledger under writer image".into());
    }
    let mut staged = image.unpack(ProviderLedgerEvidenceIndex::new(
        index.interface.clone(),
        index.movements_path.clone(),
        index.max_row_bytes,
    ))?;
    staged.ledger_file = Some(id);
    staged.projected_chain = Some(cut.chain);
    staged.byte_offset = cut.end;
    staged.observed_len = cut.end;
    staged.next_seq = cut.rows;
    staged.verified = Some((cut, hash));
    staged.accept_cut(head.clone())?;
    *index = staged;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use octopus_descriptors::{EeId, MarkId, VerifierId};
    use octopus_interfaces::{
        CheckpointAdmissionMetadata, GrantProjection, InvocationMetadata,
        RuntimeInvocationMetadata,
    };
    use octopus_ledger::{MovementDraft, TraceId};
    use octopus_ledger_store::DurableLog;
    use octopus_policy::{ArtifactAccess, AuthoredInterfaceBinding};

    #[test]
    fn compact_image_deduplicates_outbounds_preserves_workers_and_matches_legacy() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("movements.jsonl");
        let mut log = DurableLog::open(&path).unwrap();

        let provider = InterfaceId::new("world_provider_test");
        let source = InterfaceId::new("system_room_test");
        let worker_a = InterfaceId::new("system_worker_a");
        let worker_b = InterfaceId::new("system_worker_b");
        let run = RunId::new("run_home");

        let shared_refs: Vec<ArtifactRef> = (0..40)
            .map(|i| ArtifactRef {
                id: ArtifactId::new(format!("ctx.item.{i}:{}", ContentHash::of_bytes(&[i as u8]).to_hex())),
                content: ContentHash::of_bytes(&[i as u8]),
            })
            .collect();
        let shared_roles: Vec<String> = (0..8).map(|i| format!("artifact-role-{i}")).collect();
        let mut grant = GrantProjection::default();
        grant.role_artifacts = shared_roles.clone();
        for r in &shared_refs {
            grant.artifact_access.insert(
                r.id.as_str().to_string(),
                ArtifactAccess {
                    read: true,
                    change: false,
                    create: false,
                    delete: false,
                },
            );
        }

        for turn in 0..32u64 {
            let worker = if turn % 2 == 0 { &worker_a } else { &worker_b };
            let cp = CheckpointId::new(format!("cp_{turn:04}"));
            let art = ArtifactRef {
                id: ArtifactId::new(format!(
                    "msg.{turn}:{}",
                    ContentHash::of_bytes(&turn.to_le_bytes()).to_hex()
                )),
                content: ContentHash::of_bytes(&turn.to_le_bytes()),
            };
            let mut meta = InvocationMetadata::new(grant.clone()).with_runtime(
                RuntimeInvocationMetadata {
                    run: run.clone(),
                    ee: EeId::new("ee_existence"),
                    worker: worker.clone(),
                    checkpoint: cp.clone(),
                    interface: provider.clone(),
                    epoch: 0,
                    run_record_hash: Some(ContentHash::of_bytes(&turn.to_be_bytes()).to_hex()),
                },
            );
            meta.outbound_interface_bindings = vec![provider.clone()];
            meta.artifact_binding_refs = shared_refs.clone();
            meta.checkpoint_admission = Some(CheckpointAdmissionMetadata {
                artifact_label: "operator.message".into(),
                required_artifact_labels: vec![],
                complete: true,
            });
            meta.checkpoint_binding_policy = Some(CheckpointBindingPolicySnapshot {
                inbound: AuthoredInterfaceBinding::all(source.clone()),
                outbound: vec![AuthoredInterfaceBinding::all(provider.clone())],
            });
            meta.required_verified_artifacts = vec![RequiredVerifiedArtifact {
                mark: MarkId::new("tool.call.allowed"),
                artifact_label: "tool.call".into(),
                verifier: VerifierId::new("tool_call_allowed"),
                params: serde_json::json!({}),
            }];
            log.try_append(MovementDraft {
                trace: TraceId(format!("t:{turn}")),
                kind: MovementKind::InterfaceOutbound,
                artifact: Some(art.clone()),
                from: Endpoint::Interface(source.clone()),
                to: Endpoint::Interface(provider.clone()),
                invocation_metadata: Some(meta.into()),
                causal_floor: None,
            })
            .unwrap();

            let arr_meta = InvocationMetadata::new(GrantProjection::default()).with_runtime(
                RuntimeInvocationMetadata {
                    run: run.clone(),
                    ee: EeId::new("ee_existence"),
                    worker: worker.clone(),
                    checkpoint: cp,
                    interface: provider.clone(),
                    epoch: 0,
                    run_record_hash: Some(ContentHash::of_bytes(&turn.to_be_bytes()).to_hex()),
                },
            );
            log.try_append(MovementDraft {
                trace: TraceId(format!("a:{turn}")),
                kind: MovementKind::InterfaceArrival,
                artifact: Some(art),
                from: Endpoint::Interface(provider.clone()),
                to: Endpoint::Interface(worker.clone()),
                invocation_metadata: Some(arr_meta.into()),
                causal_floor: None,
            })
            .unwrap();
        }

        let owner = log.start_frontier().unwrap();
        let cut = owner.head(None).unwrap();
        let expected = blake3::Hash::from_bytes(cut.prefix).to_hex().to_string();

        let make = || {
            let mut idx = ProviderLedgerEvidenceIndex::new(provider.clone(), path.clone(), 1 << 20);
            idx.accept_cut(cut.clone()).unwrap();
            idx
        };

        let legacy_bytes = encode_legacy(make(), &cut, Vec::new()).unwrap();
        let compact_bytes = encode(make(), &cut, Vec::new()).unwrap();
        assert!(
            compact_bytes.len() < legacy_bytes.len() / 2,
            "expected compact ({}) << legacy ({})",
            compact_bytes.len(),
            legacy_bytes.len()
        );

        let mut from_legacy = ProviderLedgerEvidenceIndex::new(provider.clone(), path.clone(), 1 << 20);
        restore(&mut from_legacy, &cut, &expected, &legacy_bytes).unwrap();

        let mut from_compact = ProviderLedgerEvidenceIndex::new(provider.clone(), path.clone(), 1 << 20);
        restore(&mut from_compact, &cut, &expected, &compact_bytes).unwrap();

        assert_eq!(from_compact.coordinate_outbounds.len(), from_legacy.coordinate_outbounds.len());
        assert_eq!(from_compact.coordinate_artifacts, from_legacy.coordinate_artifacts);
        assert_eq!(from_compact.latest_run_movement, from_legacy.latest_run_movement);
        assert_eq!(from_compact.session_run_movements, from_legacy.session_run_movements);
        assert_eq!(from_compact.provider_run_arrivals, from_legacy.provider_run_arrivals);
        assert_eq!(from_compact.session_provider_arrivals, from_legacy.session_provider_arrivals);
        assert_eq!(from_compact.session_provider_inputs, from_legacy.session_provider_inputs);
        for (coord, legacy_vals) in &from_legacy.coordinate_outbounds {
            let compact_vals = from_compact.coordinate_outbounds.get(coord).unwrap();
            assert_eq!(compact_vals.len(), legacy_vals.len());
            for (c, l) in compact_vals.iter().zip(legacy_vals.iter()) {
                assert_eq!(c.source, l.source);
                assert_eq!(c.worker, l.worker);
                assert_eq!(c.artifact, l.artifact);
                assert_eq!(c.seq, l.seq);
                assert_eq!(c.run_record_hash, l.run_record_hash);
                assert_eq!(c.outbound_interface_bindings, l.outbound_interface_bindings);
                assert_eq!(c.checkpoint_binding_policy, l.checkpoint_binding_policy);
                assert_eq!(c.required_verified_artifacts, l.required_verified_artifacts);
                assert_eq!(c.artifact_binding_refs, l.artifact_binding_refs);
                assert_eq!(c.readable_artifacts, l.readable_artifacts);
                assert_eq!(c.role_artifacts, l.role_artifacts);
            }
        }
        // Determinism: re-encoding from restored compact and restored legacy yields exact same bytes.
        let re_compact = encode(from_compact, &cut, Vec::new()).unwrap();
        let re_from_legacy = encode(from_legacy, &cut, Vec::new()).unwrap();
        assert_eq!(re_compact, compact_bytes);
        assert_eq!(re_from_legacy, compact_bytes);
    }

    #[test]
    fn compact_image_rejects_bad_indices_and_trailing_bytes() {
        let mut raw = Vec::new();
        {
            use flate2::{write::DeflateEncoder, Compression};
            let mut enc = DeflateEncoder::new(&mut raw, Compression::fast());
            std::io::Write::write_all(&mut enc, br#"{"format":99}"#).unwrap();
            enc.finish().unwrap();
        }
        assert!(decode_image(&raw).is_err());

        let mut trailing = raw.clone();
        trailing.push(0);
        assert!(decode_image(&trailing).err().unwrap().contains("projection bounds"));
    }
}
