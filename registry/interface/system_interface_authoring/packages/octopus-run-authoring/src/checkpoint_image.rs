use super::*;
use octopus_ledger::frontier::Cut;
use std::io::Read;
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
fn ordered<K:serde::Serialize,V>(map:HashMap<K,V>) -> Vec<(K,V)> {
    let mut entries: Vec<_> = map.into_iter().collect();
    // These keys are plain string tuples and RuntimeCoordinateKey; no
    // payloads or hash maps. Preserve the original order within each key.
    entries.sort_by_cached_key(|(key,_)|serde_json::to_vec(key).expect("coordinate key"));
    entries
}
impl Image {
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
#[cfg(unix)]

pub(crate) fn issue(
    ctx: &InterfaceLiftContext,
    end: u64,
    prefix: &str,
    max_row: u64,
    bytes: Vec<u8>,
    prior: Option<(&[u8], String, u64)>,
) -> Result<Vec<u8>, String> {
    use std::os::unix::fs::MetadataExt;
    use std::io::Seek;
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
        if image.end != old_end || old_end > end {
            return Err("projection does not match writer boundary".into());
        }
        let old = Cut {
            rows: image.rows, end: old_end, prefix: image.prefix, chain: image.chain,
            device: m.dev(), inode: m.ino(), boot: Default::default(),
        };
        metadata = image.metadata.clone();
        restore_image(&mut index, &old, &expected, image)?;
        hash = index.verified.as_ref().ok_or("unverified projection")?.1.clone();
        (chain, rows, pos) = (old.chain, old.rows, old.end);
        input.seek(std::io::SeekFrom::Start(pos)).map_err(|e| e.to_string())?;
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
    let mut image = Image::capture(index, &cut);
    image.metadata = metadata;
    encode_image(&image, bytes)
}
#[cfg(test)]
pub(super) fn encode(
    index: ProviderLedgerEvidenceIndex,
    cut: &Cut,
    bytes: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let image = Image::capture(index, cut);
    encode_image(&image, bytes)
}
fn encode_image(image: &Image, bytes: Vec<u8>) -> Result<Vec<u8>, String> {
    use flate2::{write::DeflateEncoder, Compression};
    let mut enc = DeflateEncoder::new(bytes, Compression::fast());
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

fn decode_image(bytes: &[u8]) -> Result<Image, String> {
    const LIMIT: u64 = 256 << 20;
    let mut dec = flate2::read::DeflateDecoder::new(bytes);
    let mut buf = Vec::new();
    Read::by_ref(&mut dec)
        .take(LIMIT + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > LIMIT || dec.total_in() != bytes.len() as u64 {
        return Err("projection bounds".into());
    }
    let image: Image = serde_json::from_slice(&buf).map_err(|e| e.to_string())?;
    Ok(image)
}

fn restore_image(
    index: &mut ProviderLedgerEvidenceIndex,
    head: &Cut,
    expected: &str,
    image: Image,
) -> Result<(), String> {
    let dir = index
        .movements_path
        .parent()
        .ok_or("ledger parent absent")?
        .join("metadata");
    for h in &image.metadata {
        writer_run::checkpoint::verify_blob(&dir, h, 256 << 20)?;
    }
    if image.owner != index.interface
        || image.max_row != index.max_row_bytes
        || expected != blake3::Hash::from_bytes(image.prefix).to_hex().as_str()
    {
        return Err("writer image binding mismatch".into());
    }
    let cut = Cut {
        rows: image.rows,
        end: image.end,
        chain: image.chain,
        prefix: image.prefix,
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
