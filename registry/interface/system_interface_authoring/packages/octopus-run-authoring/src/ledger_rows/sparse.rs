// SQLite is a spotlight, not a proof of absence. Certify contiguous byte
// ranges against the durable routing envelopes, including *non*-hits. Retain
// only matching edges; never reuse a payload verdict across calls.
use super::*;
use octopus_ledger_index::IndexedMovementRowRange as Range;
type Edge = (InterfaceId, InterfaceId);

#[derive(Default)]
pub(super) struct Proof {
    file: Option<LedgerFile>,
    edges: Vec<Edge>,
    limit: u64,
    upper: u64,
    end: u64,
    fingerprint: Option<BlobFingerprint>,
    blocks: Vec<(u64, blake3::Hash)>,
    calls: Vec<(Range, ContentHash, OutboundRow)>,
}

fn certify(
    path: &Path,
    identity: LedgerFile,
    edges: &[Edge],
    limit: u64,
    start: (u64, u64),
    stop: (u64, u64),
    hits: &[Range],
) -> Result<(u64, blake3::Hash), String> {
    let mut hash = blake3::Hasher::new();
    let (file, id, _) = LedgerFile::open(path)?;
    if identity != id {
        return Err("ledger changed during writer scan".into());
    }
    let mut input = std::io::BufReader::with_capacity(128 * 1024, file);
    input
        .seek(std::io::SeekFrom::Start(start.1))
        .map_err(|e| e.to_string())?;
    let mut cursor = start.1;
    let mut buf = Vec::new();
    let mut hits = hits.iter();
    for seq in start.0..stop.0 {
        buf.clear();
        let n = (&mut input)
            .take(limit)
            .read_until(b'\n', &mut buf)
            .map_err(|e| e.to_string())? as u64;
        if buf.last() != Some(&b'\n') {
            return Err("incomplete or oversized writer evidence".into());
        }
        let route = octopus_ledger::decode_durable_movement_route(&buf, seq as usize)
            .map_err(|e| e.to_string())?;
        if route.seq.0 != seq {
            return Err("writer evidence sequence gap".into());
        }
        let (Endpoint::Interface(a), Endpoint::Interface(b)) = (route.from, route.to);
        if route.kind == MovementKind::InterfaceOutbound
            && edges.contains(&(a, b))
            && hits.next()
                != Some(&Range {
                    seq,
                    start_offset: cursor,
                    end_offset: cursor + n,
                })
        {
            return Err("SQLite omitted or displaced a durable writer edge".into());
        }
        hash.update(&buf);
        cursor += n;
    }
    if cursor != stop.1 || hits.next().is_some() {
        return Err("inconsistent writer evidence boundary".into());
    }
    Ok((cursor, blake3::Hasher::finalize(&hash)))
}

// Hash the bytes actually certified, not a second read after parsing. Appends
// are normal during handoff. If the file changed, prove that all previously
// certified blocks still match before extending or publishing the proof.
fn verify_blocks(file: &mut std::fs::File, proof: &Proof) -> Result<(), String> {
    // The initial certification already splits large histories at verified
    // row boundaries. Read those exact ranges from the same open inode.
    #[cfg(unix)]
    if proof.blocks.len() >= 4 && proof.end >= 8 * 1024 * 1024 {
        use std::os::unix::fs::FileExt;
        let file = &*file;
        let blocks = &proof.blocks;
        return std::thread::scope(|scope| {
            let mut jobs = Vec::new();
            for lane in 0..4 {
                let verify = move || -> Result<(), String> {
                    let mut buf = vec![0; 256 * 1024];
                    for i in (lane..blocks.len()).step_by(4) {
                        let mut pos = if i == 0 { 0 } else { blocks[i - 1].0 };
                        let (end, expected) = blocks[i];
                        if pos >= end {
                            return Err("invalid writer block boundary".into());
                        }
                        let mut hash = blake3::Hasher::new();
                        while pos < end {
                            let n = (end - pos).min(buf.len() as u64) as usize;
                            file.read_exact_at(&mut buf[..n], pos).map_err(|e| e.to_string())?;
                            hash.update(&buf[..n]);
                            pos += n as u64;
                        }
                        if blake3::Hasher::finalize(&hash) != expected {
                            return Err("durable writer prefix changed".into());
                        }
                    }
                    Ok(())
                };
                jobs.push(std::thread::Builder::new().spawn_scoped(scope, verify)
                    .map_err(|e| e.to_string())?);
            }
            for job in jobs {
                job.join().map_err(|_| "writer block verification failed")??;
            }
            Ok(())
        });
    }
    file.rewind().map_err(|e| e.to_string())?;
    let mut start = 0;
    for &(end, expected) in &proof.blocks {
        let mut hash = blake3::Hasher::new();
        let mut part = (&mut *file).take(end - start);
        hash.update_reader(&mut part).map_err(|e| e.to_string())?;
        if part.limit() != 0 || blake3::Hasher::finalize(&hash) != expected {
            return Err("durable writer prefix changed".into());
        }
        start = end;
    }
    Ok(())
}

pub(crate) fn indexed_calls(
    reader: &FileCheckedRunReader<'_>,
    writers: &[CheckedRunWriter],
    upper: u64,
) -> Result<Option<Vec<(u64, OutboundRow)>>, String> {
    let evidence = reader.evidence;
    let path = evidence.movements_path;
    let (mut file, id, len) = LedgerFile::open(path)?;
    if id != reader.ledger {
        return Err("writer ledger replaced".into());
    }
    let Ok(sql) = LedgerSqliteReader::open(evidence.ledger_index_path) else {
        return Ok(None);
    };
    if !sql
        .progress()
        .is_ok_and(|p| p.watermark >= upper && p.durable_end_offset <= len)
    {
        return Ok(None);
    }
    let Some(tail) = sql
        .movement_row_range(upper - 1)
        .map_err(|e| e.to_string())?
    else {
        return Err("missing indexed writer boundary".into());
    };
    let end = tail.end_offset;
    if end > len {
        return Err("writer boundary outside ledger".into());
    }
    let edges: Vec<_> = writers
        .iter()
        .map(|w| (w.source.clone(), w.door.clone()))
        .collect();
    let limit = evidence.max_control_frame_bytes;
    let mut cache = reader
        .rows
        .sparse
        .lock()
        .map_err(|_| "writer proof lock poisoned")?;
    let mut proof = std::mem::take(&mut *cache);
    if proof.file != Some(id) || proof.edges != edges || proof.limit != limit {
        proof = Proof {
            file: Some(id),
            edges,
            limit,
            ..Default::default()
        };
    }
    let fp = blob_fingerprint(path);
    if proof.end > len || (upper >= proof.upper && proof.end > end) {
        return Err("writer prefix shrank".into());
    }
    if fp.is_none() || fp != proof.fingerprint {
        verify_blocks(&mut file, &proof)?;
    }
    // A shorter query is a slice of the certified prefix, not a reason to
    // project the ledger from zero again. Recheck every selected row and pin.
    if upper < proof.upper {
        if end >= proof.end || tail.start_offset >= end || end - tail.start_offset > limit {
            return Err("invalid historical writer boundary".into());
        }
        file.seek(std::io::SeekFrom::Start(tail.start_offset))
            .map_err(|e| e.to_string())?;
        let mut row = vec![
            0;
            usize::try_from(end - tail.start_offset)
                .map_err(|_| "writer boundary overflow")?
        ];
        file.read_exact(&mut row).map_err(|e| e.to_string())?;
        if row.last() != Some(&b'\n')
            || row[..row.len() - 1].contains(&b'\n')
            || octopus_ledger::decode_durable_movement_route(&row, tail.seq as usize)
                .map_err(|e| e.to_string())?
                .seq
                .0
                != upper - 1
        {
            return Err("historical writer boundary changed".into());
        }
    }
    let mut hits = Vec::new();
    if upper > proof.upper {
        for (from, to) in &proof.edges {
            hits.extend(
                sql.outbound_rows_on_edge(from.as_str(), to.as_str(), proof.upper, upper)
                    .map_err(|e| e.to_string())?,
            );
        }
    }
    let new = hits.as_mut_slice();
    new.sort_unstable_by_key(|r| r.seq);
    if upper > proof.upper {
        let mut cuts = vec![(proof.upper, proof.end)];
        if end - proof.end > 8 * 1024 * 1024 && upper - proof.upper >= 4 {
            for n in 1..4 {
                let seq = proof.upper + (upper - proof.upper) / 4 * n;
                let row = sql
                    .movement_row_range(seq)
                    .map_err(|e| e.to_string())?
                    .ok_or("missing writer shard")?;
                cuts.push((seq, row.start_offset));
            }
        }
        cuts.push((upper, end));
        std::thread::scope(|s| -> Result<(), String> {
            let mut jobs = Vec::new();
            let edges = &proof.edges;
            for pair in cuts.windows(2) {
                let (start, stop) = (pair[0], pair[1]);
                let part = &new[new.partition_point(|h| h.seq < start.0)
                    ..new.partition_point(|h| h.seq < stop.0)];
                let check = move || certify(path, id, edges, limit, start, stop, part);
                if cuts.len() == 2 {
                    proof.blocks.push(check()?);
                } else {
                    jobs.push(
                        std::thread::Builder::new()
                            .spawn_scoped(s, check)
                            .map_err(|e| e.to_string())?,
                    );
                }
            }
            for job in jobs {
                proof
                    .blocks
                    .push(job.join().map_err(|_| "writer shard failed")??);
            }
            Ok(())
        })?;
    } else if upper == proof.upper && end != proof.end {
        return Err("indexed writer boundary changed".into());
    }
    // Block certification already covers the old row bytes. Only the
    // external metadata pins can change independently. On a pin miss,
    // reload and compare the exact row before decoding it again.
    let old = proof.calls.partition_point(|(r, _, _)| r.seq < upper);
    let mut stale = Vec::new();
    {
        let pins = reader.rows.writer_metadata.lock().map_err(|_| "writer metadata cache poisoned")?;
        for (range, digest, _) in &proof.calls[..old] {
            if !pins.get(digest).is_some_and(|files| files.iter().all(|(p, fp)| blob_fingerprint(p) == Some(*fp))) {
                stale.push((*range, Some(*digest)));
            }
        }
    }
    for (r, expected) in stale.into_iter().chain(hits.into_iter().map(|r| (r, None))) {
        let mut bytes = vec![
            0;
            usize::try_from(r.end_offset - r.start_offset)
                .map_err(|_| "writer length overflow")?
        ];
        file.seek(std::io::SeekFrom::Start(r.start_offset))
            .and_then(|_| file.read_exact(&mut bytes))
            .map_err(|e| e.to_string())?;
        let digest = ContentHash::of_bytes(&bytes);
        if let Some(expected) = expected {
            if digest != expected { return Err("indexed writer bytes changed".into()); }
        } else {
            let (m, _) = reader
                .rows
                .decoder
                .decode_projection(&bytes, r.seq as usize)
                .map_err(|e| e.to_string())?;
            let call = OutboundRow::of(&m).ok_or("writer lost outbound")?;
            if m.seq.0 != r.seq || !writers.iter().any(|w| call.writes_through(w)) {
                return Err("writer edge changed".into());
            }
            proof.calls.push((r, digest, call));
        }

        reader
            .rows
            .validate_writer_metadata(r.seq, &bytes, digest)?;
    }
    if upper > proof.upper {
        proof.upper = upper;
        proof.end = end;
    }
    proof.fingerprint = fp;
    let result = proof
        .calls
        .iter()
        .take_while(|(r, _, _)| r.seq < upper)
        .map(|(r, _, call)| (r.seq, call.clone()))
        .collect();
    if fp.is_none() || fp != blob_fingerprint(path) {
        if LedgerFile::open(path)?.1 != id {
            return Err("writer ledger replaced during scan".into());
        }
        verify_blocks(&mut file, &proof)?;
        proof.fingerprint = None;
    }
    *cache = proof;
    Ok(Some(result))
}

#[cfg(all(test, unix))]
#[test]
fn sharded_prefix_rejects_changed_and_short_blocks() {
    use std::os::unix::fs::FileExt;
    let mut file = tempfile::tempfile().unwrap();
    let mut proof = Proof::default();
    for lane in 0..5u8 {
        let bytes = vec![lane; 2 * 1024 * 1024];
        file.write_all_at(&bytes, proof.end).unwrap();
        proof.end += bytes.len() as u64;
        proof.blocks.push((proof.end, blake3::hash(&bytes)));
    }
    verify_blocks(&mut file, &proof).unwrap();
    for lane in 0..5u8 {
        let at = proof.blocks[lane as usize].0 - 3;
        file.write_all_at(&[99], at).unwrap();
        assert!(verify_blocks(&mut file, &proof).is_err());
        file.write_all_at(&[lane], at).unwrap();
    }
    verify_blocks(&mut file, &proof).unwrap();
    file.set_len(proof.end - 1).unwrap();
    assert!(verify_blocks(&mut file, &proof).is_err());
}
