//! Sparse projection issued from raw rows, authenticated by the independent
//! writer anchor. The selection is not read from SQLite. Never use a supplied
//! offset to skip bytes of the BLAKE3 prefix.
use super::*;
use octopus_ledger::frontier::Cut;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Projection {
    owner: InterfaceId,
    max_row: u64,
    rows: u64,
    end: u64,
    chain: [u8; 32],
    // All own emissions, inbound evidence, marks, and the physical tail.
    selected: Vec<(u64, u64)>,
}
fn wanted(kind: &MovementKind, from: &Endpoint, to: &Endpoint, owner: &Endpoint) -> bool {
    from == owner
        || matches!(kind, MovementKind::MarkOutcomeAdmitted(_))
        || (*kind == MovementKind::InterfaceOutbound && to == owner)
}
impl Projection {
    pub(crate) fn issue(
        path: &Path,
        owner: &InterfaceId,
        max_row: u64,
        end: u64,
        expected: blake3::Hash,
    ) -> Result<Self, String> {
        let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
        let mut input = std::io::BufReader::with_capacity(256 * 1024, file);
        let source = Endpoint::Interface(owner.clone());
        let mut state = Self {
            owner: owner.clone(),
            max_row,
            rows: 0,
            end,
            chain: [0; 32],
            selected: Vec::new(),
        };
        let mut hash = blake3::Hasher::new();
        let mut pos = 0u64;
        while pos < end {
            let BoundedLedgerRow::Complete(row) = read_bounded_ledger_row(&mut input, max_row)?
            else {
                return Err("incomplete checkpoint ledger".into());
            };
            let route = octopus_ledger::decode_durable_movement_route(&row, state.rows as usize)
                .map_err(|e| e.to_string())?;
            let next = pos.checked_add(row.len() as u64).ok_or("offset overflow")?;
            if route.seq.0 != state.rows || next > end {
                return Err("invalid checkpoint row boundary".into());
            }
            if next == end || wanted(&route.kind, &route.from, &route.to, &source) {
                state.selected.push((state.rows, pos));
            }
            hash.update(&row);
            state.chain = octopus_ledger::frontier::extend(state.chain, state.rows, &row);
            pos = next;
            state.rows += 1;
        }
        if blake3::Hasher::finalize(&hash) != expected {
            return Err("issuer ledger differs from writer prefix".into());
        }
        Ok(state)
    }

    pub(crate) fn open(
        self,
        index: &ProviderLedgerEvidenceIndex,
        head: &Cut,
        expected: &str,
    ) -> Result<ProviderLedgerEvidenceIndex, String> {
        if self.owner != index.interface
            || self.max_row != index.max_row_bytes
            || self.end > head.end
            || self.rows > head.rows
        {
            return Err("projection outside attested scope".into());
        }
        let (file, id, len) = ledger_rows::LedgerFile::open(&index.movements_path)?;
        if len < head.end
            || len < index.observed_len
            || index.ledger_file.is_some_and(|old| old != id)
            || index.next_seq > head.rows
            || index.byte_offset > head.end
            || index.through_seq.is_some()
            || index.poison.is_some()
        {
            return Err("stale owner projection".into());
        }
        let mut staged = ProviderLedgerEvidenceIndex::new(
            index.interface.clone(),
            index.movements_path.clone(),
            self.max_row,
        );
        let source = Endpoint::Interface(self.owner);
        let mut input = std::io::BufReader::with_capacity(256 * 1024, file);
        let mut hash = blake3::Hasher::new();
        let mut pos = 0;
        let mut last = None;
        for (seq, start) in self.selected {
            if start < pos
                || start >= self.end
                || seq >= self.rows
                || last.is_some_and(|v| v >= seq)
            {
                return Err("projection order changed".into());
            }
            // Hash gaps from the same reader as the materialized rows.
            let n = std::io::copy(&mut std::io::Read::take(&mut input, start - pos), &mut hash)
                .map_err(|e| e.to_string())?;
            if n != start - pos {
                return Err("incomplete checkpoint gap".into());
            }
            let BoundedLedgerRow::Complete(row) =
                read_bounded_ledger_row(&mut input, self.max_row)?
            else {
                return Err("missing checkpoint row".into());
            };
            hash.update(&row);
            pos = start
                .checked_add(row.len() as u64)
                .ok_or("offset overflow")?;
            let route = octopus_ledger::decode_durable_movement_route(&row, seq as usize)
                .map_err(|e| e.to_string())?;
            if route.seq.0 != seq || pos > self.end {
                return Err("projection row mismatch".into());
            }
            if wanted(&route.kind, &route.from, &route.to, &source) {
                let (m, grant) = staged.ledger.decode_for_index(&row, seq)?;
                if m.seq.0 != seq
                    || m.kind != route.kind
                    || m.from != route.from
                    || m.to != route.to
                {
                    return Err("projection disagrees with route".into());
                }
                staged.note_projected(&m, grant.as_deref())?;
                if m.from == source {
                    staged.retained_delivery.observe_decoded(&m)?;
                }
            }
            if pos == self.end {
                staged.tail = Some((start, ContentHash::of_bytes(&row)));
                staged.retained_delivery.advance_row(seq, pos);
            }
            last = Some(seq);
        }
        let digest = blake3::Hasher::finalize(&hash);
        if pos != self.end
            || last != self.rows.checked_sub(1)
            || digest.to_hex().as_str() != expected
        {
            return Err("projection prefix commitment mismatch".into());
        }
        let base = Cut {
            rows: self.rows,
            end: self.end,
            chain: self.chain,
            prefix: *digest.as_bytes(),
            ..head.clone()
        };
        base.check_extension(head)?;
        staged.ledger_file = Some(id);
        staged.next_seq = self.rows;
        staged.byte_offset = self.end;
        staged.observed_len = self.end;
        staged.projected_chain = Some(self.chain);
        staged.retained_delivery.projected_chain = Some(self.chain);
        staged.verified = Some((base, hash));
        Ok(staged)
    }
}
