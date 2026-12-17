//! One ordered pass for both provider evidence and retained delivery.
//! Never use a SQLite absence to certify a negative lookup.
use super::*;
use octopus_ledger::frontier::Cut;

impl ProviderHandoffSession {
    pub async fn advance_owner_frontier(&self, ctx: &InterfaceLiftContext) -> Result<(), String> {
        self.validate_context(ctx)?;
        let Some(head) = ctx.owner_frontier().await? else {
            return Ok(());
        };
        let mut index = self.index()?;
        #[cfg(unix)]
        if index.verified.is_none()
            && index.poison.is_none()
            && index.through_seq.is_none()
            && index.next_seq == 0
            && index.byte_offset == 0
            && index.retained_delivery.cursor() == (0, 0)
            && ctx.scan_anchor().is_some()
        {
            let trusted = ctx.scan_anchor().ok_or("missing supervisor anchor")?;
            match writer_run::checkpoint::load_projection(ctx, trusted, &head, &mut index) {
                Ok(true) => {
                    index.retained_delivery.set_boot_prefix(ctx);
                    return Ok(());
                }
                Ok(false) => {}
                Err(e) => {
                    index.poison = Some(e.clone());
                    return Err(e);
                }
            }
        }
        index.accept_cut(head)?;
        index.retained_delivery.set_boot_prefix(ctx);
        Ok(())
    }
}

impl ProviderLedgerEvidenceIndex {
    pub(super) fn accept_cut(&mut self, head: Cut) -> Result<(), String> {
        if let Some(reason) = &self.poison {
            return Err(reason.clone());
        }
        // No staged row may be observed after a failed batch. The caller
        // owns the session index lock throughout verification and commit.
        if let Err(e) = self.apply_cut(head) {
            self.poison = Some(e.clone());
            return Err(e);
        }
        Ok(())
    }

    fn apply_cut(&mut self, head: Cut) -> Result<(), String> {
        if self.through_seq.is_some() {
            return Err("partial reader cannot adopt owner cut".into());
        }
        let (file, id, len) = ledger_rows::LedgerFile::open(&self.movements_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let m = file.metadata().map_err(|e| e.to_string())?;
            if (m.dev(), m.ino()) != (head.device, head.inode) {
                return Err("owner ledger identity mismatch".into());
            }
        }
        if self.ledger_file.is_some_and(|v| v != id) || len < head.end || len < self.observed_len {
            return Err("ledger replaced or truncated under owner frontier".into());
        }
        // A prior SQLite projection or speculative catch_up beyond the last
        // authenticated cut is not proof of completeness. Never promote such
        // entries by merely hashing the source bytes a second time.
        let (rows, end) = if let Some((old, _)) = &self.verified {
            old.check_extension(&head)?;
            (old.rows, old.end)
        } else {
            (0, 0)
        };
        if self.next_seq > head.rows || self.byte_offset > head.end {
            return Err("owner cut behind local evidence".into());
        }
        let (delivery_rows, delivery_end) = self.retained_delivery.cursor();
        if delivery_rows > head.rows || delivery_end > head.end {
            return Err("owner cut behind local delivery".into());
        }
        if self.verified.is_none()
            && ((self.next_seq, self.byte_offset) != (rows, end)
                || (delivery_rows, delivery_end) != (rows, end))
        {
            *self = Self::new(
                self.interface.clone(),
                self.movements_path.clone(),
                self.max_row_bytes,
            );
        }
        // Both projections may have independently read append-only rows
        // beyond the last cut. Each must match the exact chain at its own
        // cursor before its effects can be retained. Never use SQLite here.
        let local = (self.next_seq, self.byte_offset, self.projected_chain);
        let (drows, dend) = self.retained_delivery.cursor();
        let delivery_local = (drows, dend, self.retained_delivery.projected_chain);
        let check_cursor =
            |(n, b, h): (u64, u64, Option<[u8; 32]>), seq, pos, chain| -> Result<(), String> {
                if n < rows || b < end || (n == seq && (b != pos || h != Some(chain))) {
                    return Err("speculative ledger commitment mismatch".into());
                }
                Ok(())
            };
        if let Some((old, _)) = &self.verified {
            check_cursor(local, rows, end, old.chain)?;
            check_cursor(delivery_local, rows, end, old.chain)?;
        }
        self.ledger_file = Some(id);
        let (mut seq, mut pos, mut chain, mut digest) =
            if let Some((old, h)) = self.verified.as_ref() {
                (old.rows, old.end, old.chain, h.clone())
            } else {
                (0, 0, [0; 32], blake3::Hasher::new())
            };
        if self.next_seq < seq || self.byte_offset < pos {
            return Err("provider index behind verified cut".into());
        }
        let mut input = std::io::BufReader::with_capacity(256 * 1024, file);
        input
            .seek(std::io::SeekFrom::Start(pos))
            .map_err(|e| e.to_string())?;
        let source = Endpoint::Interface(self.interface.clone());
        while seq < head.rows {
            let BoundedLedgerRow::Complete(row) =
                read_bounded_ledger_row(&mut input, self.max_row_bytes)?
            else {
                return Err("missing attested ledger row".into());
            };
            let route = octopus_ledger::decode_durable_movement_route(&row, seq as usize)
                .map_err(|e| e.to_string())?;
            let end = pos
                .checked_add(row.len() as u64)
                .ok_or("ledger offset overflow")?;
            if route.seq.0 != seq || end > head.end {
                return Err("owner delta has a gap or misplaced row".into());
            }
            // Even an unrelated writer may install a foreign edit.
            if route.kind == MovementKind::InterfaceOutbound {
                self.chains.outbound(&route.from, &route.to);
            }
            digest.update(&row);
            chain = octopus_ledger::frontier::extend(chain, seq, &row);
            check_cursor(local, seq + 1, end, chain)?;
            check_cursor(delivery_local, seq + 1, end, chain)?;
            let delivery = self.retained_delivery.needs_row(seq, pos)?;
            let provider = seq == self.next_seq;
            if provider && self.byte_offset != pos {
                return Err("provider cursor byte mismatch".into());
            }
            // The two domains overlap, but neither is a subset. In particular
            // delivery consumes every emission even without runtime metadata.
            let required = route.from == source
                || (provider
                    && (matches!(route.kind, MovementKind::MarkOutcomeAdmitted(_))
                        || (route.kind == MovementKind::InterfaceOutbound && route.to == source)));
            if required && (provider || delivery) {
                let (movement, grant) = self.ledger.decode_for_index(&row, seq)?;
                if movement.seq.0 != seq
                    || movement.from != route.from
                    || movement.to != route.to
                    || movement.kind != route.kind
                {
                    return Err("delta movement disagrees with route".into());
                }
                if provider {
                    self.note_projected(&movement, grant.as_deref())?;
                }
                if delivery && route.from == source {
                    self.retained_delivery.observe_decoded(&movement)?;
                }
            }
            if delivery {
                self.retained_delivery.advance_row(seq, end);
            }
            if provider {
                self.next_seq = seq + 1;
                self.byte_offset = end;
                self.tail = Some((pos, ContentHash::of_bytes(&row)));
            }
            pos = end;
            seq += 1;
        }
        if pos != head.end
            || chain != head.chain
            || blake3::Hasher::finalize(&digest).as_bytes() != &head.prefix
        {
            return Err("owner ledger commitment mismatch".into());
        }
        let (_, current, size) = ledger_rows::LedgerFile::open(&self.movements_path)?;
        if current != id || size < len {
            return Err("ledger changed during attested projection".into());
        }
        self.observed_len = self.observed_len.max(head.end);
        self.projected_chain = Some(chain);
        self.retained_delivery.projected_chain = Some(chain);
        self.verified = Some((head, digest));
        Ok(())
    }
}
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use octopus_ledger::{MovementDraft, TraceId};
    use octopus_ledger_store::DurableLog;

    fn append(log: &mut DurableLog, from: &str) {
        log.try_append(MovementDraft {
            trace: TraceId("fixture".into()),
            kind: MovementKind::ArtifactMoved,
            artifact: Some(ArtifactRef {
                id: "item".into(),
                content: ContentHash::of_bytes(b"hello"),
            }),
            from: Endpoint::Interface(from.into()),
            to: Endpoint::Interface("target".into()),
            invocation_metadata: None,
            causal_floor: None,
        })
        .unwrap();
    }
    #[test]
    fn attested_projection_includes_non_runtime_emissions_and_rejects_bad_suffix() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("log");
        let mut writer = DurableLog::open(&path).unwrap();
        append(&mut writer, "other");
        let owner = writer.start_frontier().unwrap();
        let mut index = ProviderLedgerEvidenceIndex::new("provider".into(), path.clone(), 65536);
        let first = owner.head(None).unwrap();
        // A cursor claiming to have consumed an absent byte cannot be blessed.
        index.next_seq = 1;
        index.accept_cut(first.clone()).unwrap();
        assert_eq!(index.byte_offset, first.end);
        assert_eq!(index.next_seq, 1);
        append(&mut writer, "provider");
        append(&mut writer, "other");
        let next = owner.head(Some(&first)).unwrap();
        index.accept_cut(next.clone()).unwrap();
        assert_eq!(index.next_seq, 3);
        assert!(index.retained_delivery.test_emission());
        index.accept_cut(next.clone()).unwrap();
        assert!(index.accept_cut(first).is_err());
        assert!(index.accept_cut(next.clone()).is_err());
        let mut index = ProviderLedgerEvidenceIndex::new("provider".into(), path.clone(), 65536);
        index.accept_cut(next.clone()).unwrap();
        append(&mut writer, "other");
        let last = owner.head(Some(&next)).unwrap();
        let mut bytes = std::fs::read(&path).unwrap();
        let tail = &mut bytes[next.end as usize..];
        let n = tail.windows(7).position(|v| v == b"fixture").unwrap();
        tail[n] = b'X';
        std::fs::write(&path, &bytes).unwrap();
        assert!(index.accept_cut(last).is_err());
        assert!(index.catch_up().is_err());
    }

    #[test]
    fn speculative_cursors_are_confirmed_independently_not_rebuilt() {
        for corrupt in 0..3 {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("log");
            let mut writer = DurableLog::open(&path).unwrap();
            append(&mut writer, "other");
            let owner = writer.start_frontier().unwrap();
            let mut index =
                ProviderLedgerEvidenceIndex::new("provider".into(), path.clone(), 65536);
            let a = owner.head(None).unwrap();
            index.accept_cut(a.clone()).unwrap();
            append(&mut writer, "provider");
            index.catch_up().unwrap();
            append(&mut writer, "other");
            assert_eq!(index.retained_delivery.watermark().unwrap(), 3);
            assert_eq!(index.next_seq, 2);
            append(&mut writer, "provider");
            let b = owner.head(Some(&a)).unwrap();
            match corrupt {
                1 => index.projected_chain.as_mut().unwrap()[0] ^= 1,
                2 => index.retained_delivery.projected_chain.as_mut().unwrap()[0] ^= 1,
                _ => {}
            }
            if corrupt == 0 {
                index.accept_cut(b.clone()).unwrap();
                assert_eq!(index.next_seq, 4);
                assert_eq!(index.retained_delivery.cursor(), (4, b.end));
                assert!(index.retained_delivery.test_emission());
                index.accept_cut(b).unwrap();
            } else {
                assert!(index.accept_cut(b).unwrap_err().contains("speculative"));
                assert!(index.catch_up().is_err());
            }
        }
    }

    #[test]
    fn pinned_projection_restores_delivery_and_checks_prefix_and_delta() {
        for damage in 0..5 {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("log");
            let mut log = DurableLog::open(&path).unwrap();
            append(&mut log, "provider");
            let owner = log.start_frontier().unwrap();
            let a = owner.head(None).unwrap();
            let fresh = || ProviderLedgerEvidenceIndex::new("provider".into(), path.clone(), 65536);
            let mut old = fresh();
            old.accept_cut(a.clone()).unwrap();
            let mut bytes = checkpoint_image::encode(old, &a, Vec::new()).unwrap();
            let expected = blake3::Hash::from_bytes(a.prefix).to_hex();
            append(&mut log, "other");
            let mut b = owner.head(Some(&a)).unwrap();
            match damage {
                1 => {
                    bytes.truncate(bytes.len() / 2);
                }
                2 => b.chain[0] ^= 1,
                3 => b.prefix[0] ^= 1,
                4 => {
                    let mut contents = std::fs::read(&path).unwrap();
                    contents[0] ^= 1;
                    std::fs::write(&path, &contents).unwrap();
                }
                _ => {}
            }
            let mut index = fresh();
            let result = checkpoint_image::restore(&mut index, &b, expected.as_str(), &bytes);
            if damage == 0 {
                result.unwrap();
                assert_eq!(index.next_seq, 2);
                assert_eq!(index.retained_delivery.cursor(), (2, b.end));
                assert!(index.retained_delivery.test_emission());
            } else {
                assert!(result.is_err());
                assert_eq!(index.next_seq, 0);
            }
        }
    }
}
