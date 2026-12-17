use super::*;
use ledger_rows::replay::proof::{Read, digest};
use octopus_ledger::frontier::Cut;

// Session only: one exact query, no raw transition history. The owner
// validates every appended row. A single outbound invalidates the proof,
// regardless of interface, since the selector considers foreign writers.
pub(crate) struct RevisionProof {
    cut: Cut,
    key: ContentHash,
    first: u64,
    reads: Vec<Read>,
    pub(super) generations: BTreeMap<u64, String>,
}
pub(crate) struct RevisionProbe {
    pub(crate) cut: Cut,
    key: ContentHash,
    first: u64,
    prior: Option<Arc<RevisionProof>>,
    pub(super) hit: Option<Arc<RevisionProof>>,
    pub(crate) reads: Option<Vec<Read>>,
}
impl RevisionProbe {
    pub(super) fn open(
        session: &ProviderHandoffSession,
        ctx: &InterfaceLiftContext,
        path: &Path,
        original: ContentHash,
        current: &[u8],
        source: u64,
        initial: &RunAuthoringConfig,
        config: &RunAuthoringConfig,
    ) -> Result<Option<Self>, String> {
        let index = session.index()?;
        let Some((cut, _)) = &index.verified else {
            return Ok(None);
        };
        if index.next_seq != cut.rows || index.byte_offset != cut.end || source >= cut.rows {
            return Ok(None);
        }
        let key = digest(&(
            path,
            original,
            ContentHash::of_bytes(current),
            source,
            initial,
            config,
            &ctx.blobs_dir,
            &ctx.movements_path,
            &ctx.ledger_index_path,
            ctx.interface_var_dir(),
            ctx.required_host_io_limits()?,
        ))?;
        let prior = index
            .revision_proof
            .clone()
            .filter(|p| p.key == key && !index.last_outbound.is_some_and(|s| s >= p.cut.rows));
        if let Some(p) = &prior {
            p.cut.check_extension(cut)?;
        }
        Ok(Some(Self {
            cut: cut.clone(),
            key,
            first: 0,
            prior,
            hit: None,
            reads: None,
        }))
    }
    pub(crate) fn check(
        &mut self,
        first: u64,
        reader: &mut FileCheckedRunReader<'_>,
    ) -> Result<bool, String> {
        self.first = first;
        let Some(p) = self.prior.take().filter(|p| p.first == first) else {
            return Ok(false);
        };
        if reader
            .reader
            .get_ref()
            .metadata()
            .map_err(|e| e.to_string())?
            .len()
            != self.cut.end
        {
            return Ok(false);
        }
        for dep in &p.reads {
            dep.check(reader)?;
        }
        if reader
            .reader
            .get_ref()
            .metadata()
            .map_err(|e| e.to_string())?
            .len()
            != self.cut.end
        {
            return Ok(false);
        }
        self.hit = Some(p);
        Ok(true)
    }
    pub(super) fn finish(
        self,
        session: &ProviderHandoffSession,
        generations: &BTreeMap<u64, String>,
    ) -> Result<(), String> {
        let Some(reads) = self.reads else {
            return Ok(());
        };
        let mut index = session.index()?;
        if index.next_seq == self.cut.rows
            && index.verified.as_ref().is_some_and(|(v, _)| *v == self.cut)
        {
            index.revision_proof = Some(Arc::new(RevisionProof {
                cut: self.cut,
                key: self.key,
                first: self.first,
                reads,
                generations: generations.clone(),
            }));
        }
        Ok(())
    }
}
