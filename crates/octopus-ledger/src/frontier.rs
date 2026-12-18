//! Ledger-owner capabilities. Only the owner can mint cursors. The serialized
//! reply is not standalone authority: it must arrive via the private runtime
//! pipe for the pending request (never via a file or an environment variable).
use super::*;
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cut {
    pub boot: [u8; 32],
    pub device: u64,
    pub inode: u64,
    pub rows: u64,
    pub end: u64,
    pub prefix: [u8; 32],
    pub chain: [u8; 32],
}
impl Cut {
    pub fn check_extension(&self, next: &Self) -> Result<(), String> {
        if self.boot != next.boot
            || self.device != next.device
            || self.inode != next.inode
            || next.rows < self.rows
            || next.end < self.end
            || ((next.rows == self.rows || next.end == self.end) && next != self)
        {
            return Err("ledger frontier changed boot, forked or regressed".into());
        }
        Ok(())
    }

    /// A suffix is not published until its exact original bytes, sequence
    /// and terminal commitment have all checked against the owner's reply.
    pub fn verify_delta(&self, next: &Self, bytes: &[u8], max_row: u64) -> Result<(), String> {
        self.check_extension(next)?;
        if next.end - self.end != bytes.len() as u64 {
            return Err("ledger delta length mismatch".into());
        }
        let mut rows = self.rows;
        let mut chain = self.chain;
        for line in bytes.split_inclusive(|&b| b == b'\n') {
            if line.last() != Some(&b'\n') || line.len() as u64 > max_row || rows >= next.rows {
                return Err("invalid ledger delta boundary".into());
            }
            let route = decode_durable_movement_route(
                line,
                usize::try_from(rows).map_err(|_| "ledger row overflow")?,
            )
            .map_err(|e| e.to_string())?;
            if route.seq.0 != rows {
                return Err("ledger delta gap".into());
            }
            chain = extend(chain, rows, line);
            rows += 1;
        }
        if rows != next.rows || chain != next.chain {
            return Err("ledger delta digest mismatch".into());
        }
        Ok(())
    }
}

pub fn extend(prior: [u8; 32], seq: u64, row: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("octopus ledger row chain v1");
    h.update(&prior).update(&seq.to_le_bytes()).update(row);
    *h.finalize().as_bytes()
}

/// The trait object stays in the daemon. A previous cut is checked against
/// owner memory, not against a checksum supplied by its holder.
pub trait Authority: std::fmt::Debug + Send + Sync {
    /// A boot cut containing neither inbound deliveries nor refused
    /// emissions for this exact reader. Only the private spawn channel
    /// may convey the result, never a child-supplied file.
    fn empty_delivery_prefix(&self, interface: &str, max_row: u64) -> Result<Option<(Cut, Cut)>, String>;
    fn head(&self, previous: Option<&Cut>) -> Result<Cut, String>;
    fn check_prefix(&self, rows: u64, end: u64, digest: [u8; 32]) -> Result<Cut, String>;
}

#[derive(Debug, Clone)]
pub struct Channel {
    owner: Arc<dyn Authority>,
    last: Option<Cut>,
    serial: u64,
}

impl Channel {
    pub fn new(owner: Arc<dyn Authority>) -> Self {
        Self {
            owner,
            last: None,
            serial: 0,
        }
    }
    pub fn request(&mut self, serial: u64, previous: Option<&Cut>) -> Result<Cut, String> {
        if self.serial.checked_add(1) != Some(serial) || self.last.as_ref() != previous {
            return Err("stale ledger frontier request".into());
        }
        let next = self.owner.head(previous)?;
        if let Some(old) = previous {
            old.check_extension(&next)?;
        }
        self.last = Some(next.clone());
        self.serial = serial;
        Ok(next)
    }
}
