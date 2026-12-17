//! Request state for one inherited, private supervisor pipe. A consumer
//! cannot install a cut from a document, environment variable or SQLite.
use octopus_ledger::frontier::Cut;
use std::sync::Mutex;
use tokio::sync::{Notify, oneshot};

pub const ENV: &str = "OCTOPUS_OWNER_FRONTIER_V1";
#[derive(Default)]
pub struct Client {
    state: Mutex<Pending>,
    wake: Notify,
    gate: tokio::sync::Mutex<()>,
}
#[derive(Default)]
struct Pending {
    previous: Option<Cut>,
    serial: u64,
    waiting: Option<oneshot::Sender<Cut>>,
    sent: bool,
}

impl Client {
    pub async fn outbound(&self) -> Result<(u64, Option<Cut>), String> {
        self.wake.notified().await;
        let mut state = self.state.lock().map_err(|_| "frontier lock poisoned")?;
        if state.sent || state.waiting.is_none() {
            return Err("duplicate frontier request".into());
        }
        state.sent = true;
        Ok((state.serial, state.previous.clone()))
    }
    pub fn accept(&self, serial: u64, head: Cut) -> Result<(), String> {
        let mut state = self.state.lock().map_err(|_| "frontier lock poisoned")?;
        if !state.sent || serial != state.serial {
            return Err("unsolicited frontier reply".into());
        }
        if let Some(last) = &state.previous {
            last.check_extension(&head)?;
        }
        state
            .waiting
            .take()
            .ok_or("replayed frontier reply")?
            .send(head.clone())
            .map_err(|_| "abandoned frontier request")?;
        state.previous = Some(head);
        state.sent = false;
        Ok(())
    }

    pub(crate) async fn next(&self) -> Result<Cut, String> {
        let _guard = self.gate.lock().await;
        let (tx, rx) = oneshot::channel();
        {
            let mut state = self.state.lock().map_err(|_| "frontier lock poisoned")?;
            if state.waiting.is_some() {
                return Err("interrupted frontier request".into());
            }
            state.serial = state
                .serial
                .checked_add(1)
                .ok_or("frontier serial exhausted")?;
            state.waiting = Some(tx);
        }
        self.wake.notify_one();
        rx.await.map_err(|_| "frontier pipe closed".into())
    }
}

#[test]
fn client_rejects_unsolicited_cut() {
    let c = Client::default();
    let cut = Cut {
        boot: [1; 32],
        device: 1,
        inode: 1,
        rows: 0,
        end: 0,
        prefix: *blake3::hash(b"").as_bytes(),
        chain: [0; 32],
    };
    assert!(c.accept(0, cut).is_err());
}
