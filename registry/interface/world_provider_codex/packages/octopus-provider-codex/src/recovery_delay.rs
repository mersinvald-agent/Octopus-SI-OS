use std::time::Duration;
use tokio::time::Instant;

/// Local scheduling only. A deadline never authorizes a result or changes
/// the durable cursor. Reset on actual progress, not unrelated ledger traffic.
#[derive(Default)]
pub(crate) struct RecoveryDelay {
    next: Option<Instant>,
    failures: u32,
}
impl RecoveryDelay {
    pub(crate) fn defer(&mut self, now: Instant) {
        let ms = (250u64 << self.failures.min(9)).min(120_000);
        self.next = Some(now + Duration::from_millis(ms));
        self.failures = self.failures.saturating_add(1);
    }
    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.next
    }
}

#[test]
fn unrelated_wakes_do_not_clear_a_stalled_source_or_delay_another() {
    let now = Instant::now();
    let mut stalled = RecoveryDelay::default();
    for ms in [
        250, 500, 1000, 2000, 4000, 8000, 16000, 32000, 64000, 120000, 120000,
    ] {
        stalled.defer(now);
        for _ in 0..100 {
            assert_eq!(stalled.deadline(), Some(now + Duration::from_millis(ms)));
        }
        assert!(RecoveryDelay::default().deadline().is_none());
    }
}
