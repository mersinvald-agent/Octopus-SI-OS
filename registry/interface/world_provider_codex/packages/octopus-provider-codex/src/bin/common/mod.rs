// stdout carries the life protocol. Only project these two safe fields onto
// private stderr, never arbitrary tracing messages, errors, or span context.
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_subscriber::{Layer, layer::Context, prelude::*};

#[derive(Default)]
struct Timing {
    phase: Option<String>,
    elapsed: Option<u64>,
}
impl Visit for Timing {
    fn record_debug(&mut self, _: &Field, _: &dyn std::fmt::Debug) {}
    fn record_u64(&mut self, field: &Field, value: u64) {
        if field.name() == "elapsed_ms" {
            self.elapsed = Some(value);
        }
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "phase"
            && matches!(
                value,
                "pre_receive"
                    | "provider_connect"
                    | "result_continuity"
                    | "concurrent_writer_evidence_start"
                    | "checked_run_file_chain_with_reader"
                    | "try_settle_completed_interrupted_result"
                    | "operation_before_terminal_probe"
                    | "wait_for_provider_handoff"
                    | "prepare_deferred_provider_turn"
                    | "rebase_deferred_provider_turn"
                    | "life_open"
                    | "boot_admission"
                    | "boot_catch_up"
                    | "boot_consumed"
                    | "boot_completed"
                    | "admit_dispatch"
                    | "context_publications"
                    | "writer_history"
                    | "bootstrap_writer_history"
                    | "checkpoint_metadata_hashes"
                    | "checkpoint_artifacts"
                    | "checkpoint_snapshots"
                    | "checkpoint_pinned_dependencies"
                    | "checkpoint_dynamic_settlements"
                    | "validate_transitions"
            )
        {
            self.phase = Some(value.to_owned());
        }
    }
}

struct Handoff(AtomicUsize);
impl<S: Subscriber> Layer<S> for Handoff {
    fn enabled(&self, m: &Metadata<'_>, _: Context<'_, S>) -> bool {
        m.is_event() && *m.level() == Level::WARN && m.target() == "octopus_run_authoring::handoff"
    }
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let mut t = Timing::default();
        event.record(&mut t);
        if let (Some(phase), Some(ms)) = (t.phase, t.elapsed) {
            // The host enforces a hard *lifetime* byte ceiling for stderr.
            if self
                .0
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                .is_ok()
            {
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "WARN slow provider handoff phase={phase} elapsed_ms={ms}"
                );
            }
        }
    }
}

pub(super) fn install_handoff_diagnostics() {
    // Deliberately don't honor untrusted RUST_LOG / arbitrary debug filters.
    let _ = tracing::subscriber::set_global_default(
        tracing_subscriber::registry().with(Handoff(AtomicUsize::new(128))),
    );
}

#[cfg(test)]
#[test]
fn private_stderr_only() {
    const CHILD: &str = "OCTOPUS_TEST_TIMING_CHILD";
    if std::env::var_os(CHILD).is_some() {
        install_handoff_diagnostics();
        tracing::warn!("sensitive-unrelated");
        tracing::warn!(target:"octopus_run_authoring::handoff",phase="sensitive",elapsed_ms=999_u64,"sensitive");
        let timer = octopus_run_authoring::HandoffTimer::start("concurrent_writer_evidence_start");
        std::thread::sleep(std::time::Duration::from_millis(205));
        drop(timer);
        for _ in 0..150 {
            tracing::warn!(target:"octopus_run_authoring::handoff",phase="pre_receive",elapsed_ms=500_u64,secret="sensitive","sensitive");
        }
        return;
    }
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "common::private_stderr_only", "--nocapture"])
        .env(CHILD, "1")
        .env("RUST_LOG", "trace")
        .output()
        .unwrap();
    assert!(child.status.success());
    let err = String::from_utf8(child.stderr).unwrap();
    assert!(
        err.starts_with(
            "WARN slow provider handoff phase=concurrent_writer_evidence_start elapsed_ms="
        ),
        "{err}"
    );
    assert!(!err.contains("sensitive"));
    assert_eq!(err.lines().count(), 128);
    assert!(!String::from_utf8_lossy(&child.stdout).contains("handoff"));
    eprintln!("{}", err.lines().next().unwrap());
}
