//! `culprit --daemon`: runs forever (until killed, e.g. by systemd),
//! sampling process CPU usage on a steady interval and appending compact
//! records to the history log. This is what makes `--analyze-evasion`
//! possible later -- a one-off snapshot can never catch a process that
//! specifically hides during on-demand snapshots, so the only real fix is
//! continuous background history that was already running *before* the
//! evasive behavior happened.
//!
//! Intentionally minimal: no stdout chatter during normal operation (it's
//! meant to run under systemd), best-effort retention pruning so the log
//! doesn't grow forever, and every per-tick failure (a transient read
//! error, etc) is swallowed and retried next tick rather than crashing a
//! service that's supposed to run for weeks.

use crate::alert::{self, AlertMode, AlertTracker};
use crate::collector::Sampler;
use crate::explain;
use crate::history::{self, HistoryRecord};
use crate::suspicious::{self, SuspicionLevel};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub struct DaemonConfig {
    pub history_path: PathBuf,
    pub interval: Duration,
    pub retention: Duration,
    /// `None` means alerting is off entirely (the original, purely-silent
    /// daemon behavior) -- alerting is opt-in via `--alert`.
    pub alert_mode: Option<AlertMode>,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Run forever. Returns only if asked to stop via `should_stop` (used by
/// tests to run a bounded number of iterations instead of looping
/// forever); real usage never sets that and relies on the process being
/// killed (systemd sends SIGTERM on `systemctl stop`).
pub fn run(config: &DaemonConfig, mut should_stop: impl FnMut() -> bool) {
    let mut sampler = Sampler::default();
    let mut alert_tracker = AlertTracker::new();
    let mut ticks_since_prune: u64 = 0;
    // Prune roughly once every 15 minutes' worth of ticks, not every tick
    // (rewriting the whole file every tick would be wasteful).
    let prune_every = ((15 * 60) / config.interval.as_secs().max(1)).max(1);

    loop {
        if should_stop() {
            return;
        }

        let metrics = sampler.tick();
        let monitor_present = metrics.iter().any(|m| history::is_monitor_process(&m.comm));

        // Run the same suspicious-process heuristics the TUI/oneshot use,
        // once per tick, so the history log carries a suspicion score per
        // process without duplicating that logic -- this is what lets
        // --report surface findings for processes that have since exited,
        // and what --check-new cross-references for the "never seen
        // before AND already suspicious-looking" combo signal.
        let tcp_sockets = crate::process::read_tcp_sockets();
        let home_dir = std::env::var("HOME").ok();
        let findings: Vec<_> = metrics
            .iter()
            .filter_map(|m| suspicious::evaluate(m, &tcp_sockets, home_dir.as_deref()))
            .collect();
        let suspicion_by_pid: HashMap<i32, u32> =
            findings.iter().map(|f| (f.pid, f.score)).collect();

        if let Some(mode) = config.alert_mode {
            let live: HashSet<(i32, u64)> = metrics.iter().map(|m| (m.pid, m.starttime)).collect();
            alert_tracker.retain_live(&live);

            for f in findings.iter().filter(|f| f.level == SuspicionLevel::High) {
                // Look up this finding's starttime from the metrics for
                // this tick, so the alert dedup key is PID-reuse-safe
                // just like everything else in the collector.
                let Some(m) = metrics.iter().find(|m| m.pid == f.pid) else {
                    continue;
                };
                if alert_tracker.should_alert(f.pid, m.starttime) {
                    let message = explain::explain_suspicious(f);
                    alert::send_syslog(&message);
                    if mode.wants_desktop() {
                        alert::send_desktop_notification("culprit: suspicious process", &message);
                    }
                }
            }
        }

        let ts = now_unix_secs();
        let records: Vec<HistoryRecord> = metrics
            .iter()
            .map(|m| HistoryRecord {
                timestamp_secs: ts,
                pid: m.pid,
                starttime: m.starttime,
                comm: m.comm.clone(),
                exe_path: m
                    .exe_link
                    .as_deref()
                    .map(crate::proc::exe::strip_deleted_suffix)
                    .unwrap_or("")
                    .to_string(),
                cpu_percent: m.cpu_percent.unwrap_or(0.0),
                read_bytes_per_sec: m.read_bytes_per_sec.unwrap_or(0.0),
                write_bytes_per_sec: m.write_bytes_per_sec.unwrap_or(0.0),
                suspicion_score: suspicion_by_pid.get(&m.pid).copied().unwrap_or(0),
                monitor_present,
            })
            .collect();

        // A failed write (disk full, permissions) is logged to stderr and
        // skipped for this tick -- never worth crashing a long-running
        // background service over.
        if let Err(e) = history::append_records(&config.history_path, &records) {
            eprintln!("culprit --daemon: failed to write history: {e}");
        }

        ticks_since_prune += 1;
        if ticks_since_prune >= prune_every {
            ticks_since_prune = 0;
            let cutoff = ts.saturating_sub(config.retention.as_secs());
            if let Err(e) = history::prune_older_than(&config.history_path, cutoff) {
                eprintln!("culprit --daemon: failed to prune history: {e}");
            }
        }

        std::thread::sleep(config.interval);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Relies on the real /proc-backed Sampler actually finding at least
    // our own test process -- meaningful only on Linux (on any other
    // platform the daemon's loop still runs and doesn't crash, it just
    // has nothing real to sample, which `runs_with_syslog_alerting...`
    // below already covers without depending on finding real data).
    #[cfg(target_os = "linux")]
    #[test]
    fn runs_a_bounded_number_of_ticks_and_writes_history() {
        let dir = std::env::temp_dir().join(format!("culprit_daemon_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("history.log");

        let config = DaemonConfig {
            history_path: path.clone(),
            interval: Duration::from_millis(10),
            retention: Duration::from_secs(3600),
            alert_mode: None,
        };

        let mut iterations = 0;
        run(&config, || {
            iterations += 1;
            iterations > 3
        });

        let contents = std::fs::read_to_string(&path).unwrap();
        let records = history::parse_log(&contents);
        // At least our own test process should have been recorded across
        // the ticks that ran before should_stop returned true.
        assert!(!records.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn runs_with_syslog_alerting_enabled_without_crashing() {
        // This exercises the alert-enabled code path end to end against
        // the real system (whatever's actually running will almost
        // certainly have nothing at HIGH suspicion severity, so no real
        // alert should fire) -- the point of this test is specifically
        // that turning --alert on, including on a sandbox/CI box with no
        // /dev/log, must never crash the daemon loop itself. The syslog
        // degrade-gracefully behavior itself prints to stderr rather than
        // erroring, which is exercised here too.
        let dir =
            std::env::temp_dir().join(format!("culprit_daemon_alert_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("history.log");

        let config = DaemonConfig {
            history_path: path.clone(),
            interval: Duration::from_millis(10),
            retention: Duration::from_secs(3600),
            alert_mode: Some(AlertMode::Syslog),
        };

        let mut iterations = 0;
        run(&config, || {
            iterations += 1;
            iterations > 3
        });

        assert!(std::fs::read_to_string(&path).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
