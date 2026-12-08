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

use crate::collector::Sampler;
use crate::history::{self, HistoryRecord};
use crate::suspicious;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub struct DaemonConfig {
    pub history_path: PathBuf,
    pub interval: Duration,
    pub retention: Duration,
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
        let suspicion_by_pid: HashMap<i32, u32> = metrics
            .iter()
            .filter_map(|m| suspicious::evaluate(m, &tcp_sockets, home_dir.as_deref()))
            .map(|f| (f.pid, f.score))
            .collect();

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

    #[test]
    fn runs_a_bounded_number_of_ticks_and_writes_history() {
        let dir = std::env::temp_dir().join(format!("culprit_daemon_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("history.log");

        let config = DaemonConfig {
            history_path: path.clone(),
            interval: Duration::from_millis(10),
            retention: Duration::from_secs(3600),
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
}
