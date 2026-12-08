//! `--check-new`: generalizes past the hardcoded miner-name list in
//! `suspicious.rs` by using the daemon's accumulated history as a
//! baseline. A process whose executable path has *never* appeared in
//! recorded history before is "new" in a way that matters far more when
//! it's *also* independently flagged by the existing suspicious
//! heuristics (deleted-exe, masquerade, staging location) -- that
//! combination catches novel threats that don't match any hardcoded name,
//! which a name-list can never do by construction.
//!
//! Like `evasion.rs`'s monitor-episode gate, this needs a credible amount
//! of history before "never seen before" means anything: on a freshly
//! started daemon, *everything* is new. The honesty pattern is the same:
//! say so explicitly and refuse to make the claim rather than silently
//! producing noise.

use crate::history::HistoryRecord;
use crate::metrics::ProcessMetrics;
use crate::proc::exe;
use std::collections::HashSet;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct BaselineParams {
    /// Minimum observed wall-clock span of history required before
    /// making any "never seen before" claim at all.
    pub min_history: Duration,
    /// ...and a minimum number of distinct recorded sampling ticks, in
    /// case the span requirement is met but the log is extremely sparse
    /// (e.g. a daemon that kept crashing and restarting).
    pub min_samples: usize,
}

impl Default for BaselineParams {
    fn default() -> Self {
        BaselineParams {
            min_history: Duration::from_secs(24 * 3600),
            min_samples: 20,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct InsufficientHistory {
    pub observed_span_secs: u64,
    pub required_span_secs: u64,
    pub distinct_samples: usize,
    pub required_samples: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NewBinaryFinding {
    pub pid: i32,
    pub comm: String,
    pub exe_path: String,
    /// True if the existing suspicious-process heuristics *also*
    /// independently flag this process right now -- "never seen before
    /// AND already looks suspicious" is a much stronger combined signal
    /// than either alone, and is surfaced first.
    pub also_suspicious: bool,
}

/// Every distinct non-empty executable path that has ever appeared in
/// recorded history.
pub fn known_paths(history: &[HistoryRecord]) -> HashSet<&str> {
    history
        .iter()
        .map(|r| r.exe_path.as_str())
        .filter(|p| !p.is_empty())
        .collect()
}

fn observed_span_and_samples(history: &[HistoryRecord]) -> (u64, usize) {
    if history.is_empty() {
        return (0, 0);
    }
    let min_ts = history.iter().map(|r| r.timestamp_secs).min().unwrap();
    let max_ts = history.iter().map(|r| r.timestamp_secs).max().unwrap();
    let distinct: HashSet<u64> = history.iter().map(|r| r.timestamp_secs).collect();
    (max_ts - min_ts, distinct.len())
}

/// Cross-reference currently-running processes against the history
/// baseline. Returns `Err(InsufficientHistory)` rather than a possibly-
/// noisy result if the daemon hasn't been watching long enough yet.
pub fn check_new_binaries(
    history: &[HistoryRecord],
    current: &[ProcessMetrics],
    current_suspicious_pids: &HashSet<i32>,
    params: &BaselineParams,
) -> Result<Vec<NewBinaryFinding>, InsufficientHistory> {
    let (observed_span_secs, distinct_samples) = observed_span_and_samples(history);
    if observed_span_secs < params.min_history.as_secs() || distinct_samples < params.min_samples {
        return Err(InsufficientHistory {
            observed_span_secs,
            required_span_secs: params.min_history.as_secs(),
            distinct_samples,
            required_samples: params.min_samples,
        });
    }

    let known = known_paths(history);
    let mut findings: Vec<NewBinaryFinding> = current
        .iter()
        .filter_map(|m| {
            let path = m.exe_link.as_deref().map(exe::strip_deleted_suffix)?;
            if path.is_empty() || known.contains(path) {
                return None;
            }
            Some(NewBinaryFinding {
                pid: m.pid,
                comm: m.comm.clone(),
                exe_path: path.to_string(),
                also_suspicious: current_suspicious_pids.contains(&m.pid),
            })
        })
        .collect();

    // Strongest combined signal first.
    findings.sort_by(|a, b| {
        b.also_suspicious
            .cmp(&a.also_suspicious)
            .then_with(|| a.exe_path.cmp(&b.exe_path))
    });
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::test_support::record;

    fn metric(pid: i32, comm: &str, exe: &str) -> ProcessMetrics {
        ProcessMetrics {
            pid,
            comm: comm.into(),
            state: 'R',
            ppid: 1,
            starttime: 0,
            cmdline: vec![comm.into()],
            exe_link: Some(exe.into()),
            vm_rss_kb: Some(1000),
            socket_inodes: vec![],
            cpu_percent: Some(1.0),
            read_bytes_per_sec: None,
            write_bytes_per_sec: None,
            high_cpu_streak: None,
            process_age: None,
        }
    }

    /// 25 hours of history, one record every hour (26 distinct ticks),
    /// always the same two "known" binaries -- comfortably past the
    /// default 24h / 20-sample gate.
    fn sufficient_history() -> Vec<HistoryRecord> {
        (0..26)
            .map(|h| {
                let ts = h * 3600;
                record(
                    ts,
                    1,
                    1,
                    "known-a",
                    "/usr/bin/known-a",
                    1.0,
                    0.0,
                    0.0,
                    0,
                    false,
                )
            })
            .chain((0..26).map(|h| {
                let ts = h * 3600;
                record(
                    ts,
                    2,
                    2,
                    "known-b",
                    "/usr/bin/known-b",
                    1.0,
                    0.0,
                    0.0,
                    0,
                    false,
                )
            }))
            .collect()
    }

    #[test]
    fn previously_seen_path_is_not_flagged() {
        let history = sufficient_history();
        let current = vec![metric(1, "known-a", "/usr/bin/known-a")];
        let findings = check_new_binaries(
            &history,
            &current,
            &HashSet::new(),
            &BaselineParams::default(),
        )
        .unwrap();
        assert!(findings.is_empty());
    }

    #[test]
    fn never_seen_path_is_flagged() {
        let history = sufficient_history();
        let current = vec![metric(99, "newthing", "/opt/never/seen/newthing")];
        let findings = check_new_binaries(
            &history,
            &current,
            &HashSet::new(),
            &BaselineParams::default(),
        )
        .unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].exe_path, "/opt/never/seen/newthing");
        assert!(!findings[0].also_suspicious);
    }

    #[test]
    fn combo_of_new_and_suspicious_is_flagged_and_sorted_first() {
        let history = sufficient_history();
        let current = vec![
            metric(50, "boring-new", "/opt/boring/new-tool"),
            metric(99, "evil", "/tmp/.hidden/evil"),
        ];
        let suspicious_pids: HashSet<i32> = [99].into_iter().collect();
        let findings = check_new_binaries(
            &history,
            &current,
            &suspicious_pids,
            &BaselineParams::default(),
        )
        .unwrap();
        assert_eq!(findings.len(), 2);
        assert!(findings[0].also_suspicious);
        assert_eq!(findings[0].exe_path, "/tmp/.hidden/evil");
        assert!(!findings[1].also_suspicious);
    }

    #[test]
    fn insufficient_history_span_refuses_to_claim_anything() {
        // Only 2 hours of history -- well under the 24h default.
        let history: Vec<HistoryRecord> = (0..8)
            .map(|i| {
                record(
                    i * 900,
                    1,
                    1,
                    "known-a",
                    "/usr/bin/known-a",
                    1.0,
                    0.0,
                    0.0,
                    0,
                    false,
                )
            })
            .collect();
        let current = vec![metric(99, "newthing", "/opt/never/seen/newthing")];
        let err = check_new_binaries(
            &history,
            &current,
            &HashSet::new(),
            &BaselineParams::default(),
        )
        .unwrap_err();
        assert!(err.observed_span_secs < err.required_span_secs);
    }

    #[test]
    fn insufficient_sample_count_refuses_even_with_a_long_span() {
        // A 30-hour span but only 2 actual samples (e.g. a daemon that
        // mostly wasn't running) -- span alone isn't enough.
        let history = vec![
            record(
                0,
                1,
                1,
                "known-a",
                "/usr/bin/known-a",
                1.0,
                0.0,
                0.0,
                0,
                false,
            ),
            record(
                30 * 3600,
                1,
                1,
                "known-a",
                "/usr/bin/known-a",
                1.0,
                0.0,
                0.0,
                0,
                false,
            ),
        ];
        let current = vec![metric(99, "newthing", "/opt/never/seen/newthing")];
        let params = BaselineParams::default();
        let err = check_new_binaries(&history, &current, &HashSet::new(), &params).unwrap_err();
        assert!(err.distinct_samples < err.required_samples);
    }

    #[test]
    fn empty_history_is_insufficient_not_a_crash() {
        let current = vec![metric(1, "x", "/usr/bin/x")];
        let err = check_new_binaries(&[], &current, &HashSet::new(), &BaselineParams::default())
            .unwrap_err();
        assert_eq!(err.observed_span_secs, 0);
        assert_eq!(err.distinct_samples, 0);
    }
}
