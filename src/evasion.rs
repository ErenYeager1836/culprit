//! Correlational detector for "this process goes quiet specifically while
//! a monitoring tool is running, then resumes after it closes" -- a real
//! evasion technique used by some rootkits/miners/cheats that watch for
//! `top`/`htop`/`ps`/Task-Manager-style tools and suppress their activity
//! while one is open.
//!
//! This can only ever work against *history the daemon already recorded*
//! (`culprit --daemon`, logging to `history.log` continuously) -- a single
//! on-demand snapshot cannot catch an adversary that hides specifically
//! during on-demand snapshots, by definition. See the README for the full
//! honesty section on this feature's limits (requires the daemon to have
//! already been running before the evasive behavior happened; cannot
//! defeat an adversary sophisticated enough to detect `culprit`'s own
//! daemon; correlation is not causation, especially with few data points).

use crate::history::HistoryRecord;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq)]
pub struct EvasionFinding {
    pub comm: String,
    /// Fraction of ticks outside any monitor-present window where this
    /// process was active (cpu% above the activity threshold).
    pub active_fraction_outside_monitor: f64,
    /// Same, but restricted to ticks *during* a monitor-present window.
    pub active_fraction_during_monitor: f64,
    /// How many distinct monitor-open/close episodes were observed in the
    /// history used for this analysis. Flags require a minimum here so a
    /// single coincidental quiet moment can't trigger a finding.
    pub monitor_episodes_observed: usize,
}

#[derive(Debug, Clone)]
pub struct EvasionParams {
    /// CPU% above which a tick counts as "this process was active".
    pub active_cpu_threshold: f64,
    /// Need to have observed at least this many separate monitor-present
    /// episodes before any finding is considered meaningful.
    pub min_episodes: usize,
    /// A process must be active less than this fraction of monitor-window
    /// ticks to be considered "goes quiet when watched".
    pub max_active_fraction_during: f64,
    /// ...and active at least this fraction of ticks outside any monitor
    /// window, i.e. it's not just generally idle.
    pub min_active_fraction_outside: f64,
    /// The gap between the outside and during fractions must be at least
    /// this large -- guards against flagging a process whose activity
    /// level is merely a *little* lower while watched, which is well
    /// within normal noise.
    pub min_gap: f64,
}

impl Default for EvasionParams {
    fn default() -> Self {
        EvasionParams {
            active_cpu_threshold: 1.0,
            min_episodes: 3,
            max_active_fraction_during: 0.1,
            min_active_fraction_outside: 0.5,
            min_gap: 0.4,
        }
    }
}

/// Collapse a timeline of (timestamp, monitor_present) pairs (already
/// deduplicated by timestamp) into a count of contiguous monitor-present
/// episodes.
fn count_monitor_episodes(timeline: &[(u64, bool)]) -> usize {
    let mut episodes = 0;
    let mut in_episode = false;
    for &(_, present) in timeline {
        if present && !in_episode {
            episodes += 1;
            in_episode = true;
        } else if !present {
            in_episode = false;
        }
    }
    episodes
}

pub fn detect_evasion(records: &[HistoryRecord], params: &EvasionParams) -> Vec<EvasionFinding> {
    // Build the sampling calendar: every distinct tick the daemon took,
    // and whether a monitor was present at that tick.
    let mut monitor_by_tick: HashMap<u64, bool> = HashMap::new();
    for r in records {
        monitor_by_tick
            .entry(r.timestamp_secs)
            .or_insert(r.monitor_present);
    }
    let mut timeline: Vec<(u64, bool)> = monitor_by_tick.into_iter().collect();
    timeline.sort_by_key(|(ts, _)| *ts);

    let monitor_ticks: HashSet<u64> = timeline
        .iter()
        .filter(|(_, present)| *present)
        .map(|(ts, _)| *ts)
        .collect();
    let non_monitor_ticks: HashSet<u64> = timeline
        .iter()
        .filter(|(_, present)| !*present)
        .map(|(ts, _)| *ts)
        .collect();
    let episodes = count_monitor_episodes(&timeline);

    if episodes < params.min_episodes || monitor_ticks.is_empty() || non_monitor_ticks.is_empty() {
        return Vec::new();
    }

    // Per-comm: which ticks was it actively using CPU on?
    let mut active_ticks_by_comm: HashMap<&str, HashSet<u64>> = HashMap::new();
    for r in records {
        if r.cpu_percent >= params.active_cpu_threshold {
            active_ticks_by_comm
                .entry(r.comm.as_str())
                .or_default()
                .insert(r.timestamp_secs);
        }
    }

    let mut findings = Vec::new();
    for (comm, active_ticks) in &active_ticks_by_comm {
        let during =
            monitor_ticks.intersection(active_ticks).count() as f64 / monitor_ticks.len() as f64;
        let outside = non_monitor_ticks.intersection(active_ticks).count() as f64
            / non_monitor_ticks.len() as f64;

        if during <= params.max_active_fraction_during
            && outside >= params.min_active_fraction_outside
            && (outside - during) >= params.min_gap
        {
            findings.push(EvasionFinding {
                comm: comm.to_string(),
                active_fraction_outside_monitor: outside,
                active_fraction_during_monitor: during,
                monitor_episodes_observed: episodes,
            });
        }
    }
    findings.sort_by(|a, b| a.comm.cmp(&b.comm));
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a synthetic timeline: ticks 0..n, with monitor windows
    /// active during the given ranges (inclusive).
    fn build_records(
        n: u64,
        monitor_windows: &[(u64, u64)],
        comm: &str,
        active_at: impl Fn(u64, bool) -> bool,
    ) -> Vec<HistoryRecord> {
        (0..n)
            .map(|t| {
                let monitor_present = monitor_windows.iter().any(|(s, e)| t >= *s && t <= *e);
                let cpu = if active_at(t, monitor_present) {
                    80.0
                } else {
                    0.0
                };
                crate::history::test_support::record(
                    t,
                    999,
                    1,
                    comm,
                    "",
                    cpu,
                    0.0,
                    0.0,
                    0,
                    monitor_present,
                )
            })
            .collect()
    }

    const WINDOWS: &[(u64, u64)] = &[(10, 19), (40, 49), (70, 79)];

    #[test]
    fn flags_process_that_goes_quiet_exactly_during_monitor_windows() {
        // Active every tick EXCEPT during the three monitor windows --
        // the textbook evasion pattern.
        let records = build_records(120, WINDOWS, "evader", |_, monitor_present| {
            !monitor_present
        });
        let findings = detect_evasion(&records, &EvasionParams::default());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].comm, "evader");
        assert_eq!(findings[0].monitor_episodes_observed, 3);
        assert!(findings[0].active_fraction_outside_monitor > 0.9);
        assert!(findings[0].active_fraction_during_monitor < 0.1);
    }

    #[test]
    fn does_not_flag_a_process_thats_steady_regardless_of_monitor() {
        // Active at every tick, monitor or not -- totally normal
        // behavior, must never be flagged.
        let records = build_records(120, WINDOWS, "steady", |_, _| true);
        let findings = detect_evasion(&records, &EvasionParams::default());
        assert!(findings.is_empty());
    }

    #[test]
    fn does_not_flag_coincidental_bursty_overlap() {
        // Active on a periodic schedule unrelated to the monitor windows
        // (every 3rd tick) -- some ticks happen to coincide with a
        // monitor window by chance, but the during/outside fractions end
        // up close to each other, not a clean "quiet exactly when
        // watched" split.
        let records = build_records(120, WINDOWS, "bursty", |t, _| t % 3 == 0);
        let findings = detect_evasion(&records, &EvasionParams::default());
        assert!(
            findings.is_empty(),
            "bursty-but-uncorrelated process must not be flagged: {findings:?}"
        );
    }

    #[test]
    fn requires_minimum_episode_count() {
        // Same clean "quiet when watched" pattern, but only a single
        // monitor episode in the whole history -- too little data to
        // conclude anything, must not be flagged.
        let one_window = &[(10u64, 19u64)];
        let records = build_records(30, one_window, "evader", |_, monitor_present| {
            !monitor_present
        });
        let findings = detect_evasion(&records, &EvasionParams::default());
        assert!(findings.is_empty());
    }
}
