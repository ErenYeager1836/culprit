//! `--report [--since 24h] [--json]`: turns the daemon's history log into
//! a retrospective summary instead of only feeding the evasion
//! correlator. The key value-add over the live TUI/`--oneshot`: this can
//! surface suspicious findings and resource hogs for processes that have
//! *already exited* by the time you go looking -- a one-off snapshot can
//! never show you that a miner ran for twenty minutes and then killed
//! itself before you opened a terminal, but the history log already
//! recorded it.

use crate::history::HistoryRecord;
use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CommSummary {
    pub comm: String,
    pub avg_cpu_percent: f64,
    /// Approximate -- see `TrendReport`'s doc comment on why this is an
    /// estimate, not an exact accounting.
    pub approx_total_io_bytes: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SuspiciousWindowFinding {
    pub pid: i32,
    pub starttime: u64,
    pub comm: String,
    pub exe_path: String,
    pub max_score: u32,
    pub first_seen_secs: u64,
    pub last_seen_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TrendReport {
    pub record_count: usize,
    pub distinct_tick_count: usize,
    pub observed_span_secs: u64,
    /// Estimated from the gaps between distinct recorded tick
    /// timestamps. Used to turn a rate (bytes/sec, cpu%) into an
    /// approximate total over the window -- "approximate" because a gap
    /// in the log (daemon restart, machine asleep) would make real
    /// per-tick intervals uneven, and this assumes they're roughly
    /// uniform. Good enough for "which process hogged the most IO this
    /// week", not sufficient for billing-grade accounting.
    pub avg_sample_interval_secs: f64,
    pub top_avg_cpu: Vec<CommSummary>,
    pub top_total_io: Vec<CommSummary>,
    /// Every distinct process instance that had any nonzero suspicion
    /// score at any point in the window, including ones no longer
    /// running now -- this is the retrospective value-add `--report` has
    /// over a live snapshot.
    pub suspicious_during_window: Vec<SuspiciousWindowFinding>,
    /// Unicode-block sparkline of overall system CPU utilization across
    /// the window, derived by summing every process's cpu_percent within
    /// each tick (cpu_percent is already "% of total system capacity",
    /// so the sum across all processes in one tick approximates total
    /// utilization for that tick).
    pub cpu_sparkline: String,
}

const SPARKLINE_BLOCKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

/// Bucket `values` into at most `buckets` equal-width segments, average
/// each, and map the 0-100 average onto one of 8 unicode block
/// characters. Pure and independently testable from anything
/// history-specific.
pub fn sparkline(values: &[f64], buckets: usize) -> String {
    if values.is_empty() || buckets == 0 {
        return String::new();
    }
    let buckets = buckets.min(values.len()).max(1);
    let chunk_size = (values.len() as f64 / buckets as f64).ceil() as usize;
    let mut out = String::with_capacity(buckets);
    let mut start = 0;
    while start < values.len() {
        let end = (start + chunk_size).min(values.len());
        let slice = &values[start..end];
        let avg = slice.iter().sum::<f64>() / slice.len() as f64;
        let clamped = avg.clamp(0.0, 100.0);
        let idx = ((clamped / 100.0) * (SPARKLINE_BLOCKS.len() - 1) as f64).round() as usize;
        out.push(SPARKLINE_BLOCKS[idx.min(SPARKLINE_BLOCKS.len() - 1)]);
        start = end;
    }
    out
}

pub fn build_report(records: &[HistoryRecord], top_n: usize) -> Option<TrendReport> {
    if records.is_empty() {
        return None;
    }

    let min_ts = records.iter().map(|r| r.timestamp_secs).min().unwrap();
    let max_ts = records.iter().map(|r| r.timestamp_secs).max().unwrap();
    let observed_span_secs = max_ts - min_ts;

    let mut tick_sums: HashMap<u64, f64> = HashMap::new();
    for r in records {
        *tick_sums.entry(r.timestamp_secs).or_insert(0.0) += r.cpu_percent;
    }
    let distinct_tick_count = tick_sums.len();
    let avg_sample_interval_secs = if distinct_tick_count > 1 {
        observed_span_secs as f64 / (distinct_tick_count - 1) as f64
    } else {
        0.0
    };

    let mut sorted_ticks: Vec<(u64, f64)> = tick_sums.into_iter().collect();
    sorted_ticks.sort_by_key(|(ts, _)| *ts);
    let cpu_values: Vec<f64> = sorted_ticks.iter().map(|(_, v)| *v).collect();
    let cpu_sparkline = sparkline(&cpu_values, 24);

    struct Accum {
        cpu_sum: f64,
        cpu_count: usize,
        io_rate_sum: f64,
    }
    let mut by_comm: HashMap<&str, Accum> = HashMap::new();
    for r in records {
        let a = by_comm.entry(r.comm.as_str()).or_insert(Accum {
            cpu_sum: 0.0,
            cpu_count: 0,
            io_rate_sum: 0.0,
        });
        a.cpu_sum += r.cpu_percent;
        a.cpu_count += 1;
        a.io_rate_sum += r.read_bytes_per_sec + r.write_bytes_per_sec;
    }

    let mut top_avg_cpu: Vec<CommSummary> = by_comm
        .iter()
        .map(|(comm, a)| CommSummary {
            comm: comm.to_string(),
            avg_cpu_percent: a.cpu_sum / a.cpu_count as f64,
            approx_total_io_bytes: a.io_rate_sum * avg_sample_interval_secs,
        })
        .collect();
    top_avg_cpu.sort_by(|a, b| b.avg_cpu_percent.partial_cmp(&a.avg_cpu_percent).unwrap());
    top_avg_cpu.truncate(top_n);

    let mut top_total_io: Vec<CommSummary> = by_comm
        .iter()
        .map(|(comm, a)| CommSummary {
            comm: comm.to_string(),
            avg_cpu_percent: a.cpu_sum / a.cpu_count as f64,
            approx_total_io_bytes: a.io_rate_sum * avg_sample_interval_secs,
        })
        .collect();
    top_total_io.sort_by(|a, b| {
        b.approx_total_io_bytes
            .partial_cmp(&a.approx_total_io_bytes)
            .unwrap()
    });
    top_total_io.truncate(top_n);

    struct SuspAccum {
        comm: String,
        exe_path: String,
        max_score: u32,
        first_seen: u64,
        last_seen: u64,
    }
    let mut susp_by_key: HashMap<(i32, u64), SuspAccum> = HashMap::new();
    for r in records.iter().filter(|r| r.suspicion_score > 0) {
        let entry = susp_by_key
            .entry((r.pid, r.starttime))
            .or_insert(SuspAccum {
                comm: r.comm.clone(),
                exe_path: r.exe_path.clone(),
                max_score: 0,
                first_seen: r.timestamp_secs,
                last_seen: r.timestamp_secs,
            });
        entry.max_score = entry.max_score.max(r.suspicion_score);
        entry.first_seen = entry.first_seen.min(r.timestamp_secs);
        entry.last_seen = entry.last_seen.max(r.timestamp_secs);
        if entry.exe_path.is_empty() && !r.exe_path.is_empty() {
            entry.exe_path = r.exe_path.clone();
        }
    }
    let mut suspicious_during_window: Vec<SuspiciousWindowFinding> = susp_by_key
        .into_iter()
        .map(|((pid, starttime), a)| SuspiciousWindowFinding {
            pid,
            starttime,
            comm: a.comm,
            exe_path: a.exe_path,
            max_score: a.max_score,
            first_seen_secs: a.first_seen,
            last_seen_secs: a.last_seen,
        })
        .collect();
    suspicious_during_window.sort_by_key(|f| std::cmp::Reverse(f.max_score));

    Some(TrendReport {
        record_count: records.len(),
        distinct_tick_count,
        observed_span_secs,
        avg_sample_interval_secs,
        top_avg_cpu,
        top_total_io,
        suspicious_during_window,
        cpu_sparkline,
    })
}

pub fn render_text(report: &TrendReport, since_label: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "=== Trend Report (last {since_label}, {} records across {} ticks) ===\n",
        report.record_count, report.distinct_tick_count
    ));
    out.push_str(&format!(
        "Overall system CPU utilization: {}\n\n",
        if report.cpu_sparkline.is_empty() {
            "(not enough data)".to_string()
        } else {
            report.cpu_sparkline.clone()
        }
    ));

    out.push_str("--- Top average CPU% ---\n");
    for c in &report.top_avg_cpu {
        out.push_str(&format!(
            "{}: averaged {:.0}% of total system CPU\n",
            c.comm, c.avg_cpu_percent
        ));
    }

    out.push_str("\n--- Top total disk I/O (approximate) ---\n");
    for c in &report.top_total_io {
        out.push_str(&format!(
            "{}: approx {} total over the window\n",
            c.comm,
            crate::explain::format_kb((c.approx_total_io_bytes / 1024.0) as u64)
        ));
    }

    out.push_str("\n--- Suspicious findings during this window ---\n");
    if report.suspicious_during_window.is_empty() {
        out.push_str("(none)\n");
    } else {
        for f in &report.suspicious_during_window {
            out.push_str(&format!(
                "{} (pid {}, {}) -- max suspicion score {} (first seen, last seen within window)\n",
                f.comm,
                f.pid,
                if f.exe_path.is_empty() {
                    "exe unknown".to_string()
                } else {
                    f.exe_path.clone()
                },
                f.max_score
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::test_support::record;

    #[test]
    fn sparkline_all_zero_is_flat_bottom() {
        let values = vec![0.0; 10];
        let s = sparkline(&values, 5);
        assert_eq!(s, "▁▁▁▁▁");
    }

    #[test]
    fn sparkline_all_max_is_flat_top() {
        let values = vec![100.0; 10];
        let s = sparkline(&values, 5);
        assert_eq!(s, "█████");
    }

    #[test]
    fn sparkline_ramp_increases() {
        let values: Vec<f64> = (0..8).map(|i| i as f64 * 100.0 / 7.0).collect();
        let s = sparkline(&values, 8);
        let chars: Vec<char> = s.chars().collect();
        // Each bucket's average should be non-decreasing along a ramp.
        for i in 1..chars.len() {
            let prev_idx = SPARKLINE_BLOCKS
                .iter()
                .position(|c| *c == chars[i - 1])
                .unwrap();
            let cur_idx = SPARKLINE_BLOCKS
                .iter()
                .position(|c| *c == chars[i])
                .unwrap();
            assert!(cur_idx >= prev_idx);
        }
    }

    #[test]
    fn build_report_none_on_empty_history() {
        assert_eq!(build_report(&[], 5), None);
    }

    #[test]
    fn build_report_ranks_by_avg_cpu_and_total_io() {
        let records = vec![
            record(0, 1, 1, "hog", "/usr/bin/hog", 80.0, 0.0, 0.0, 0, false),
            record(10, 1, 1, "hog", "/usr/bin/hog", 80.0, 0.0, 0.0, 0, false),
            record(0, 2, 2, "quiet", "/usr/bin/quiet", 1.0, 0.0, 0.0, 0, false),
            record(10, 2, 2, "quiet", "/usr/bin/quiet", 1.0, 0.0, 0.0, 0, false),
            record(
                0,
                3,
                3,
                "writer",
                "/usr/bin/writer",
                0.0,
                0.0,
                10_000_000.0,
                0,
                false,
            ),
            record(
                10,
                3,
                3,
                "writer",
                "/usr/bin/writer",
                0.0,
                0.0,
                10_000_000.0,
                0,
                false,
            ),
        ];
        let report = build_report(&records, 2).unwrap();
        assert_eq!(report.top_avg_cpu[0].comm, "hog");
        assert_eq!(report.top_total_io[0].comm, "writer");
        assert!(report.top_total_io[0].approx_total_io_bytes > 0.0);
    }

    #[test]
    fn build_report_surfaces_suspicious_findings_even_for_exited_processes() {
        // A process that was suspicious at some point in the window but
        // isn't necessarily "currently running" by the time someone runs
        // --report -- the retrospective value-add over a live snapshot.
        let records = vec![
            record(0, 99, 5, "miner", "/tmp/.x/miner", 95.0, 0.0, 0.0, 6, false),
            record(
                10,
                99,
                5,
                "miner",
                "/tmp/.x/miner",
                97.0,
                0.0,
                0.0,
                8,
                false,
            ),
            record(
                0,
                1,
                1,
                "normal",
                "/usr/bin/normal",
                5.0,
                0.0,
                0.0,
                0,
                false,
            ),
        ];
        let report = build_report(&records, 5).unwrap();
        assert_eq!(report.suspicious_during_window.len(), 1);
        let f = &report.suspicious_during_window[0];
        assert_eq!(f.comm, "miner");
        assert_eq!(f.max_score, 8);
        assert_eq!(f.first_seen_secs, 0);
        assert_eq!(f.last_seen_secs, 10);
    }

    #[test]
    fn render_text_handles_empty_sections_gracefully() {
        let records = vec![record(
            0,
            1,
            1,
            "only",
            "/usr/bin/only",
            5.0,
            0.0,
            0.0,
            0,
            false,
        )];
        let report = build_report(&records, 5).unwrap();
        let text = render_text(&report, "24h");
        assert!(text.contains("Trend Report"));
        assert!(text.contains("(none)"));
    }
}
