//! A minimal append-only history log written by `culprit --daemon`, read
//! back by `--analyze-evasion`, `--report`, and `--check-new`.
//!
//! Each record is one line of ten tab-separated fields: unix timestamp,
//! pid, starttime (ticks since boot, for PID-reuse-safe identity across a
//! long-running log), comm, exe path (empty string if unreadable), CPU%
//! for that tick, read/write bytes/sec, a suspicion score (0 if the
//! process had no suspicious-heuristic finding that tick), and whether
//! any "monitor-like" tool was present system-wide at that same tick. The
//! format is deliberately dumb and line-oriented: this file is meant to
//! be appended to forever by a background daemon, so every write has to
//! be cheap and the format has to tolerate a crash mid-write (a truncated
//! last line is simply dropped by the parser, not fatal).
//!
//! This one record format backs four different features so the daemon
//! only has to compute everything once per tick: evasion correlation
//! (`evasion.rs`, uses `comm`/`cpu_percent`/`monitor_present`), historical
//! trend reports (`report.rs`, uses the IO rates and `suspicion_score`),
//! and baseline/anomaly detection (`baseline.rs`, uses `exe_path`).

use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq)]
pub struct HistoryRecord {
    pub timestamp_secs: u64,
    pub pid: i32,
    pub starttime: u64,
    pub comm: String,
    /// Cleaned executable path (deleted-marker stripped), or empty string
    /// if it wasn't readable for this process at this tick.
    pub exe_path: String,
    pub cpu_percent: f64,
    pub read_bytes_per_sec: f64,
    pub write_bytes_per_sec: f64,
    /// 0 if the suspicious-process heuristics found nothing for this
    /// process at this tick; otherwise its `SuspicionFinding::score`.
    pub suspicion_score: u32,
    pub monitor_present: bool,
}

/// Processes whose presence marks "a monitoring tool was watching the
/// system during this tick". Deliberately includes `culprit` itself: if
/// something is specifically evading *this* tool when it's run
/// interactively, the daemon's own continuous presence is what catches
/// that, by definition not being one of these.
pub const MONITOR_COMM_NAMES: &[&str] =
    &["top", "htop", "ps", "gtop", "btop", "glances", "culprit"];

pub fn is_monitor_process(comm: &str) -> bool {
    MONITOR_COMM_NAMES.contains(&comm)
}

fn sanitize_field(s: &str) -> String {
    s.replace(['\t', '\n', '\r'], "_")
}

pub fn serialize_record(r: &HistoryRecord) -> String {
    format!(
        "{}\t{}\t{}\t{}\t{}\t{:.2}\t{:.2}\t{:.2}\t{}\t{}\n",
        r.timestamp_secs,
        r.pid,
        r.starttime,
        sanitize_field(&r.comm),
        sanitize_field(&r.exe_path),
        r.cpu_percent,
        r.read_bytes_per_sec,
        r.write_bytes_per_sec,
        r.suspicion_score,
        if r.monitor_present { 1 } else { 0 }
    )
}

/// `f64::from_str` happily accepts "NaN" and "inf". The daemon never writes
/// those, so seeing one means the line is corrupt or was edited by hand;
/// drop it like any other malformed line rather than letting it reach the
/// sorts and averages in `--report`.
fn parse_finite(s: &str) -> Option<f64> {
    s.parse::<f64>().ok().filter(|v| v.is_finite())
}

pub fn parse_record(line: &str) -> Option<HistoryRecord> {
    let line = line.trim_end_matches(['\n', '\r']);
    let fields: Vec<&str> = line.split('\t').collect();
    if fields.len() != 10 {
        return None;
    }
    Some(HistoryRecord {
        timestamp_secs: fields[0].parse().ok()?,
        pid: fields[1].parse().ok()?,
        starttime: fields[2].parse().ok()?,
        comm: fields[3].to_string(),
        exe_path: fields[4].to_string(),
        cpu_percent: parse_finite(fields[5])?,
        read_bytes_per_sec: parse_finite(fields[6])?,
        write_bytes_per_sec: parse_finite(fields[7])?,
        suspicion_score: fields[8].parse().ok()?,
        monitor_present: fields[9] == "1",
    })
}

pub fn parse_log(contents: &str) -> Vec<HistoryRecord> {
    contents.lines().filter_map(parse_record).collect()
}

/// Default location: `$XDG_DATA_HOME/culprit/history.log`, falling back
/// to `~/.local/share/culprit/history.log`.
pub fn default_history_path() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("culprit").join("history.log");
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    PathBuf::from(home)
        .join(".local")
        .join("share")
        .join("culprit")
        .join("history.log")
}

pub fn append_records(path: &Path, records: &[HistoryRecord]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    for r in records {
        f.write_all(serialize_record(r).as_bytes())?;
    }
    f.flush()
}

/// Rewrite the log keeping only records at or after `cutoff_secs`. Used by
/// the daemon periodically so the file doesn't grow unbounded over a
/// continuous run.
pub fn prune_older_than(path: &Path, cutoff_secs: u64) -> std::io::Result<()> {
    let contents = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let kept: String = contents
        .lines()
        .filter(|line| {
            parse_record(line)
                .map(|r| r.timestamp_secs >= cutoff_secs)
                .unwrap_or(false)
        })
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(path, kept)
}

#[cfg(test)]
pub mod test_support {
    //! Shared fixture helper for the several modules (evasion, report,
    //! baseline) that all test against synthetic `HistoryRecord`s. Kept
    //! here rather than duplicated per-module.
    use super::HistoryRecord;

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        ts: u64,
        pid: i32,
        starttime: u64,
        comm: &str,
        exe_path: &str,
        cpu_percent: f64,
        read_bps: f64,
        write_bps: f64,
        suspicion_score: u32,
        monitor_present: bool,
    ) -> HistoryRecord {
        HistoryRecord {
            timestamp_secs: ts,
            pid,
            starttime,
            comm: comm.to_string(),
            exe_path: exe_path.to_string(),
            cpu_percent,
            read_bytes_per_sec: read_bps,
            write_bytes_per_sec: write_bps,
            suspicion_score,
            monitor_present,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::record;
    use super::*;

    #[test]
    fn roundtrips_a_record() {
        let r = record(
            1_700_000_000,
            4242,
            999,
            "xmrig",
            "/tmp/.x/xmrig",
            97.5,
            0.0,
            0.0,
            6,
            true,
        );
        let line = serialize_record(&r);
        assert_eq!(parse_record(&line), Some(r));
    }

    #[test]
    fn sanitizes_tabs_and_newlines_in_comm_and_exe_so_parsing_never_breaks() {
        let r = record(
            1,
            1,
            1,
            "weird\tname\nhere",
            "/weird\tpath\n",
            0.0,
            0.0,
            0.0,
            0,
            false,
        );
        let line = serialize_record(&r);
        let parsed = parse_record(&line).unwrap();
        assert_eq!(parsed.comm, "weird_name_here");
        assert_eq!(parsed.exe_path, "/weird_path_");
    }

    #[test]
    fn truncated_line_is_dropped_not_fatal() {
        assert_eq!(parse_record("1700000000\t42\tfoo"), None);
        assert_eq!(parse_log("1700000000\t42\tfoo\tbad\n"), vec![]);
    }

    #[test]
    fn parse_log_skips_bad_lines_and_keeps_good_ones() {
        let good1 = serialize_record(&record(
            1_700_000_000,
            42,
            1,
            "foo",
            "",
            10.0,
            0.0,
            0.0,
            0,
            false,
        ));
        let good2 = serialize_record(&record(
            1_700_000_001,
            42,
            1,
            "foo",
            "",
            12.5,
            0.0,
            0.0,
            0,
            true,
        ));
        let contents = format!("{good1}truncated garbage\n{good2}");
        let recs = parse_log(&contents);
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[1].cpu_percent, 12.5);
        assert!(recs[1].monitor_present);
    }

    #[test]
    fn recognizes_monitor_like_names() {
        assert!(is_monitor_process("htop"));
        assert!(is_monitor_process("culprit"));
        assert!(!is_monitor_process("firefox"));
    }

    #[test]
    fn append_and_prune_roundtrip_via_real_tmp_file() {
        let dir = std::env::temp_dir().join(format!("culprit_hist_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("history.log");

        let records = vec![
            record(100, 1, 1, "old", "/usr/bin/old", 1.0, 0.0, 0.0, 0, false),
            record(200, 2, 2, "new", "/usr/bin/new", 2.0, 0.0, 0.0, 0, false),
        ];
        append_records(&path, &records).unwrap();
        let read_back = parse_log(&std::fs::read_to_string(&path).unwrap());
        assert_eq!(read_back, records);

        prune_older_than(&path, 150).unwrap();
        let after_prune = parse_log(&std::fs::read_to_string(&path).unwrap());
        assert_eq!(after_prune.len(), 1);
        assert_eq!(after_prune[0].comm, "new");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
