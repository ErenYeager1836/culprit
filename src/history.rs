//! A minimal append-only history log written by `culprit --daemon`, read
//! back by `culprit --analyze-evasion`.
//!
//! Each record is one line of five tab-separated fields: unix timestamp,
//! pid, comm (sanitized so it can never contain a tab or newline), CPU%
//! for that tick (0 if unknown), and whether any "monitor-like" tool (top,
//! htop, ps, culprit itself, etc) was present system-wide at that same
//! tick. The format is deliberately dumb and line-oriented: this file is
//! meant to be appended to forever by a background daemon, so every write
//! has to be cheap and the format has to tolerate a crash mid-write
//! (a truncated last line is simply dropped by the parser, not fatal).

use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq)]
pub struct HistoryRecord {
    pub timestamp_secs: u64,
    pub pid: i32,
    pub comm: String,
    pub cpu_percent: f64,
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

fn sanitize_comm(comm: &str) -> String {
    comm.replace(['\t', '\n', '\r'], "_")
}

pub fn serialize_record(r: &HistoryRecord) -> String {
    format!(
        "{}\t{}\t{}\t{:.2}\t{}\n",
        r.timestamp_secs,
        r.pid,
        sanitize_comm(&r.comm),
        r.cpu_percent,
        if r.monitor_present { 1 } else { 0 }
    )
}

pub fn parse_record(line: &str) -> Option<HistoryRecord> {
    let line = line.trim_end_matches(['\n', '\r']);
    let fields: Vec<&str> = line.split('\t').collect();
    if fields.len() != 5 {
        return None;
    }
    Some(HistoryRecord {
        timestamp_secs: fields[0].parse().ok()?,
        pid: fields[1].parse().ok()?,
        comm: fields[2].to_string(),
        cpu_percent: fields[3].parse().ok()?,
        monitor_present: fields[4] == "1",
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
mod tests {
    use super::*;

    #[test]
    fn roundtrips_a_record() {
        let r = HistoryRecord {
            timestamp_secs: 1_700_000_000,
            pid: 4242,
            comm: "xmrig".into(),
            cpu_percent: 97.5,
            monitor_present: true,
        };
        let line = serialize_record(&r);
        assert_eq!(parse_record(&line), Some(r));
    }

    #[test]
    fn sanitizes_tabs_and_newlines_in_comm_so_parsing_never_breaks() {
        let r = HistoryRecord {
            timestamp_secs: 1,
            pid: 1,
            comm: "weird\tname\nhere".into(),
            cpu_percent: 0.0,
            monitor_present: false,
        };
        let line = serialize_record(&r);
        let parsed = parse_record(&line).unwrap();
        assert_eq!(parsed.comm, "weird_name_here");
    }

    #[test]
    fn truncated_line_is_dropped_not_fatal() {
        assert_eq!(parse_record("1700000000\t42\tfoo"), None);
        assert_eq!(parse_log("1700000000\t42\tfoo\tbad\n"), vec![]);
    }

    #[test]
    fn parse_log_skips_bad_lines_and_keeps_good_ones() {
        let contents = "1700000000\t42\tfoo\t10.00\t0\n\
truncated garbage\n\
1700000001\t42\tfoo\t12.50\t1\n";
        let recs = parse_log(contents);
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
            HistoryRecord {
                timestamp_secs: 100,
                pid: 1,
                comm: "old".into(),
                cpu_percent: 1.0,
                monitor_present: false,
            },
            HistoryRecord {
                timestamp_secs: 200,
                pid: 2,
                comm: "new".into(),
                cpu_percent: 2.0,
                monitor_present: false,
            },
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
