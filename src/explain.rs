//! Plain-English one-liners for a process: "pacman (pid 33987): writing
//! 12MB/s to disk, has been running 1h27m". This is the actual
//! differentiator over raw numbers -- it's meant to be the sentence that
//! answers "why is this at the top of the list" without the reader having
//! to interpret a CPU%/rate/duration column themselves.

use crate::metrics::ProcessMetrics;
use crate::suspicious::{SuspicionFinding, SuspicionSignal};
use std::time::Duration;

pub fn format_duration(d: Duration) -> String {
    let total_secs = d.as_secs();
    let h = total_secs / 3600;
    let m = (total_secs % 3600) / 60;
    let s = total_secs % 60;
    if h > 0 {
        format!("{h}h{m:02}m")
    } else if m > 0 {
        format!("{m}m{s:02}s")
    } else {
        format!("{s}s")
    }
}

/// Bytes/sec -> a short human rate string, e.g. `12.3 MB/s`.
pub fn format_rate(bytes_per_sec: f64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    if bytes_per_sec >= GB {
        format!("{:.1} GB/s", bytes_per_sec / GB)
    } else if bytes_per_sec >= MB {
        format!("{:.1} MB/s", bytes_per_sec / MB)
    } else if bytes_per_sec >= KB {
        format!("{:.1} KB/s", bytes_per_sec / KB)
    } else {
        format!("{bytes_per_sec:.0} B/s")
    }
}

/// Kilobytes (as reported by VmRSS) -> a short human size string.
pub fn format_kb(kb: u64) -> String {
    if kb >= 1024 * 1024 {
        format!("{:.1} GB", kb as f64 / (1024.0 * 1024.0))
    } else if kb >= 1024 {
        format!("{:.0} MB", kb as f64 / 1024.0)
    } else {
        format!("{kb} KB")
    }
}

fn header(m: &ProcessMetrics) -> String {
    format!("{} (pid {})", m.display_name(), m.pid)
}

/// One-liner focused on CPU usage, for the top-CPU panel.
pub fn explain_cpu(m: &ProcessMetrics) -> String {
    let pct = m.cpu_percent.unwrap_or(0.0);
    let streak = m
        .high_cpu_streak
        .map(|d| format!(" (sustained for {})", format_duration(d)))
        .unwrap_or_default();
    let age = m
        .process_age
        .map(|d| format!(", running {}", format_duration(d)))
        .unwrap_or_default();
    format!("{}: {pct:.0}% of total system CPU{streak}{age}", header(m))
}

/// One-liner focused on disk I/O, for the top-IO panel.
pub fn explain_io(m: &ProcessMetrics) -> String {
    let read = m.read_bytes_per_sec.unwrap_or(0.0);
    let write = m.write_bytes_per_sec.unwrap_or(0.0);
    let io_desc = if write >= read {
        format!("writing {} to disk", format_rate(write))
    } else {
        format!("reading {} from disk", format_rate(read))
    };
    let age = m
        .process_age
        .map(|d| format!(", has been running {}", format_duration(d)))
        .unwrap_or_default();
    format!("{}: {io_desc}{age}", header(m))
}

/// One-liner focused on memory usage, for the top-mem panel.
pub fn explain_mem(m: &ProcessMetrics) -> String {
    let rss = m.vm_rss_kb.unwrap_or(0);
    format!("{}: using {} of resident memory", header(m), format_kb(rss))
}

/// Dedicated callout for D-state (uninterruptible sleep) processes --
/// usually means stuck waiting on disk, NFS, or a device, and is often the
/// real answer when the system feels frozen despite low CPU readings.
pub fn explain_blocked(m: &ProcessMetrics) -> String {
    format!(
        "{}: blocked in uninterruptible sleep (D state) -- likely waiting on disk or a device",
        header(m)
    )
}

/// Render the signals behind a suspicion finding into a short, honestly
/// hedged sentence. Always prefixed "Possible:" -- this is pattern
/// matching, not a verdict.
pub fn explain_suspicious(f: &SuspicionFinding) -> String {
    let parts: Vec<String> = f
        .signals
        .iter()
        .map(|s| match s {
            SuspicionSignal::DeletedExe => {
                "its executable was deleted from disk while still running".to_string()
            }
            SuspicionSignal::NameMasquerade { claimed, real_exe } => {
                format!("claims to be '{claimed}' but actually runs from {real_exe}")
            }
            SuspicionSignal::SuspiciousExecLocation(path) => {
                format!("runs from {path}, a common malware staging location")
            }
            SuspicionSignal::KnownMinerName => {
                "its name matches a known crypto-miner binary (easily faked)".to_string()
            }
            SuspicionSignal::SustainedHighCpu(d) => {
                format!(
                    "has pegged the CPU continuously for {}",
                    format_duration(*d)
                )
            }
            SuspicionSignal::MiningPortConnection(port) => {
                format!("has an active connection to port {port}, typical of mining pools")
            }
        })
        .collect();

    format!(
        "Possible ({:?} suspicion): {} (pid {}) -- {}",
        f.level,
        f.comm,
        f.pid,
        parts.join("; ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suspicious::SuspicionLevel;

    fn base_metrics() -> ProcessMetrics {
        ProcessMetrics {
            pid: 33987,
            comm: "pacman".into(),
            state: 'R',
            ppid: 1,
            starttime: 0,
            cmdline: vec!["pacman".into()],
            exe_link: Some("/usr/bin/pacman".into()),
            vm_rss_kb: Some(45678),
            socket_inodes: vec![],
            cpu_percent: Some(5.0),
            read_bytes_per_sec: None,
            write_bytes_per_sec: Some(12.0 * 1024.0 * 1024.0),
            high_cpu_streak: None,
            process_age: Some(Duration::from_secs(60 * 60 + 27 * 60)),
        }
    }

    #[test]
    fn format_duration_variants() {
        assert_eq!(format_duration(Duration::from_secs(5)), "5s");
        assert_eq!(format_duration(Duration::from_secs(192)), "3m12s");
        assert_eq!(
            format_duration(Duration::from_secs(60 * 60 + 27 * 60)),
            "1h27m"
        );
    }

    #[test]
    fn format_rate_variants() {
        assert_eq!(format_rate(500.0), "500 B/s");
        assert_eq!(format_rate(2048.0), "2.0 KB/s");
        assert_eq!(format_rate(12.0 * 1024.0 * 1024.0), "12.0 MB/s");
        assert_eq!(format_rate(2.5 * 1024.0 * 1024.0 * 1024.0), "2.5 GB/s");
    }

    #[test]
    fn matches_the_brief_example_sentence_shape() {
        let m = base_metrics();
        let s = explain_io(&m);
        assert_eq!(
            s,
            "pacman (pid 33987): writing 12.0 MB/s to disk, has been running 1h27m"
        );
    }

    #[test]
    fn cpu_explanation_mentions_percent_and_streak() {
        let mut m = base_metrics();
        m.comm = "node".into();
        m.cmdline = vec!["node".into()];
        m.cpu_percent = Some(94.0);
        m.high_cpu_streak = Some(Duration::from_secs(30));
        m.process_age = None;
        let s = explain_cpu(&m);
        assert_eq!(
            s,
            "node (pid 33987): 94% of total system CPU (sustained for 30s)"
        );
    }

    #[test]
    fn blocked_explanation_calls_out_d_state() {
        let m = base_metrics();
        let s = explain_blocked(&m);
        assert!(s.contains("uninterruptible sleep"));
        assert!(s.contains("pacman"));
    }

    #[test]
    fn suspicious_explanation_is_hedged_and_lists_signals() {
        let finding = SuspicionFinding {
            pid: 42,
            comm: "xmrig".into(),
            exe_path: Some("/tmp/.hidden/xmrig".into()),
            signals: vec![
                SuspicionSignal::SuspiciousExecLocation("/tmp/.hidden/xmrig".into()),
                SuspicionSignal::KnownMinerName,
            ],
            score: 3,
            level: SuspicionLevel::Medium,
        };
        let s = explain_suspicious(&finding);
        assert!(s.starts_with("Possible ("));
        assert!(s.contains("xmrig"));
        assert!(s.contains("malware staging location"));
    }
}
