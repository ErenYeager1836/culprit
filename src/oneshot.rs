//! `--oneshot` mode: take one real sample pair, print a single plain-text
//! (or `--json`) ranked snapshot, and exit. This is what scripting/CI/
//! piping use, and what the integration test exercises -- it's real
//! `culprit` output, not a mocked code path.

use crate::collector::Sampler;
use crate::evasion::EvasionFinding;
use crate::explain;
use crate::hidden::{self, OrphanSocketReport};
use crate::metrics::ProcessMetrics;
use crate::proc::fd;
use crate::rank;
use crate::suspicious::{self, SuspicionFinding};
use serde::Serialize;
use std::collections::HashSet;
use std::time::Duration;

pub struct Snapshot {
    pub metrics: Vec<ProcessMetrics>,
    pub suspicious: Vec<SuspicionFinding>,
    pub orphan_sockets: OrphanSocketReport,
}

/// Take two real samples `interval` apart (the first sample alone has no
/// rate data at all) and compute everything -- rankings and suspicion
/// findings -- from the second.
pub fn take_snapshot(interval: Duration) -> Snapshot {
    let mut sampler = Sampler::default();
    sampler.tick();
    std::thread::sleep(interval);
    let metrics = sampler.tick();

    let tcp_sockets = crate::process::read_tcp_sockets();
    let home_dir = std::env::var("HOME").ok();

    let suspicious: Vec<SuspicionFinding> = metrics
        .iter()
        .filter_map(|m| suspicious::evaluate(m, &tcp_sockets, home_dir.as_deref()))
        .collect();

    let mut claimed: HashSet<u64> = HashSet::new();
    let mut permission_gaps = 0usize;
    for m in &metrics {
        if m.socket_inodes.is_empty() && !fd::fd_dir_accessible(m.pid) {
            permission_gaps += 1;
        }
        claimed.extend(&m.socket_inodes);
    }
    let orphan_sockets = hidden::build_report(&claimed, &tcp_sockets, permission_gaps);

    Snapshot {
        metrics,
        suspicious,
        orphan_sockets,
    }
}

/// Render a snapshot as the plain-text report. Pure/deterministic given
/// its inputs, so it's unit-testable without touching real `/proc`.
pub fn render_text(
    snapshot: &Snapshot,
    top_n: usize,
    evasion: Option<&[EvasionFinding]>,
    evasion_history_available: bool,
) -> String {
    let mut out = String::new();
    let m = &snapshot.metrics;

    out.push_str("=== Top CPU ===\n");
    for p in rank::top_by_cpu(m, top_n) {
        out.push_str(&explain::explain_cpu(p));
        out.push('\n');
    }

    out.push_str("\n=== Top Disk I/O ===\n");
    for p in rank::top_by_io(m, top_n) {
        out.push_str(&explain::explain_io(p));
        out.push('\n');
    }

    out.push_str("\n=== Top Memory ===\n");
    for p in rank::top_by_mem(m, top_n) {
        out.push_str(&explain::explain_mem(p));
        out.push('\n');
    }

    let blocked = rank::blocked_processes(m);
    out.push_str("\n=== Blocked Processes (D state / disk-wait) ===\n");
    if blocked.is_empty() {
        out.push_str("(none)\n");
    } else {
        for p in &blocked {
            out.push_str(&explain::explain_blocked(p));
            out.push('\n');
        }
    }

    out.push_str("\n=== Suspicious Processes (heuristic, not a verdict) ===\n");
    if snapshot.suspicious.is_empty() {
        out.push_str("(none)\n");
    } else {
        let mut sorted = snapshot.suspicious.clone();
        sorted.sort_by_key(|f| std::cmp::Reverse(f.score));
        for f in &sorted {
            out.push_str(&explain::explain_suspicious(f));
            out.push('\n');
        }
    }
    if snapshot.orphan_sockets.permission_gaps > 0 || !snapshot.orphan_sockets.orphans.is_empty() {
        out.push_str(&format!(
            "note: {} unattributed socket(s) seen in /proc/net/tcp{{,6}} with no matching pid \
             ({} pid(s) had unreadable fd tables -- treat this as informational, not a finding)\n",
            snapshot.orphan_sockets.orphans.len(),
            snapshot.orphan_sockets.permission_gaps
        ));
    }

    out.push_str("\n=== Possible Monitor-Evasion (requires daemon history) ===\n");
    if !evasion_history_available {
        out.push_str(
            "No daemon history found -- this needs `culprit --daemon` running continuously \
             in the background first. See README for setup (systemd user service included).\n",
        );
    } else {
        match evasion {
            Some(findings) if !findings.is_empty() => {
                for f in findings {
                    out.push_str(&format!(
                        "Possible: '{}' was active {:.0}% of the time outside monitor windows \
                         but only {:.0}% while a monitor was running ({} episodes observed) -- \
                         correlation, not proof; investigate further.\n",
                        f.comm,
                        f.active_fraction_outside_monitor * 100.0,
                        f.active_fraction_during_monitor * 100.0,
                        f.monitor_episodes_observed
                    ));
                }
            }
            _ => out.push_str(
                "No evasion pattern detected in available history (or not enough monitor \
                 open/close cycles recorded yet).\n",
            ),
        }
    }

    out
}

#[derive(Serialize)]
pub struct ProcJson {
    pub pid: i32,
    pub name: String,
    pub state: char,
    pub cpu_percent: Option<f64>,
    pub read_bytes_per_sec: Option<f64>,
    pub write_bytes_per_sec: Option<f64>,
    pub vm_rss_kb: Option<u64>,
    pub explanation: String,
}

fn to_json(p: &ProcessMetrics, explanation: String) -> ProcJson {
    ProcJson {
        pid: p.pid,
        name: p.display_name().to_string(),
        state: p.state,
        cpu_percent: p.cpu_percent,
        read_bytes_per_sec: p.read_bytes_per_sec,
        write_bytes_per_sec: p.write_bytes_per_sec,
        vm_rss_kb: p.vm_rss_kb,
        explanation,
    }
}

#[derive(Serialize)]
pub struct SuspiciousJson {
    pub pid: i32,
    pub comm: String,
    pub level: String,
    pub score: u32,
    pub explanation: String,
}

#[derive(Serialize)]
pub struct SnapshotJson {
    pub top_cpu: Vec<ProcJson>,
    pub top_io: Vec<ProcJson>,
    pub top_mem: Vec<ProcJson>,
    pub blocked: Vec<ProcJson>,
    pub suspicious: Vec<SuspiciousJson>,
}

pub fn render_json(snapshot: &Snapshot, top_n: usize) -> String {
    let m = &snapshot.metrics;
    let json = SnapshotJson {
        top_cpu: rank::top_by_cpu(m, top_n)
            .into_iter()
            .map(|p| to_json(p, explain::explain_cpu(p)))
            .collect(),
        top_io: rank::top_by_io(m, top_n)
            .into_iter()
            .map(|p| to_json(p, explain::explain_io(p)))
            .collect(),
        top_mem: rank::top_by_mem(m, top_n)
            .into_iter()
            .map(|p| to_json(p, explain::explain_mem(p)))
            .collect(),
        blocked: rank::blocked_processes(m)
            .into_iter()
            .map(|p| to_json(p, explain::explain_blocked(p)))
            .collect(),
        suspicious: snapshot
            .suspicious
            .iter()
            .map(|f| SuspiciousJson {
                pid: f.pid,
                comm: f.comm.clone(),
                level: format!("{:?}", f.level),
                score: f.score,
                explanation: explain::explain_suspicious(f),
            })
            .collect(),
    };
    serde_json::to_string_pretty(&json).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hidden::OrphanSocketReport;

    fn metric(pid: i32, comm: &str, cpu: Option<f64>, state: char) -> ProcessMetrics {
        ProcessMetrics {
            pid,
            comm: comm.into(),
            state,
            ppid: 1,
            starttime: 0,
            cmdline: vec![comm.into()],
            exe_link: Some(format!("/usr/bin/{comm}")),
            vm_rss_kb: Some(1000),
            socket_inodes: vec![],
            cpu_percent: cpu,
            read_bytes_per_sec: None,
            write_bytes_per_sec: None,
            high_cpu_streak: None,
            process_age: None,
        }
    }

    #[test]
    fn render_text_includes_all_sections_and_handles_empty_gracefully() {
        let snapshot = Snapshot {
            metrics: vec![metric(1, "idle", Some(1.0), 'S')],
            suspicious: vec![],
            orphan_sockets: OrphanSocketReport {
                orphans: vec![],
                permission_gaps: 0,
            },
        };
        let text = render_text(&snapshot, 5, None, false);
        assert!(text.contains("=== Top CPU ==="));
        assert!(text.contains("=== Top Disk I/O ==="));
        assert!(text.contains("=== Top Memory ==="));
        assert!(text.contains("=== Blocked Processes"));
        assert!(text.contains("(none)"));
        assert!(text.contains("=== Suspicious Processes"));
        assert!(text.contains("=== Possible Monitor-Evasion"));
        assert!(text.contains("No daemon history found"));
    }

    #[test]
    fn render_text_shows_blocked_process_callout() {
        let snapshot = Snapshot {
            metrics: vec![metric(2, "nfsd", None, 'D')],
            suspicious: vec![],
            orphan_sockets: OrphanSocketReport {
                orphans: vec![],
                permission_gaps: 0,
            },
        };
        let text = render_text(&snapshot, 5, None, false);
        assert!(text.contains("uninterruptible sleep"));
        assert!(text.contains("nfsd"));
    }

    #[test]
    fn render_json_is_valid_json_with_expected_shape() {
        let snapshot = Snapshot {
            metrics: vec![metric(3, "burner", Some(42.0), 'R')],
            suspicious: vec![],
            orphan_sockets: OrphanSocketReport {
                orphans: vec![],
                permission_gaps: 0,
            },
        };
        let json_text = render_json(&snapshot, 5);
        let parsed: serde_json::Value = serde_json::from_str(&json_text).unwrap();
        assert_eq!(parsed["top_cpu"][0]["pid"], 3);
        assert_eq!(parsed["top_cpu"][0]["name"], "burner");
    }
}
