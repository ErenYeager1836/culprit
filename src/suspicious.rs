//! Heuristic "this process is behaving suspiciously" detection: deleted
//! binaries, name/path masquerading, staging in classic malware
//! directories, and crypto-miner patterns (sustained CPU + known names +
//! stratum-protocol ports).
//!
//! None of this is proof of anything. Every signal here has an honest,
//! completely benign explanation in some circumstances (a package upgrade
//! replacing a running binary looks identical to "unlinked itself to evade
//! AV" at the level `/proc` can see). The scoring in this module combines
//! weak signals into a severity level so a single coincidence doesn't read
//! as loudly as several signals firing together -- but it's still pattern
//! matching, not detection. Output is phrased as "Possible: ..." for this
//! reason, never "Detected: ...".

use crate::metrics::ProcessMetrics;
use crate::proc::exe;
use crate::proc::net::{TcpSocket, TCP_STATE_ESTABLISHED};
use std::collections::HashMap;
use std::time::Duration;

/// How long CPU usage has to stay continuously at/above the sampler's
/// high-cpu threshold before "sustained load" becomes a signal at all.
/// Short bursts (compiling, a video export) are completely normal; a
/// miner's signature is CPU pegged for *minutes*, not seconds.
pub const SUSTAINED_CPU_MIN_DURATION: Duration = Duration::from_secs(180);

/// Trivially evadable by renaming the binary -- intentionally the weakest
/// signal in this module. Never treat this list as authoritative.
pub const KNOWN_MINER_NAMES: &[&str] = &[
    "xmrig",
    "minerd",
    "cpuminer",
    "ccminer",
    "cgminer",
    "bfgminer",
    "ethminer",
    "t-rex",
    "phoenixminer",
    "lolminer",
    "teamredminer",
    "nbminer",
    "srbminer",
    "xmr-stak",
    "nicehash",
];

/// Ports conventionally used by the Stratum mining pool protocol. Also
/// includes 8080, which is far more commonly plain HTTP -- on its own this
/// is noisy, which is exactly why a mining-port hit is only ever combined
/// with other signals rather than scored meaningfully on its own.
pub const MINING_STRATUM_PORTS: &[u16] = &[3333, 4444, 5555, 7777, 8080, 9999, 14444];

#[derive(Debug, Clone, PartialEq)]
pub enum SuspicionSignal {
    /// `/proc/[pid]/exe` resolves but is marked deleted by the kernel.
    DeletedExe,
    /// `comm` claims to be a kernel thread or well-known system daemon,
    /// but the real executable contradicts that.
    NameMasquerade { claimed: String, real_exe: String },
    /// Executable lives in a classic malware staging location.
    SuspiciousExecLocation(String),
    /// Binary/comm name matches a known miner name. Weak alone.
    KnownMinerName,
    /// CPU usage has been continuously high for this long.
    SustainedHighCpu(Duration),
    /// Holds an established connection to a stratum-protocol-typical port.
    MiningPortConnection(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SuspicionLevel {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SuspicionFinding {
    pub pid: i32,
    pub comm: String,
    pub exe_path: Option<String>,
    pub signals: Vec<SuspicionSignal>,
    pub score: u32,
    pub level: SuspicionLevel,
}

fn level_for_score(score: u32) -> Option<SuspicionLevel> {
    match score {
        0 => None,
        1..=2 => Some(SuspicionLevel::Low),
        3..=4 => Some(SuspicionLevel::Medium),
        _ => Some(SuspicionLevel::High),
    }
}

/// Established TCP sockets whose remote port is a mining-typical one,
/// keyed by socket inode.
///
/// Built once per sampling tick from the system-wide socket table. The
/// previous approach scanned the whole table once per process, which is
/// O(processes x sockets) per tick: about 63 ms at 5,000 processes and
/// 10,000 sockets on the benchmark machine (see `docs/BENCHMARKS.md`).
/// With the index each process costs O(its own socket count).
#[derive(Debug, Default, Clone)]
pub struct MiningSocketIndex {
    /// inode -> (position in the original table, remote port). The position
    /// keeps the result identical to the old linear scan, which reported
    /// the first matching socket in table order.
    by_inode: HashMap<u64, (usize, u16)>,
}

impl MiningSocketIndex {
    pub fn build(tcp_sockets: &[TcpSocket]) -> Self {
        let mut by_inode = HashMap::new();
        for (pos, s) in tcp_sockets.iter().enumerate() {
            if s.state == TCP_STATE_ESTABLISHED && MINING_STRATUM_PORTS.contains(&s.remote_port) {
                by_inode.entry(s.inode).or_insert((pos, s.remote_port));
            }
        }
        MiningSocketIndex { by_inode }
    }

    fn hit(&self, socket_inodes: &[u64]) -> Option<u16> {
        if self.by_inode.is_empty() {
            return None;
        }
        socket_inodes
            .iter()
            .filter_map(|inode| self.by_inode.get(inode))
            .min_by_key(|(pos, _)| *pos)
            .map(|(_, port)| *port)
    }
}

fn matches_known_miner_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    KNOWN_MINER_NAMES.iter().any(|m| lower.contains(m))
}

/// Evaluate one process's signals and, if anything fired at all, produce a
/// scored finding. Returns `None` for a process with no signals -- callers
/// should only ever see processes worth showing.
///
/// This builds a [`MiningSocketIndex`] from `tcp_sockets` on every call. To
/// evaluate every process in a tick, use [`evaluate_all`], which builds it
/// once.
pub fn evaluate(
    metrics: &ProcessMetrics,
    tcp_sockets: &[TcpSocket],
    home_dir: Option<&str>,
) -> Option<SuspicionFinding> {
    evaluate_indexed(metrics, &MiningSocketIndex::build(tcp_sockets), home_dir)
}

/// Evaluate every process in one tick, returning only those with a
/// finding, in input order. Equivalent to calling [`evaluate`] on each,
/// but linear in processes + sockets instead of their product.
pub fn evaluate_all(
    metrics: &[ProcessMetrics],
    tcp_sockets: &[TcpSocket],
    home_dir: Option<&str>,
) -> Vec<SuspicionFinding> {
    let index = MiningSocketIndex::build(tcp_sockets);
    metrics
        .iter()
        .filter_map(|m| evaluate_indexed(m, &index, home_dir))
        .collect()
}

/// [`evaluate`] against a prebuilt socket index.
pub fn evaluate_indexed(
    metrics: &ProcessMetrics,
    mining_sockets: &MiningSocketIndex,
    home_dir: Option<&str>,
) -> Option<SuspicionFinding> {
    let mut signals = Vec::new();
    let mut score: u32 = 0;

    let exe_clean = metrics.exe_link.as_deref().map(exe::strip_deleted_suffix);

    if let Some(raw) = metrics.exe_link.as_deref() {
        if exe::is_deleted_exe(raw) {
            signals.push(SuspicionSignal::DeletedExe);
            score += 1;
        }
    }

    if let Some(path) = exe_clean {
        if exe::looks_like_kernel_thread_name(&metrics.comm) {
            // A genuine kernel thread has no resolvable exe at all; one
            // that does is actively contradicting its own claimed name.
            signals.push(SuspicionSignal::NameMasquerade {
                claimed: metrics.comm.clone(),
                real_exe: path.to_string(),
            });
            score += 3;
        } else if exe::looks_like_system_daemon_name(&metrics.comm)
            && !exe::is_normal_bin_location(path)
        {
            signals.push(SuspicionSignal::NameMasquerade {
                claimed: metrics.comm.clone(),
                real_exe: path.to_string(),
            });
            score += 3;
        }

        if exe::is_suspicious_exec_location(path, home_dir) {
            signals.push(SuspicionSignal::SuspiciousExecLocation(path.to_string()));
            score += 2;
        }
    }

    let comm_or_arg0 = metrics
        .cmdline
        .first()
        .map(|s| s.as_str())
        .unwrap_or(&metrics.comm);
    if matches_known_miner_name(&metrics.comm) || matches_known_miner_name(comm_or_arg0) {
        signals.push(SuspicionSignal::KnownMinerName);
        score += 1;
    }

    let sustained = metrics
        .high_cpu_streak
        .filter(|d| *d >= SUSTAINED_CPU_MIN_DURATION);
    if let Some(d) = sustained {
        signals.push(SuspicionSignal::SustainedHighCpu(d));
        score += 2;
    }

    let mining_port = mining_sockets.hit(&metrics.socket_inodes);
    if let Some(port) = mining_port {
        signals.push(SuspicionSignal::MiningPortConnection(port));
        score += 2;
    }

    // The combination of sustained high CPU *and* a live connection to a
    // mining-typical port, together, is a meaningfully stronger signal
    // than either alone (bursty-but-high-cpu software that happens to
    // also use port 8080 for something unrelated is common; doing both
    // AND running hot for minutes at a time is not).
    if sustained.is_some() && mining_port.is_some() {
        score += 2;
    }

    let level = level_for_score(score)?;

    Some(SuspicionFinding {
        pid: metrics.pid,
        comm: metrics.comm.clone(),
        exe_path: exe_clean.map(String::from),
        signals,
        score,
        level,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_metrics() -> ProcessMetrics {
        ProcessMetrics {
            pid: 1234,
            comm: "innocuous".into(),
            state: 'R',
            ppid: 1,
            starttime: 0,
            cmdline: vec!["innocuous".into()],
            exe_link: Some("/usr/bin/innocuous".into()),
            vm_rss_kb: Some(1000),
            socket_inodes: vec![],
            cpu_percent: Some(5.0),
            read_bytes_per_sec: None,
            write_bytes_per_sec: None,
            high_cpu_streak: None,
            process_age: None,
        }
    }

    #[test]
    fn perfectly_normal_process_has_no_finding() {
        assert_eq!(evaluate(&base_metrics(), &[], None), None);
    }

    #[test]
    fn deleted_exe_alone_is_low_severity() {
        let mut m = base_metrics();
        m.exe_link = Some("/usr/bin/innocuous (deleted)".into());
        let finding = evaluate(&m, &[], None).unwrap();
        assert_eq!(finding.signals, vec![SuspicionSignal::DeletedExe]);
        assert_eq!(finding.level, SuspicionLevel::Low);
    }

    #[test]
    fn kworker_with_real_exe_is_masquerade() {
        let mut m = base_metrics();
        m.comm = "kworker/0:1".into();
        m.exe_link = Some("/tmp/evil".into());
        let finding = evaluate(&m, &[], None).unwrap();
        assert!(finding
            .signals
            .iter()
            .any(|s| matches!(s, SuspicionSignal::NameMasquerade { .. })));
        // masquerade (3) + suspicious location (2) = 5 -> High
        assert_eq!(finding.level, SuspicionLevel::High);
    }

    #[test]
    fn sshd_outside_normal_bin_dir_is_masquerade() {
        let mut m = base_metrics();
        m.comm = "sshd".into();
        m.exe_link = Some("/home/user/.cache/sshd".into());
        let finding = evaluate(&m, &[], Some("/home/user")).unwrap();
        assert!(finding
            .signals
            .iter()
            .any(|s| matches!(s, SuspicionSignal::NameMasquerade { .. })));
    }

    #[test]
    fn real_sshd_in_normal_location_is_not_masquerade() {
        let mut m = base_metrics();
        m.comm = "sshd".into();
        m.exe_link = Some("/usr/sbin/sshd".into());
        assert_eq!(evaluate(&m, &[], None), None);
    }

    #[test]
    fn known_miner_name_alone_is_weak() {
        let mut m = base_metrics();
        m.comm = "xmrig".into();
        m.cmdline = vec!["xmrig".into()];
        let finding = evaluate(&m, &[], None).unwrap();
        assert_eq!(finding.level, SuspicionLevel::Low);
    }

    #[test]
    fn sustained_cpu_below_duration_threshold_is_not_a_signal() {
        let mut m = base_metrics();
        m.high_cpu_streak = Some(Duration::from_secs(30));
        assert_eq!(evaluate(&m, &[], None), None);
    }

    #[test]
    fn sustained_cpu_plus_mining_port_scores_high_via_combo_bonus() {
        let mut m = base_metrics();
        m.high_cpu_streak = Some(Duration::from_secs(300));
        m.socket_inodes = vec![42];
        let sockets = vec![TcpSocket {
            inode: 42,
            remote_port: 3333,
            state: TCP_STATE_ESTABLISHED,
        }];
        let finding = evaluate(&m, &sockets, None).unwrap();
        // sustained(2) + port(2) + combo(2) = 6 -> High
        assert_eq!(finding.score, 6);
        assert_eq!(finding.level, SuspicionLevel::High);
    }

    #[test]
    fn mining_port_without_matching_inode_is_not_counted() {
        let mut m = base_metrics();
        m.socket_inodes = vec![1]; // different inode than the socket below
        let sockets = vec![TcpSocket {
            inode: 999,
            remote_port: 3333,
            state: TCP_STATE_ESTABLISHED,
        }];
        assert_eq!(evaluate(&m, &sockets, None), None);
    }
}
