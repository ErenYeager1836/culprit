//! A fully computed snapshot of one process at one sampling tick: raw
//! `/proc` fields plus everything derived from comparing against the
//! previous sample (CPU%, I/O rates, and how long it's been continuously
//! above the "high CPU" threshold).

use std::time::Duration;

#[derive(Debug, Clone, PartialEq)]
pub struct ProcessMetrics {
    pub pid: i32,
    pub comm: String,
    pub state: char,
    pub ppid: i32,
    pub starttime: u64,
    pub cmdline: Vec<String>,
    pub exe_link: Option<String>,
    pub vm_rss_kb: Option<u64>,
    pub socket_inodes: Vec<u64>,

    /// Percent of one CPU core, i.e. matches the convention used by `top`/
    /// `htop` (a process pegging two cores reports ~200%). `None` on the
    /// very first sample of a process instance, since a rate needs two
    /// data points.
    pub cpu_percent: Option<f64>,
    pub read_bytes_per_sec: Option<f64>,
    pub write_bytes_per_sec: Option<f64>,

    /// How long `cpu_percent` has been continuously at or above the "high
    /// CPU" threshold used for the sustained-load / miner heuristics.
    /// `None` if it is currently below threshold (or there isn't enough
    /// history yet).
    pub high_cpu_streak: Option<Duration>,

    /// Wall-clock time since this process started, computed from
    /// `starttime` and the system boot time. Used for "has been running
    /// 1h27m" style explanations.
    pub process_age: Option<Duration>,
}

impl ProcessMetrics {
    /// Short display name for headers/panels. Deliberately always `comm`
    /// (the kernel-truncated short name, max 15 bytes), not the full
    /// `cmdline` -- some real-world processes (several Electron/Node apps
    /// observed in testing) rewrite their own argv into one long flattened
    /// string for `process.title` purposes, which would otherwise dump an
    /// entire command line's worth of flags into every panel row. `comm`
    /// is what `top`/`htop`/`ps` show by default for exactly this reason.
    pub fn display_name(&self) -> &str {
        &self.comm
    }

    pub fn is_blocked(&self) -> bool {
        self.state == 'D'
    }
}
