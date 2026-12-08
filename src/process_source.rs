//! A thin, platform-neutral abstraction over "get a fresh snapshot of
//! every visible process" -- `ProcessSource`. The Linux implementation
//! (`LinuxProcessSource`) wraps the existing, fully-tested
//! `collector::Sampler` without touching it at all: zero regression risk
//! to the suite of Linux-specific tests this crate already has. An
//! additive Windows implementation (`WindowsProcessSource`, behind
//! `#[cfg(target_os = "windows")]`) uses the `sysinfo` crate rather than
//! hand-rolled WinAPI calls, since this crate's author/CI cannot run or
//! debug raw Windows syscall code locally -- `sysinfo` is well-
//! maintained and already gets process enumeration/CPU%/memory/disk-IO
//! right on Windows internally.
//!
//! The trait returns the *existing* `metrics::ProcessMetrics` struct
//! (not a new parallel type) specifically so the GUI's `rank.rs`/
//! `explain.rs`-based rendering for the Ranking tab works completely
//! unmodified on both platforms -- the Windows source just fills in
//! `None`/empty for the handful of fields that are genuinely Linux-only
//! (`exe_link`, `socket_inodes`, `cmdline`, `high_cpu_streak`) and uses a
//! sentinel `state` character (`'?'`) for "no D-state-equivalent
//! concept", which naturally makes `is_blocked()` return `false` rather
//! than lying about an approximated state.
//!
//! **Scope, stated plainly**: Windows support via this trait is CORE
//! RANKING ONLY -- process list, CPU%, memory, disk IO rate. It does
//! NOT cover the suspicious-process heuristics, persistence audit,
//! monitor-evasion daemon, or hidden-process cross-check, all of which
//! remain Linux-only (see README's "Windows support" section for why
//! each one specifically doesn't have an honest quick port -- different
//! autostart mechanisms, different monitor-tool names, no `/proc` to
//! read `exe`/`fd` from at all). `PlatformCapabilities` lets a caller
//! (the GUI, in particular) ask what's actually available rather than
//! silently showing an empty/broken tab.

use crate::metrics::ProcessMetrics;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformCapabilities {
    pub platform_name: &'static str,
    pub has_blocked_state: bool,
    pub has_suspicious_heuristics: bool,
    pub has_persistence_audit: bool,
    /// Covers the daemon/history-log-backed features together (the
    /// background logger itself, monitor-evasion correlation, and trend
    /// reporting) -- all three are the same underlying Linux
    /// `/proc`-based collector infrastructure, so they're on or off as a
    /// unit rather than three separate flags.
    pub has_daemon_history_features: bool,
    pub has_hidden_process_check: bool,
}

pub trait ProcessSource {
    /// One fresh sample. Mirrors `collector::Sampler::tick()`'s contract:
    /// rate-based fields are `None` on the very first call.
    fn tick(&mut self) -> Vec<ProcessMetrics>;
    fn capabilities(&self) -> PlatformCapabilities;
}

/// Linux: a direct, zero-overhead wrapper around the existing
/// `collector::Sampler`. No new sampling/parsing logic lives here at all
/// -- this file adds an abstraction layer on top of already-tested code,
/// not a second implementation of it.
#[derive(Default)]
pub struct LinuxProcessSource {
    sampler: crate::collector::Sampler,
}

impl ProcessSource for LinuxProcessSource {
    fn tick(&mut self) -> Vec<ProcessMetrics> {
        self.sampler.tick()
    }

    fn capabilities(&self) -> PlatformCapabilities {
        PlatformCapabilities {
            platform_name: "linux",
            has_blocked_state: true,
            has_suspicious_heuristics: true,
            has_persistence_audit: true,
            has_daemon_history_features: true,
            has_hidden_process_check: true,
        }
    }
}

/// Windows: core ranking only, via `sysinfo`. See module doc comment for
/// exactly what this does and does not cover.
#[cfg(target_os = "windows")]
pub struct WindowsProcessSource {
    system: sysinfo::System,
}

#[cfg(target_os = "windows")]
impl Default for WindowsProcessSource {
    fn default() -> Self {
        let mut system = sysinfo::System::new_all();
        system.refresh_all();
        WindowsProcessSource { system }
    }
}

#[cfg(target_os = "windows")]
impl ProcessSource for WindowsProcessSource {
    fn tick(&mut self) -> Vec<ProcessMetrics> {
        // sysinfo 0.30.x's refresh_processes() takes no arguments (the
        // ProcessesToUpdate-based selective-refresh API was introduced
        // in 0.31+; Cargo.toml pins "0.30", which is what's actually
        // resolved in Cargo.lock -- verified against the real resolved
        // version, not assumed from memory, after this broke the
        // windows-latest CI build the first time).
        self.system.refresh_processes();
        self.system
            .processes()
            .iter()
            .map(|(pid, p)| {
                let disk = p.disk_usage();
                // sysinfo 0.30.x's Process::name() returns &str directly
                // (the &OsStr-based API came later too).
                let name = p.name().to_string();
                ProcessMetrics {
                    pid: pid.as_u32() as i32,
                    comm: name.clone(),
                    // No D-state-equivalent concept on Windows; '?' is a
                    // sentinel that is never 'D', so is_blocked() honestly
                    // reports false (no fake "not responding" mapping --
                    // see the module doc comment).
                    state: '?',
                    ppid: p.parent().map(|p| p.as_u32() as i32).unwrap_or(0),
                    starttime: 0,
                    cmdline: vec![name],
                    exe_link: None,
                    vm_rss_kb: Some(p.memory() / 1024),
                    socket_inodes: vec![],
                    // sysinfo's cpu_usage() is percent of one core
                    // (0-100 * num_cores for a fully-threaded hog),
                    // matching Task Manager's own convention -- this is
                    // NOT the same unit as Linux's "% of total system
                    // capacity" (see collector.rs). Documented, not
                    // silently renormalized.
                    cpu_percent: Some(p.cpu_usage() as f64),
                    read_bytes_per_sec: Some(disk.read_bytes as f64),
                    write_bytes_per_sec: Some(disk.written_bytes as f64),
                    high_cpu_streak: None,
                    process_age: Some(std::time::Duration::from_secs(p.run_time())),
                }
            })
            .collect()
    }

    fn capabilities(&self) -> PlatformCapabilities {
        PlatformCapabilities {
            platform_name: "windows",
            has_blocked_state: false,
            has_suspicious_heuristics: false,
            has_persistence_audit: false,
            has_daemon_history_features: false,
            has_hidden_process_check: false,
        }
    }
}

#[cfg(target_os = "linux")]
pub fn make_default_process_source() -> Box<dyn ProcessSource> {
    Box::new(LinuxProcessSource::default())
}

#[cfg(target_os = "windows")]
pub fn make_default_process_source() -> Box<dyn ProcessSource> {
    Box::new(WindowsProcessSource::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_source_reports_full_capabilities() {
        let source = LinuxProcessSource::default();
        let caps = source.capabilities();
        assert_eq!(caps.platform_name, "linux");
        assert!(caps.has_blocked_state);
        assert!(caps.has_suspicious_heuristics);
        assert!(caps.has_persistence_audit);
        assert!(caps.has_daemon_history_features);
        assert!(caps.has_hidden_process_check);
    }

    // Touches the real /proc filesystem, so this can only meaningfully
    // run on Linux -- on any other platform LinuxProcessSource still
    // compiles (see the module doc comment on why) but process::list_pids()
    // finds nothing at a nonexistent "/proc" path, which would make this
    // specific assertion fail there for an entirely expected reason that
    // has nothing to do with a real bug.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_source_tick_does_not_panic_against_real_proc() {
        let mut source = LinuxProcessSource::default();
        let snapshots = source.tick();
        // We should at least see our own test process.
        let our_pid = std::process::id() as i32;
        assert!(snapshots.iter().any(|m| m.pid == our_pid));
    }

    #[test]
    fn make_default_process_source_does_not_panic() {
        let _source = make_default_process_source();
    }

    // The Windows-specific mapping logic (ProcessMetrics field
    // construction from a sysinfo::Process) can only actually run on a
    // real Windows target -- it's exercised by
    // tests/windows_process_source.rs, which is only compiled and run on
    // the windows-latest CI job. There is nothing meaningful to assert
    // about it from a Linux test run beyond what's already covered here
    // (the trait/capabilities shape, which is platform-neutral).
}
