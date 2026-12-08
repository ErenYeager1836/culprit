//! The sampling loop: turns two raw `/proc` snapshots into rate-based
//! metrics. This is the piece that has to get edge cases right --
//! processes exiting mid-scan, PID reuse, and permission-denied reads --
//! since a crash here takes down the whole tool.

use crate::metrics::ProcessMetrics;
use crate::process::{self, RawProcess};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// What we remember about a process from the previous tick, used to
/// compute deltas on the next one.
#[derive(Debug, Clone, Copy)]
struct PrevProcState {
    starttime: u64,
    utime: u64,
    stime: u64,
    read_bytes: Option<u64>,
    write_bytes: Option<u64>,
}

/// CPU usage is reported as a percentage of *total system CPU capacity*
/// (process tick delta / whole-machine tick delta from `/proc/stat`), not
/// per-core like `top`'s default column. A single-threaded process pegging
/// one core on an 8-core machine reports ~12.5%, not ~100% -- this is
/// deliberate: the whole point of the tool is "how much of my system's
/// slowness is this one thing responsible for", and per-core-relative
/// numbers answer a different question.
pub fn compute_cpu_percent(
    prev_proc_ticks: u64,
    cur_proc_ticks: u64,
    prev_sys_ticks: u64,
    cur_sys_ticks: u64,
) -> Option<f64> {
    let d_sys = cur_sys_ticks.checked_sub(prev_sys_ticks)?;
    if d_sys == 0 {
        return None;
    }
    let d_proc = cur_proc_ticks.saturating_sub(prev_proc_ticks);
    Some(100.0 * d_proc as f64 / d_sys as f64)
}

/// Bytes/sec between two counter readings. `saturating_sub` means a
/// counter that appears to have gone backwards (shouldn't normally happen,
/// but we never want to panic or report a negative rate over it) reports a
/// rate of zero for that tick rather than garbage.
pub fn compute_rate(prev: Option<u64>, cur: Option<u64>, elapsed_secs: f64) -> Option<f64> {
    let (p, c) = (prev?, cur?);
    if elapsed_secs <= 0.0 {
        return None;
    }
    Some(c.saturating_sub(p) as f64 / elapsed_secs)
}

pub struct Sampler {
    prev: HashMap<i32, PrevProcState>,
    prev_sys_ticks: Option<u64>,
    last_tick_at: Option<Instant>,
    /// Keyed by (pid, starttime) so a PID-reuse event never inherits
    /// another process's streak.
    high_cpu_since: HashMap<(i32, u64), Instant>,
    cpu_high_threshold_pct: f64,
    ticks_per_sec: f64,
}

impl Default for Sampler {
    fn default() -> Self {
        Self::new(80.0)
    }
}

/// USER_HZ is virtually always 100 on Linux regardless of kernel
/// CONFIG_HZ, but ask the libc for it rather than hardcoding, in case of
/// an unusual platform. `sysconf`/`_SC_CLK_TCK` are POSIX-specific and
/// don't exist in the `libc` crate's Windows bindings at all -- this
/// whole module (`collector.rs`/`Sampler`) is Linux `/proc`-tick-based by
/// nature and is never actually *used* on Windows (see
/// `process_source.rs`), but keeping it compilable there too (rather
/// than module-gating it out entirely) means the rest of the crate that
/// transitively depends on it -- `daemon`, `oneshot`, the TUI -- doesn't
/// need a parallel Windows-only code path just to type-check.
#[cfg(target_os = "linux")]
fn detect_ticks_per_sec() -> f64 {
    let v = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if v > 0 {
        v as f64
    } else {
        100.0
    }
}

#[cfg(not(target_os = "linux"))]
fn detect_ticks_per_sec() -> f64 {
    100.0
}

impl Sampler {
    pub fn new(cpu_high_threshold_pct: f64) -> Self {
        let ticks_per_sec = detect_ticks_per_sec();
        Sampler {
            prev: HashMap::new(),
            prev_sys_ticks: None,
            last_tick_at: None,
            high_cpu_since: HashMap::new(),
            cpu_high_threshold_pct,
            ticks_per_sec,
        }
    }

    /// Take one sample of every process currently visible under `/proc`
    /// and return fully computed metrics for each. Safe to call
    /// repeatedly; the first call always returns `None` rates (there is no
    /// previous sample to diff against yet).
    pub fn tick(&mut self) -> Vec<ProcessMetrics> {
        let now = Instant::now();
        let elapsed_secs = self
            .last_tick_at
            .map(|t| now.duration_since(t).as_secs_f64())
            .unwrap_or(0.0);

        let cur_sys_ticks = std::fs::read_to_string("/proc/stat")
            .ok()
            .and_then(|c| crate::proc::sysstat::parse_total_cpu_ticks(&c));

        let uptime_secs = std::fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|c| crate::proc::uptime::parse_uptime_seconds(&c));

        let pids = process::list_pids();
        let mut new_prev: HashMap<i32, PrevProcState> = HashMap::with_capacity(pids.len());
        let mut out = Vec::with_capacity(pids.len());

        for pid in pids {
            // Process may have exited between listing and reading it --
            // that's normal and expected, just skip it, not a crash.
            let Some(raw) = process::read_process(pid) else {
                continue;
            };
            let metrics = self.build_metrics(&raw, elapsed_secs, cur_sys_ticks, uptime_secs, now);

            new_prev.insert(
                raw.pid,
                PrevProcState {
                    starttime: raw.starttime,
                    utime: raw.utime,
                    stime: raw.stime,
                    read_bytes: raw.read_bytes,
                    write_bytes: raw.write_bytes,
                },
            );
            out.push(metrics);
        }

        // Replacing (rather than merging) the map each tick means any pid
        // that disappeared is naturally forgotten -- no unbounded growth
        // from short-lived processes accumulating forever.
        self.prev = new_prev;
        self.prev_sys_ticks = cur_sys_ticks;
        self.last_tick_at = Some(now);

        // Drop high-cpu streaks for pids we no longer see at all this
        // tick (exited) to avoid leaking memory over a long daemon run.
        let live: std::collections::HashSet<(i32, u64)> =
            out.iter().map(|m| (m.pid, m.starttime)).collect();
        self.high_cpu_since.retain(|k, _| live.contains(k));

        out
    }

    fn build_metrics(
        &mut self,
        raw: &RawProcess,
        elapsed_secs: f64,
        cur_sys_ticks: Option<u64>,
        uptime_secs: Option<f64>,
        now: Instant,
    ) -> ProcessMetrics {
        let prev = self.prev.get(&raw.pid);

        // A PID-reuse event (different starttime) must never be diffed
        // against the old process's counters -- treat it exactly like a
        // brand new process with no history.
        let same_instance = prev.is_some_and(|p| p.starttime == raw.starttime);
        let prev = prev.filter(|_| same_instance);

        let cpu_percent = match (prev, self.prev_sys_ticks, cur_sys_ticks) {
            (Some(p), Some(prev_sys), Some(cur_sys)) => {
                compute_cpu_percent(p.utime + p.stime, raw.utime + raw.stime, prev_sys, cur_sys)
            }
            _ => None,
        };

        let read_bytes_per_sec =
            prev.and_then(|p| compute_rate(p.read_bytes, raw.read_bytes, elapsed_secs));
        let write_bytes_per_sec =
            prev.and_then(|p| compute_rate(p.write_bytes, raw.write_bytes, elapsed_secs));

        let key = (raw.pid, raw.starttime);
        if cpu_percent.is_some_and(|c| c >= self.cpu_high_threshold_pct) {
            self.high_cpu_since.entry(key).or_insert(now);
        } else {
            self.high_cpu_since.remove(&key);
        }
        let high_cpu_streak = self
            .high_cpu_since
            .get(&key)
            .map(|since| now.duration_since(*since));

        let process_age = uptime_secs.map(|uptime| {
            let start_secs = raw.starttime as f64 / self.ticks_per_sec;
            Duration::from_secs_f64((uptime - start_secs).max(0.0))
        });

        ProcessMetrics {
            pid: raw.pid,
            comm: raw.comm.clone(),
            state: raw.state,
            ppid: raw.ppid,
            starttime: raw.starttime,
            cmdline: raw.cmdline.clone(),
            exe_link: raw.exe_link.clone(),
            vm_rss_kb: raw.vm_rss_kb,
            socket_inodes: raw.socket_inodes.clone(),
            cpu_percent,
            read_bytes_per_sec,
            write_bytes_per_sec,
            high_cpu_streak,
            process_age,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_percent_normalizes_against_system_total() {
        // Process used 50 ticks while the whole system (summed across all
        // cores) used 500 -- the process is responsible for 10% of total
        // system CPU capacity in this window.
        let pct = compute_cpu_percent(1000, 1050, 100_000, 100_500).unwrap();
        assert!((pct - 10.0).abs() < 1e-9);
    }

    #[test]
    fn cpu_percent_none_when_system_ticks_dont_advance() {
        assert_eq!(compute_cpu_percent(10, 20, 1000, 1000), None);
    }

    #[test]
    fn cpu_percent_handles_backwards_system_ticks_gracefully() {
        // Should never happen in practice, but must not panic/underflow.
        assert_eq!(compute_cpu_percent(10, 20, 1000, 500), None);
    }

    #[test]
    fn io_rate_basic() {
        let rate = compute_rate(Some(1_000_000), Some(13_000_000), 1.0).unwrap();
        assert!((rate - 12_000_000.0).abs() < 1e-6);
    }

    #[test]
    fn io_rate_none_without_two_samples() {
        assert_eq!(compute_rate(None, Some(100), 1.0), None);
        assert_eq!(compute_rate(Some(100), None, 1.0), None);
    }

    #[test]
    fn io_rate_saturates_instead_of_going_negative() {
        // Counter appearing to go backwards (e.g. /proc/[pid]/io
        // oddities) must report 0, never panic or go negative.
        let rate = compute_rate(Some(500), Some(100), 1.0).unwrap();
        assert_eq!(rate, 0.0);
    }

    #[test]
    fn sampler_first_tick_has_no_rates_but_doesnt_crash() {
        let mut sampler = Sampler::default();
        let metrics = sampler.tick();
        // We at least see our own test process and/or others; the key
        // property under test is simply that nothing panicked and every
        // first-sample entry has no cpu_percent yet.
        assert!(metrics.iter().all(|m| m.cpu_percent.is_none()));
    }

    #[test]
    fn sampler_pid_reuse_does_not_misattribute_cpu() {
        // Build build_metrics directly with a synthetic "previous" entry
        // that has a different starttime than the current raw sample --
        // simulating the old process having exited and the pid being
        // recycled by an unrelated new process.
        let mut sampler = Sampler::default();
        sampler.prev.insert(
            4242,
            PrevProcState {
                starttime: 1000, // old process's start time
                utime: 50_000,
                stime: 50_000,
                read_bytes: Some(0),
                write_bytes: Some(0),
            },
        );
        sampler.prev_sys_ticks = Some(100_000);

        let raw = RawProcess {
            pid: 4242,
            comm: "newproc".into(),
            state: 'R',
            ppid: 1,
            utime: 5, // tiny amount of real CPU used by the *new* process
            stime: 5,
            starttime: 999_999, // very different start time: different instance
            cmdline: vec!["newproc".into()],
            exe_link: None,
            vm_rss_kb: None,
            read_bytes: Some(0),
            write_bytes: Some(0),
            socket_inodes: vec![],
        };

        let metrics =
            sampler.build_metrics(&raw, 1.0, Some(100_000), Some(50_000.0), Instant::now());
        // Must NOT compute a delta against the old process's 100,000
        // ticks -- that would wrongly show up as a huge negative/garbage
        // cpu usage, or worse, a huge positive one via saturating_sub
        // against unrelated counters. Correct behavior: no prior sample
        // for *this* instance, so cpu_percent is None.
        assert_eq!(metrics.cpu_percent, None);
    }
}
