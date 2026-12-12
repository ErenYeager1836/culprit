//! Ranking helpers: top-N by CPU / memory / disk I/O, and pulling out the
//! D-state ("uninterruptible sleep", almost always disk-wait) processes
//! that are the classic "why does my system feel frozen" signal most
//! resource monitors bury in a scrollable list instead of calling out.

use crate::metrics::ProcessMetrics;

// Float rankings use `f64::total_cmp`, not `partial_cmp(..).unwrap()`: the
// latter panics on NaN, and a panic here takes down the TUI, daemon, or
// metrics server. Data sources other than the Linux sampler (e.g. the
// Windows `sysinfo` backend) don't guarantee finite values.

pub fn top_by_cpu(procs: &[ProcessMetrics], n: usize) -> Vec<&ProcessMetrics> {
    let mut v: Vec<&ProcessMetrics> = procs.iter().filter(|p| p.cpu_percent.is_some()).collect();
    v.sort_by(|a, b| b.cpu_percent.unwrap().total_cmp(&a.cpu_percent.unwrap()));
    v.truncate(n);
    v
}

pub fn top_by_mem(procs: &[ProcessMetrics], n: usize) -> Vec<&ProcessMetrics> {
    let mut v: Vec<&ProcessMetrics> = procs.iter().filter(|p| p.vm_rss_kb.is_some()).collect();
    v.sort_by_key(|a| std::cmp::Reverse(a.vm_rss_kb.unwrap()));
    v.truncate(n);
    v
}

/// Ranked by total I/O rate (read+write bytes/sec combined), since a
/// process that's hammering the disk either reading or writing is equally
/// worth surfacing.
pub fn top_by_io(procs: &[ProcessMetrics], n: usize) -> Vec<&ProcessMetrics> {
    let total_io = |p: &ProcessMetrics| -> Option<f64> {
        match (p.read_bytes_per_sec, p.write_bytes_per_sec) {
            (None, None) => None,
            (r, w) => Some(r.unwrap_or(0.0) + w.unwrap_or(0.0)),
        }
    };
    let mut v: Vec<&ProcessMetrics> = procs.iter().filter(|p| total_io(p).is_some()).collect();
    v.sort_by(|a, b| total_io(b).unwrap().total_cmp(&total_io(a).unwrap()));
    v.truncate(n);
    v
}

/// Processes currently in uninterruptible sleep (D state) -- usually stuck
/// waiting on disk/NFS/a device, and the most common hidden cause of a
/// system that feels completely frozen even though CPU usage looks idle.
pub fn blocked_processes(procs: &[ProcessMetrics]) -> Vec<&ProcessMetrics> {
    procs.iter().filter(|p| p.is_blocked()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(
        pid: i32,
        cpu: Option<f64>,
        rss: Option<u64>,
        rd: Option<f64>,
        wr: Option<f64>,
        state: char,
    ) -> ProcessMetrics {
        ProcessMetrics {
            pid,
            comm: format!("p{pid}"),
            state,
            ppid: 1,
            starttime: 0,
            cmdline: vec![],
            exe_link: None,
            vm_rss_kb: rss,
            socket_inodes: vec![],
            cpu_percent: cpu,
            read_bytes_per_sec: rd,
            write_bytes_per_sec: wr,
            high_cpu_streak: None,
            process_age: None,
        }
    }

    #[test]
    fn top_by_cpu_sorts_descending_and_skips_none() {
        let procs = vec![
            proc(1, Some(10.0), None, None, None, 'R'),
            proc(2, Some(90.0), None, None, None, 'R'),
            proc(3, None, None, None, None, 'S'), // no cpu data yet -- first sample
            proc(4, Some(50.0), None, None, None, 'S'),
        ];
        let top = top_by_cpu(&procs, 2);
        assert_eq!(top.iter().map(|p| p.pid).collect::<Vec<_>>(), vec![2, 4]);
    }

    #[test]
    fn top_by_mem_sorts_descending() {
        let procs = vec![
            proc(1, None, Some(1000), None, None, 'S'),
            proc(2, None, Some(5000), None, None, 'S'),
            proc(3, None, Some(2000), None, None, 'S'),
        ];
        let top = top_by_mem(&procs, 2);
        assert_eq!(top.iter().map(|p| p.pid).collect::<Vec<_>>(), vec![2, 3]);
    }

    #[test]
    fn top_by_io_combines_read_and_write() {
        let procs = vec![
            proc(1, None, None, Some(1_000_000.0), Some(0.0), 'R'),
            proc(2, None, None, Some(100.0), Some(50_000_000.0), 'D'),
            proc(3, None, None, None, None, 'S'), // no io data
        ];
        let top = top_by_io(&procs, 2);
        assert_eq!(top.iter().map(|p| p.pid).collect::<Vec<_>>(), vec![2, 1]);
    }

    #[test]
    fn blocked_processes_finds_only_d_state() {
        let procs = vec![
            proc(1, None, None, None, None, 'R'),
            proc(2, None, None, None, None, 'D'),
            proc(3, None, None, None, None, 'S'),
            proc(4, None, None, None, None, 'D'),
        ];
        let blocked: Vec<i32> = blocked_processes(&procs).iter().map(|p| p.pid).collect();
        assert_eq!(blocked, vec![2, 4]);
    }
}
