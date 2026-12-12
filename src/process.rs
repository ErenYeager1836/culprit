//! Assembling one process's raw `/proc` data into a single struct, and
//! enumerating which pids currently exist.

use crate::proc::net::{self, TcpSocket};
use crate::proc::{fd, io, stat, status};
use std::fs;
use std::path::Path;

/// Everything we were able to read about one process at one instant. Every
/// field beyond `pid`/`comm`/`state`/`ppid`/`utime`/`stime`/`starttime` is
/// best-effort: a `None` or empty value means "could not read this, likely
/// a permission restriction or the process exiting mid-scan", never a
/// crash.
#[derive(Debug, Clone, PartialEq)]
pub struct RawProcess {
    pub pid: i32,
    pub comm: String,
    pub state: char,
    pub ppid: i32,
    pub utime: u64,
    pub stime: u64,
    /// Ticks since boot. Combined with `pid`, uniquely identifies this
    /// process *instance* so a later sample of the same pid number (after
    /// the original exited and the kernel recycled the pid) is never
    /// mistaken for a continuation of this one.
    pub starttime: u64,
    pub cmdline: Vec<String>,
    /// Raw `readlink("/proc/[pid]/exe")` target, if readable. May end in
    /// `" (deleted)"`. `None` means unreadable (common for other users'
    /// processes, which require ptrace permission) or a genuine kernel
    /// thread (which has no `exe` to resolve at all).
    pub exe_link: Option<String>,
    pub vm_rss_kb: Option<u64>,
    pub read_bytes: Option<u64>,
    pub write_bytes: Option<u64>,
    /// Inodes of any open sockets this process holds, cross-referenced
    /// against `/proc/net/tcp{,6}` elsewhere to find connected ports.
    pub socket_inodes: Vec<u64>,
}

/// List every numeric entry directly under `proc_dir` (normally `/proc`).
/// Parameterized over the directory so tests can point it at a synthetic
/// fixture tree instead of the real `/proc`.
pub fn list_pids_in(proc_dir: &Path) -> Vec<i32> {
    let Ok(entries) = fs::read_dir(proc_dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
        .collect()
}

pub fn list_pids() -> Vec<i32> {
    list_pids_in(Path::new("/proc"))
}

/// Read every piece of data we care about for one pid from the real
/// `/proc`. Returns `None` only if the process no longer exists at all
/// (i.e. `/proc/[pid]/stat` itself is gone) -- every other sub-file is
/// read best-effort.
pub fn read_process(pid: i32) -> Option<RawProcess> {
    let stat_contents = crate::proc::read_lossy(format!("/proc/{pid}/stat")).ok()?;
    let s = stat::parse_stat(&stat_contents).ok()?;

    let cmdline = crate::proc::read_lossy(format!("/proc/{pid}/cmdline"))
        .map(|raw| {
            raw.split('\0')
                .filter(|p| !p.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    let exe_link = fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());

    let vm_rss_kb = crate::proc::read_lossy(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|c| status::parse_vm_rss_kb(&c));

    let (read_bytes, write_bytes) = crate::proc::read_lossy(format!("/proc/{pid}/io"))
        .ok()
        .map(|c| {
            let parsed = io::parse_io(&c);
            (Some(parsed.read_bytes), Some(parsed.write_bytes))
        })
        .unwrap_or((None, None));

    let socket_inodes = fd::read_socket_inodes(pid);

    Some(RawProcess {
        pid: s.pid,
        comm: s.comm,
        state: s.state,
        ppid: s.ppid,
        utime: s.utime,
        stime: s.stime,
        starttime: s.starttime,
        cmdline,
        exe_link,
        vm_rss_kb,
        read_bytes,
        write_bytes,
        socket_inodes,
    })
}

/// Read and parse both `/proc/net/tcp` and `/proc/net/tcp6` in one go,
/// tolerating either file being unreadable (IPv6 disabled, etc).
pub fn read_tcp_sockets() -> Vec<TcpSocket> {
    let mut out = Vec::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(contents) = crate::proc::read_lossy(path) {
            out.extend(net::parse_tcp_table(&contents));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn list_pids_in_filters_non_numeric_entries() {
        let dir = std::env::temp_dir().join(format!("culprit_test_proc_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("123")).unwrap();
        fs::create_dir_all(dir.join("456")).unwrap();
        fs::create_dir_all(dir.join("self")).unwrap();
        fs::create_dir_all(dir.join("net")).unwrap();
        fs::write(dir.join("version"), "stuff").unwrap();

        let mut pids = list_pids_in(&dir);
        pids.sort();
        assert_eq!(pids, vec![123, 456]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_process_on_nonexistent_pid_returns_none() {
        assert_eq!(read_process(999_999_999), None);
    }

    // Reads the real /proc/[pid]/stat,io,status for our own process --
    // meaningful only where /proc actually exists.
    #[cfg(target_os = "linux")]
    #[test]
    fn read_process_on_self_succeeds_and_is_sane() {
        let pid = std::process::id() as i32;
        let p = read_process(pid).expect("reading our own /proc entry must succeed");
        assert_eq!(p.pid, pid);
        assert!(!p.comm.is_empty());
        // We always have permission to read our own io/status, so these
        // should be populated (not a hard guarantee on every kernel config,
        // but true in every environment this test runs in).
        assert!(p.vm_rss_kb.is_some());
    }
}
