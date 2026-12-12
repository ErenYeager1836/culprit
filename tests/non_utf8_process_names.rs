//! Regression tests for an evasion bug: a process could make itself
//! completely invisible to `culprit` by giving itself a name that is not
//! valid UTF-8.
//!
//! The kernel stores `comm` as up to 15 raw bytes and does not require
//! them to be UTF-8 -- any unprivileged process can write arbitrary bytes
//! to `/proc/self/comm` (or call `prctl(PR_SET_NAME)`). `/proc/[pid]/stat`
//! then contains those raw bytes, and reading it with
//! `fs::read_to_string` fails with `InvalidData`. `read_process` treated
//! that failure as "process no longer exists", so a CPU-burning process
//! named e.g. `"\xff\xfeminer"` disappeared from ranking, the
//! suspicious-process heuristics, and every interface built on them.
//!
//! These tests spawn a real child that renames itself to invalid UTF-8
//! and busy-loops, then check it is still visible and ranked.
#![cfg(target_os = "linux")]

use culprit::oneshot::take_snapshot;
use culprit::process::read_process;
use culprit::rank;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct KillOnDrop(Child);
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Spawn a bash that renames *itself* (the redirection is performed by
/// the shell process, so `$$`'s comm changes) to a name starting with two
/// bytes that are never valid in UTF-8, then spins on a builtin loop so it
/// never execs anything that would reset the name.
fn spawn_non_utf8_named_spinner() -> (i32, KillOnDrop) {
    let child = Command::new("bash")
        .arg("-c")
        .arg(r#"printf '\xff\xfeminer' > /proc/$$/comm; while :; do :; done"#)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("bash must be available to run this test");
    let pid = child.id() as i32;
    let guard = KillOnDrop(child);

    // Wait until the rename has actually happened, so the test can't pass
    // by sampling the process while it is still called "bash".
    let comm_path = format!("/proc/{pid}/comm");
    for _ in 0..100 {
        if let Ok(raw) = std::fs::read(&comm_path) {
            if raw.starts_with(b"\xff\xfe") {
                return (pid, guard);
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("child {pid} never renamed itself to a non-UTF-8 comm");
}

#[test]
fn read_process_sees_a_process_with_a_non_utf8_name() {
    let (pid, _guard) = spawn_non_utf8_named_spinner();

    let raw = read_process(pid).expect(
        "a live process must be visible even if its name is not valid UTF-8 \
         (otherwise renaming yourself is a one-line way to hide from culprit)",
    );
    assert_eq!(raw.pid, pid);
    // Invalid bytes are replaced with U+FFFD, the valid tail is preserved.
    assert!(
        raw.comm.ends_with("miner"),
        "expected lossy comm ending in \"miner\", got {:?}",
        raw.comm
    );
    assert!(raw.comm.contains('\u{FFFD}'));
}

#[test]
fn non_utf8_named_cpu_burner_is_ranked_as_a_top_offender() {
    let (pid, _guard) = spawn_non_utf8_named_spinner();
    std::thread::sleep(Duration::from_millis(300));

    let snapshot = take_snapshot(Duration::from_secs(3));
    let ours = snapshot
        .metrics
        .iter()
        .find(|m| m.pid == pid)
        .expect("non-UTF-8-named process must appear in the snapshot");
    let cpu = ours.cpu_percent.expect("cpu_percent must be computed");
    assert!(cpu > 3.0, "expected meaningful CPU usage, got {cpu}%");

    let top5: Vec<i32> = rank::top_by_cpu(&snapshot.metrics, 5)
        .iter()
        .map(|m| m.pid)
        .collect();
    assert!(top5.contains(&pid), "pid {pid} not in top 5: {top5:?}");
}
