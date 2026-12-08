//! Integration tests that spawn a *real* child process and verify
//! `culprit`'s actual sampling/ranking pipeline (not a mock) correctly
//! identifies it as a top offender. This is the test that proves the tool
//! works end-to-end against the real `/proc`, not just that the parsers
//! compile against synthetic fixtures.
//!
//! Sampling intervals here are deliberately generous (multi-second) per
//! the project's own guidance: timing-sensitive tests are the most likely
//! source of CI flakiness, especially on a loaded/shared runner, so we'd
//! rather be slow and reliable than fast and flaky.

use culprit::oneshot::take_snapshot;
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

/// `yes` is present on effectively every Linux system (GNU coreutils) and
/// is about as close to a pure CPU burner as a real binary gets: it loops
/// writing "y\n" to stdout as fast as possible with negligible syscall
/// overhead once stdout is redirected to /dev/null, pegging one core.
#[test]
fn oneshot_identifies_a_real_cpu_burning_child_as_a_top_offender() {
    let child = Command::new("yes")
        .stdout(Stdio::null())
        .spawn()
        .expect("the `yes` coreutils binary must be available to run this test");
    let pid = child.id() as i32;
    let _guard = KillOnDrop(child);

    // Give it a moment to actually start spinning before we start
    // sampling, then sample across a generous 3-second window so the
    // cpu% calculation has a solid, non-borderline delta to work with
    // even on a busy CI runner.
    std::thread::sleep(Duration::from_millis(500));
    let snapshot = take_snapshot(Duration::from_secs(3));

    let our_process = snapshot
        .metrics
        .iter()
        .find(|m| m.pid == pid)
        .expect("our spawned `yes` process must still be visible in /proc during sampling");

    let cpu_pct = our_process
        .cpu_percent
        .expect("a process burning CPU for 3 real seconds must have a computed cpu_percent");
    assert!(
        cpu_pct > 3.0,
        "expected `yes` (pid {pid}) to show meaningfully non-zero CPU usage, got {cpu_pct}%"
    );

    // Top 5 by CPU is a generous bar: on any CI runner or dev machine,
    // nothing else should realistically be burning more CPU than a tight
    // yes-to-/dev/null loop for a full 3 seconds.
    let top5: Vec<i32> = rank::top_by_cpu(&snapshot.metrics, 5)
        .iter()
        .map(|m| m.pid)
        .collect();
    assert!(
        top5.contains(&pid),
        "expected pid {pid} in top 5 CPU consumers, got {top5:?} (our process's cpu%: {cpu_pct})"
    );
}

/// A second real-child-process test, this time for disk I/O: a single
/// long-running `dd` writing continuously, verified via `culprit`'s real
/// `/proc/[pid]/io` rate calculation and `top_by_io` ranking.
///
/// Two things that matter for this not to be flaky/wrong by construction:
///   1. It must be ONE continuous process across both of `take_snapshot`'s
///      samples -- a shell loop that re-execs `dd` every iteration would
///      mean the pid alive at the first sample and the pid alive at the
///      second sample are different process instances, so there's never
///      a valid delta to diff (culprit would, correctly, treat that as
///      PID reuse / no prior sample, not a crash -- but it also means the
///      test wouldn't be testing what it claims to).
///   2. It must write somewhere that generates real block I/O, not a
///      `tmpfs` mount. `std::env::temp_dir()` is `/tmp`, which on most
///      Linux systems (including common CI images) *is* tmpfs -- writes
///      there are pure memory operations and never move
///      `/proc/[pid]/io`'s `write_bytes` counter at all. We write under
///      the crate's own `target/` directory instead, which is backed by
///      whatever real filesystem the checkout lives on.
#[test]
fn oneshot_identifies_a_real_disk_writing_child_as_a_top_offender() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join(format!("culprit_io_test_{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create real-disk scratch dir for disk-io test");
    let file_path = dir.join("writeme.bin");

    // A single dd writing far more than it'll get the chance to before
    // we kill it (a few seconds of writing at even a slow disk's speed
    // is nowhere near this 4GB cap) -- the point is that it keeps running
    // continuously across both samples, not that it ever finishes.
    let child = Command::new("dd")
        .arg("if=/dev/zero")
        .arg(format!("of={}", file_path.display()))
        .arg("bs=1M")
        .arg("count=4000")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawning dd must succeed");
    let pid = child.id() as i32;
    let _guard = KillOnDrop(child);

    std::thread::sleep(Duration::from_millis(500));
    let snapshot = take_snapshot(Duration::from_secs(3));

    let our_process = snapshot
        .metrics
        .iter()
        .find(|m| m.pid == pid)
        .expect("our spawned `dd` process must still be visible in /proc during sampling");
    let write_rate = our_process.write_bytes_per_sec.unwrap_or(0.0);
    assert!(
        write_rate > 100_000.0,
        "expected dd (pid {pid}) to show a meaningful write rate (>100KB/s), got {write_rate} B/s \
         -- if this fails in CI, check whether the scratch dir ended up on a tmpfs mount"
    );

    let top5: Vec<i32> = rank::top_by_io(&snapshot.metrics, 5)
        .iter()
        .map(|m| m.pid)
        .collect();
    assert!(
        top5.contains(&pid),
        "expected pid {pid} in top 5 disk-IO consumers, got {top5:?} (our write rate: {write_rate} B/s)"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
