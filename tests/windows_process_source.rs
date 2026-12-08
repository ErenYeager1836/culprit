//! Real verification that the Windows `ProcessSource` implementation
//! actually works -- not just that it compiles. Only compiled and run on
//! Windows (this crate's CI runs it on the `windows-latest` job); on any
//! other platform this file is entirely empty.
#![cfg(target_os = "windows")]

use culprit::process_source::{ProcessSource, WindowsProcessSource};

#[test]
fn windows_source_finds_itself_with_plausible_readings() {
    let mut source = WindowsProcessSource::default();

    // sysinfo needs a brief gap between refreshes for a meaningful CPU%
    // delta; give it one real tick, sleep, then a second real tick.
    let _ = source.tick();
    std::thread::sleep(std::time::Duration::from_millis(500));
    let snapshot = source.tick();

    let our_pid = std::process::id() as i32;
    let ours = snapshot
        .iter()
        .find(|m| m.pid == our_pid)
        .expect("the current test process must be visible in its own process enumeration");

    // CPU% can legitimately be at/near zero for an idle test binary --
    // the point here is that it's a well-formed, non-negative, non-NaN
    // reading, not that it's necessarily above some arbitrary threshold.
    let cpu = ours
        .cpu_percent
        .expect("Windows source must report a cpu_percent value");
    assert!(
        cpu.is_finite() && cpu >= 0.0,
        "cpu_percent must be a sane reading, got {cpu}"
    );

    // Memory, on the other hand, is never legitimately zero for a live
    // process -- this is the one field that should always be plausibly
    // nonzero.
    let rss_kb = ours
        .vm_rss_kb
        .expect("Windows source must report vm_rss_kb");
    assert!(
        rss_kb > 0,
        "expected nonzero resident memory, got {rss_kb} KB"
    );

    // No D-state-equivalent concept on Windows -- must be reported as
    // not blocked, never a fake mapping.
    assert!(!ours.is_blocked());

    let caps = source.capabilities();
    assert_eq!(caps.platform_name, "windows");
    assert!(!caps.has_suspicious_heuristics);
    assert!(!caps.has_hidden_process_check);
}
