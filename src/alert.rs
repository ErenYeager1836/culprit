//! `culprit --daemon --alert`: turns the daemon from a silent logger into
//! something that actively tells you about a new high-severity finding,
//! instead of requiring someone to remember to run `--analyze-evasion` or
//! `--check-hidden` by hand.
//!
//! Two channels, deliberately asymmetric:
//!   - **syslog/journald**: always on whenever `--alert` is passed at all
//!     (any mode). This is the channel that works headless, over SSH, on
//!     a server with no desktop session -- `journalctl` just works.
//!   - **desktop notification** (via `notify-rust`, standard D-Bus): only
//!     when the mode explicitly asks for it (`desktop`/`both`), since it
//!     requires a D-Bus session that plainly doesn't exist on a server
//!     and must never be treated as a hard requirement.
//!
//! Dedup: a given process instance (pid + starttime, so a later pid reuse
//! is never conflated with an already-alerted one) is only ever alerted
//! on once. `AlertTracker` is the pure, directly-tested piece of that;
//! sending the actual notification/syslog line is a thin, untested-by-
//! unit-test side effect layered on top (the project's existing pattern:
//! test the logic, not the D-Bus/syscall).

use clap::ValueEnum;
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AlertMode {
    /// syslog/journald only (default once --alert is passed at all).
    Syslog,
    /// syslog/journald AND a desktop notification.
    Desktop,
    /// Same as `Desktop` -- kept as a separate explicit name because
    /// "both" is clearer to type on the command line than overloading
    /// `desktop` to secretly also mean "and syslog".
    Both,
}

impl AlertMode {
    pub fn wants_desktop(&self) -> bool {
        matches!(self, AlertMode::Desktop | AlertMode::Both)
    }
}

/// Tracks which (pid, starttime) instances we've already alerted on, so a
/// continuously-running daemon only ever notifies once per newly-seen
/// finding rather than re-alerting every tick for as long as the process
/// stays above threshold.
#[derive(Debug, Default)]
pub struct AlertTracker {
    alerted: HashSet<(i32, u64)>,
}

impl AlertTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` the first time this exact process instance is
    /// passed in (meaning: go ahead and alert), `false` every subsequent
    /// time (already alerted, stay quiet).
    pub fn should_alert(&mut self, pid: i32, starttime: u64) -> bool {
        self.alerted.insert((pid, starttime))
    }

    /// Drop memory of any instance no longer present in the current tick,
    /// so a long-running daemon's dedup set doesn't grow forever. Safe to
    /// call every tick with the current live (pid, starttime) set.
    pub fn retain_live(&mut self, live: &HashSet<(i32, u64)>) {
        self.alerted.retain(|k| live.contains(k));
    }

    pub fn len(&self) -> usize {
        self.alerted.len()
    }

    pub fn is_empty(&self) -> bool {
        self.alerted.is_empty()
    }
}

/// Write one line to syslog (facility `daemon`, severity `warning`). Never
/// panics or propagates an error that would take the daemon down --  a
/// missing `/dev/log` (common in minimal containers/sandboxes) degrades
/// to an stderr line instead.
#[cfg(target_os = "linux")]
pub fn send_syslog(message: &str) {
    use syslog::{Facility, Formatter3164};
    let formatter = Formatter3164 {
        facility: Facility::LOG_DAEMON,
        hostname: None,
        process: "culprit".into(),
        pid: std::process::id(),
    };
    match syslog::unix(formatter) {
        Ok(mut writer) => {
            if let Err(e) = writer.warning(message) {
                eprintln!("culprit --daemon: syslog write failed: {e}");
            }
        }
        Err(e) => {
            eprintln!("culprit --daemon: no syslog available ({e}); alert was: {message}");
        }
    }
}

/// Non-Linux stub: syslog is a Unix-domain-socket concept with no
/// Windows equivalent (Windows Event Log would be the real channel
/// there, and is explicitly deferred -- see README's Windows support
/// section). Keeping this function's signature identical across
/// platforms means every caller (including the GUI's alert-firing glue
/// in `gui/state.rs`) needs no platform-specific branching of its own.
#[cfg(not(target_os = "linux"))]
pub fn send_syslog(message: &str) {
    eprintln!(
        "culprit: syslog alerting is Linux-only in this version (not yet implemented for this \
         platform -- Windows Event Log would be the real channel here); alert was: {message}"
    );
}

/// Show a desktop notification. Never panics: no D-Bus session (headless/
/// server/sandboxed environment) is an expected, common case, not an
/// error worth crashing a background daemon over.
pub fn send_desktop_notification(summary: &str, body: &str) {
    use notify_rust::Notification;
    if let Err(e) = Notification::new()
        .summary(summary)
        .body(body)
        .appname("culprit")
        .show()
    {
        eprintln!("culprit --daemon: desktop notification failed (no D-Bus session?): {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alerts_once_per_new_instance_then_stays_quiet() {
        let mut tracker = AlertTracker::new();
        assert!(tracker.should_alert(42, 1000));
        assert!(!tracker.should_alert(42, 1000));
        assert!(!tracker.should_alert(42, 1000));
    }

    #[test]
    fn pid_reuse_is_treated_as_a_new_instance() {
        let mut tracker = AlertTracker::new();
        assert!(tracker.should_alert(42, 1000));
        // Same pid, different starttime -- a genuinely different process;
        // must alert again, not be silenced by the old instance's entry.
        assert!(tracker.should_alert(42, 2000));
    }

    #[test]
    fn different_pids_are_independent() {
        let mut tracker = AlertTracker::new();
        assert!(tracker.should_alert(1, 10));
        assert!(tracker.should_alert(2, 10));
    }

    #[test]
    fn retain_live_prunes_dead_instances_so_memory_doesnt_grow_forever() {
        let mut tracker = AlertTracker::new();
        tracker.should_alert(1, 10);
        tracker.should_alert(2, 20);
        tracker.should_alert(3, 30);
        assert_eq!(tracker.len(), 3);

        let live: HashSet<(i32, u64)> = [(1, 10), (3, 30)].into_iter().collect();
        tracker.retain_live(&live);
        assert_eq!(tracker.len(), 2);

        // pid 2 was pruned -- if it reappeared with the SAME starttime
        // that would be impossible in practice (a starttime only repeats
        // for the same still-live process), but pruning must not affect
        // the entries that are still live.
        assert!(!tracker.should_alert(1, 10)); // still remembered
        assert!(!tracker.should_alert(3, 30)); // still remembered
    }

    #[test]
    fn alert_mode_desktop_flag() {
        assert!(!AlertMode::Syslog.wants_desktop());
        assert!(AlertMode::Desktop.wants_desktop());
        assert!(AlertMode::Both.wants_desktop());
    }
}
