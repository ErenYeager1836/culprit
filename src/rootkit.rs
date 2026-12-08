//! Best-effort, userspace-only cross-view checks for processes hidden from
//! normal `/proc` directory enumeration (`View A`).
//!
//! **What this is**: comparing multiple independent ways of discovering
//! that a pid exists. A rootkit that hooks exactly one enumeration path
//! (almost always `getdents()` on `/proc`, since that's what `ps`/`top`/
//! `ls /proc` all use) frequently does not also patch every other syscall
//! that can reveal a pid's existence. If a pid responds to a direct,
//! pid-specific probe but never shows up in a plain directory listing,
//! that mismatch is worth surfacing.
//!
//! **What this is NOT**: a rootkit scanner, a replacement for offline
//! memory forensics, or any kind of guarantee. A sufficiently thorough
//! rootkit hooks every codepath checked here, including these. Finding
//! nothing means "no hiding detected by these specific cross-checks", full
//! stop -- never "clean" and never "no rootkit present". See the README
//! for the honesty requirements around this feature; the tool's own
//! output strings are deliberately hedged ("Possible hidden process (view
//! mismatch)") for the same reason.
//!
//! Implemented here: View A (directory listing, elsewhere in `process.rs`)
//! cross-referenced against View B (brute-force PID probing via
//! `kill(pid, 0)`, which goes through a different kernel codepath --
//! signal delivery -- than `getdents()`). Views C (`/proc/sched_debug`)
//! and E (suspicious kernel modules) from the original design are **not
//! implemented** in this version; seeing nothing from this module should
//! be read as "View A and View B agree", not as a complete sweep.

use std::collections::HashSet;

/// Generic set-difference cross-reference: pids present in `other_view`
/// but absent from `view_a`. Kept pure/generic so it can be unit tested
/// with synthetic sets without touching any real `/proc` or making real
/// syscalls.
pub fn pids_missing_from_view_a(view_a: &HashSet<i32>, other_view: &HashSet<i32>) -> Vec<i32> {
    let mut missing: Vec<i32> = other_view.difference(view_a).copied().collect();
    missing.sort_unstable();
    missing
}

/// Parse `/proc/sys/kernel/pid_max`. Falls back to a conservative default
/// if unreadable/malformed rather than failing the whole check.
pub fn parse_pid_max(contents: &str) -> i32 {
    contents.trim().parse().unwrap_or(32_768)
}

/// Real syscall: does this pid exist, regardless of whether it showed up
/// in any directory listing? `kill(pid, 0)` sends no actual signal; the
/// kernel only validates that the target exists and checks permission.
/// We distinguish "doesn't exist" (ESRCH) from every other outcome
/// (success, or EPERM meaning it exists but we can't signal it) --  both
/// of the latter mean the pid is real.
#[cfg(target_os = "linux")]
pub fn probe_pid_exists(pid: i32) -> bool {
    let ret = unsafe { libc::kill(pid, 0) };
    if ret == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

/// Brute-force View B: probe every pid from 1 up to `pid_max` that did
/// *not* show up in `view_a`, and return the ones that respond to
/// `kill(pid, 0)` as if they exist. This is deliberately not run on every
/// refresh tick -- scanning a multi-million pid_max this way takes a
/// handful of seconds -- so it's wired up as an explicit opt-in check
/// (`culprit --check-hidden`), not part of the default live view.
#[cfg(target_os = "linux")]
pub fn brute_force_hidden_candidates(view_a: &HashSet<i32>, pid_max: i32) -> Vec<i32> {
    let mut found = Vec::new();
    for pid in 1..=pid_max {
        if view_a.contains(&pid) {
            continue;
        }
        if probe_pid_exists(pid) {
            found.push(pid);
        }
    }
    found
}

#[derive(Debug, Clone, PartialEq)]
pub struct HiddenProcessReport {
    /// Pids that answered a direct kill(pid,0) probe but were absent from
    /// the plain /proc directory listing.
    pub view_b_mismatches: Vec<i32>,
}

impl HiddenProcessReport {
    pub fn is_clean(&self) -> bool {
        self.view_b_mismatches.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_mismatch_when_views_agree() {
        let a: HashSet<i32> = [1, 2, 3].into_iter().collect();
        let b: HashSet<i32> = [1, 2, 3].into_iter().collect();
        assert_eq!(pids_missing_from_view_a(&a, &b), Vec::<i32>::new());
    }

    #[test]
    fn flags_pid_present_in_other_view_but_not_in_listing() {
        let a: HashSet<i32> = [1, 2, 3].into_iter().collect();
        let b: HashSet<i32> = [1, 2, 3, 666].into_iter().collect();
        assert_eq!(pids_missing_from_view_a(&a, &b), vec![666]);
    }

    #[test]
    fn b_being_a_subset_of_a_is_not_flagged() {
        // View B naturally won't find every pid (we don't probe pids
        // already in A at all) -- a subset relationship is the normal
        // case and must not be flagged.
        let a: HashSet<i32> = [1, 2, 3, 4].into_iter().collect();
        let b: HashSet<i32> = [2, 3].into_iter().collect();
        assert_eq!(pids_missing_from_view_a(&a, &b), Vec::<i32>::new());
    }

    #[test]
    fn parses_pid_max() {
        assert_eq!(parse_pid_max("4194304\n"), 4_194_304);
    }

    #[test]
    fn pid_max_falls_back_on_garbage() {
        assert_eq!(parse_pid_max("not a number"), 32_768);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_pid_exists_true_for_our_own_process() {
        let pid = std::process::id() as i32;
        assert!(probe_pid_exists(pid));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_pid_exists_false_for_implausible_pid() {
        // Not a real guarantee (a pid could theoretically exist), but
        // this value is far beyond any realistic pid_max.
        assert!(!probe_pid_exists(i32::MAX - 1));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn brute_force_on_tiny_range_does_not_crash() {
        let a: HashSet<i32> = [1].into_iter().collect();
        // pid 1 (init/systemd) is always real and already in `a`, so it's
        // skipped; this just proves the scan runs over a small range
        // without panicking.
        let _ = brute_force_hidden_candidates(&a, 5);
    }
}
