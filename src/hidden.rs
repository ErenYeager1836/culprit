//! Best-effort "is anything hiding a socket from us" cross-check (this is
//! `View D` referenced in the README's rootkit-detection section).
//!
//! The idea: every open TCP socket shows up as a row in `/proc/net/tcp`
//! (or `tcp6`), *and* as a `socket:[inode]` symlink under the owning
//! process's `/proc/[pid]/fd/`. If we can enumerate every visible process's
//! fd table and still find a socket inode in `/proc/net/tcp` that no
//! visible pid claims, that is weak evidence something (a process we
//! cannot see via normal enumeration, or a process we lacked permission to
//! inspect) owns an active network connection.
//!
//! This is explicitly NOT rootkit detection: a kernel-level rootkit that
//! hides a task from `/proc` (readdir hooking) can just as easily hide its
//! socket's inode association, or route traffic some other way we don't
//! see at all. This only catches the much more mundane case of a simpler,
//! userspace-level hiding trick, or legitimately flags a process we merely
//! lacked permission to inspect (which is why `permission_gaps` is
//! reported alongside the orphan list, not hidden from the caller).

use crate::proc::net::{TcpSocket, TCP_STATE_LISTEN};
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq)]
pub struct OrphanSocketReport {
    /// Sockets present in /proc/net/tcp{,6} that no visible pid's fd table
    /// claimed.
    pub orphans: Vec<TcpSocket>,
    /// How many visible pids' `/proc/[pid]/fd` directories we were unable
    /// to read at all (permission denied). A non-zero count here means the
    /// orphan list may simply reflect processes we couldn't inspect, not
    /// processes hidden from enumeration -- always surface this alongside
    /// the orphan list rather than silently dropping it.
    pub permission_gaps: usize,
}

/// Pure cross-reference: given the full set of socket inodes claimed by
/// every pid we could inspect, and the full `/proc/net/tcp{,6}` table,
/// find entries nobody claims. Listening sockets are excluded by default
/// since a freshly-opened listener can briefly have no established peer
/// fd associations in some edge cases, and listeners are rarely the
/// interesting case for "hidden outbound connection" detection anyway --
/// callers that want every state can pass `include_listening: true`.
pub fn find_orphan_sockets(
    claimed_inodes: &HashSet<u64>,
    tcp_sockets: &[TcpSocket],
    include_listening: bool,
) -> Vec<TcpSocket> {
    tcp_sockets
        .iter()
        .filter(|s| include_listening || s.state != TCP_STATE_LISTEN)
        .filter(|s| !claimed_inodes.contains(&s.inode))
        .copied()
        .collect()
}

pub fn build_report(
    claimed_inodes: &HashSet<u64>,
    tcp_sockets: &[TcpSocket],
    permission_gaps: usize,
) -> OrphanSocketReport {
    OrphanSocketReport {
        orphans: find_orphan_sockets(claimed_inodes, tcp_sockets, false),
        permission_gaps,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc::net::TCP_STATE_ESTABLISHED;

    fn sock(inode: u64, port: u16, state: u8) -> TcpSocket {
        TcpSocket {
            inode,
            remote_port: port,
            state,
        }
    }

    #[test]
    fn normal_case_everything_claimed_means_no_orphans() {
        let claimed: HashSet<u64> = [1, 2, 3].into_iter().collect();
        let sockets = vec![
            sock(1, 443, TCP_STATE_ESTABLISHED),
            sock(2, 22, TCP_STATE_ESTABLISHED),
            sock(3, 80, TCP_STATE_LISTEN),
        ];
        let report = build_report(&claimed, &sockets, 0);
        assert!(report.orphans.is_empty());
        assert_eq!(report.permission_gaps, 0);
    }

    #[test]
    fn unclaimed_established_socket_is_flagged() {
        let claimed: HashSet<u64> = [1].into_iter().collect();
        let sockets = vec![
            sock(1, 443, TCP_STATE_ESTABLISHED),
            sock(999, 4444, TCP_STATE_ESTABLISHED), // nobody claims this one
        ];
        let report = build_report(&claimed, &sockets, 0);
        assert_eq!(report.orphans, vec![sock(999, 4444, TCP_STATE_ESTABLISHED)]);
    }

    #[test]
    fn unclaimed_listening_socket_excluded_by_default() {
        let claimed: HashSet<u64> = HashSet::new();
        let sockets = vec![sock(5, 80, TCP_STATE_LISTEN)];
        let report = build_report(&claimed, &sockets, 0);
        assert!(report.orphans.is_empty());
    }

    #[test]
    fn permission_gaps_are_surfaced_not_hidden() {
        let claimed: HashSet<u64> = HashSet::new();
        let sockets = vec![sock(7, 3333, TCP_STATE_ESTABLISHED)];
        let report = build_report(&claimed, &sockets, 3);
        assert_eq!(report.permission_gaps, 3);
        assert_eq!(report.orphans.len(), 1);
    }
}
