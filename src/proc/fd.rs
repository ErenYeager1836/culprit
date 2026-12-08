//! Helpers for `/proc/[pid]/fd/*`.
//!
//! Each entry is a symlink; for open sockets the link target has the form
//! `socket:[12345]` where `12345` is the socket's inode number. This lets us
//! join a pid to the rows in `/proc/net/tcp{,6}` that share that inode.

/// Parse a readlink target like `socket:[12345]` into the inode number.
/// Returns `None` for any other kind of fd (regular file, pipe, anon_inode,
/// etc).
pub fn parse_socket_inode(link_target: &str) -> Option<u64> {
    let inner = link_target.strip_prefix("socket:[")?.strip_suffix(']')?;
    inner.parse().ok()
}

/// Real filesystem enumeration: read every `/proc/[pid]/fd/*` symlink for
/// the given pid and return the socket inodes it holds open. Permission
/// errors (process owned by another user) and the process exiting mid-scan
/// are both treated as "no data", not a crash -- this mirrors how we treat
/// every other per-pid `/proc` read elsewhere in the tool.
pub fn read_socket_inodes(pid: i32) -> Vec<u64> {
    let dir = format!("/proc/{pid}/fd");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        if let Ok(target) = std::fs::read_link(entry.path()) {
            if let Some(inode) = parse_socket_inode(&target.to_string_lossy()) {
                out.push(inode);
            }
        }
    }
    out
}

/// Was `/proc/[pid]/fd` readable at all? Used to distinguish "this pid's fd
/// table genuinely has no sockets" from "we don't have permission to know"
/// when cross-checking for orphan sockets -- the latter must never be
/// silently treated as the former.
pub fn fd_dir_accessible(pid: i32) -> bool {
    std::fs::read_dir(format!("/proc/{pid}/fd")).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_socket_link() {
        assert_eq!(parse_socket_inode("socket:[123456]"), Some(123456));
    }

    #[test]
    fn rejects_non_socket_links() {
        assert_eq!(parse_socket_inode("/dev/null"), None);
        assert_eq!(parse_socket_inode("pipe:[999]"), None);
        assert_eq!(parse_socket_inode("anon_inode:[eventpoll]"), None);
    }

    #[test]
    fn nonexistent_pid_returns_empty_not_panic() {
        // pid 1 is real but we don't have fd access without root in CI;
        // pid 999999999 almost certainly doesn't exist at all. Either way
        // this must never panic.
        assert_eq!(read_socket_inodes(999_999_999), Vec::<u64>::new());
    }
}
