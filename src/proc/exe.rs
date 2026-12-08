//! Helpers for interpreting `/proc/[pid]/exe`, `/proc/[pid]/comm`, and
//! `/proc/[pid]/cmdline`.
//!
//! `readlink("/proc/[pid]/exe")` on a process whose binary has been deleted
//! from disk (but is still mapped and running) returns a target string with
//! the literal suffix `" (deleted)"` appended by the kernel. That is the
//! classic "unlinked its own binary after exec" trick used by some malware
//! to evade on-disk/AV scanning -- but it also happens completely benignly
//! whenever a package manager upgrades/replaces a binary while an old
//! instance is still running. We surface it as one weak signal, never as a
//! verdict on its own.

pub const DELETED_SUFFIX: &str = " (deleted)";

/// Was this `exe` readlink target reported by the kernel as deleted?
pub fn is_deleted_exe(link_target: &str) -> bool {
    link_target.ends_with(DELETED_SUFFIX)
}

/// Strip the `" (deleted)"` marker to get the original on-disk path, for
/// display/further path-based checks.
pub fn strip_deleted_suffix(link_target: &str) -> &str {
    link_target
        .strip_suffix(DELETED_SUFFIX)
        .unwrap_or(link_target)
}

/// Directories where legitimate system binaries normally live. Used to spot
/// "comm claims to be a system process but exe lives somewhere odd".
const NORMAL_BIN_DIRS: &[&str] = &[
    "/usr/bin/",
    "/usr/sbin/",
    "/bin/",
    "/sbin/",
    "/usr/lib/",
    "/usr/libexec/",
    "/lib/",
    "/opt/",
    "/snap/",
    "/nix/store/",
    "/var/lib/flatpak/",
];

pub fn is_normal_bin_location(path: &str) -> bool {
    NORMAL_BIN_DIRS.iter().any(|d| path.starts_with(d))
}

/// Locations malware/miners commonly stage themselves in because they are
/// world-writable and often excluded from execute-prevention policies.
const SUSPICIOUS_EXEC_DIRS: &[&str] = &["/tmp/", "/dev/shm/", "/var/tmp/"];

/// Dot-directories under `$HOME` that are completely mainstream places for
/// legitimate software to install itself: language toolchains, package
/// manager caches, app configs. Without this allowlist, "is it a hidden
/// dot-directory" flags an enormous fraction of totally ordinary desktop
/// software (anything shipped as an AppImage/curl-installed binary under
/// `~/.cache` or `~/.local`, every Node/Python/Rust toolchain, editors'
/// bundled language servers, etc) -- which would make the suspicious-
/// process panel noisy to the point of being useless on a real desktop.
/// This list is intentionally generous; the goal is to only flag locations
/// that are actually unusual, not just "has a dot in the name".
const COMMON_LEGITIMATE_HOME_DOT_DIRS: &[&str] = &[
    ".cache",
    ".config",
    ".local",
    ".cargo",
    ".rustup",
    ".npm",
    ".nvm",
    ".nix-profile",
    ".nix-defexpr",
    ".mozilla",
    ".vscode",
    ".vscode-server",
    ".dotnet",
    ".gem",
    ".rbenv",
    ".pyenv",
    ".venv",
    ".virtualenvs",
    ".rvm",
    ".sdkman",
    ".docker",
    ".kube",
    ".ssh",
    ".gnupg",
    ".steam",
    ".var", // flatpak's per-app data root
];

pub fn is_suspicious_exec_location(path: &str, home_dir: Option<&str>) -> bool {
    if SUSPICIOUS_EXEC_DIRS.iter().any(|d| path.starts_with(d)) {
        return true;
    }
    if let Some(home) = home_dir {
        let home_trimmed = home.trim_end_matches('/');
        if let Some(rest) = path.strip_prefix(home_trimmed) {
            let rest = rest.trim_start_matches('/');
            if let Some(first_component) = rest.split('/').next() {
                let is_hidden = first_component.starts_with('.');
                let is_allowlisted = COMMON_LEGITIMATE_HOME_DOT_DIRS.contains(&first_component);
                if is_hidden && !is_allowlisted {
                    return true;
                }
            }
        }
    }
    false
}

/// Names that, on a normal system, should always be genuine kernel threads
/// (visible in `ps` but backed by no real executable -- `/proc/[pid]/exe`
/// fails to resolve at all for them) or well-known core daemons. If a
/// process reports one of these as its `comm` *and* has a real, resolvable
/// `exe` path, that is a masquerade red flag worth surfacing -- a genuine
/// kernel worker thread has no `exe` to resolve.
pub const KERNEL_THREAD_LIKE_NAMES: &[&str] = &[
    "kworker",
    "ksoftirqd",
    "kthreadd",
    "migration",
    "rcu_sched",
    "rcu_gp",
    "kcompactd",
    "kswapd",
    "khugepaged",
    "kdevtmpfs",
    "watchdogd",
    "irq/",
    "kblockd",
];

/// Well-known daemon names whose real binary should always live in a normal
/// system bin directory. If `comm` matches one of these but `exe` resolves
/// outside `NORMAL_BIN_DIRS`, that's a masquerade red flag.
pub const SYSTEM_DAEMON_NAMES: &[&str] = &[
    "sshd",
    "systemd",
    "init",
    "cron",
    "crond",
    "dbus-daemon",
    "NetworkManager",
    "sudo",
    "su",
];

pub fn looks_like_kernel_thread_name(comm: &str) -> bool {
    KERNEL_THREAD_LIKE_NAMES
        .iter()
        .any(|n| comm == *n || comm.starts_with(n))
}

pub fn looks_like_system_daemon_name(comm: &str) -> bool {
    SYSTEM_DAEMON_NAMES.contains(&comm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_deleted_marker() {
        assert!(is_deleted_exe("/usr/bin/pacman (deleted)"));
        assert!(!is_deleted_exe("/usr/bin/pacman"));
    }

    #[test]
    fn strips_deleted_marker() {
        assert_eq!(
            strip_deleted_suffix("/usr/bin/pacman (deleted)"),
            "/usr/bin/pacman"
        );
        assert_eq!(strip_deleted_suffix("/usr/bin/pacman"), "/usr/bin/pacman");
    }

    #[test]
    fn classifies_normal_locations() {
        assert!(is_normal_bin_location("/usr/bin/bash"));
        assert!(is_normal_bin_location("/usr/lib/systemd/systemd"));
        assert!(!is_normal_bin_location("/tmp/x"));
    }

    #[test]
    fn flags_suspicious_locations() {
        assert!(is_suspicious_exec_location("/tmp/.xmr/miner", None));
        assert!(is_suspicious_exec_location("/dev/shm/a.out", None));
        assert!(is_suspicious_exec_location(
            "/home/user/.hidden/payload",
            Some("/home/user")
        ));
        assert!(!is_suspicious_exec_location(
            "/home/user/bin/myscript",
            Some("/home/user")
        ));
        assert!(!is_suspicious_exec_location(
            "/usr/bin/bash",
            Some("/home/user")
        ));
    }

    #[test]
    fn does_not_flag_common_legitimate_home_dot_dirs() {
        // These are completely mainstream places for real software to
        // install itself on a desktop -- AppImages/curl-installed CLIs
        // under .cache/.local, toolchains, editor servers, flatpak data.
        // Flagging all of these would make the suspicious panel useless
        // noise on a normal daily-driver machine.
        for path in [
            "/home/user/.cache/some-app/bin/some-app",
            "/home/user/.config/app/cli/app-cli",
            "/home/user/.local/share/app/app",
            "/home/user/.cargo/bin/ripgrep",
            "/home/user/.npm/bin/some-cli",
            "/home/user/.vscode-server/bin/abc/node",
            "/home/user/.var/app/org.example.App/bin/thing",
        ] {
            assert!(
                !is_suspicious_exec_location(path, Some("/home/user")),
                "{path} should NOT be flagged as suspicious"
            );
        }
    }

    #[test]
    fn still_flags_genuinely_unusual_hidden_dirs() {
        assert!(is_suspicious_exec_location(
            "/home/user/.x7f3a9/miner",
            Some("/home/user")
        ));
    }

    #[test]
    fn recognizes_kernel_thread_like_names() {
        assert!(looks_like_kernel_thread_name("kworker/0:1"));
        assert!(looks_like_kernel_thread_name("ksoftirqd/2"));
        assert!(!looks_like_kernel_thread_name("bash"));
    }

    #[test]
    fn recognizes_system_daemon_names() {
        assert!(looks_like_system_daemon_name("sshd"));
        assert!(!looks_like_system_daemon_name("sshd-evil"));
    }
}
