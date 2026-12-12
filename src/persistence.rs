//! `--check-persistence`: closes the loop from "this process is running
//! and already looks suspicious" to "this is how it would survive a
//! reboot" -- cross-references paths already flagged by `suspicious.rs`
//! against the common Linux autostart mechanisms.
//!
//! Every parser here operates on plain file *content* (a `&str`), kept
//! deliberately separate from the real filesystem/`crontab -l` reads, so
//! the extraction logic is testable with synthetic fixtures without a
//! real systemd/cron/XDG environment on the test runner -- the project's
//! existing pattern throughout `proc::*`.

use crate::suspicious::SuspicionFinding;
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistenceKind {
    SystemdUserUnit,
    SystemdSystemUnit,
    Cron,
    XdgAutostart,
    ShellRc,
}

impl PersistenceKind {
    pub fn label(&self) -> &'static str {
        match self {
            PersistenceKind::SystemdUserUnit => "systemd (user unit)",
            PersistenceKind::SystemdSystemUnit => "systemd (system unit)",
            PersistenceKind::Cron => "cron",
            PersistenceKind::XdgAutostart => "XDG autostart",
            PersistenceKind::ShellRc => "shell rc file",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PersistenceEntry {
    pub kind: PersistenceKind,
    /// Where this entry came from, e.g. `~/.config/systemd/user/foo.service`.
    pub source_file: String,
    /// The extracted command/path string worth substring-matching
    /// against a suspicious binary's exe path.
    pub command: String,
}

/// Strip the systemd `ExecStart=` prefix modifiers (`-`, `@`, `+`, `!`,
/// `!!`, in any combination) that may appear before the actual path. See
/// systemd.service(5) "Command lines" -- these characters change how the
/// command is invoked but are not part of the path itself.
fn strip_systemd_exec_modifiers(s: &str) -> &str {
    s.trim_start_matches(['-', '@', '+', '!'])
}

/// Extract every `ExecStart=` command line from a systemd unit file's
/// contents. Returns the full command string (path + args) for each.
pub fn parse_systemd_exec_start(contents: &str) -> Vec<String> {
    contents
        .lines()
        .map(str::trim)
        .filter_map(|line| line.strip_prefix("ExecStart="))
        .map(|v| strip_systemd_exec_modifiers(v.trim()).to_string())
        .filter(|v| !v.is_empty())
        .collect()
}

/// Extract the command portion of a cron-table line, skipping the 5 time
/// fields (or a single `@keyword` shorthand) and, when `has_user_field`
/// is set (true for `/etc/crontab` and `/etc/cron.d/*`, false for a plain
/// `crontab -l` per-user table), one more field for the user. Comment and
/// blank lines are skipped.
pub fn parse_cron_commands(contents: &str, has_user_field: bool) -> Vec<String> {
    let mut out = Vec::new();
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Env var assignment lines (e.g. `PATH=/usr/bin`) are common in
        // crontabs and have no command portion at all.
        if line.contains('=') && !line.contains(char::is_whitespace) {
            continue;
        }

        let mut rest = line;
        let fields_to_skip =
            if line.starts_with('@') { 1 } else { 5 } + usize::from(has_user_field);
        let mut skipped = 0;
        while skipped < fields_to_skip {
            let Some(idx) = rest.find(char::is_whitespace) else {
                rest = "";
                break;
            };
            rest = rest[idx..].trim_start();
            skipped += 1;
        }
        if !rest.is_empty() {
            out.push(rest.to_string());
        }
    }
    out
}

/// Extract the `Exec=` command from an XDG `.desktop` autostart file.
pub fn parse_xdg_autostart_exec(contents: &str) -> Option<String> {
    contents
        .lines()
        .map(str::trim)
        .find_map(|line| line.strip_prefix("Exec="))
        .map(str::to_string)
        .filter(|v| !v.is_empty())
}

/// Scan a shell rc file's raw content for lines that reference the given
/// absolute path, returning the matching lines verbatim. Deliberately
/// does NOT try to parse shell syntax -- just a substring search, cross-
/// referenced only against paths that are already independently flagged
/// suspicious. Flagging rc files based on generic content would be far
/// too noisy to be useful.
pub fn scan_shell_rc_for_path<'a>(contents: &'a str, path: &str) -> Vec<&'a str> {
    if path.is_empty() {
        return Vec::new();
    }
    contents
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.starts_with('#') && line.contains(path)
        })
        .collect()
}

/// Does this persistence entry's extracted command reference the given
/// absolute path? Simple substring containment -- conservative (a path
/// has to appear verbatim), which trades some recall for not matching on
/// bare binary names like `bash` that would be everywhere.
pub fn entry_references_path(entry: &PersistenceEntry, path: &str) -> bool {
    !path.is_empty() && entry.command.contains(path)
}

#[derive(Debug, Clone, PartialEq)]
pub struct PersistenceAuditResult {
    pub pid: i32,
    pub comm: String,
    pub exe_path: String,
    pub references: Vec<PersistenceEntry>,
}

impl PersistenceAuditResult {
    pub fn has_persistence(&self) -> bool {
        !self.references.is_empty()
    }
}

/// Pure cross-reference: given already-computed suspicious findings (each
/// may or may not have a known exe path) and the full set of discovered
/// persistence entries, report which mechanism (if any) references each
/// finding's path. Findings with no known exe path are skipped entirely
/// -- there's nothing to search for.
pub fn audit(
    findings: &[SuspicionFinding],
    entries: &[PersistenceEntry],
) -> Vec<PersistenceAuditResult> {
    findings
        .iter()
        .filter_map(|f| {
            let path = f.exe_path.as_deref()?;
            if path.is_empty() {
                return None;
            }
            let references: Vec<PersistenceEntry> = entries
                .iter()
                .filter(|e| entry_references_path(e, path))
                .cloned()
                .collect();
            Some(PersistenceAuditResult {
                pid: f.pid,
                comm: f.comm.clone(),
                exe_path: path.to_string(),
                references,
            })
        })
        .collect()
}

/// Real filesystem/process enumeration: gather every persistence entry we
/// know how to look for. Every individual source is independently
/// best-effort -- a missing directory, unreadable file, or absent
/// `crontab` binary just means "no entries from that source", never a
/// crash or a hard error for the whole audit.
pub fn collect_real_entries(home_dir: Option<&str>) -> Vec<PersistenceEntry> {
    let mut entries = Vec::new();

    let read = |p: &std::path::Path| crate::proc::read_lossy(p).ok();

    // systemd user units: ~/.config/systemd/user/*.service (including
    // anything symlinked into a `*.wants`/`*.requires` subdirectory,
    // which is how `systemctl enable` wires a unit into a target).
    if let Some(home) = home_dir {
        let user_unit_dir = PathBuf::from(home).join(".config/systemd/user");
        collect_systemd_units(
            &user_unit_dir,
            PersistenceKind::SystemdUserUnit,
            &mut entries,
        );
    }
    // systemd system units.
    collect_systemd_units(
        std::path::Path::new("/etc/systemd/system"),
        PersistenceKind::SystemdSystemUnit,
        &mut entries,
    );

    // Cron: /etc/crontab, /etc/cron.d/*, and the invoking user's own
    // crontab via `crontab -l` (absent/empty crontab is normal, not an
    // error -- `crontab -l` exits non-zero when there isn't one).
    if let Some(contents) = read(std::path::Path::new("/etc/crontab")) {
        for cmd in parse_cron_commands(&contents, true) {
            entries.push(PersistenceEntry {
                kind: PersistenceKind::Cron,
                source_file: "/etc/crontab".to_string(),
                command: cmd,
            });
        }
    }
    if let Ok(dir) = std::fs::read_dir("/etc/cron.d") {
        for entry in dir.flatten() {
            let path = entry.path();
            if let Some(contents) = read(&path) {
                for cmd in parse_cron_commands(&contents, true) {
                    entries.push(PersistenceEntry {
                        kind: PersistenceKind::Cron,
                        source_file: path.display().to_string(),
                        command: cmd,
                    });
                }
            }
        }
    }
    if let Ok(output) = Command::new("crontab").arg("-l").output() {
        if output.status.success() {
            let contents = String::from_utf8_lossy(&output.stdout);
            for cmd in parse_cron_commands(&contents, false) {
                entries.push(PersistenceEntry {
                    kind: PersistenceKind::Cron,
                    source_file: "crontab -l".to_string(),
                    command: cmd,
                });
            }
        }
    }

    // XDG autostart.
    if let Some(home) = home_dir {
        let autostart_dir = PathBuf::from(home).join(".config/autostart");
        if let Ok(dir) = std::fs::read_dir(&autostart_dir) {
            for entry in dir.flatten() {
                let path = entry.path();
                if path.extension().is_some_and(|e| e == "desktop") {
                    if let Some(contents) = read(&path) {
                        if let Some(cmd) = parse_xdg_autostart_exec(&contents) {
                            entries.push(PersistenceEntry {
                                kind: PersistenceKind::XdgAutostart,
                                source_file: path.display().to_string(),
                                command: cmd,
                            });
                        }
                    }
                }
            }
        }

        // Shell rc files -- content kept verbatim as the "command" so
        // `entry_references_path` substring-matches against it directly;
        // these are joined in later per-finding rather than extracted
        // into discrete commands, since rc file syntax isn't structured
        // enough to parse generically.
        for rc in [".bashrc", ".profile", ".zshrc"] {
            let path = PathBuf::from(home).join(rc);
            if let Some(contents) = read(&path) {
                entries.push(PersistenceEntry {
                    kind: PersistenceKind::ShellRc,
                    source_file: path.display().to_string(),
                    command: contents,
                });
            }
        }
    }

    entries
}

fn collect_systemd_units(
    dir: &std::path::Path,
    kind: PersistenceKind,
    out: &mut Vec<PersistenceEntry>,
) {
    let Ok(read_dir) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        // Follows symlinks naturally via read_lossy/metadata, which
        // covers the `*.wants`/`*.requires` enablement-symlink case
        // without special-casing it.
        if path.extension().is_some_and(|e| e == "service") {
            if let Ok(contents) = crate::proc::read_lossy(&path) {
                for cmd in parse_systemd_exec_start(&contents) {
                    out.push(PersistenceEntry {
                        kind,
                        source_file: path.display().to_string(),
                        command: cmd,
                    });
                }
            }
        } else if path.is_dir()
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".wants") || n.ends_with(".requires"))
        {
            collect_systemd_units(&path, kind, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suspicious::SuspicionLevel;

    #[test]
    fn extracts_exec_start_and_strips_modifiers() {
        let unit = "[Unit]\nDescription=thing\n\n[Service]\nExecStart=-/usr/bin/foo --flag\nExecStartPre=/bin/true\n";
        assert_eq!(
            parse_systemd_exec_start(unit),
            vec!["/usr/bin/foo --flag".to_string()]
        );
    }

    #[test]
    fn strips_at_plus_bang_modifier_combinations() {
        assert_eq!(strip_systemd_exec_modifiers("!!+/usr/bin/x"), "/usr/bin/x");
        assert_eq!(strip_systemd_exec_modifiers("@/usr/bin/x"), "/usr/bin/x");
    }

    #[test]
    fn parses_etc_crontab_with_user_field() {
        let contents = "# comment\nPATH=/usr/bin\n*/5 * * * * root /opt/evil/payload --daemonize\n@reboot www-data /usr/bin/legit-thing\n";
        let cmds = parse_cron_commands(contents, true);
        assert_eq!(
            cmds,
            vec![
                "/opt/evil/payload --daemonize".to_string(),
                "/usr/bin/legit-thing".to_string(),
            ]
        );
    }

    #[test]
    fn parses_user_crontab_without_user_field() {
        let contents = "*/5 * * * * /opt/evil/payload\n";
        let cmds = parse_cron_commands(contents, false);
        assert_eq!(cmds, vec!["/opt/evil/payload".to_string()]);
    }

    #[test]
    fn empty_crontab_output_yields_no_entries() {
        assert_eq!(parse_cron_commands("", false), Vec::<String>::new());
        assert_eq!(
            parse_cron_commands("# no crontab for user\n", false),
            Vec::<String>::new()
        );
    }

    #[test]
    fn extracts_xdg_autostart_exec() {
        let contents = "[Desktop Entry]\nType=Application\nName=Thing\nExec=/opt/evil/payload --silent\nHidden=false\n";
        assert_eq!(
            parse_xdg_autostart_exec(contents),
            Some("/opt/evil/payload --silent".to_string())
        );
    }

    #[test]
    fn scans_shell_rc_only_for_the_given_path() {
        let contents =
            "export PATH=$PATH:/opt/evil\nalias ll='ls -la'\n/opt/evil/payload --background &\n";
        let matches = scan_shell_rc_for_path(contents, "/opt/evil/payload");
        assert_eq!(matches, vec!["/opt/evil/payload --background &"]);
    }

    #[test]
    fn shell_rc_scan_ignores_commented_lines() {
        let contents = "# /opt/evil/payload was here once\n";
        assert!(scan_shell_rc_for_path(contents, "/opt/evil/payload").is_empty());
    }

    fn finding(pid: i32, comm: &str, exe_path: Option<&str>) -> SuspicionFinding {
        SuspicionFinding {
            pid,
            comm: comm.to_string(),
            exe_path: exe_path.map(String::from),
            signals: vec![],
            score: 3,
            level: SuspicionLevel::Medium,
        }
    }

    #[test]
    fn audit_cross_references_a_matching_systemd_entry() {
        let findings = vec![finding(42, "evil", Some("/opt/evil/payload"))];
        let entries = vec![PersistenceEntry {
            kind: PersistenceKind::SystemdUserUnit,
            source_file: "~/.config/systemd/user/evil.service".into(),
            command: "/opt/evil/payload --daemonize".into(),
        }];
        let results = audit(&findings, &entries);
        assert_eq!(results.len(), 1);
        assert!(results[0].has_persistence());
        assert_eq!(
            results[0].references[0].kind,
            PersistenceKind::SystemdUserUnit
        );
    }

    #[test]
    fn audit_reports_no_persistence_found_when_nothing_matches() {
        let findings = vec![finding(42, "evil", Some("/opt/evil/payload"))];
        let entries = vec![PersistenceEntry {
            kind: PersistenceKind::Cron,
            source_file: "/etc/crontab".into(),
            command: "/usr/bin/some-unrelated-job".into(),
        }];
        let results = audit(&findings, &entries);
        assert_eq!(results.len(), 1);
        assert!(!results[0].has_persistence());
    }

    #[test]
    fn audit_skips_findings_with_no_known_exe_path() {
        let findings = vec![finding(42, "evil", None)];
        let results = audit(&findings, &[]);
        assert!(results.is_empty());
    }

    #[test]
    fn audit_matches_across_multiple_mechanism_kinds() {
        let findings = vec![finding(42, "evil", Some("/opt/evil/payload"))];
        let entries = vec![
            PersistenceEntry {
                kind: PersistenceKind::Cron,
                source_file: "/etc/cron.d/weird".into(),
                command: "/opt/evil/payload".into(),
            },
            PersistenceEntry {
                kind: PersistenceKind::XdgAutostart,
                source_file: "~/.config/autostart/evil.desktop".into(),
                command: "/opt/evil/payload --silent".into(),
            },
        ];
        let results = audit(&findings, &entries);
        assert_eq!(results[0].references.len(), 2);
    }

    /// Regression: a unit file containing a single non-UTF-8 byte (e.g. in
    /// a comment) used to make `read_to_string` fail and silently drop the
    /// whole file from the audit -- a trivial way to hide a persistence
    /// mechanism from it.
    #[test]
    fn unit_file_with_invalid_utf8_is_still_audited() {
        let home = std::env::temp_dir().join(format!("culprit-persist-{}", std::process::id()));
        let unit_dir = home.join(".config/systemd/user");
        std::fs::create_dir_all(&unit_dir).unwrap();
        std::fs::write(
            unit_dir.join("updater.service"),
            b"[Unit]\n# \xff\xfe\n[Service]\nExecStart=/tmp/.x/kworkerd\n",
        )
        .unwrap();

        let entries = collect_real_entries(Some(home.to_str().unwrap()));
        std::fs::remove_dir_all(&home).unwrap();

        assert!(
            entries
                .iter()
                .any(|e| e.kind == PersistenceKind::SystemdUserUnit
                    && e.command == "/tmp/.x/kworkerd"),
            "unit file with a stray non-UTF-8 byte was dropped: {entries:?}"
        );
    }
}
