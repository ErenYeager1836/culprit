//! Command-line argument parsing and the small "since" duration parser
//! used by `--analyze-evasion --since`.

use crate::alert::AlertMode;
use clap::Parser;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    name = "culprit",
    version,
    about = "Which process is actually responsible for your system being slow right now.",
    long_about = "culprit ranks processes by CPU, disk I/O, and memory from /proc, calls out \
blocked (D-state) processes, and flags suspicious behavior (deleted executables, name/path \
masquerading, miner-like patterns). Linux only, no root required for the default mode."
)]
pub struct Cli {
    /// Print a single plain-text ranked snapshot and exit, instead of the live TUI.
    #[arg(long)]
    pub oneshot: bool,

    /// With --oneshot, print JSON instead of plain text.
    #[arg(long)]
    pub json: bool,

    /// Sample for N seconds, then print one report and exit. Implies --oneshot.
    #[arg(long, value_name = "SECONDS")]
    pub watch_for: Option<u64>,

    /// How many entries to show per ranked section.
    #[arg(long, default_value_t = 5)]
    pub top: usize,

    /// Run forever as a background history logger (intended for the included
    /// systemd user service). Writes to --history-path on an interval, enabling
    /// `--analyze-evasion` later. Does not print anything during normal operation.
    #[arg(long)]
    pub daemon: bool,

    /// Read the daemon's history log and report any monitor-evasion correlation
    /// findings, then exit.
    #[arg(long)]
    pub analyze_evasion: bool,

    /// Time window to analyze for --analyze-evasion, e.g. "24h", "90m", "2d". Default 24h.
    #[arg(long, default_value = "24h")]
    pub since: String,

    /// Run the (slow, opt-in) brute-force hidden-process cross-check and exit.
    /// Probes every pid up to pid_max that doesn't show up in a normal /proc
    /// listing. This is best-effort and NOT rootkit detection -- see README.
    #[arg(long)]
    pub check_hidden: bool,

    /// Override the daemon history log path (default: $XDG_DATA_HOME/culprit/history.log
    /// or ~/.local/share/culprit/history.log).
    #[arg(long)]
    pub history_path: Option<PathBuf>,

    /// Daemon sampling interval in milliseconds.
    #[arg(long, default_value_t = 2000)]
    pub daemon_interval_ms: u64,

    /// How long to retain daemon history before pruning, in hours.
    #[arg(long, default_value_t = 72)]
    pub retention_hours: u64,

    /// Opt-in: with --daemon, actively alert on new HIGH-severity
    /// suspicious findings instead of only logging silently. Bare
    /// `--alert` defaults to syslog/journald only (works headless); pass
    /// `--alert=desktop` or `--alert=both` to also show a desktop
    /// notification (requires a D-Bus session).
    #[arg(long, value_enum, num_args = 0..=1, default_missing_value = "syslog")]
    pub alert: Option<AlertMode>,

    /// Cross-reference already-flagged suspicious processes against
    /// systemd units, cron, XDG autostart, and shell rc files, then exit.
    #[arg(long)]
    pub check_persistence: bool,

    /// Summarize the daemon's history log over a time window, then exit.
    #[arg(long)]
    pub report: bool,

    /// Flag currently-running processes whose executable path has never
    /// appeared in the daemon's recorded history before, then exit.
    #[arg(long)]
    pub check_new: bool,

    /// Minimum observed history span required before --check-new will
    /// make a "never seen before" claim at all.
    #[arg(long, default_value = "24h")]
    pub min_history: String,

    /// Serve current rankings as Prometheus text-format metrics over
    /// HTTP and run forever. Bare flag defaults to 127.0.0.1:9898; pass
    /// an explicit address/port to override (e.g. --serve-metrics=0.0.0.0:9898).
    #[arg(long, num_args = 0..=1, default_missing_value = "127.0.0.1:9898")]
    pub serve_metrics: Option<String>,

    /// Launch the native desktop GUI instead of the terminal TUI.
    #[arg(long)]
    pub gui: bool,
}

/// Parse a duration string like "24h", "90m", "2d", "30s" into a
/// `Duration`. Accepts a bare integer as seconds. Used for `--since`.
pub fn parse_duration_str(s: &str) -> Option<Duration> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (num_part, unit) = match s.chars().last() {
        Some(c) if c.is_ascii_alphabetic() => (&s[..s.len() - 1], c),
        _ => (s, 's'),
    };
    let n: u64 = num_part.parse().ok()?;
    let secs = match unit {
        's' => n,
        'm' => n * 60,
        'h' => n * 3600,
        'd' => n * 86400,
        _ => return None,
    };
    Some(Duration::from_secs(secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_each_unit() {
        assert_eq!(parse_duration_str("30s"), Some(Duration::from_secs(30)));
        assert_eq!(
            parse_duration_str("90m"),
            Some(Duration::from_secs(90 * 60))
        );
        assert_eq!(
            parse_duration_str("24h"),
            Some(Duration::from_secs(24 * 3600))
        );
        assert_eq!(
            parse_duration_str("2d"),
            Some(Duration::from_secs(2 * 86400))
        );
    }

    #[test]
    fn bare_number_is_seconds() {
        assert_eq!(parse_duration_str("45"), Some(Duration::from_secs(45)));
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(parse_duration_str("abc"), None);
        assert_eq!(parse_duration_str(""), None);
        assert_eq!(parse_duration_str("5x"), None);
    }
}
