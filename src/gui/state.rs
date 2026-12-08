//! GUI application state and the small amount of "glue" logic that
//! bridges core-library calls into something the UI layer (`view.rs`)
//! can render. Kept deliberately thin: every actual computation (rates,
//! heuristics, correlation, auditing) stays in the core modules this
//! reuses -- the only genuinely new logic here is a couple of small pure
//! functions (tray severity, tab labels), which get their own unit tests
//! rather than being exercised only indirectly through the UI.

use crate::alert::{self, AlertMode, AlertTracker};
use crate::daemon::DaemonConfig;
use crate::evasion::EvasionFinding;
use crate::history;
use crate::metrics::ProcessMetrics;
use crate::persistence::PersistenceAuditResult;
use crate::process_source::{self, PlatformCapabilities, ProcessSource};
use crate::report::TrendReport;
use crate::suspicious::{self, SuspicionFinding, SuspicionLevel};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The real hidden-process brute-force scan, Linux only (see
/// `rootkit.rs` -- it's built on `kill(pid, 0)`, which has no Windows
/// equivalent). Kept as its own cfg-gated function (rather than inlining
/// `#[cfg]` into `start_hidden_check`'s body) so the call site is
/// identical on every platform; `start_hidden_check` itself checks
/// `capabilities.has_hidden_process_check` before ever running this, so
/// the Windows stub below is never actually reached in practice -- it
/// exists purely so the crate compiles there at all.
#[cfg(target_os = "linux")]
fn run_hidden_check() -> Vec<i32> {
    let view_a: HashSet<i32> = crate::process::list_pids().into_iter().collect();
    let pid_max_raw = std::fs::read_to_string("/proc/sys/kernel/pid_max").unwrap_or_default();
    let pid_max = crate::rootkit::parse_pid_max(&pid_max_raw);
    crate::rootkit::brute_force_hidden_candidates(&view_a, pid_max)
}

#[cfg(not(target_os = "linux"))]
fn run_hidden_check() -> Vec<i32> {
    Vec::new()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Ranking,
    Suspicious,
    Evasion,
    Hidden,
    Persistence,
    Report,
    Settings,
}

impl Tab {
    pub const ALL: [Tab; 7] = [
        Tab::Ranking,
        Tab::Suspicious,
        Tab::Evasion,
        Tab::Hidden,
        Tab::Persistence,
        Tab::Report,
        Tab::Settings,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            Tab::Ranking => "Ranking",
            Tab::Suspicious => "Suspicious",
            Tab::Evasion => "Monitor-Evasion",
            Tab::Hidden => "Hidden-Process Check",
            Tab::Persistence => "Persistence Audit",
            Tab::Report => "Trend Report",
            Tab::Settings => "Settings",
        }
    }
}

/// Tray icon / status-badge severity, derived purely from the current
/// suspicious-process findings. `Critical` means "something currently
/// scores HIGH"; this is what the tray icon color/badge logic (in
/// `tray.rs`) keys off of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayStatus {
    Normal,
    Warning,
    Critical,
}

pub fn compute_tray_status(findings: &[SuspicionFinding]) -> TrayStatus {
    if findings.iter().any(|f| f.level == SuspicionLevel::High) {
        TrayStatus::Critical
    } else if !findings.is_empty() {
        TrayStatus::Warning
    } else {
        TrayStatus::Normal
    }
}

/// Controls an in-process background daemon thread, reusing
/// `daemon::run` exactly as the CLI's `--daemon` mode does (same
/// function, just driven from a GUI button instead of being the whole
/// process's purpose) -- this is the "glue", not a second
/// implementation.
pub struct DaemonHandle {
    stop_flag: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl DaemonHandle {
    pub fn start(config: DaemonConfig) -> Self {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let flag = stop_flag.clone();
        let join = std::thread::spawn(move || {
            crate::daemon::run(&config, move || flag.load(Ordering::Relaxed));
        });
        DaemonHandle {
            stop_flag,
            join: Some(join),
        }
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        // Make sure the background thread is asked to stop even if the
        // GUI window closes without an explicit "Stop Daemon" click.
        self.stop_flag.store(true, Ordering::Relaxed);
    }
}

pub struct AppState {
    source: Box<dyn ProcessSource>,
    pub capabilities: PlatformCapabilities,
    pub metrics: Vec<ProcessMetrics>,
    pub suspicious: Vec<SuspicionFinding>,
    pub tray_status: TrayStatus,
    last_tick: Option<Instant>,
    pub refresh_interval: Duration,
    pub active_tab: Tab,
    pub top_n: usize,

    pub history_path: PathBuf,

    pub evasion_findings: Option<Vec<EvasionFinding>>,
    pub evasion_history_available: bool,

    hidden_receiver: Option<Receiver<Vec<i32>>>,
    pub hidden_running: bool,
    pub hidden_result: Option<Vec<i32>>,

    pub persistence_result: Option<Vec<PersistenceAuditResult>>,
    pub report_result: Option<TrendReport>,
    pub report_since: Duration,

    pub daemon_handle: Option<DaemonHandle>,
    pub alert_mode: Option<AlertMode>,
    /// Whether the GUI's own foreground sampling (independent of whether
    /// a background daemon thread is also running) should fire alerts on
    /// new HIGH findings -- the Settings tab's "toggle alerting" control.
    pub gui_alerting_enabled: bool,
    alert_tracker: AlertTracker,
}

impl Default for AppState {
    fn default() -> Self {
        let source = process_source::make_default_process_source();
        let capabilities = source.capabilities();
        AppState {
            source,
            capabilities,
            metrics: Vec::new(),
            suspicious: Vec::new(),
            tray_status: TrayStatus::Normal,
            last_tick: None,
            refresh_interval: Duration::from_millis(1000),
            active_tab: Tab::Ranking,
            top_n: 10,
            history_path: history::default_history_path(),
            evasion_findings: None,
            evasion_history_available: false,
            hidden_receiver: None,
            hidden_running: false,
            hidden_result: None,
            persistence_result: None,
            report_result: None,
            report_since: Duration::from_secs(24 * 3600),
            daemon_handle: None,
            alert_mode: Some(AlertMode::Syslog),
            gui_alerting_enabled: false,
            alert_tracker: AlertTracker::new(),
        }
    }
}

impl AppState {
    /// Called once per egui frame. Only actually re-samples `/proc` at
    /// most once every `refresh_interval` -- egui redraws far more often
    /// than that (every input event), and re-scanning the whole process
    /// table on every redraw would be wasteful.
    pub fn maybe_tick(&mut self, now: Instant) {
        let due = self
            .last_tick
            .map(|t| now.duration_since(t) >= self.refresh_interval)
            .unwrap_or(true);
        if !due {
            return;
        }
        self.last_tick = Some(now);
        self.metrics = self.source.tick();

        // Suspicious-process heuristics are Linux-only (see
        // process_source.rs's doc comment): on a platform without them,
        // leave `suspicious` empty rather than running a heuristic
        // against data it was never designed to interpret (e.g.
        // Windows's sentinel '?' state, no exe_link to check at all).
        self.suspicious = if self.capabilities.has_suspicious_heuristics {
            let tcp_sockets = crate::process::read_tcp_sockets();
            let home_dir = std::env::var("HOME").ok();
            self.metrics
                .iter()
                .filter_map(|m| suspicious::evaluate(m, &tcp_sockets, home_dir.as_deref()))
                .collect()
        } else {
            Vec::new()
        };
        self.tray_status = compute_tray_status(&self.suspicious);

        if self.gui_alerting_enabled {
            self.fire_alerts();
        }
    }

    /// Reuses exactly the same dedup tracker and send_* functions
    /// `daemon.rs`'s `--alert` path uses -- not a second alerting
    /// implementation, just a second caller of the same one.
    fn fire_alerts(&mut self) {
        let Some(mode) = self.alert_mode else { return };
        let live: HashSet<(i32, u64)> = self.metrics.iter().map(|m| (m.pid, m.starttime)).collect();
        self.alert_tracker.retain_live(&live);
        for f in self
            .suspicious
            .iter()
            .filter(|f| f.level == SuspicionLevel::High)
        {
            let Some(m) = self.metrics.iter().find(|m| m.pid == f.pid) else {
                continue;
            };
            if self.alert_tracker.should_alert(f.pid, m.starttime) {
                let message = crate::explain::explain_suspicious(f);
                alert::send_syslog(&message);
                if mode.wants_desktop() {
                    alert::send_desktop_notification("culprit: suspicious process", &message);
                }
            }
        }
    }

    pub fn start_daemon(&mut self) {
        if !self.capabilities.has_daemon_history_features || self.daemon_handle.is_some() {
            return;
        }
        let config = DaemonConfig {
            history_path: self.history_path.clone(),
            interval: Duration::from_millis(2000),
            retention: Duration::from_secs(72 * 3600),
            alert_mode: self.alert_mode,
        };
        self.daemon_handle = Some(DaemonHandle::start(config));
    }

    pub fn stop_daemon(&mut self) {
        if let Some(mut handle) = self.daemon_handle.take() {
            handle.stop();
        }
    }

    pub fn is_daemon_running(&self) -> bool {
        self.daemon_handle.is_some()
    }

    /// Refresh the Evasion tab from the history log on disk. Cheap
    /// enough (a file read + the correlation pass) to run synchronously
    /// on the UI thread, unlike the hidden-process brute-force scan.
    pub fn refresh_evasion(&mut self) {
        if !self.capabilities.has_daemon_history_features {
            return;
        }
        match std::fs::read_to_string(&self.history_path) {
            Ok(contents) => {
                self.evasion_history_available = true;
                let records = history::parse_log(&contents);
                self.evasion_findings = Some(crate::evasion::detect_evasion(
                    &records,
                    &crate::evasion::EvasionParams::default(),
                ));
            }
            Err(_) => {
                self.evasion_history_available = false;
                self.evasion_findings = None;
            }
        }
    }

    /// Refresh the Trend Report tab from the history log.
    pub fn refresh_report(&mut self) {
        if !self.capabilities.has_daemon_history_features {
            return;
        }
        let Ok(contents) = std::fs::read_to_string(&self.history_path) else {
            self.report_result = None;
            return;
        };
        let records = history::parse_log(&contents);
        let cutoff = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs().saturating_sub(self.report_since.as_secs()))
            .unwrap_or(0);
        let records: Vec<_> = records
            .into_iter()
            .filter(|r| r.timestamp_secs >= cutoff)
            .collect();
        self.report_result = crate::report::build_report(&records, self.top_n);
    }

    /// Refresh the Persistence Audit tab against the *current* suspicious
    /// findings. Fast (a handful of file reads), safe to run
    /// synchronously.
    pub fn refresh_persistence(&mut self) {
        if !self.capabilities.has_persistence_audit {
            return;
        }
        let home_dir = std::env::var("HOME").ok();
        let entries = crate::persistence::collect_real_entries(home_dir.as_deref());
        self.persistence_result = Some(crate::persistence::audit(&self.suspicious, &entries));
    }

    /// Kick off the (slow) brute-force hidden-process cross-check on a
    /// background thread, never blocking the UI thread. Call
    /// `poll_hidden_check` each frame to pick up the result once ready.
    pub fn start_hidden_check(&mut self) {
        if !self.capabilities.has_hidden_process_check || self.hidden_running {
            return;
        }
        self.hidden_running = true;
        self.hidden_result = None;
        let (tx, rx) = std::sync::mpsc::channel();
        self.hidden_receiver = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(run_hidden_check());
        });
    }

    pub fn poll_hidden_check(&mut self) {
        let Some(rx) = &self.hidden_receiver else {
            return;
        };
        match rx.try_recv() {
            Ok(result) => {
                self.hidden_result = Some(result);
                self.hidden_running = false;
                self.hidden_receiver = None;
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.hidden_running = false;
                self.hidden_receiver = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suspicious::SuspicionSignal;

    fn finding(level: SuspicionLevel) -> SuspicionFinding {
        SuspicionFinding {
            pid: 1,
            comm: "x".into(),
            exe_path: None,
            signals: vec![SuspicionSignal::KnownMinerName],
            score: 1,
            level,
        }
    }

    #[test]
    fn tray_status_normal_with_no_findings() {
        assert_eq!(compute_tray_status(&[]), TrayStatus::Normal);
    }

    #[test]
    fn tray_status_warning_on_low_or_medium() {
        assert_eq!(
            compute_tray_status(&[finding(SuspicionLevel::Low)]),
            TrayStatus::Warning
        );
        assert_eq!(
            compute_tray_status(&[finding(SuspicionLevel::Medium)]),
            TrayStatus::Warning
        );
    }

    #[test]
    fn tray_status_critical_if_any_finding_is_high_even_amongst_others() {
        let findings = vec![finding(SuspicionLevel::Low), finding(SuspicionLevel::High)];
        assert_eq!(compute_tray_status(&findings), TrayStatus::Critical);
    }

    #[test]
    fn tab_labels_are_all_distinct_and_nonempty() {
        let labels: HashSet<&str> = Tab::ALL.iter().map(|t| t.label()).collect();
        assert_eq!(labels.len(), Tab::ALL.len());
        assert!(labels.iter().all(|l| !l.is_empty()));
    }

    #[test]
    fn app_state_default_constructs_without_panicking() {
        let state = AppState::default();
        assert_eq!(state.active_tab, Tab::Ranking);
        assert!(!state.is_daemon_running());
    }

    #[test]
    fn maybe_tick_is_rate_limited_by_refresh_interval() {
        let mut state = AppState::default();
        let t0 = Instant::now();
        state.maybe_tick(t0);
        let first_tick_time = state.last_tick;
        // Calling again immediately (well under refresh_interval) must
        // not re-tick.
        state.maybe_tick(t0 + Duration::from_millis(1));
        assert_eq!(state.last_tick, first_tick_time);
    }

    // The daemon is a Linux-only capability (gated via
    // `capabilities.has_daemon_history_features`); on any other platform
    // `start_daemon()` is an intentional no-op, so this test only applies
    // to Linux.
    #[cfg(target_os = "linux")]
    #[test]
    fn daemon_start_stop_round_trip_on_a_scratch_history_path() {
        let dir =
            std::env::temp_dir().join(format!("culprit_gui_daemon_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut state = AppState {
            history_path: dir.join("history.log"),
            ..AppState::default()
        };

        assert!(!state.is_daemon_running());
        state.start_daemon();
        assert!(state.is_daemon_running());
        // Starting again while already running must be a no-op, not a
        // second thread/leaked handle.
        state.start_daemon();
        state.stop_daemon();
        assert!(!state.is_daemon_running());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The Windows-side counterpart to the test above: confirms the
    /// capability gate actually does something (a silent no-op, not a
    /// crash or a misleadingly "started" daemon that never does
    /// anything real).
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn daemon_is_unavailable_on_this_platform() {
        let mut state = AppState::default();
        assert!(!state.capabilities.has_daemon_history_features);
        state.start_daemon();
        assert!(!state.is_daemon_running());
    }
}
