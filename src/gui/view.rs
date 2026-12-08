//! Pure(ish) UI drawing: takes an `egui::Context` and the app state and
//! builds the frame. Kept as a free function (rather than inline in
//! `eframe::App::update`) specifically so the headless smoke test can
//! call it directly through `egui::Context::run` without needing a real
//! window/GPU context at all -- `eframe`'s windowing is not involved in
//! that path, only `egui`'s own immediate-mode core is.

use crate::gui::state::{AppState, Tab, TrayStatus};
use crate::{explain, rank};
use egui::{Color32, RichText};

pub fn draw_ui(ctx: &egui::Context, state: &mut AppState) {
    state.maybe_tick(std::time::Instant::now());

    egui::TopBottomPanel::top("tabs").show(ctx, |ui| {
        ui.horizontal_wrapped(|ui| {
            for tab in Tab::ALL {
                ui.selectable_value(&mut state.active_tab, tab, tab.label());
            }
            ui.separator();
            ui.label(tray_status_badge(state.tray_status));
        });
    });

    egui::CentralPanel::default().show(ctx, |ui| match state.active_tab {
        Tab::Ranking => draw_ranking(ui, state),
        Tab::Suspicious => draw_suspicious(ui, state),
        Tab::Evasion => draw_evasion(ui, state),
        Tab::Hidden => draw_hidden(ui, state),
        Tab::Persistence => draw_persistence(ui, state),
        Tab::Report => draw_report(ui, state),
        Tab::Settings => draw_settings(ui, state),
    });
}

fn tray_status_badge(status: TrayStatus) -> RichText {
    match status {
        TrayStatus::Normal => RichText::new("● normal").color(Color32::from_rgb(76, 175, 80)),
        TrayStatus::Warning => RichText::new("● warning").color(Color32::from_rgb(255, 193, 7)),
        TrayStatus::Critical => {
            RichText::new("● HIGH finding").color(Color32::from_rgb(211, 47, 47))
        }
    }
}

fn draw_ranking(ui: &mut egui::Ui, state: &AppState) {
    ui.heading("Live Resource Ranking");
    ui.label(format!(
        "{} processes visible this tick",
        state.metrics.len()
    ));
    ui.add_space(8.0);

    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.columns(3, |columns| {
            columns[0].group(|ui| {
                ui.heading("Top CPU");
                for p in rank::top_by_cpu(&state.metrics, state.top_n) {
                    ui.label(explain::explain_cpu(p));
                }
            });
            columns[1].group(|ui| {
                ui.heading("Top Disk I/O");
                for p in rank::top_by_io(&state.metrics, state.top_n) {
                    ui.label(explain::explain_io(p));
                }
            });
            columns[2].group(|ui| {
                ui.heading("Top Memory");
                for p in rank::top_by_mem(&state.metrics, state.top_n) {
                    ui.label(explain::explain_mem(p));
                }
            });
        });

        ui.add_space(12.0);
        ui.separator();
        ui.heading("Blocked Processes (D state / disk-wait)");
        if !state.capabilities.has_blocked_state {
            ui.label(
                RichText::new(format!(
                    "Not available on {} -- no D-state-equivalent concept to report (see README's \"Windows support\" section).",
                    state.capabilities.platform_name
                ))
                .color(Color32::GRAY),
            );
        } else {
            let blocked = rank::blocked_processes(&state.metrics);
            if blocked.is_empty() {
                ui.label("(none)");
            } else {
                for p in blocked {
                    ui.label(RichText::new(explain::explain_blocked(p)).color(Color32::from_rgb(255, 152, 0)));
                }
            }
        }
    });
}

/// Shown instead of a tab's real content on a platform where the
/// underlying capability isn't implemented (currently: everything
/// except core ranking, on Windows) -- per the project's stated
/// principle, an unsupported feature should say so clearly, never
/// silently appear empty/broken as if it ran and found nothing.
fn draw_unavailable_notice(ui: &mut egui::Ui, state: &AppState, feature: &str) {
    ui.label(
        RichText::new(format!(
            "Not available on {} yet -- {feature} requires Linux-specific data this platform \
             doesn't provide. See README's \"Windows support\" section.",
            state.capabilities.platform_name
        ))
        .color(Color32::from_rgb(255, 152, 0)),
    );
}

fn draw_suspicious(ui: &mut egui::Ui, state: &AppState) {
    ui.heading("Suspicious Processes (heuristic, not a verdict)");
    ui.label("Every signal here has a documented benign explanation -- see README.");
    ui.add_space(8.0);
    if !state.capabilities.has_suspicious_heuristics {
        draw_unavailable_notice(ui, state, "the suspicious-process heuristics");
        return;
    }
    egui::ScrollArea::vertical().show(ui, |ui| {
        if state.suspicious.is_empty() {
            ui.label("(none)");
        } else {
            for f in &state.suspicious {
                let color = match f.level {
                    crate::suspicious::SuspicionLevel::High => Color32::from_rgb(211, 47, 47),
                    crate::suspicious::SuspicionLevel::Medium => Color32::from_rgb(255, 152, 0),
                    crate::suspicious::SuspicionLevel::Low => Color32::GRAY,
                };
                ui.label(RichText::new(explain::explain_suspicious(f)).color(color));
            }
        }
    });
}

fn draw_evasion(ui: &mut egui::Ui, state: &mut AppState) {
    ui.heading("Monitor-Evasion Status");
    ui.label("Requires culprit --daemon (or the in-GUI daemon toggle in Settings) to have been running beforehand.");
    if !state.capabilities.has_daemon_history_features {
        draw_unavailable_notice(ui, state, "monitor-evasion detection");
        return;
    }
    if ui.button("Refresh from history").clicked() {
        state.refresh_evasion();
    }
    ui.add_space(8.0);
    if !state.evasion_history_available {
        ui.label(
            "No daemon history found yet. Start the daemon from Settings, then check back later.",
        );
        return;
    }
    match &state.evasion_findings {
        None => {
            ui.label("Click \"Refresh from history\" to analyze.");
        }
        Some(findings) if findings.is_empty() => {
            ui.label("No evasion pattern detected in available history.");
        }
        Some(findings) => {
            egui::ScrollArea::vertical().show(ui, |ui| {
                for f in findings {
                    ui.label(format!(
                        "Possible: '{}' active {:.0}% outside monitor windows, {:.0}% during ({} episodes). Correlation, not proof.",
                        f.comm,
                        f.active_fraction_outside_monitor * 100.0,
                        f.active_fraction_during_monitor * 100.0,
                        f.monitor_episodes_observed
                    ));
                }
            });
        }
    }
}

fn draw_hidden(ui: &mut egui::Ui, state: &mut AppState) {
    ui.heading("Hidden-Process Check (View A vs View B)");
    ui.label("NOT rootkit detection -- see README. This brute-force-probes every pid not already visible, which takes a few seconds.");
    ui.add_space(8.0);
    if !state.capabilities.has_hidden_process_check {
        draw_unavailable_notice(ui, state, "the hidden-process cross-check");
        return;
    }

    if state.hidden_running {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label("Scanning...");
        });
    } else if ui.button("Run check").clicked() {
        state.start_hidden_check();
    }

    ui.add_space(8.0);
    match &state.hidden_result {
        None => {}
        Some(mismatches) if mismatches.is_empty() => {
            ui.label("No view mismatch found. This means View A and View B agree -- not proof of a clean system.");
        }
        Some(mismatches) => {
            ui.label(
                RichText::new("Possible hidden process(es):").color(Color32::from_rgb(211, 47, 47)),
            );
            for pid in mismatches {
                ui.label(format!("  pid {pid}"));
            }
        }
    }
}

fn draw_persistence(ui: &mut egui::Ui, state: &mut AppState) {
    ui.heading("Persistence-Mechanism Audit");
    ui.label("Cross-references currently-flagged suspicious processes against systemd/cron/XDG autostart/shell rc files.");
    if !state.capabilities.has_persistence_audit {
        draw_unavailable_notice(ui, state, "the persistence-mechanism audit");
        return;
    }
    if ui.button("Audit now").clicked() {
        state.refresh_persistence();
    }
    ui.add_space(8.0);
    match &state.persistence_result {
        None => {
            ui.label("Click \"Audit now\" to run.");
        }
        Some(results) if results.is_empty() => {
            ui.label("No suspicious processes currently flagged -- nothing to audit.");
        }
        Some(results) => {
            egui::ScrollArea::vertical().show(ui, |ui| {
                for r in results {
                    ui.group(|ui| {
                        ui.label(format!("{} (pid {}) -- {}", r.comm, r.pid, r.exe_path));
                        if r.has_persistence() {
                            for entry in &r.references {
                                ui.label(format!(
                                    "  -> {} ({})",
                                    entry.kind.label(),
                                    entry.source_file
                                ));
                            }
                        } else {
                            ui.label("  -> no persistence mechanism found");
                        }
                    });
                }
            });
        }
    }
}

fn draw_report(ui: &mut egui::Ui, state: &mut AppState) {
    ui.heading("Trend Report");
    if !state.capabilities.has_daemon_history_features {
        draw_unavailable_notice(ui, state, "the trend report");
        return;
    }
    ui.horizontal(|ui| {
        for (label, secs) in [
            ("1h", 3600),
            ("6h", 6 * 3600),
            ("24h", 24 * 3600),
            ("7d", 7 * 24 * 3600),
        ] {
            if ui
                .selectable_label(state.report_since.as_secs() == secs, label)
                .clicked()
            {
                state.report_since = std::time::Duration::from_secs(secs);
            }
        }
        if ui.button("Refresh").clicked() {
            state.refresh_report();
        }
    });
    ui.add_space(8.0);
    match &state.report_result {
        None => {
            ui.label("Click \"Refresh\" to summarize daemon history over the selected window.");
        }
        Some(report) => {
            let text = crate::report::render_text(report, "selected window");
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.monospace(text);
            });
        }
    }
}

fn draw_settings(ui: &mut egui::Ui, state: &mut AppState) {
    ui.heading("Settings");

    ui.add_space(8.0);
    ui.label(format!("History log: {}", state.history_path.display()));

    ui.add_space(8.0);
    if !state.capabilities.has_daemon_history_features {
        draw_unavailable_notice(ui, state, "the background daemon");
    } else {
        ui.horizontal(|ui| {
            if state.is_daemon_running() {
                ui.label(RichText::new("Daemon: running").color(Color32::from_rgb(76, 175, 80)));
                if ui.button("Stop Daemon").clicked() {
                    state.stop_daemon();
                }
            } else {
                ui.label(RichText::new("Daemon: stopped").color(Color32::GRAY));
                if ui.button("Start Daemon").clicked() {
                    state.start_daemon();
                }
            }
        });
    }

    ui.add_space(8.0);
    ui.checkbox(
        &mut state.gui_alerting_enabled,
        "Alert on new HIGH findings seen by this window",
    );
    ui.horizontal(|ui| {
        ui.label("Alert channel:");
        ui.selectable_value(
            &mut state.alert_mode,
            Some(crate::alert::AlertMode::Syslog),
            "syslog",
        );
        ui.selectable_value(
            &mut state.alert_mode,
            Some(crate::alert::AlertMode::Desktop),
            "desktop",
        );
        ui.selectable_value(
            &mut state.alert_mode,
            Some(crate::alert::AlertMode::Both),
            "both",
        );
    });

    ui.add_space(8.0);
    ui.add(egui::Slider::new(&mut state.top_n, 3..=25).text("Entries per ranked section"));

    ui.add_space(8.0);
    let mut refresh_secs = state.refresh_interval.as_secs_f32();
    if ui
        .add(egui::Slider::new(&mut refresh_secs, 0.5..=5.0).text("Refresh interval (seconds)"))
        .changed()
    {
        state.refresh_interval = std::time::Duration::from_secs_f32(refresh_secs);
    }
}
