//! The native GUI frontend: a fourth consumer of the same core library
//! the CLI/TUI/`--oneshot`/`--json` already share (see `view.rs`'s doc
//! comment on why UI drawing is a free function callable headlessly).
//! Launch with `culprit --gui`.

pub mod state;
pub mod tray;
pub mod view;

use state::AppState;

pub struct CulpritApp {
    state: AppState,
    tray: Option<tray::TrayHandle>,
}

impl CulpritApp {
    pub fn new() -> Self {
        CulpritApp {
            state: AppState::default(),
            tray: tray::TrayHandle::try_new(),
        }
    }
}

impl Default for CulpritApp {
    fn default() -> Self {
        Self::new()
    }
}

impl eframe::App for CulpritApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(tray) = &self.tray {
            tray.pump();
            tray.set_status(self.state.tray_status);
            while let Some(action) = tray.poll_action() {
                match action {
                    tray::TrayAction::ShowWindow => {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                    }
                    tray::TrayAction::ToggleDaemon => {
                        if self.state.is_daemon_running() {
                            self.state.stop_daemon();
                        } else {
                            self.state.start_daemon();
                        }
                    }
                    tray::TrayAction::Quit => {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
            }
        }

        view::draw_ui(ctx, &mut self.state);
        // Keep redrawing roughly on the same cadence as the data refresh
        // (egui is otherwise idle-efficient and would only redraw on
        // input), so the live ranking view actually looks live.
        ctx.request_repaint_after(self.state.refresh_interval);
    }
}

/// Launch the GUI and block until the window is closed.
pub fn run() -> eframe::Result<()> {
    let icon_rgba = crate::icon::generate_icon_rgba(64);
    let viewport = egui::ViewportBuilder::default()
        .with_inner_size([1024.0, 720.0])
        .with_min_inner_size([640.0, 480.0])
        .with_icon(egui::IconData {
            rgba: icon_rgba,
            width: 64,
            height: 64,
        });
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "culprit",
        options,
        Box::new(|_cc| Box::new(CulpritApp::new())),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A genuine headless smoke test: builds a real `egui::Context` (no
    /// window, no GPU, no eframe/winit involved at all -- just egui's
    /// own immediate-mode core, which supports running completely
    /// off-screen) and runs the *exact same* `view::draw_ui` function
    /// production code calls, against a freshly constructed `AppState`,
    /// for one full frame. This is the "doesn't duplicate untested
    /// logic" check the GUI glue code gets: if `draw_ui` panics on any
    /// tab for any reason, this catches it without needing a display.
    #[test]
    fn draw_ui_runs_one_full_frame_for_every_tab_without_panicking() {
        let mut gui_state = AppState::default();
        for tab in state::Tab::ALL {
            gui_state.active_tab = tab;
            let ctx = egui::Context::default();
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                view::draw_ui(ctx, &mut gui_state);
            });
        }
    }

    // Deliberately no unit test here constructing a real `CulpritApp`
    // (its `new()` calls `TrayHandle::try_new()`, which does real GTK
    // calls on Linux) -- see `gui/tray.rs`'s module doc comment for why
    // that specifically cannot be done safely from `cargo test`'s
    // multi-threaded harness (GTK requires every call on the same
    // thread that initialized it, which a spawned test thread isn't).
    // `CulpritApp::new()` is real-binary-verified instead (see README's
    // Native GUI section); `draw_ui_runs_one_full_frame_for_every_tab_...`
    // above already covers the actual UI logic headlessly via
    // `AppState` directly, with zero GTK/tray involvement.
}
