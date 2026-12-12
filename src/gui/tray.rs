//! System tray integration via the `tray-icon` crate.
//!
//! This degrades gracefully by design, the same way `alert.rs`'s desktop
//! notifications do: a tray icon needs a running StatusNotifierWatcher/
//! AppIndicator host (or, on Linux specifically, a GTK main loop pumped
//! alongside winit's) which plainly doesn't exist in every environment
//! (headless, a bare `Xvfb` session with no desktop panel, some window
//! managers, this project's own CI). `TrayHandle::try_new` returns `None`
//! rather than panicking or erroring out the whole GUI if tray setup
//! fails for any reason -- the main window keeps working either way.
//!
//! **Honesty note**: tray behavior itself could not be visually verified
//! in the sandbox this was built in (no desktop panel/StatusNotifierHost
//! is running even under the `Xvfb` instance used to screenshot the main
//! window -- a bare X server has no tray to dock into at all). The
//! degrade-gracefully path *is* exercised for real against the running
//! binary (one real `TrayHandle::try_new()` call, on the process's real
//! main thread, exactly as production usage does it -- see the README's
//! Native GUI section for that verification), but a real panel showing
//! the icon/menu and responding to clicks has not been visually
//! confirmed. Treat this as "compiles against the real crate API and
//! fails safe", not "visually verified working".
//!
//! **Why there's no unit test calling `TrayHandle::try_new()` directly**:
//! there was one, and it crashed the test suite during development --
//! twice, for two different real reasons, both now fixed at the
//! production-code level (see `ensure_gtk_initialized`'s doc comment for
//! the first). The second is more fundamental and can't be fixed the
//! same way: GTK requires every GTK call to happen on the same thread
//! that initialized it, and Rust's default test harness runs each
//! `#[test]` function on its own spawned thread, not the process's real
//! main thread -- so two separate unit tests each constructing a real
//! `TrayHandle` (even sequentially, even with the double-init bug fixed)
//! reliably hit "GTK may only be used from the main thread" the moment
//! the second one's thread tries to build a `Menu`. This isn't a bug in
//! this crate's code; it's GTK's actual threading contract conflicting
//! with how `cargo test` schedules work. Rather than fight that (e.g.
//! forcing single-threaded test execution still wouldn't make a spawned
//! test thread *be* the process main thread), real tray construction is
//! verified by actually running the compiled binary once, for real, on
//! its real main thread -- which is also the only way that's ever
//! genuinely representative of production usage.

use crate::gui::state::TrayStatus;
use tray_icon::menu::{Menu, MenuEvent, MenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

pub enum TrayAction {
    ShowWindow,
    ToggleDaemon,
    Quit,
}

pub struct TrayHandle {
    _tray_icon: TrayIcon,
    show_id: String,
    toggle_daemon_id: String,
    quit_id: String,
}

/// `gtk::init()` is NOT safe to call more than once per process: GTK
/// registers global style properties on init, and a second call hits a
/// GLib assertion (`gtk_style_property_set_property: ... already
/// registered`) that **aborts the whole process** (`SIGABRT`), not a
/// recoverable `Err`. This was caught for real: the unit test suite
/// crashed outright the first time two different tests each
/// independently constructed a `TrayHandle` within the same `cargo test`
/// process. Guarding with a process-wide `OnceLock` fixes it for tests
/// *and* for any real caller that might construct more than one
/// `TrayHandle` over a process's lifetime (e.g. a hypothetical "retry
/// tray setup" action) -- this is a real correctness fix, not a test-only
/// workaround.
#[cfg(target_os = "linux")]
fn ensure_gtk_initialized() -> bool {
    use std::sync::OnceLock;
    static GTK_INIT_OK: OnceLock<bool> = OnceLock::new();
    *GTK_INIT_OK.get_or_init(|| match gtk::init() {
        Ok(()) => true,
        Err(e) => {
            eprintln!("culprit: tray icon unavailable (gtk::init failed: {e}) -- running without a tray icon");
            false
        }
    })
}

impl TrayHandle {
    /// Attempt to create the tray icon. On Linux this requires GTK to be
    /// initialized (`gtk::init()`) and its event loop pumped
    /// periodically -- see `pump` -- since `tray-icon`'s Linux backend is
    /// GTK-based regardless of what windowing toolkit the rest of the
    /// app (eframe/winit, here) uses.
    pub fn try_new() -> Option<Self> {
        #[cfg(target_os = "linux")]
        {
            if !ensure_gtk_initialized() {
                return None;
            }
        }

        let rgba = crate::icon::generate_icon_rgba(32);
        let icon = match Icon::from_rgba(rgba, 32, 32) {
            Ok(i) => i,
            Err(e) => {
                eprintln!("culprit: tray icon unavailable (icon build failed: {e})");
                return None;
            }
        };

        let menu = Menu::new();
        let show_item = MenuItem::new("Show Window", true, None);
        let toggle_item = MenuItem::new("Toggle Daemon", true, None);
        let quit_item = MenuItem::new("Quit", true, None);
        if menu.append(&show_item).is_err()
            || menu.append(&toggle_item).is_err()
            || menu.append(&quit_item).is_err()
        {
            eprintln!("culprit: tray icon unavailable (menu construction failed)");
            return None;
        }

        let builder = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("culprit")
            .with_icon(icon);

        match builder.build() {
            Ok(tray_icon) => Some(TrayHandle {
                _tray_icon: tray_icon,
                show_id: show_item.id().0.clone(),
                toggle_daemon_id: toggle_item.id().0.clone(),
                quit_id: quit_item.id().0.clone(),
            }),
            Err(e) => {
                eprintln!(
                    "culprit: tray icon unavailable (no StatusNotifierHost/panel running? {e})"
                );
                None
            }
        }
    }

    /// On Linux, cooperatively drain GTK's event queue -- call this once
    /// per frame from the eframe update loop, alongside winit's own
    /// event processing, so tray clicks and icon repaints actually
    /// happen without needing a second thread/event loop.
    pub fn pump(&self) {
        #[cfg(target_os = "linux")]
        {
            while gtk::events_pending() {
                gtk::main_iteration_do(false);
            }
        }
    }

    /// Update the icon to reflect current severity (e.g. a different
    /// color on a HIGH suspicious finding). Best-effort: a failure here
    /// is a cosmetic miss, never worth propagating.
    pub fn set_status(&self, status: TrayStatus) {
        let size = 32;
        let rgba = tinted_icon_rgba(size, status);
        if let Ok(icon) = Icon::from_rgba(rgba, size, size) {
            let _ = self._tray_icon.set_icon(Some(icon));
        }
    }

    /// Poll for a menu click, translating the crate's opaque event IDs
    /// back into our own small action enum. Non-blocking.
    pub fn poll_action(&self) -> Option<TrayAction> {
        let event = MenuEvent::receiver().try_recv().ok()?;
        let id = event.id.0;
        if id == self.show_id {
            Some(TrayAction::ShowWindow)
        } else if id == self.toggle_daemon_id {
            Some(TrayAction::ToggleDaemon)
        } else if id == self.quit_id {
            Some(TrayAction::Quit)
        } else {
            None
        }
    }
}

/// The base icon tinted toward a status color -- a quick badge effect
/// (amber for Warning, red for Critical) without needing a second
/// drawing routine. Pure and unit-testable independent of any real tray.
pub fn tinted_icon_rgba(size: u32, status: TrayStatus) -> Vec<u8> {
    let mut rgba = crate::icon::generate_icon_rgba(size);
    let tint: Option<[u8; 3]> = match status {
        TrayStatus::Normal => None,
        TrayStatus::Warning => Some([255, 193, 7]),
        TrayStatus::Critical => Some([211, 47, 47]),
    };
    if let Some([r, g, b]) = tint {
        for px in rgba.as_chunks_mut::<4>().0 {
            if px[3] > 0 {
                // Only recolor opaque (drawn) pixels, leave the
                // transparent background alone.
                px[0] = r;
                px[1] = g;
                px[2] = b;
            }
        }
    }
    rgba
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_status_leaves_icon_unmodified() {
        let base = crate::icon::generate_icon_rgba(32);
        let tinted = tinted_icon_rgba(32, TrayStatus::Normal);
        assert_eq!(base, tinted);
    }

    #[test]
    fn critical_status_recolors_opaque_pixels_only() {
        let base = crate::icon::generate_icon_rgba(32);
        let tinted = tinted_icon_rgba(32, TrayStatus::Critical);
        assert_eq!(base.len(), tinted.len());
        for (b, t) in base
            .as_chunks::<4>()
            .0
            .iter()
            .zip(tinted.as_chunks::<4>().0)
        {
            if b[3] == 0 {
                // Transparent pixels must stay transparent and unchanged.
                assert_eq!(b, t);
            } else {
                // Opaque pixels must now be the critical-red tint.
                assert_eq!(t[0..3], [211, 47, 47]);
                assert_eq!(t[3], b[3]);
            }
        }
    }

    // Deliberately no unit test here calling TrayHandle::try_new()
    // directly -- see the module doc comment's "Why there's no unit test
    // calling TrayHandle::try_new() directly" section for the real GTK
    // threading reason, discovered by this crashing the suite twice
    // during development.
}
