//! Procedurally generates the app icon as raw RGBA pixels -- used for the
//! eframe window/taskbar icon and the system tray icon. Drawn in code
//! rather than loaded from a rasterized asset so there's no extra image-
//! decoding dependency and no risk of a missing/corrupt file at runtime:
//! the icon is deterministic and always available.
//!
//! The motif (a magnifying glass over a small dot) matches
//! `assets/icons/culprit.svg`, the hand-written vector icon installed for
//! the Linux desktop icon theme (`.desktop` files want a themeable,
//! scalable icon on disk; the GUI window/tray want raw pixels at a
//! specific small size) -- same shape, drawn twice in two different ways
//! for two different consumers, deliberately kept visually consistent
//! rather than sharing one rasterizer dependency for both.

/// Lens (ring) color: a blue similar to common "info/monitoring" accent
/// colors.
const LENS_COLOR: [u8; 4] = [66, 133, 244, 255];
/// Handle color: a neutral dark gray.
const HANDLE_COLOR: [u8; 4] = [55, 58, 64, 255];
/// Small centered dot representing "the process found" -- a warm accent
/// so it reads clearly against the blue ring at small sizes.
const DOT_COLOR: [u8; 4] = [237, 108, 2, 255];

fn dist_point_to_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let (abx, aby) = (bx - ax, by - ay);
    let (apx, apy) = (px - ax, py - ay);
    let len_sq = abx * abx + aby * aby;
    let t = if len_sq > 0.0 {
        ((apx * abx + apy * aby) / len_sq).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let (cx, cy) = (ax + t * abx, ay + t * aby);
    ((px - cx).powi(2) + (py - cy).powi(2)).sqrt()
}

/// Render the icon at `size x size` pixels as tightly-packed RGBA8
/// (row-major, top-to-bottom), suitable for both `egui::IconData` and
/// `tray_icon::Icon::from_rgba`.
pub fn generate_icon_rgba(size: u32) -> Vec<u8> {
    let s = size as f32;
    let center = s * 0.42;
    let radius = s * 0.27;
    let ring_thickness = (s * 0.09).max(1.2);
    let dot_radius = s * 0.09;

    // Handle: a short diagonal segment extending from the lens's
    // lower-right edge outward toward the icon's corner.
    let angle = std::f32::consts::FRAC_PI_4;
    let handle_start = (center + radius * angle.cos(), center + radius * angle.sin());
    let handle_end_len = radius + s * 0.28;
    let handle_end = (
        center + handle_end_len * angle.cos(),
        center + handle_end_len * angle.sin(),
    );
    let handle_thickness = (s * 0.11).max(1.2);

    let mut buf = vec![0u8; (size * size * 4) as usize];
    for y in 0..size {
        for x in 0..size {
            let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
            let idx = ((y * size + x) * 4) as usize;

            let dx = px - center;
            let dy = py - center;
            let dist_from_center = (dx * dx + dy * dy).sqrt();

            let on_ring = (dist_from_center - radius).abs() <= ring_thickness / 2.0;
            let on_dot = dist_from_center <= dot_radius;
            let on_handle = dist_point_to_segment(
                px,
                py,
                handle_start.0,
                handle_start.1,
                handle_end.0,
                handle_end.1,
            ) <= handle_thickness / 2.0;

            let color = if on_dot {
                DOT_COLOR
            } else if on_ring {
                LENS_COLOR
            } else if on_handle {
                HANDLE_COLOR
            } else {
                [0, 0, 0, 0] // transparent background
            };
            buf[idx..idx + 4].copy_from_slice(&color);
        }
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn produces_correctly_sized_buffer() {
        let buf = generate_icon_rgba(32);
        assert_eq!(buf.len(), 32 * 32 * 4);
    }

    #[test]
    fn center_pixel_is_opaque_dot_color() {
        let size = 64;
        let buf = generate_icon_rgba(size);
        // The lens/dot center is deliberately offset to 0.42 * size (not
        // the geometric 0.5 * size) to leave room for the handle in the
        // bottom-right -- matches generate_icon_rgba's own `center` calc
        // exactly, rather than assuming the icon is centered in the
        // bounding box.
        let center = (size as f32 * 0.42).round() as usize;
        let idx = (center * size as usize + center) * 4;
        assert_eq!(&buf[idx..idx + 4], &DOT_COLOR);
    }

    #[test]
    fn corners_are_transparent() {
        let size = 64;
        let buf = generate_icon_rgba(size);
        // Top-left corner should be outside the lens ring/handle entirely.
        assert_eq!(&buf[0..4], &[0, 0, 0, 0]);
    }

    #[test]
    fn some_pixels_are_the_lens_ring_color() {
        let buf = generate_icon_rgba(64);
        assert!(buf.chunks_exact(4).any(|px| px == LENS_COLOR));
    }

    #[test]
    fn different_sizes_all_produce_valid_buffers() {
        for size in [16, 32, 48, 128, 256] {
            let buf = generate_icon_rgba(size);
            assert_eq!(buf.len(), (size * size * 4) as usize);
        }
    }
}
