//! Hand-drawn widgets for the top bar and the filter bar (T9.3).
//!
//! Colors always come from `crate::theme::palette` (never `Color32::from_rgb`
//! in this module). The components are pure drawing helpers: they hold no
//! application state and never touch the scan logic. The small pieces of pure
//! logic they are built from (the knob position, the fraction sanitizing, the
//! trailing text) are extracted as free functions and unit-tested.

use crate::state::StatusKind;
use crate::theme;
use eframe::egui;

/// Toggle track width and height (points), fixed by design (T9.3).
const TRACK_WIDTH: f32 = 34.0;
const TRACK_HEIGHT: f32 = 20.0;
/// Toggle knob diameter (points).
const KNOB_DIAMETER: f32 = 16.0;
/// Padding between the knob and the track edges (points).
const TRACK_PADDING: f32 = 2.0;
/// Progress bar height (points) and corner radius (T9.3).
const BAR_HEIGHT: f32 = 6.0;
const BAR_CORNER_RADIUS: f32 = 3.0;
/// Fixed height of the progress bar row (points): the row must not make the
/// layout below jump when the trailing text changes.
const PROGRESS_ROW_HEIGHT: f32 = 18.0;
/// Gap between the bar and the trailing text (points).
const PROGRESS_TEXT_GAP: f32 = 8.0;
/// Minimum size of the primary and danger buttons (points, T9.3).
const BUTTON_MIN_WIDTH: f32 = 96.0;
const BUTTON_MIN_HEIGHT: f32 = 34.0;
/// Corner radius of the primary and danger buttons (points, T9.3).
const BUTTON_CORNER_RADIUS: f32 = 8.0;
/// Status pill geometry (points, T9.4b-C): height and corner radius (half
/// the height, for a full capsule), horizontal padding, dot diameter and
/// the gap between the dot and the text.
const PILL_HEIGHT: f32 = 20.0;
const PILL_PADDING: f32 = 8.0;
const PILL_DOT_DIAMETER: f32 = 6.0;
const PILL_DOT_GAP: f32 = 6.0;

/// A toggle switch (T9.3): a 34x20 pt track with fully rounded corners and a
/// 16 pt circular knob that slides with `Context::animate_bool_responsive`.
///
/// On: accent background, knob in the "text on accent" color. Off: `field`
/// background with a `border` stroke, knob in `muted`. The label sits to the
/// right and is clickable together with the switch (`Sense::click`). The
/// response is marked changed when the value flips, and a checkbox
/// `WidgetInfo` is registered for accessibility. Keyboard focus (Tab, then
/// Space/Enter) draws the theme's selection stroke around the track.
pub fn toggle_switch(ui: &mut egui::Ui, on: &mut bool, label: &str) -> egui::Response {
    let p = theme::palette(ui.visuals().dark_mode);
    // Measure the label so the whole row (switch + label) becomes one
    // clickable area. The font comes from the theme's Body text style:
    // `text_style_height` returns a row height, not a font size, which
    // would draw the label larger than the rest of the GUI (T9.3 fix).
    let body_font = egui::TextStyle::Body.resolve(ui.style());
    let label_galley =
        ui.painter()
            .layout_no_wrap(label.to_owned(), body_font, ui.visuals().text_color());
    let spacing = ui.spacing().item_spacing.x;
    let row_height = TRACK_HEIGHT.max(label_galley.size().y);
    let total_width = TRACK_WIDTH + spacing + label_galley.size().x;
    let (rect, mut response) =
        ui.allocate_at_least(egui::vec2(total_width, row_height), egui::Sense::click());

    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    let enabled = ui.is_enabled();
    let selected = *on;
    response.widget_info(move || {
        egui::WidgetInfo::selected(egui::Role::CheckBox, enabled, selected, label)
    });

    // Animated knob position: 0.0 = off (left), 1.0 = on (right).
    let t = ui.ctx().animate_bool_responsive(response.id, *on);

    if ui.is_rect_visible(rect) {
        // Track, vertically centered in the row, with fully rounded corners.
        let track = egui::Rect::from_min_size(
            egui::pos2(rect.min.x, rect.center().y - TRACK_HEIGHT / 2.0),
            egui::vec2(TRACK_WIDTH, TRACK_HEIGHT),
        );
        let radius = TRACK_HEIGHT / 2.0;
        let knob_color = if *on {
            ui.painter().rect_filled(track, radius, p.accent);
            p.on_accent
        } else {
            ui.painter().rect(
                track,
                radius,
                p.field,
                egui::Stroke::new(1.0, p.border),
                egui::StrokeKind::Inside,
            );
            p.muted
        };
        // Keyboard focus: the theme's selection stroke around the track.
        if response.has_focus() {
            ui.painter().rect_stroke(
                track.expand(2.0),
                radius + 2.0,
                ui.visuals().selection.stroke,
                egui::StrokeKind::Outside,
            );
        }
        // Knob: a 16 pt circle sliding with the animated value.
        let knob_center = egui::pos2(knob_center_x(track, t), track.center().y);
        ui.painter()
            .circle_filled(knob_center, KNOB_DIAMETER / 2.0, knob_color);
        // Label to the right of the track.
        let label_pos = egui::pos2(
            track.max.x + spacing,
            rect.center().y - label_galley.size().y / 2.0,
        );
        ui.painter()
            .galley(label_pos, label_galley, ui.visuals().text_color());
    }
    response
}

/// A thin progress bar (T9.3): a 6 pt bar with rounded corners on the left
/// (taking all the available width minus the reserved text space) and
/// `trailing_text` on the right in a small monospace font, muted color. The
/// bar background is `field` with a `border` stroke; the fill is a solid
/// accent over `fraction` (clamped to 0..=1, NaN treated as 0). The row has a
/// fixed height so the layout below does not jump.
///
/// `reserved_text` is the widest string the trailing text can be (see
/// [`progress_reserved_text`]): its measured width decides where the bar
/// ends, so the bar does not change width when the trailing text changes.
/// The real `trailing_text` stays right-aligned inside that reserved space.
pub fn progress_bar(ui: &mut egui::Ui, fraction: f32, trailing_text: &str, reserved_text: &str) {
    let p = theme::palette(ui.visuals().dark_mode);
    let font_id = egui::FontId::monospace(11.0);
    // Width reserved for the text: measured on the widest possible string,
    // so the bar keeps a stable width while the scan progresses.
    let reserved_galley =
        ui.painter()
            .layout_no_wrap(reserved_text.to_owned(), font_id.clone(), p.muted);
    let reserved_width = reserved_galley.size().x;
    // The real trailing text, right-aligned inside the reserved space.
    let text_galley = ui
        .painter()
        .layout_no_wrap(trailing_text.to_owned(), font_id, p.muted);
    let text_width = text_galley.size().x;
    let total_width = ui.available_width();
    let bar_width = (total_width - reserved_width - PROGRESS_TEXT_GAP).max(0.0);
    let (rect, _) = ui.allocate_at_least(
        egui::vec2(total_width, PROGRESS_ROW_HEIGHT),
        egui::Sense::hover(),
    );
    if !ui.is_rect_visible(rect) {
        return;
    }
    // Bar, vertically centered in the row, on the left.
    let bar_rect = egui::Rect::from_min_size(
        egui::pos2(rect.min.x, rect.center().y - BAR_HEIGHT / 2.0),
        egui::vec2(bar_width, BAR_HEIGHT),
    );
    // Background with a border stroke.
    ui.painter().rect(
        bar_rect,
        BAR_CORNER_RADIUS,
        p.field,
        egui::Stroke::new(1.0, p.border),
        egui::StrokeKind::Inside,
    );
    // Solid accent fill over the sanitized fraction.
    let fill_width = bar_width * sanitize_fraction(fraction);
    if fill_width > 0.0 {
        let fill_rect = egui::Rect::from_min_size(bar_rect.min, egui::vec2(fill_width, BAR_HEIGHT));
        ui.painter()
            .rect_filled(fill_rect, BAR_CORNER_RADIUS, p.accent);
    }
    // Trailing text on the right (right-aligned), vertically centered.
    let text_pos = egui::pos2(
        rect.max.x - text_width,
        rect.center().y - text_galley.size().y / 2.0,
    );
    ui.painter().galley(text_pos, text_galley, p.muted);
}

/// A primary button (T9.3): solid accent background, "text on accent" color,
/// 8 pt corners, minimum 96x34 pt. Disabled uses egui's muted style
/// (`Ui::add_enabled`).
pub fn primary_button(ui: &mut egui::Ui, text: &str, enabled: bool) -> egui::Response {
    let p = theme::palette(ui.visuals().dark_mode);
    let button = egui::Button::new(egui::RichText::new(text).color(p.on_accent))
        .fill(p.accent)
        .corner_radius(egui::CornerRadius::same(BUTTON_CORNER_RADIUS as u8))
        .min_size(egui::vec2(BUTTON_MIN_WIDTH, BUTTON_MIN_HEIGHT));
    ui.add_enabled(enabled, button)
}

/// A secondary button (T9.5-A): the theme's default fill (the inactive
/// widget background set by the theme from the palette), same minimum size
/// (96x34 pt) and corner radius (8 pt) as the primary button. Disabled uses
/// egui's muted style (`Ui::add_enabled`).
pub fn secondary_button(ui: &mut egui::Ui, text: &str, enabled: bool) -> egui::Response {
    let button = egui::Button::new(text)
        .corner_radius(egui::CornerRadius::same(BUTTON_CORNER_RADIUS as u8))
        .min_size(egui::vec2(BUTTON_MIN_WIDTH, BUTTON_MIN_HEIGHT));
    ui.add_enabled(enabled, button)
}

/// A danger outline button (T9.3): transparent background, border and text in
/// the palette error color, same size as the primary button. Disabled uses
/// egui's muted style (`Ui::add_enabled`).
pub fn danger_outline_button(ui: &mut egui::Ui, text: &str, enabled: bool) -> egui::Response {
    let p = theme::palette(ui.visuals().dark_mode);
    let button = egui::Button::new(egui::RichText::new(text).color(p.error))
        .fill(egui::Color32::TRANSPARENT)
        .stroke(egui::Stroke::new(1.0, p.error))
        .corner_radius(egui::CornerRadius::same(BUTTON_CORNER_RADIUS as u8))
        .min_size(egui::vec2(BUTTON_MIN_WIDTH, BUTTON_MIN_HEIGHT));
    ui.add_enabled(enabled, button)
}

/// A status pill (T9.4b-C): a capsule badge for the Status column of the
/// results table. The color comes from the palette (Alive = `alive`,
/// Dead = `dead`, Error = `error`): the capsule fill is the status color
/// dimmed in gamma space (16%), the dot and the small text are the full
/// status color. The width is measured on the text (`layout_no_wrap`), so
/// the text is never truncated. A labeled `Label` widget info is
/// registered for accessibility.
pub fn status_pill(ui: &mut egui::Ui, kind: StatusKind, text: &str) -> egui::Response {
    let p = theme::palette(ui.visuals().dark_mode);
    let color = match kind {
        StatusKind::Alive => p.alive,
        StatusKind::Dead => p.dead,
        StatusKind::Error => p.error,
    };
    // Measure the text with the Small style: the pill grows with the text.
    let font = egui::TextStyle::Small.resolve(ui.style());
    let galley = ui.painter().layout_no_wrap(text.to_owned(), font, color);
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(pill_width(galley.size().x), PILL_HEIGHT),
        egui::Sense::hover(),
    );
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, ui.is_enabled(), text));
    if ui.is_rect_visible(rect) {
        // Capsule background: the status color dimmed in gamma space.
        ui.painter()
            .rect_filled(rect, PILL_HEIGHT / 2.0, color.gamma_multiply(0.16));
        // Solid dot (6 pt diameter) after the left padding.
        let dot_center = egui::pos2(
            rect.min.x + PILL_PADDING + PILL_DOT_DIAMETER / 2.0,
            rect.center().y,
        );
        ui.painter()
            .circle_filled(dot_center, PILL_DOT_DIAMETER / 2.0, color);
        // Small text after the dot and the gap, vertically centered.
        let text_pos = egui::pos2(
            rect.min.x + PILL_PADDING + PILL_DOT_DIAMETER + PILL_DOT_GAP,
            rect.center().y - galley.size().y / 2.0,
        );
        ui.painter().galley(text_pos, galley, color);
    }
    response
}

/// Total width of the status pill for a text of `text_width` points
/// (T9.4b-C): horizontal padding on both sides, the dot and the gap
/// between the dot and the text. Pure function.
pub fn pill_width(text_width: f32) -> f32 {
    PILL_PADDING * 2.0 + PILL_DOT_DIAMETER + PILL_DOT_GAP + text_width
}

/// Trailing text of the progress bar, e.g. "62%  158 / 254" (T9.3). Pure
/// function: `total == 0` gives "0%  0 / 0" (never divides by zero). The
/// percentage is the rounded value of the same fraction the bar draws
/// (clamped to 0..=1), so `done > total` shows "100%".
pub fn progress_trailing_text(done: usize, total: usize) -> String {
    if total == 0 {
        return "0%  0 / 0".to_string();
    }
    let fraction = (done as f32 / total as f32).clamp(0.0, 1.0);
    let percent = (fraction * 100.0).round() as usize;
    format!("{percent}%  {done} / {total}")
}

/// Widest possible trailing text for a scan of `total` hosts (T9.3 fix):
/// `progress_trailing_text(total, total)`, i.e. "100%  {total} / {total}"
/// ("0%  0 / 0" when `total == 0`). [`progress_bar`] measures this string to
/// reserve a stable amount of space for the text, so the bar does not change
/// width while the scan progresses. Pure function.
pub fn progress_reserved_text(total: usize) -> String {
    progress_trailing_text(total, total)
}

/// Sanitizes the progress fraction for drawing: clamps to 0..=1 and maps NaN
/// (and other non-finite values) to 0. Pure function (T9.3).
fn sanitize_fraction(fraction: f32) -> f32 {
    if fraction.is_finite() {
        fraction.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

/// Center x of the toggle knob for an animated value `t` in 0..=1 within
/// `track`. Pure function (T9.3): `t = 0` puts the knob at the left (off) end,
/// `t = 1` at the right (on) end. Values outside 0..=1 are clamped.
fn knob_center_x(track: egui::Rect, t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    let inset = TRACK_PADDING + KNOB_DIAMETER / 2.0;
    track.min.x + inset + t * (track.width() - 2.0 * inset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_trailing_text_zero_total() {
        assert_eq!(progress_trailing_text(0, 0), "0%  0 / 0");
    }

    #[test]
    fn progress_trailing_text_zero_done() {
        assert_eq!(progress_trailing_text(0, 254), "0%  0 / 254");
    }

    #[test]
    fn progress_trailing_text_partial() {
        // 158 / 254 = 62.2% -> 62%.
        assert_eq!(progress_trailing_text(158, 254), "62%  158 / 254");
    }

    #[test]
    fn progress_trailing_text_complete() {
        assert_eq!(progress_trailing_text(254, 254), "100%  254 / 254");
    }

    #[test]
    fn progress_trailing_text_done_greater_than_total() {
        // The fraction is clamped to 1.0, so the percentage is 100%.
        assert_eq!(progress_trailing_text(300, 254), "100%  300 / 254");
    }

    #[test]
    fn progress_reserved_text_zero_total() {
        assert_eq!(progress_reserved_text(0), "0%  0 / 0");
    }

    #[test]
    fn progress_reserved_text_full() {
        assert_eq!(progress_reserved_text(254), "100%  254 / 254");
    }

    #[test]
    fn sanitize_fraction_clamps_and_handles_nan() {
        assert_eq!(sanitize_fraction(0.5), 0.5);
        assert_eq!(sanitize_fraction(-1.0), 0.0);
        assert_eq!(sanitize_fraction(2.0), 1.0);
        assert_eq!(sanitize_fraction(f32::NAN), 0.0);
        assert_eq!(sanitize_fraction(f32::INFINITY), 0.0);
    }

    #[test]
    fn knob_center_x_moves_from_left_to_right() {
        let track = egui::Rect::from_min_size(egui::pos2(100.0, 0.0), egui::vec2(34.0, 20.0));
        let off = knob_center_x(track, 0.0);
        let on = knob_center_x(track, 1.0);
        assert!(on > off);
        // t = 0.5 is the midpoint between the two ends.
        let mid = knob_center_x(track, 0.5);
        assert!((mid - (off + on) / 2.0).abs() < 0.001);
    }

    #[test]
    fn knob_center_x_clamps_out_of_range() {
        let track = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(34.0, 20.0));
        assert_eq!(knob_center_x(track, -1.0), knob_center_x(track, 0.0));
        assert_eq!(knob_center_x(track, 2.0), knob_center_x(track, 1.0));
    }

    #[test]
    fn toggle_switch_renders_without_panic() {
        let mut on = true;
        egui::__run_test_ui(|ui| {
            let _response = toggle_switch(ui, &mut on, "Only alive hosts");
        });
    }

    #[test]
    fn progress_bar_renders_without_panic() {
        egui::__run_test_ui(|ui| {
            progress_bar(ui, 0.5, "50%  1 / 2", "100%  2 / 2");
        });
    }

    #[test]
    fn primary_button_renders_without_panic() {
        egui::__run_test_ui(|ui| {
            let _response = primary_button(ui, "Start", true);
        });
    }

    #[test]
    fn secondary_button_renders_without_panic() {
        egui::__run_test_ui(|ui| {
            let _response = secondary_button(ui, "Cancel", true);
        });
    }

    #[test]
    fn danger_outline_button_renders_without_panic() {
        egui::__run_test_ui(|ui| {
            let _response = danger_outline_button(ui, "Stop", false);
        });
    }

    #[test]
    fn pill_width_is_padding_dot_gap_plus_text() {
        // padding*2 + dot + gap + text = 8*2 + 6 + 6 + text.
        assert_eq!(pill_width(0.0), 28.0);
        assert_eq!(pill_width(40.0), 68.0);
    }

    #[test]
    fn status_pill_renders_without_panic_for_each_kind() {
        for kind in [StatusKind::Alive, StatusKind::Dead, StatusKind::Error] {
            egui::__run_test_ui(|ui| {
                let _response = status_pill(ui, kind, "Alive");
            });
        }
    }
}
