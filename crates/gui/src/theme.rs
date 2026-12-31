//! Theme module (T9.2b): embedded fonts, colors and spacing for the
//! dark and light themes.
//!
//! `install` is called once at startup with the `eframe::CreationContext`
//! context (before the App is created): it registers the fonts (Inter
//! Regular, Inter SemiBold and JetBrains Mono, embedded from
//! `assets/fonts/`, OFL subsets) and the two styles, one per theme.
//! `apply_choice` applies the user's choice: `Auto` follows the system
//! theme (also while the app is open, where the platform allows it).
//!
//! The palette values are fixed by design (T9.1): if a contrast check
//! fails, report it with the numbers, do not change the colors.

use eframe::egui;
use std::collections::BTreeMap;
use std::sync::Arc;

/// The user's theme choice (T9.2b), stored in the settings file as
/// "auto", "dark" or "light".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemeChoice {
    /// Follow the system theme (also while the app is open, where the
    /// platform allows it).
    #[default]
    Auto,
    /// Always the dark theme.
    Dark,
    /// Always the light theme.
    Light,
}

impl ThemeChoice {
    /// Parses the string stored in the settings file. Unknown or empty
    /// values become [`ThemeChoice::Auto`], never an error.
    pub fn from_str(value: &str) -> Self {
        match value {
            "dark" => Self::Dark,
            "light" => Self::Light,
            _ => Self::Auto,
        }
    }

    /// The stable string form stored in the settings file
    /// ("auto", "dark" or "light").
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }
}

/// The colors of one theme (T9.1/T9.2b). The values are fixed by design:
/// do not change them (see the contrast tests below).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    /// Window background (panels).
    pub bg: egui::Color32,
    /// Menu bar and top/bottom bars.
    pub bars: egui::Color32,
    /// Windows, cards and inactive widgets.
    pub card: egui::Color32,
    /// Input fields and code backgrounds.
    pub field: egui::Color32,
    /// Table headers.
    pub header: egui::Color32,
    /// Borders and strokes of non-interactive widgets.
    pub border: egui::Color32,
    /// Normal text.
    pub text: egui::Color32,
    /// Secondary text.
    pub muted: egui::Color32,
    /// "Dead" rows of the table.
    pub dead: egui::Color32,
    /// Accent color (links, active strokes, selection).
    pub accent: egui::Color32,
    /// Text on top of the accent color.
    pub on_accent: egui::Color32,
    /// "Alive" status.
    pub alive: egui::Color32,
    /// Warnings.
    pub warn: egui::Color32,
    /// Errors and "stop".
    pub error: egui::Color32,
    /// Striped table rows: the accent at 3.5% opacity over the card
    /// (dark) or a fixed near-white (light).
    pub stripes: egui::Color32,
}

/// Builds an opaque color from a 24-bit hex value (e.g. `0x2EE6C4`).
fn rgb(hex: u32) -> egui::Color32 {
    egui::Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

/// Blends `fg` over `bg` with opacity `t` (0.0-1.0). Pure function.
fn blend_over(bg: egui::Color32, fg: egui::Color32, t: f32) -> egui::Color32 {
    let [br, bg_, bb, _] = bg.to_srgba_unmultiplied();
    let [fr, fg_, fb, _] = fg.to_srgba_unmultiplied();
    let mix = |b: u8, f: u8| (b as f32 * (1.0 - t) + f as f32 * t).round() as u8;
    egui::Color32::from_rgb(mix(br, fr), mix(bg_, fg_), mix(bb, fb))
}

impl Palette {
    /// The dark theme palette (T9.1). Values fixed by design.
    pub fn dark() -> Self {
        let card = rgb(0x0E2231);
        Self {
            bg: rgb(0x07131C),
            bars: rgb(0x0A1A26),
            card,
            field: rgb(0x08151F),
            header: rgb(0x0B1C29),
            border: rgb(0x1B3B4F),
            text: rgb(0xE4F1F2),
            muted: rgb(0x8FB0BA),
            dead: rgb(0x7396A1),
            accent: rgb(0x2EE6C4),
            on_accent: rgb(0x03221D),
            alive: rgb(0x3DE0A8),
            warn: rgb(0xFBBF24),
            error: rgb(0xFF8A80),
            // Row stripes: the accent at 3.5% opacity over the card.
            stripes: blend_over(card, rgb(0x2EE6C4), 0.035),
        }
    }

    /// The light theme palette (T9.1). Values fixed by design.
    pub fn light() -> Self {
        Self {
            bg: rgb(0xEAF3F4),
            bars: rgb(0xFFFFFF),
            card: rgb(0xFFFFFF),
            field: rgb(0xF1F7F8),
            header: rgb(0xF0F6F7),
            border: rgb(0xD3E2E5),
            text: rgb(0x0F2430),
            muted: rgb(0x4F6B77),
            dead: rgb(0x5F7884),
            accent: rgb(0x087868),
            on_accent: rgb(0xFFFFFF),
            alive: rgb(0x0B7A5A),
            warn: rgb(0xB45309),
            error: rgb(0xC62828),
            stripes: rgb(0xF6FAFA),
        }
    }
}

/// The semantic palette for the current mode (T9.2b): the app uses it
/// for the semantic colors (alive, dead, warn, error, muted, accent).
pub fn palette(dark_mode: bool) -> Palette {
    if dark_mode {
        Palette::dark()
    } else {
        Palette::light()
    }
}

/// Installs fonts and styles on the context (T9.2b). Called once at
/// startup with the `eframe::CreationContext` context, before the App
/// is created. The user's choice is applied later with `apply_choice`.
pub fn install(ctx: &egui::Context) {
    install_fonts(ctx);
    ctx.set_style_of(egui::Theme::Dark, style_for(true));
    ctx.set_style_of(egui::Theme::Light, style_for(false));
}

/// Applies the user's theme choice (T9.2b): `Auto` maps to
/// `ThemePreference::System`, which follows the system theme even while
/// the app is open (where the platform allows it). The two styles are
/// already installed by `install`; no global `Visuals` are used.
pub fn apply_choice(ctx: &egui::Context, choice: ThemeChoice) {
    let preference = match choice {
        ThemeChoice::Auto => egui::ThemePreference::System,
        ThemeChoice::Dark => egui::ThemePreference::Dark,
        ThemeChoice::Light => egui::ThemePreference::Light,
    };
    ctx.set_theme(preference);
}

/// Registers the embedded fonts (T9.2b): Inter for proportional text,
/// JetBrains Mono for monospace text and Inter SemiBold as a named
/// family for headings. The egui default fonts stay as fallbacks for
/// characters outside the subsets (CJK, Arabic, ...).
fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "Inter".to_owned(),
        Arc::new(egui::FontData::from_static(include_bytes!(
            "../../../assets/fonts/Inter-Regular.ttf"
        ))),
    );
    fonts.font_data.insert(
        "Inter-SemiBold".to_owned(),
        Arc::new(egui::FontData::from_static(include_bytes!(
            "../../../assets/fonts/Inter-SemiBold.ttf"
        ))),
    );
    fonts.font_data.insert(
        "JetBrains Mono".to_owned(),
        Arc::new(egui::FontData::from_static(include_bytes!(
            "../../../assets/fonts/JetBrainsMono-Regular.ttf"
        ))),
    );
    // Our fonts first, the egui defaults as fallbacks (in order).
    let proportional_defaults: Vec<String> = fonts
        .families
        .get(&egui::FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    let monospace_defaults: Vec<String> = fonts
        .families
        .get(&egui::FontFamily::Monospace)
        .cloned()
        .unwrap_or_default();
    let mut proportional = vec!["Inter".to_owned()];
    proportional.extend(proportional_defaults.clone());
    fonts
        .families
        .insert(egui::FontFamily::Proportional, proportional);
    let mut monospace = vec!["JetBrains Mono".to_owned()];
    monospace.extend(monospace_defaults);
    fonts
        .families
        .insert(egui::FontFamily::Monospace, monospace);
    let mut semibold = vec!["Inter-SemiBold".to_owned()];
    semibold.extend(proportional_defaults);
    fonts
        .families
        .insert(egui::FontFamily::Name("Inter-SemiBold".into()), semibold);
    ctx.set_fonts(fonts);
}

/// Text styles (T9.2b): slightly larger than the egui defaults; the
/// heading uses the Inter SemiBold family.
fn text_styles() -> BTreeMap<egui::TextStyle, egui::FontId> {
    let mut styles = BTreeMap::new();
    styles.insert(
        egui::TextStyle::Body,
        egui::FontId::new(13.5, egui::FontFamily::Proportional),
    );
    styles.insert(
        egui::TextStyle::Button,
        egui::FontId::new(13.5, egui::FontFamily::Proportional),
    );
    styles.insert(
        egui::TextStyle::Small,
        egui::FontId::new(11.5, egui::FontFamily::Proportional),
    );
    styles.insert(
        egui::TextStyle::Monospace,
        egui::FontId::new(12.5, egui::FontFamily::Monospace),
    );
    styles.insert(
        egui::TextStyle::Heading,
        egui::FontId::new(18.0, egui::FontFamily::Name("Inter-SemiBold".into())),
    );
    styles
}

/// One widget state: fill, stroke, corner radius and text stroke.
fn widget_visuals(
    fill: egui::Color32,
    stroke: egui::Stroke,
    radius: egui::CornerRadius,
    fg: egui::Color32,
) -> egui::style::WidgetVisuals {
    egui::style::WidgetVisuals {
        bg_fill: fill,
        weak_bg_fill: fill,
        bg_stroke: stroke,
        corner_radius: radius,
        fg_stroke: egui::Stroke::new(1.0, fg),
        expansion: 0.0,
    }
}

/// The widget states of one theme (T9.2b): inactive = card with a border
/// stroke; hover = card slightly lightened (dark) or darkened (light)
/// with an accent stroke; active = accent stroke, thicker.
fn widgets_for(p: &Palette) -> egui::style::Widgets {
    let radius = egui::CornerRadius::same(8);
    let border = egui::Stroke::new(1.0, p.border);
    let accent = egui::Stroke::new(1.0, p.accent);
    // Hover: the card mixed slightly towards the text color (lighter in
    // the dark theme, darker in the light one).
    let hover_fill = p.card.lerp_to_gamma(p.text, 0.06);
    egui::style::Widgets {
        noninteractive: widget_visuals(p.card, border, radius, p.text),
        inactive: widget_visuals(p.card, border, radius, p.text),
        hovered: widget_visuals(hover_fill, accent, radius, p.text),
        active: widget_visuals(p.card, egui::Stroke::new(2.0, p.accent), radius, p.text),
        open: widget_visuals(p.card, egui::Stroke::new(2.0, p.accent), radius, p.text),
    }
}

/// The visuals of one theme (T9.2b), built from the palette.
fn visuals_for(dark_mode: bool) -> egui::Visuals {
    let p = palette(dark_mode);
    let mut visuals = if dark_mode {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    visuals.dark_mode = dark_mode;
    // Backgrounds.
    visuals.panel_fill = p.bg;
    visuals.window_fill = p.card;
    visuals.extreme_bg_color = p.field;
    visuals.faint_bg_color = p.stripes;
    visuals.code.bg_color = p.field;
    // Text and semantic colors.
    visuals.override_text_color = Some(p.text);
    visuals.hyperlink_color = p.accent;
    visuals.warn_fg_color = p.warn;
    visuals.error_fg_color = p.error;
    // Selection: the accent at 25% opacity, accent stroke.
    let [ar, ag, ab, _] = p.accent.to_srgba_unmultiplied();
    visuals.selection = egui::style::Selection {
        bg_fill: egui::Color32::from_rgba_unmultiplied(ar, ag, ab, 64),
        stroke: egui::Stroke::new(1.0, p.accent),
    };
    // Windows and menus: corner radii, border stroke and subtle shadows.
    visuals.window_corner_radius = egui::CornerRadius::same(12);
    visuals.menu_corner_radius = egui::CornerRadius::same(8);
    visuals.window_stroke = egui::Stroke::new(1.0, p.border);
    let shadow = egui::Shadow {
        offset: [0, 2],
        blur: 8,
        spread: 0,
        color: egui::Color32::from_black_alpha(if dark_mode { 90 } else { 40 }),
    };
    visuals.window_shadow = shadow;
    visuals.popup_shadow = shadow;
    visuals.widgets = widgets_for(&p);
    visuals
}

/// Builds the style of one theme (T9.2b): visuals, text styles and
/// spacing. Pure function.
fn style_for(dark_mode: bool) -> egui::Style {
    let mut style = egui::Style {
        visuals: visuals_for(dark_mode),
        ..Default::default()
    };
    style.text_styles = text_styles();
    // Spacing (T9.2b).
    style.spacing.item_spacing = egui::vec2(10.0, 8.0);
    style.spacing.button_padding = egui::vec2(14.0, 7.0);
    style.spacing.interact_size.y = 32.0;
    style.spacing.window_margin = egui::Margin::same(16);
    style.spacing.menu_margin = egui::Margin::same(8);
    style.spacing.indent = 18.0;
    style
}

/// WCAG 2.x contrast ratio between two colors (1.0-21.0). Pure
/// function on the color values: no egui context, no rendering.
/// Test-only helper for the palette contrast checks.
#[cfg(test)]
pub(crate) fn contrast_ratio(a: egui::Color32, b: egui::Color32) -> f32 {
    fn channel(c: u8) -> f32 {
        let c = c as f32 / 255.0;
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    }
    fn luminance(color: egui::Color32) -> f32 {
        let [r, g, b, _] = color.to_srgba_unmultiplied();
        0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)
    }
    let (la, lb) = (luminance(a), luminance(b));
    let (lighter, darker) = if la > lb { (la, lb) } else { (lb, la) };
    (lighter + 0.05) / (darker + 0.05)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn theme_choice_parses_known_strings() {
        assert_eq!(ThemeChoice::from_str("auto"), ThemeChoice::Auto);
        assert_eq!(ThemeChoice::from_str("dark"), ThemeChoice::Dark);
        assert_eq!(ThemeChoice::from_str("light"), ThemeChoice::Light);
    }

    #[test]
    fn theme_choice_unknown_or_empty_is_auto() {
        assert_eq!(ThemeChoice::from_str(""), ThemeChoice::Auto);
        assert_eq!(ThemeChoice::from_str("xx"), ThemeChoice::Auto);
        // Case-sensitive on purpose: only the exact strings count.
        assert_eq!(ThemeChoice::from_str("DARK"), ThemeChoice::Auto);
    }

    #[test]
    fn theme_choice_round_trip() {
        for choice in [ThemeChoice::Auto, ThemeChoice::Dark, ThemeChoice::Light] {
            assert_eq!(ThemeChoice::from_str(choice.as_str()), choice);
        }
    }

    /// The palette values are fixed by design (T9.1): this test guards
    /// them against accidental changes.
    #[test]
    fn palette_matches_the_design_values() {
        let d = Palette::dark();
        assert_eq!(d.bg, rgb(0x07131C));
        assert_eq!(d.bars, rgb(0x0A1A26));
        assert_eq!(d.card, rgb(0x0E2231));
        assert_eq!(d.field, rgb(0x08151F));
        assert_eq!(d.header, rgb(0x0B1C29));
        assert_eq!(d.border, rgb(0x1B3B4F));
        assert_eq!(d.text, rgb(0xE4F1F2));
        assert_eq!(d.muted, rgb(0x8FB0BA));
        assert_eq!(d.dead, rgb(0x7396A1));
        assert_eq!(d.accent, rgb(0x2EE6C4));
        assert_eq!(d.on_accent, rgb(0x03221D));
        assert_eq!(d.alive, rgb(0x3DE0A8));
        assert_eq!(d.warn, rgb(0xFBBF24));
        assert_eq!(d.error, rgb(0xFF8A80));
        // Stripes: accent at 3.5% over the card = (15, 41, 54).
        assert_eq!(d.stripes, rgb(0x0F2936));
        let l = Palette::light();
        assert_eq!(l.bg, rgb(0xEAF3F4));
        assert_eq!(l.bars, rgb(0xFFFFFF));
        assert_eq!(l.card, rgb(0xFFFFFF));
        assert_eq!(l.field, rgb(0xF1F7F8));
        assert_eq!(l.header, rgb(0xF0F6F7));
        assert_eq!(l.border, rgb(0xD3E2E5));
        assert_eq!(l.text, rgb(0x0F2430));
        assert_eq!(l.muted, rgb(0x4F6B77));
        assert_eq!(l.dead, rgb(0x5F7884));
        assert_eq!(l.accent, rgb(0x087868));
        assert_eq!(l.on_accent, rgb(0xFFFFFF));
        assert_eq!(l.alive, rgb(0x0B7A5A));
        assert_eq!(l.warn, rgb(0xB45309));
        assert_eq!(l.error, rgb(0xC62828));
        assert_eq!(l.stripes, rgb(0xF6FAFA));
    }

    #[test]
    fn palette_follows_dark_mode() {
        assert_eq!(palette(true), Palette::dark());
        assert_eq!(palette(false), Palette::light());
    }

    /// WCAG AA (4.5:1) for the semantic text colors, dark theme. If a
    /// check fails: report the numbers, do not change the colors.
    #[test]
    fn dark_theme_contrast_meets_wcag_aa() {
        let p = Palette::dark();
        assert!(contrast_ratio(p.text, p.bg) >= 4.5, "text/bg");
        assert!(contrast_ratio(p.text, p.card) >= 4.5, "text/card");
        assert!(contrast_ratio(p.muted, p.card) >= 4.5, "muted/card");
        assert!(contrast_ratio(p.dead, p.card) >= 4.5, "dead/card");
        assert!(contrast_ratio(p.accent, p.card) >= 4.5, "accent/card");
        assert!(
            contrast_ratio(p.on_accent, p.accent) >= 4.5,
            "on_accent/accent"
        );
        assert!(contrast_ratio(p.alive, p.card) >= 4.5, "alive/card");
        assert!(contrast_ratio(p.warn, p.bars) >= 4.5, "warn/bars");
        assert!(contrast_ratio(p.error, p.card) >= 4.5, "error/card");
        assert!(contrast_ratio(p.accent, p.header) >= 4.5, "accent/header");
        assert!(contrast_ratio(p.muted, p.header) >= 4.5, "muted/header");
    }

    /// WCAG AA (4.5:1) for the semantic text colors, light theme.
    #[test]
    fn light_theme_contrast_meets_wcag_aa() {
        let p = Palette::light();
        assert!(contrast_ratio(p.text, p.bg) >= 4.5, "text/bg");
        assert!(contrast_ratio(p.text, p.card) >= 4.5, "text/card");
        assert!(contrast_ratio(p.muted, p.card) >= 4.5, "muted/card");
        assert!(contrast_ratio(p.dead, p.card) >= 4.5, "dead/card");
        assert!(contrast_ratio(p.accent, p.card) >= 4.5, "accent/card");
        assert!(
            contrast_ratio(p.on_accent, p.accent) >= 4.5,
            "on_accent/accent"
        );
        assert!(contrast_ratio(p.alive, p.card) >= 4.5, "alive/card");
        assert!(contrast_ratio(p.warn, p.bars) >= 4.5, "warn/bars");
        assert!(contrast_ratio(p.error, p.card) >= 4.5, "error/card");
        assert!(contrast_ratio(p.accent, p.header) >= 4.5, "accent/header");
        assert!(contrast_ratio(p.muted, p.header) >= 4.5, "muted/header");
    }

    /// `install` on a plain context does not panic, registers the three
    /// embedded fonts (first in their family) and installs both styles.
    #[test]
    fn install_registers_fonts_and_styles_without_panic() {
        let ctx = egui::Context::default();
        install(&ctx);
        ctx.fonts(|f| {
            let defs = f.definitions();
            assert!(defs.font_data.contains_key("Inter"));
            assert!(defs.font_data.contains_key("Inter-SemiBold"));
            assert!(defs.font_data.contains_key("JetBrains Mono"));
            let first = |family: &egui::FontFamily| {
                defs.families
                    .get(family)
                    .and_then(|names| names.first().cloned())
            };
            assert_eq!(
                first(&egui::FontFamily::Proportional).as_deref(),
                Some("Inter")
            );
            assert_eq!(
                first(&egui::FontFamily::Monospace).as_deref(),
                Some("JetBrains Mono")
            );
            assert_eq!(
                first(&egui::FontFamily::Name("Inter-SemiBold".into())).as_deref(),
                Some("Inter-SemiBold")
            );
        });
        // Both theme styles are installed with the palette colors.
        assert_eq!(
            ctx.style_of(egui::Theme::Dark).visuals.panel_fill,
            Palette::dark().bg
        );
        assert_eq!(
            ctx.style_of(egui::Theme::Light).visuals.panel_fill,
            Palette::light().bg
        );
    }

    #[test]
    fn apply_choice_sets_the_theme_preference() {
        let ctx = egui::Context::default();
        apply_choice(&ctx, ThemeChoice::Dark);
        assert_eq!(ctx.theme(), egui::Theme::Dark);
        apply_choice(&ctx, ThemeChoice::Light);
        assert_eq!(ctx.theme(), egui::Theme::Light);
        // Auto follows the system: no panic, a valid theme is returned.
        apply_choice(&ctx, ThemeChoice::Auto);
        let theme = ctx.theme();
        assert!(theme == egui::Theme::Dark || theme == egui::Theme::Light);
    }
}
