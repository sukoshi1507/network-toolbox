//! 8-bit theme: pixel fonts, square corners, thick borders and a high-visibility
//! focus ring.

use crate::retro;
use egui::{
    Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Shadow, Stroke,
    StrokeKind, TextStyle, style::ScrollAnimation,
};
use std::sync::Arc;

const fn rgb(c: [u8; 3]) -> Color32 {
    Color32::from_rgb(c[0], c[1], c[2])
}

/// The colour themes. `Retro` is the original look.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Theme {
    #[default]
    Retro,
    Ocean,
    Contrast,
    Paper,
}

impl Theme {
    pub const ALL: [Theme; 4] = [Theme::Retro, Theme::Ocean, Theme::Contrast, Theme::Paper];

    pub fn name(self) -> &'static str {
        match self {
            Theme::Retro => "Retro",
            Theme::Ocean => "Ocean",
            Theme::Contrast => "High contrast",
            Theme::Paper => "Paper (light)",
        }
    }

    fn index(self) -> u8 {
        Theme::ALL.iter().position(|t| *t == self).unwrap_or(0) as u8
    }
}

struct Palette {
    gold: [u8; 3],
    background: [u8; 3],
    panel: [u8; 3],
    text: [u8; 3],
    muted: [u8; 3],
    crimson: [u8; 3],
    green: [u8; 3],
    amber: [u8; 3],
    red: [u8; 3],
    /// Outgoing traffic; it must stand apart from `gold`, which is incoming.
    outgoing: [u8; 3],
    light: bool,
}

const PALETTES: [Palette; 4] = [
    Palette {
        gold: retro::GOLD,
        background: retro::NIGHT,
        panel: retro::SLATE,
        text: retro::CREAM,
        muted: retro::GREY,
        crimson: retro::CRIMSON,
        green: retro::GREEN,
        amber: retro::AMBER,
        red: retro::RED,
        outgoing: [56, 168, 255],
        light: false,
    },
    Palette {
        gold: [96, 200, 240],
        background: [10, 18, 32],
        panel: [20, 34, 56],
        text: [226, 236, 248],
        muted: [150, 168, 190],
        crimson: [30, 90, 170],
        green: [90, 210, 140],
        amber: [250, 170, 70],
        red: [250, 110, 110],
        outgoing: [255, 170, 70],
        light: false,
    },
    Palette {
        gold: [255, 230, 0],
        background: [0, 0, 0],
        panel: [24, 24, 24],
        text: [255, 255, 255],
        muted: [210, 210, 210],
        crimson: [0, 80, 210],
        green: [0, 255, 120],
        amber: [255, 170, 0],
        red: [255, 100, 100],
        outgoing: [80, 170, 255],
        light: false,
    },
    Palette {
        gold: [140, 92, 0],
        background: [250, 247, 240],
        panel: [233, 228, 215],
        text: [30, 28, 36],
        muted: [90, 88, 100],
        crimson: [170, 40, 56],
        green: [20, 120, 40],
        amber: [170, 80, 0],
        red: [190, 30, 30],
        outgoing: [0, 110, 200],
        light: true,
    },
];

static CURRENT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// Chooses the theme; call `restyle` afterwards to apply it to egui.
pub fn set(theme: Theme) {
    CURRENT.store(theme.index(), std::sync::atomic::Ordering::Relaxed);
}

pub fn current() -> Theme {
    Theme::ALL[usize::from(CURRENT.load(std::sync::atomic::Ordering::Relaxed)) % Theme::ALL.len()]
}

fn palette() -> &'static Palette {
    &PALETTES[usize::from(current().index())]
}

pub fn gold() -> Color32 {
    rgb(palette().gold)
}
pub fn background() -> Color32 {
    rgb(palette().background)
}
pub fn panel() -> Color32 {
    rgb(palette().panel)
}
pub fn text() -> Color32 {
    rgb(palette().text)
}
pub fn muted() -> Color32 {
    rgb(palette().muted)
}
pub fn crimson() -> Color32 {
    rgb(palette().crimson)
}
pub fn green() -> Color32 {
    rgb(palette().green)
}
pub fn amber() -> Color32 {
    rgb(palette().amber)
}
pub fn red() -> Color32 {
    rgb(palette().red)
}
pub fn outgoing() -> Color32 {
    rgb(palette().outgoing)
}
/// The colour of focus rings: opposite to the background.
fn focus() -> Color32 {
    if palette().light {
        Color32::BLACK
    } else {
        Color32::WHITE
    }
}

pub fn title_family() -> FontFamily {
    FontFamily::Name("title".into())
}

/// Puts the pixel fonts first and keeps egui's fonts for missing characters.
fn fonts() -> FontDefinitions {
    let mut fonts = FontDefinitions::default();
    for (name, data) in [
        ("pixel-title", retro::TITLE_FONT),
        ("pixel-body", retro::BODY_FONT),
    ] {
        fonts
            .font_data
            .insert(name.to_owned(), Arc::new(FontData::from_static(data)));
    }
    for family in [FontFamily::Proportional, FontFamily::Monospace] {
        fonts
            .families
            .entry(family)
            .or_default()
            .insert(0, "pixel-body".to_owned());
    }
    let mut title = vec!["pixel-title".to_owned()];
    title.extend(fonts.families[&FontFamily::Proportional].clone());
    fonts.families.insert(title_family(), title);
    fonts
}

pub fn apply(ctx: &Context) {
    ctx.set_fonts(fonts());
    restyle(ctx);
}

/// Applies the current palette and the shared look to egui's styles.
pub fn restyle(ctx: &Context) {
    let light = palette().light;
    ctx.set_theme(if light {
        egui::Theme::Light
    } else {
        egui::Theme::Dark
    });
    ctx.all_styles_mut(|style| {
        style.text_styles = [
            (TextStyle::Heading, FontId::new(12.0, title_family())),
            (TextStyle::Body, FontId::proportional(18.0)),
            (TextStyle::Button, FontId::proportional(18.0)),
            (TextStyle::Small, FontId::proportional(15.0)),
            (TextStyle::Monospace, FontId::monospace(17.0)),
        ]
        .into();

        let v = &mut style.visuals;
        v.panel_fill = background();
        v.window_fill = panel();
        v.window_stroke = Stroke::new(3.0, text());
        v.extreme_bg_color = if light {
            Color32::WHITE
        } else {
            Color32::BLACK
        };
        v.hyperlink_color = gold();
        v.selection.bg_fill = crimson();
        v.selection.stroke = Stroke::new(1.0, text());
        v.window_corner_radius = CornerRadius::ZERO;
        v.menu_corner_radius = CornerRadius::ZERO;
        // Hard offset shadows, no blur.
        let shadow = Shadow {
            offset: [6, 6],
            blur: 0,
            spread: 0,
            color: Color32::from_black_alpha(160),
        };
        v.window_shadow = shadow;
        v.popup_shadow = shadow;

        let w = &mut v.widgets;
        for state in [
            &mut w.noninteractive,
            &mut w.inactive,
            &mut w.hovered,
            &mut w.active,
            &mut w.open,
        ] {
            state.corner_radius = CornerRadius::ZERO;
            state.expansion = 0.0;
        }
        w.noninteractive.fg_stroke.color = text();
        w.noninteractive.bg_stroke = Stroke::new(2.0, panel());
        w.inactive.bg_stroke = Stroke::new(2.0, muted().gamma_multiply(0.5));
        w.hovered.bg_stroke = Stroke::new(2.0, gold());
        w.active.bg_stroke = Stroke::new(2.0, focus());

        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(10.0, 4.0);
    });
}

pub fn set_reduced_motion(ctx: &Context, reduced: bool) {
    let (time, scroll) = if reduced {
        (0.0, ScrollAnimation::none())
    } else {
        (0.1, ScrollAnimation::default())
    };
    if ctx.global_style().animation_time != time {
        ctx.all_styles_mut(|style| {
            style.animation_time = time;
            style.scroll_animation = scroll;
        });
    }
}

/// Draws a ring around whichever widget has keyboard focus.
pub fn focus_ring(ctx: &Context) {
    let Some(response) = ctx
        .memory(|m| m.focused())
        .and_then(|id| ctx.read_response(id))
    else {
        return;
    };
    let layer = egui::LayerId::new(egui::Order::Tooltip, egui::Id::unique("focus-ring"));
    ctx.layer_painter(layer).rect_stroke(
        response.interact_rect.expand(2.0),
        CornerRadius::ZERO,
        Stroke::new(3.0, focus()),
        StrokeKind::Outside,
    );
}
