//! Small shared widgets.

use super::theme;
use crate::i18n::{self, tr, trf};
use crate::model::Record;
use crate::retro;
use egui::{
    Align2, CornerRadius, FontId, Response, Role, Sense, Stroke, StrokeKind, Ui, WidgetInfo, vec2,
};

/// Scrolls a widget into view when keyboard focus reaches it.
pub fn follow_focus(response: Response) -> Response {
    if response.gained_focus() {
        response.scroll_to_me(None);
    }
    response
}

/// Paints one line, clipped with an ellipsis to `width`.
pub fn line(ui: &Ui, at: egui::Pos2, width: f32, text: &str, size: f32, color: egui::Color32) {
    let mut job = egui::text::LayoutJob::simple_singleline(
        text.replace('\n', " "),
        FontId::proportional(size),
        color,
    );
    job.wrap = egui::text::TextWrapping::truncate_at_width(width.max(0.0));
    let galley = ui.painter().layout_job(job);
    let rect = Align2::LEFT_TOP.anchor_size(at, galley.size());
    ui.painter().galley(rect.min, galley, color);
}

/// A focusable, clickable surface. Space and Enter activate it.
pub fn surface(
    ui: &mut Ui,
    size: egui::Vec2,
    selected: bool,
    accessible_name: String,
) -> (Response, egui::Rect) {
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    response.widget_info(|| WidgetInfo::selected(Role::Button, true, selected, &accessible_name));
    let stroke = if selected {
        Stroke::new(2.0, theme::crimson())
    } else if response.hovered() {
        Stroke::new(2.0, theme::gold())
    } else {
        Stroke::new(2.0, theme::panel())
    };
    ui.painter()
        .rect_filled(rect, CornerRadius::ZERO, theme::panel());
    ui.painter()
        .rect_stroke(rect, CornerRadius::ZERO, stroke, StrokeKind::Inside);
    (follow_focus(response), rect.shrink2(vec2(12.0, 8.0)))
}

/// Paints a sprite centred in `rect`, `size` points per sprite pixel.
pub fn sprite(
    painter: &egui::Painter,
    rect: egui::Rect,
    rows: &[&str],
    size: f32,
    color: egui::Color32,
) {
    let width = rows.first().map_or(0, |r| r.len()) as f32 * size;
    let height = rows.len() as f32 * size;
    let origin = rect.center() - vec2(width, height) / 2.0;
    for (x, y) in retro::pixels(rows) {
        let min = origin + vec2(x as f32, y as f32) * size;
        painter.rect_filled(
            egui::Rect::from_min_size(min, vec2(size, size)),
            CornerRadius::ZERO,
            color,
        );
    }
}

/// The gold "share" icon.
pub fn share_button(ui: &mut Ui, accessible_name: &str) -> Response {
    let (rect, response) = ui.allocate_exact_size(vec2(28.0, 28.0), Sense::click());
    response.widget_info(|| WidgetInfo::labeled(Role::Button, ui.is_enabled(), accessible_name));
    let color = if ui.is_enabled() {
        theme::gold()
    } else {
        theme::muted().gamma_multiply(0.5)
    };
    let painter = ui.painter();
    if response.hovered() {
        painter.rect_filled(rect, CornerRadius::ZERO, theme::crimson());
    }
    sprite(painter, rect, &retro::SHARE, 2.0, color);
    follow_focus(response.on_hover_text(tr("Copy a PNG card and save it to Pictures")))
}

fn label_column(ui: &mut Ui, label: &str, width: f32) {
    ui.allocate_ui(vec2(width, 16.0), |ui| {
        ui.set_min_width(width);
        ui.colored_label(theme::muted(), label);
    });
}

/// French labels are longer.
fn default_width() -> f32 {
    match i18n::current() {
        i18n::Lang::En => 140.0,
        i18n::Lang::Fr => 164.0,
    }
}

/// Label/value rows that wrap instead of widening the layout.
pub fn field(ui: &mut Ui, label: &str, value: &str) {
    field_with(ui, default_width(), label, value);
}

/// [`field`] with a chosen label column width, for narrow panels with short
/// labels.
pub fn field_with(ui: &mut Ui, width: f32, label: &str, value: &str) {
    ui.horizontal_top(|ui| {
        label_column(ui, label, width);
        let value = if value.is_empty() { "—" } else { value };
        ui.add(egui::Label::new(value).wrap());
    });
}

/// Like [`field`], with a button that copies the full value.
pub fn copy_field(ui: &mut Ui, label: &str, value: &str) {
    ui.horizontal_top(|ui| {
        label_column(ui, label, default_width());
        if value.is_empty() {
            ui.label("—");
            return;
        }
        let copy = ui.small_button(tr("Copy"));
        copy.widget_info(|| WidgetInfo::labeled(Role::Button, true, trf("Copy {}", &[&label])));
        if follow_focus(copy).clicked() {
            ui.ctx().copy_text(value.to_owned());
        }
        ui.add(egui::Label::new(value).wrap());
    });
}

/// A saved snapshot and its original record. Returns true on "Share card".
pub fn record_details(ui: &mut Ui, record: &Record) -> bool {
    let n = &record.neighbor;
    ui.add(
        egui::Label::new(
            egui::RichText::new(n.display_name())
                .heading()
                .color(theme::gold()),
        )
        .wrap(),
    );
    let share = follow_focus(ui.button(tr("Share card (copy and save PNG)"))).clicked();
    let text = |v: &Option<String>| v.clone().unwrap_or_default();
    copy_field(ui, tr("Observed"), &record.local_time_with_offset());
    copy_field(ui, tr("Protocol"), n.protocol.label());
    copy_field(ui, tr("Switch name"), n.display_name());
    copy_field(ui, tr("Chassis ID"), &n.chassis_id);
    copy_field(ui, tr("Port ID"), &n.port_id);
    copy_field(ui, tr("Port description"), &text(&n.port_description));
    copy_field(
        ui,
        tr("VLAN / PVID"),
        &n.native_vlan.map(|v| v.to_string()).unwrap_or_default(),
    );
    copy_field(
        ui,
        tr("Voice VLAN"),
        &n.voice_vlan.map(|v| v.to_string()).unwrap_or_default(),
    );
    copy_field(
        ui,
        tr("PoE"),
        &n.poe.as_ref().map(|p| p.summary()).unwrap_or_default(),
    );
    copy_field(ui, tr("Port link"), &n.link_text());
    copy_field(ui, tr("Management IP"), &n.management_ip_text());
    copy_field(ui, tr("Platform"), &text(&n.platform));
    copy_field(ui, tr("Software version"), &text(&n.software_version));
    copy_field(ui, tr("System description"), &text(&n.system_description));
    copy_field(ui, tr("VTP domain"), &text(&n.vtp_domain));
    copy_field(ui, tr("Capabilities"), &n.capabilities.join(", "));
    copy_field(ui, tr("Source MAC"), &n.source_mac);
    copy_field(ui, tr("Lifetime (TTL)"), &format!("{} s", n.ttl));
    copy_field(ui, tr("Adapter"), &record.adapter_name);
    copy_field(ui, tr("Adapter MAC"), &record.adapter_mac);
    egui::CollapsingHeader::new(tr("Original record")).show(ui, |ui| {
        let json = serde_json::to_string_pretty(record).unwrap_or_default();
        if follow_focus(ui.button(tr("Copy original record"))).clicked() {
            ui.ctx().copy_text(json.clone());
        }
        ui.add(egui::Label::new(egui::RichText::new(json).monospace()).wrap());
    });
    share
}
