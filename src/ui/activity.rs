//! CDP and LLDP activity tracks. They describe discovery traffic only.

use super::state::{ACTIVITY_WINDOW, Activity, Core};
use super::theme;
use crate::i18n::trf;
use egui::{CornerRadius, Role, Sense, Ui, WidgetInfo, pos2, vec2};
use std::time::Instant;

const FLASH: f32 = 0.8;
const CELL: f32 = 10.0;

fn track(ui: &mut Ui, label: &str, activity: &Activity, started: Instant, reduced: bool) {
    let now = Instant::now();
    let elapsed = now.duration_since(started).as_secs_f64().max(1.0);
    let summary = trf(
        "packets {}  ·  bytes {}  ·  {} packets/min  ·  {} B/s",
        &[
            &activity.packets,
            &activity.bytes,
            &format!("{:.1}", activity.packets as f64 * 60.0 / elapsed),
            &format!("{:.1}", activity.bytes as f64 / elapsed),
        ],
    );
    ui.horizontal_wrapped(|ui| {
        ui.colored_label(theme::gold(), label);
        ui.colored_label(theme::muted(), &summary);
    });
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 14.0), Sense::hover());
    response.widget_info(|| {
        WidgetInfo::labeled(
            Role::Label,
            true,
            trf("{} activity: {}", &[&label, &summary]),
        )
    });
    // A row of blocks, newest on the right; a block lights when a frame arrived
    // during its slice of the window.
    let count = (rect.width() / CELL).floor().max(1.0) as usize;
    let mut lit = vec![None::<f32>; count];
    for &pulse in &activity.pulses {
        let age = now.duration_since(pulse).as_secs_f32();
        let position = 1.0 - age / ACTIVITY_WINDOW.as_secs_f32();
        if position < 0.0 {
            continue;
        }
        let cell = ((position * count as f32) as usize).min(count - 1);
        lit[cell] = Some(lit[cell].map_or(age, |a| a.min(age)));
    }
    let painter = ui.painter();
    for (i, age) in lit.into_iter().enumerate() {
        let min = pos2(rect.left() + i as f32 * CELL, rect.top());
        let block = egui::Rect::from_min_size(min, vec2(CELL - 2.0, rect.height()));
        let color = match age {
            Some(age) if !reduced && age < FLASH => {
                ui.ctx().request_repaint();
                theme::text()
            }
            Some(_) => theme::gold(),
            None => theme::panel(),
        };
        painter.rect_filled(block, CornerRadius::ZERO, color);
    }
}

pub fn show(ui: &mut Ui, core: &Core) {
    let reduced = core.os_reduced_motion || core.settings.reduce_motion;
    track(ui, "CDP", &core.cdp, core.started, reduced);
    track(ui, "LLDP", &core.lldp, core.started, reduced);
}
