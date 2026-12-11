//! The brief preview shown after sharing: the card travels from the panel to
//! the centre of the window over a blurred copy of the interface.

use egui::{
    Color32, ColorImage, Context, Id, Order, Pos2, Rect, ScreenshotCallback, Sense, TextureHandle,
    TextureOptions, ViewportCommand, vec2,
};
use image::RgbaImage;
use std::sync::{Arc, Mutex};

const TRAVEL: f64 = 0.35;
const TOTAL: f64 = 2.6;

struct Active {
    card: TextureHandle,
    backdrop: Option<TextureHandle>,
    /// Filled by the renderer once the screenshot is ready.
    screenshot: Arc<Mutex<Option<Arc<ColorImage>>>>,
    origin: Rect,
    started: f64,
}

#[derive(Default)]
pub struct Preview(Option<Active>);

fn color_image(image: &RgbaImage) -> ColorImage {
    ColorImage::from_rgba_unmultiplied(
        [image.width() as usize, image.height() as usize],
        image.as_raw(),
    )
}

/// Shrinks and blurs; drawing it full size again gives a soft focus cheaply.
fn blurred(screen: &ColorImage) -> Option<ColorImage> {
    let [w, h] = screen.resolution();
    let full = RgbaImage::from_raw(w as u32, h as u32, screen.as_raw().to_vec())?;
    let small = image::imageops::thumbnail(&full, (w as u32 / 6).max(1), (h as u32 / 6).max(1));
    Some(color_image(&image::imageops::blur(&small, 1.5)))
}

impl Preview {
    pub fn start(&mut self, ctx: &Context, card: &RgbaImage, origin: Rect) {
        // Captures this frame, before the preview is drawn on top of it.
        let screenshot = Arc::new(Mutex::new(None));
        let (slot, repaint) = (screenshot.clone(), ctx.clone());
        ctx.send_viewport_cmd(ViewportCommand::Screenshot(ScreenshotCallback::new(
            move |image| {
                if let Ok(mut slot) = slot.lock() {
                    *slot = Some(image);
                }
                repaint.request_repaint();
            },
        )));
        self.0 = Some(Active {
            screenshot,
            card: ctx.load_texture("share-card", color_image(card), TextureOptions::LINEAR),
            backdrop: None,
            origin,
            started: ctx.input(|i| i.time),
        });
    }

    pub fn show(&mut self, ctx: &Context, reduced_motion: bool) {
        let Some(active) = &mut self.0 else { return };
        let elapsed = ctx.input(|i| i.time) - active.started;
        if elapsed > TOTAL || ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.0 = None;
            return;
        }
        let arrived = active.screenshot.lock().ok().and_then(|mut s| s.take());
        if let Some(texture) = arrived.and_then(|s| blurred(&s)) {
            active.backdrop =
                Some(ctx.load_texture("share-backdrop", texture, TextureOptions::LINEAR));
        }

        let screen = ctx.content_rect();
        let width = (screen.width() * 0.6).min(560.0);
        let size = vec2(
            width,
            width * crate::card::HEIGHT as f32 / crate::card::WIDTH as f32,
        );
        let target = Rect::from_center_size(screen.center(), size);
        let progress = if reduced_motion {
            1.0
        } else {
            let t = (elapsed / TRAVEL).min(1.0) as f32;
            1.0 - (1.0 - t).powi(3)
        };
        let from = Rect::from_center_size(active.origin.center(), size * 0.25);
        let rect = Rect::from_min_max(
            from.min.lerp(target.min, progress),
            from.max.lerp(target.max, progress),
        );

        let dismissed = egui::Area::new(Id::unique("share-preview"))
            .order(Order::Foreground)
            .fixed_pos(screen.min)
            .show(ctx, |ui| {
                let response = ui.allocate_rect(screen, Sense::CLICK);
                let uv = Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0));
                if let Some(backdrop) = &active.backdrop {
                    ui.painter()
                        .image(backdrop.id(), screen, uv, Color32::WHITE);
                }
                ui.painter()
                    .rect_filled(screen, 0.0, Color32::from_black_alpha(120));
                ui.painter()
                    .image(active.card.id(), rect, uv, Color32::WHITE);
                response.clicked()
            })
            .inner;
        if dismissed {
            self.0 = None;
        }
        if !reduced_motion && elapsed < TRAVEL {
            ctx.request_repaint();
        } else {
            ctx.request_repaint_after(std::time::Duration::from_secs_f64(
                (TOTAL - elapsed).max(0.05),
            ));
        }
    }
}
