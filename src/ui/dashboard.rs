//! The traffic overview: a ring with the current rate, a throughput chart that
//! mirrors incoming (above the axis) and outgoing (below), and rankings of the
//! busiest hosts and services.

use super::state::Core;
use super::{theme, widgets};
use crate::i18n::{tr, trf};
use crate::traffic::stats::{Bucket, Summary, format_bytes};
use egui::{Color32, Mesh, Pos2, Rect, RichText, Sense, Shape, Stroke, Ui, vec2};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Outgoing traffic. Incoming uses the theme's gold.
const CHART_HEIGHT: f32 = 170.0;
const RING_RADIUS: f32 = 52.0;
const ROW_HEIGHT: f32 = 34.0;
/// Rates are measured over at least this long, so a slow repaint does not
/// make them jump.
const RATE_WINDOW: Duration = Duration::from_millis(900);

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Unit {
    #[default]
    Bytes,
    Bits,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Mode {
    #[default]
    Current,
    Total,
}

/// Incoming and outgoing bytes, by ranking key.
type ByKey = HashMap<String, (u64, u64)>;

#[derive(Default)]
pub struct View {
    unit: Unit,
    mode: Mode,
    /// Cumulative bytes at the last measurement.
    previous: Option<(Instant, ByKey)>,
    /// Bytes per second since then, by ranking key.
    rates: ByKey,
}

struct Row {
    /// Identifies the entry in the settings' favourites.
    key: String,
    favorite: bool,
    label: String,
    detail: String,
    /// ISO country code, for the flag.
    country: Option<String>,
    bytes_in: u64,
    bytes_out: u64,
    /// What is ranked and printed: a rate or a total.
    value: u64,
}

fn format_bits(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["b", "Kb", "Mb", "Gb"];
    let mut value = bytes as f64 * 8.0;
    let mut unit = 0;
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

impl View {
    fn amount(&self, bytes: u64, per_second: bool) -> String {
        let text = match self.unit {
            Unit::Bytes => format_bytes(bytes),
            Unit::Bits => format_bits(bytes),
        };
        if per_second {
            format!("{text}/s")
        } else {
            text
        }
    }

    /// Updates the per-second rates when enough time has passed.
    fn measure(&mut self, s: &Summary) {
        let now = Instant::now();
        let mut totals = ByKey::new();
        for h in &s.hosts {
            totals.insert(format!("h:{}", h.ip), (h.bytes_in, h.bytes_out));
        }
        for sv in &s.service_shares {
            totals.insert(format!("s:{}", sv.name), (sv.bytes_in, sv.bytes_out));
        }
        for p in &s.programs {
            totals.insert(format!("p:{}", p.name), (p.bytes_in, p.bytes_out));
        }
        match &self.previous {
            None => self.previous = Some((now, totals)),
            Some((then, before)) => {
                let dt = now.duration_since(*then);
                if dt >= RATE_WINDOW {
                    let secs = dt.as_secs_f64();
                    self.rates = totals
                        .iter()
                        .map(|(k, (i, o))| {
                            // New entries have nothing to compare with yet.
                            let (bi, bo) = before.get(k).copied().unwrap_or((*i, *o));
                            let per = |now: u64, then: u64| {
                                (now.saturating_sub(then) as f64 / secs) as u64
                            };
                            (k.clone(), (per(*i, bi), per(*o, bo)))
                        })
                        .collect();
                    self.previous = Some((now, totals));
                }
            }
        }
    }
}

/// The last full second, which is steadier than the one in progress.
fn current_rate(series: &[Bucket]) -> Bucket {
    match series.len() {
        0 => Bucket::default(),
        1 => series[0],
        n => series[n - 2],
    }
}

/// `capture` is the length of a capture file being analysed: it is over, so
/// there are no current rates, and the ring shows the average instead.
pub fn show(ui: &mut Ui, core: &mut Core, view: &mut View, s: &Summary, capture: Option<Duration>) {
    if capture.is_some() {
        view.mode = Mode::Total;
    }
    view.measure(s);
    ui.horizontal_wrapped(|ui| {
        ui.label(tr("Data representation"));
        for (unit, label) in [(Unit::Bytes, tr("Bytes")), (Unit::Bits, tr("Bits"))] {
            if widgets::follow_focus(ui.selectable_label(view.unit == unit, label)).clicked() {
                view.unit = unit;
            }
        }
        if capture.is_none() {
            ui.separator();
            for (mode, label) in [
                (Mode::Current, tr("Current rates")),
                (Mode::Total, tr("Totals")),
            ] {
                if widgets::follow_focus(ui.selectable_label(view.mode == mode, label)).clicked() {
                    view.mode = mode;
                }
            }
        }
    });
    let width = ui.available_width();
    if width > 620.0 {
        ui.horizontal_top(|ui| {
            ui.allocate_ui(vec2(310.0, CHART_HEIGHT), |ui| ring(ui, view, s, capture));
            ui.allocate_ui(vec2(ui.available_width(), CHART_HEIGHT), |ui| {
                chart(ui, view, &s.series, s.series_slots);
            });
        });
    } else {
        ring(ui, view, s, capture);
        chart(ui, view, &s.series, s.series_slots);
    }
    ui.add_space(6.0);
    rankings(ui, core, view, s);
}

fn arc(painter: &egui::Painter, centre: Pos2, radius: f32, from: f32, sweep: f32, stroke: Stroke) {
    if sweep <= 0.0 {
        return;
    }
    let steps = ((sweep / 0.06).ceil() as usize).max(2);
    let points: Vec<Pos2> = (0..=steps)
        .map(|i| {
            let a = from + sweep * i as f32 / steps as f32;
            centre + vec2(a.cos(), a.sin()) * radius
        })
        .collect();
    painter.add(Shape::line(points, stroke));
}

fn ring(ui: &mut Ui, view: &View, s: &Summary, capture: Option<Duration>) {
    // A finished capture has no "now": show its average rate.
    let now = match capture {
        Some(length) => {
            let secs = length.as_secs().max(1);
            Bucket {
                bytes_in: s.bytes_in / secs,
                bytes_out: s.bytes_out / secs,
            }
        }
        None => current_rate(&s.series),
    };
    let total = now.bytes_in + now.bytes_out;
    ui.vertical(|ui| {
        ui.horizontal(|ui| {
            let (rect, response) = ui.allocate_exact_size(
                vec2(RING_RADIUS * 2.0 + 12.0, RING_RADIUS * 2.0 + 12.0),
                Sense::hover(),
            );
            let painter = ui.painter_at(rect);
            let centre = rect.center();
            let start = -std::f32::consts::FRAC_PI_2;
            let full = std::f32::consts::TAU;
            let thickness = Stroke::new(9.0, theme::panel());
            arc(&painter, centre, RING_RADIUS, start, full, thickness);
            if total > 0 {
                let share_in = now.bytes_in as f32 / total as f32;
                arc(
                    &painter,
                    centre,
                    RING_RADIUS,
                    start,
                    full * share_in,
                    Stroke::new(9.0, theme::gold()),
                );
                arc(
                    &painter,
                    centre,
                    RING_RADIUS,
                    start + full * share_in,
                    full * (1.0 - share_in),
                    Stroke::new(9.0, theme::outgoing()),
                );
            }
            painter.text(
                centre,
                egui::Align2::CENTER_CENTER,
                view.amount(total, true),
                egui::FontId::proportional(14.0),
                theme::text(),
            );
            response.on_hover_text(if capture.is_some() {
                tr("Average rate over the whole capture")
            } else {
                tr("Rate over the last full second")
            });
            ui.vertical(|ui| {
                ui.add_space(RING_RADIUS - 24.0);
                ui.label(
                    RichText::new(format!(
                        "{}: {}",
                        tr("Incoming"),
                        view.amount(now.bytes_in, true)
                    ))
                    .color(theme::gold()),
                );
                ui.label(
                    RichText::new(format!(
                        "{}: {}",
                        tr("Outgoing"),
                        view.amount(now.bytes_out, true)
                    ))
                    .color(theme::outgoing()),
                );
            });
        });
    });
}

/// 1, 2 or 5 times a power of ten, not below `value`.
fn nice_ceiling(value: u64) -> u64 {
    let value = value.max(1);
    let mut step = 1u64;
    loop {
        for m in [1, 2, 5] {
            if step * m >= value {
                return step * m;
            }
        }
        step = step.saturating_mul(10);
        if step == u64::MAX {
            return value;
        }
    }
}

/// Fills the area between a polyline and a horizontal base line.
fn fill_band(painter: &egui::Painter, points: &[Pos2], base_y: f32, color: Color32) {
    let mut mesh = Mesh::default();
    for pair in points.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        let i = mesh.vertices.len() as u32;
        mesh.colored_vertex(Pos2::new(a.x, base_y), color);
        mesh.colored_vertex(a, color);
        mesh.colored_vertex(b, color);
        mesh.colored_vertex(Pos2::new(b.x, base_y), color);
        mesh.add_triangle(i, i + 1, i + 2);
        mesh.add_triangle(i, i + 2, i + 3);
    }
    painter.add(Shape::mesh(mesh));
}

/// The ring alone, for the compact window.
pub fn compact(ui: &mut Ui, view: &mut View, s: &Summary) {
    view.measure(s);
    ring(ui, view, s, None);
}

/// The throughput chart of one connection, drawn like the main one.
pub fn connection_chart(ui: &mut Ui, view: &View, series: &[Bucket], slots: usize) {
    chart(ui, view, series, slots);
}

fn chart(ui: &mut Ui, view: &View, series: &[Bucket], slots: usize) {
    ui.vertical(|ui| {
        ui.label(RichText::new(tr("Traffic rate")).color(theme::gold()));
        let width = ui.available_width().max(160.0);
        let (rect, response) = ui.allocate_exact_size(vec2(width, CHART_HEIGHT), Sense::hover());
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 0.0, theme::panel());
        let plot = Rect::from_min_max(
            Pos2::new(rect.left() + 70.0, rect.top() + 8.0),
            Pos2::new(rect.right() - 8.0, rect.bottom() - 20.0),
        );
        let mid = plot.center().y;
        let half = plot.height() / 2.0;
        let peak = nice_ceiling(
            series
                .iter()
                .map(|b| b.bytes_in.max(b.bytes_out))
                .max()
                .unwrap_or(0)
                .max(1024),
        );
        let grid = Stroke::new(1.0, theme::text().gamma_multiply(0.08));
        for (fraction, label) in [
            (1.0, view.amount(peak, true)),
            (0.5, view.amount(peak / 2, true)),
            (0.0, view.amount(0, true)),
            (-0.5, view.amount(peak / 2, true)),
            (-1.0, view.amount(peak, true)),
        ] {
            let y = mid - half * fraction;
            painter.line_segment(
                [Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)],
                grid,
            );
            painter.text(
                Pos2::new(plot.left() - 5.0, y),
                egui::Align2::RIGHT_CENTER,
                label,
                egui::FontId::proportional(11.0),
                theme::muted(),
            );
        }
        let slots = slots.max(2) as f32;
        // Newest on the right; a short series sits against the right edge.
        let offset = slots - series.len() as f32;
        let x_of = |i: usize| {
            (plot.left() + plot.width() * (offset + i as f32) / (slots - 1.0)).min(plot.right())
        };
        let upper: Vec<Pos2> = series
            .iter()
            .enumerate()
            .map(|(i, b)| Pos2::new(x_of(i), mid - half * b.bytes_in as f32 / peak as f32))
            .collect();
        let lower: Vec<Pos2> = series
            .iter()
            .enumerate()
            .map(|(i, b)| Pos2::new(x_of(i), mid + half * b.bytes_out as f32 / peak as f32))
            .collect();
        fill_band(&painter, &upper, mid, theme::gold().gamma_multiply(0.35));
        fill_band(
            &painter,
            &lower,
            mid,
            theme::outgoing().gamma_multiply(0.35),
        );
        if upper.len() > 1 {
            painter.add(Shape::line(upper, Stroke::new(1.5, theme::gold())));
            painter.add(Shape::line(lower, Stroke::new(1.5, theme::outgoing())));
        }
        // About four time marks, on round durations.
        let step = [30u32, 60, 300, 600, 1800, 3600]
            .into_iter()
            .find(|st| slots / (*st as f32) <= 6.0)
            .unwrap_or(3600);
        for seconds in (0..=slots as u32).step_by(step as usize) {
            let x = plot.right() - plot.width() * seconds as f32 / (slots - 1.0);
            if x < plot.left() {
                continue;
            }
            let text = if seconds == 0 {
                tr("now").to_owned()
            } else if seconds % 60 == 0 {
                format!("-{} min", seconds / 60)
            } else {
                format!("-{seconds} s")
            };
            painter.text(
                Pos2::new(
                    x.clamp(plot.left() + 14.0, plot.right() - 14.0),
                    plot.bottom() + 3.0,
                ),
                egui::Align2::CENTER_TOP,
                text,
                egui::FontId::proportional(11.0),
                theme::muted(),
            );
        }
        // Legend, inside the top right corner.
        let mut y = plot.top() + 4.0;
        for (color, label) in [
            (theme::gold(), tr("Incoming")),
            (theme::outgoing(), tr("Outgoing")),
        ] {
            painter.rect_filled(
                Rect::from_min_size(Pos2::new(plot.right() - 96.0, y + 2.0), vec2(10.0, 8.0)),
                0.0,
                color,
            );
            painter.text(
                Pos2::new(plot.right() - 82.0, y),
                egui::Align2::LEFT_TOP,
                label,
                egui::FontId::proportional(11.0),
                theme::text(),
            );
            y += 13.0;
        }
        let last = current_rate(series);
        response.on_hover_text(trf(
            "Now: {} received, {} sent",
            &[
                &view.amount(last.bytes_in, true),
                &view.amount(last.bytes_out, true),
            ],
        ));
    });
}

fn rankings(ui: &mut Ui, core: &mut Core, view: &View, s: &Summary) {
    let mut hosts: Vec<Row> = s
        .hosts
        .iter()
        .map(|h| {
            let info = core.enrichment.info(h.ip);
            let label = info.domain.clone().unwrap_or_else(|| h.ip.to_string());
            let listed = core.blacklist.contains(h.ip);
            let detail = if listed {
                tr("Blacklisted").to_owned()
            } else if h.local {
                tr("Local network").to_owned()
            } else {
                [info.network(), info.place()]
                    .into_iter()
                    .filter(|v| !v.is_empty())
                    .collect::<Vec<_>>()
                    .join("  ·  ")
            };
            let mut r = row(
                view,
                format!("h:{}", h.ip),
                label,
                detail,
                h.bytes_in,
                h.bytes_out,
            );
            r.country = if h.local {
                None
            } else {
                info.country_code.clone()
            };
            r
        })
        .collect();
    let mut services: Vec<Row> = s
        .service_shares
        .iter()
        .map(|sv| {
            let name = if sv.name == "Other" {
                tr("Other")
            } else {
                sv.name
            };
            row(
                view,
                format!("s:{}", sv.name),
                name.to_owned(),
                String::new(),
                sv.bytes_in,
                sv.bytes_out,
            )
        })
        .collect();
    let mut programs: Vec<Row> = s
        .programs
        .iter()
        .map(|p| {
            row(
                view,
                format!("p:{}", p.name),
                p.name.clone(),
                trf("{} connections", &[&p.connections.to_string()]),
                p.bytes_in,
                p.bytes_out,
            )
        })
        .collect();
    for rows in [&mut hosts, &mut services, &mut programs] {
        for r in rows.iter_mut() {
            r.favorite = core.settings.favorites.contains(&r.key);
        }
        // Starred entries stay on top, each group by size.
        rows.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then(b.value.cmp(&a.value))
                .then((b.bytes_in + b.bytes_out).cmp(&(a.bytes_in + a.bytes_out)))
        });
    }
    let count = if programs.is_empty() { 2 } else { 3 };
    let mut toggled = Vec::new();
    ui.columns(count, |columns| {
        toggled.extend(ranking(
            &mut columns[0],
            view,
            tr("Network host"),
            &hosts,
            true,
        ));
        toggled.extend(ranking(
            &mut columns[1],
            view,
            tr("Service"),
            &services,
            false,
        ));
        if count == 3 {
            toggled.extend(ranking(
                &mut columns[2],
                view,
                tr("Program"),
                &programs,
                false,
            ));
        }
    });
    for key in toggled {
        core.toggle_favorite(&key);
    }
}

fn row(
    view: &View,
    key: String,
    label: String,
    detail: String,
    bytes_in: u64,
    bytes_out: u64,
) -> Row {
    let (value, bytes_in, bytes_out) = match view.mode {
        Mode::Total => (bytes_in + bytes_out, bytes_in, bytes_out),
        Mode::Current => {
            let (ri, ro) = view.rates.get(&key).copied().unwrap_or((0, 0));
            (ri + ro, ri, ro)
        }
    };
    Row {
        key,
        favorite: false,
        label,
        detail,
        country: None,
        bytes_in,
        bytes_out,
        value,
    }
}

/// `flags` keeps room for a country flag before each name.
/// Returns the key of the entry the user clicked, to star or unstar it.
fn ranking(ui: &mut Ui, view: &View, title: &str, rows: &[Row], flags: bool) -> Option<String> {
    let mut toggled = None;
    ui.label(RichText::new(title).color(theme::gold()));
    let peak = rows.iter().map(|r| r.value).max().unwrap_or(0).max(1);
    let per_second = view.mode == Mode::Current;
    for r in rows {
        let (rect, response) =
            ui.allocate_exact_size(vec2(ui.available_width(), ROW_HEIGHT), Sense::click());
        if r.favorite {
            ui.painter()
                .rect_filled(rect, 0.0, theme::gold().gamma_multiply(0.10));
        }
        if response.clicked() {
            toggled = Some(r.key.clone());
        }
        let idle = r.value == 0 && per_second;
        let color = if idle { theme::muted() } else { theme::text() };
        let value = view.amount(r.value, per_second);
        let value_width = 78.0;
        let indent = if flags { 22.0 } else { 0.0 };
        let text_width = (rect.width() - value_width - indent - 16.0).max(40.0);
        if let Some(image) = r
            .country
            .as_deref()
            .and_then(|c| super::flags::image(c, 16.0))
        {
            let flag = Rect::from_min_size(rect.left_top() + vec2(0.0, 1.0), vec2(16.0, 16.0));
            image.paint_at(ui, flag);
        }
        let label = if r.detail.is_empty() {
            r.label.clone()
        } else {
            format!("{}  -  {}", r.label, r.detail)
        };
        widgets::line(
            ui,
            rect.left_top() + vec2(indent, 2.0),
            text_width,
            &label,
            13.0,
            color,
        );
        ui.painter().text(
            Pos2::new(rect.right() - 10.0, rect.top() + 2.0),
            egui::Align2::RIGHT_TOP,
            value,
            egui::FontId::proportional(13.0),
            color,
        );
        // The bar's length is the row's share of the busiest row; its colours
        // split incoming from outgoing.
        let bar = Rect::from_min_size(
            Pos2::new(rect.left(), rect.top() + 21.0),
            vec2(rect.width() - 10.0, 5.0),
        );
        ui.painter()
            .rect_filled(bar, 0.0, theme::text().gamma_multiply(0.05));
        if r.value > 0 {
            let length = (bar.width() * r.value as f32 / peak as f32).max(2.0);
            let incoming = length * r.bytes_in as f32 / (r.bytes_in + r.bytes_out).max(1) as f32;
            let mut a = bar;
            a.set_width(incoming);
            let mut b = bar;
            b.min.x = bar.left() + incoming;
            b.set_width((length - incoming).max(0.0));
            ui.painter().rect_filled(a, 0.0, theme::gold());
            ui.painter().rect_filled(b, 0.0, theme::outgoing());
        }
        response.on_hover_text(format!(
            "{}\n{}: {}\n{}: {}\n{}",
            r.label,
            tr("Incoming"),
            view.amount(r.bytes_in, per_second),
            tr("Outgoing"),
            view.amount(r.bytes_out, per_second),
            if r.favorite {
                tr("Click to remove from favourites")
            } else {
                tr("Click to add to favourites")
            },
        ));
    }
    if rows.is_empty() {
        ui.colored_label(theme::muted(), tr("Nothing here."));
    }
    toggled
}
