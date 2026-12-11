//! Searchable event history with export.

use super::state::Core;
use super::{theme, widgets};
use crate::i18n::{tr, trf};
use crate::model::{Protocol, Record};
use egui::{Key, Modifiers, Rect, ScrollArea, Ui, vec2};

const ROW_HEIGHT: f32 = 52.0;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Sort {
    #[default]
    Newest,
    Oldest,
    Switch,
    Port,
}

impl Sort {
    fn all() -> [(Sort, &'static str); 4] {
        [
            (Sort::Newest, tr("Newest first")),
            (Sort::Oldest, tr("Oldest first")),
            (Sort::Switch, tr("Switch name")),
            (Sort::Port, tr("Port")),
        ]
    }
}

#[derive(Default)]
pub struct View {
    pub query: String,
    protocol: Option<Protocol>,
    sort: Sort,
    pub focus_search: bool,
    rows: Vec<usize>,
    /// Inputs the cached `rows` were built from.
    built_for: Option<(String, Option<Protocol>, Sort, u64)>,
    /// Index into the history records.
    selected: Option<usize>,
}

fn filtered(core: &Core, view: &View) -> Vec<usize> {
    let records = core.history.records();
    let mut rows = core.history.search(&view.query);
    if let Some(protocol) = view.protocol {
        rows.retain(|&i| records[i].neighbor.protocol == protocol);
    }
    // `search` returns newest first; stable sorts keep that order within ties.
    match view.sort {
        Sort::Newest => {}
        Sort::Oldest => rows.reverse(),
        Sort::Switch => {
            rows.sort_by_cached_key(|&i| records[i].neighbor.display_name().to_lowercase())
        }
        Sort::Port => rows.sort_by_cached_key(|&i| records[i].neighbor.port_id.to_lowercase()),
    }
    rows
}

/// Returns a record to share and the area it was shared from.
pub fn show(ui: &mut Ui, core: &mut Core, view: &mut View) -> Option<(Record, Rect)> {
    let mut shared = None;
    let mut search_focused = false;
    egui::Panel::top("history-tools").show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            let label = ui.label(tr("Search"));
            let search = ui
                .add(
                    egui::TextEdit::singleline(&mut view.query)
                        .hint_text(tr("switch, port, vlan 20, IP…"))
                        .desired_width(260.0),
                )
                .labelled_by(label.id);
            if std::mem::take(&mut view.focus_search) {
                search.request_focus();
            }
            search_focused = search.has_focus();

            let protocol_text = view.protocol.map_or(tr("CDP and LLDP"), Protocol::label);
            egui::ComboBox::from_id_salt("history-protocol")
                .selected_text(protocol_text)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut view.protocol, None, tr("CDP and LLDP"));
                    ui.selectable_value(&mut view.protocol, Some(Protocol::Cdp), "CDP");
                    ui.selectable_value(&mut view.protocol, Some(Protocol::Lldp), "LLDP");
                });
            let sort_text = Sort::all()
                .into_iter()
                .find(|(s, _)| *s == view.sort)
                .map_or("", |(_, label)| label);
            egui::ComboBox::from_id_salt("history-sort")
                .selected_text(sort_text)
                .show_ui(ui, |ui| {
                    for (sort, label) in Sort::all() {
                        ui.selectable_value(&mut view.sort, sort, label);
                    }
                });

            let key = (
                view.query.clone(),
                view.protocol,
                view.sort,
                core.history_revision,
            );
            if view.built_for.as_ref() != Some(&key) {
                view.rows = filtered(core, view);
                view.built_for = Some(key);
                if view.selected.is_some_and(|s| !view.rows.contains(&s)) {
                    view.selected = None;
                }
            }

            ui.add_enabled_ui(!core.history.records().is_empty(), |ui| {
                if ui.button(tr("Export all CSV")).clicked() {
                    core.export(None, false);
                }
                if ui.button(tr("Export all JSON")).clicked() {
                    core.export(None, true);
                }
                if ui.button(tr("Export all PCAP")).clicked() {
                    core.export_history_pcap(None);
                }
            });
            let narrowed = !view.rows.is_empty() && view.rows.len() < core.history.records().len();
            if narrowed {
                if ui.button(tr("Export shown CSV")).clicked() {
                    core.export(Some(&view.rows), false);
                }
                if ui.button(tr("Export shown JSON")).clicked() {
                    core.export(Some(&view.rows), true);
                }
                if ui.button(tr("Export shown PCAP")).clicked() {
                    core.export_history_pcap(Some(&view.rows));
                }
            }
            ui.colored_label(
                theme::muted(),
                trf(
                    "{} of {} events",
                    &[&view.rows.len(), &core.history.records().len()],
                ),
            );
            if core.history.skipped > 0 {
                ui.colored_label(
                    theme::amber(),
                    trf("{} unreadable lines skipped", &[&core.history.skipped]),
                );
            }
        });
    });

    // Arrow keys move through the list; rows beyond the viewport are not built,
    // so Tab alone cannot reach them.
    let mut scroll_to = None;
    if !search_focused && !view.rows.is_empty() {
        let step = ui.input_mut(|i| {
            if i.consume_key(Modifiers::NONE, Key::ArrowDown) {
                1
            } else if i.consume_key(Modifiers::NONE, Key::ArrowUp) {
                -1
            } else {
                0
            }
        });
        if step != 0 {
            let at = view
                .selected
                .and_then(|s| view.rows.iter().position(|&r| r == s));
            let next = match at {
                Some(at) => at.saturating_add_signed(step).min(view.rows.len() - 1),
                None => 0,
            };
            view.selected = Some(view.rows[next]);
            scroll_to = Some(next);
        }
    }

    if let Some(record) = view
        .selected
        .and_then(|i| core.history.records().get(i))
        .cloned()
    {
        let height = (ui.available_height() * 0.45).max(120.0);
        egui::Panel::bottom("history-details")
            .resizable(true)
            .default_size(height)
            .show(ui, |ui| {
                let origin = ui.max_rect();
                ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                    if widgets::record_details(ui, &record) {
                        shared = Some((record.clone(), origin));
                    }
                });
            });
    }

    egui::CentralPanel::default().show(ui, |ui| {
        if view.rows.is_empty() {
            ui.colored_label(theme::muted(), tr("No matching events."));
            return;
        }
        ui.colored_label(
            theme::muted(),
            tr("Saved observations, not the current network state."),
        );
        let mut area = ScrollArea::vertical()
            .id_salt("history-rows")
            .auto_shrink(false);
        if let Some(row) = scroll_to {
            let pitch = ROW_HEIGHT + ui.spacing().item_spacing.y;
            let offset = row as f32 * pitch - (ui.available_height() - pitch) / 2.0;
            area = area.vertical_scroll_offset(offset.max(0.0));
        }
        area.show_rows(ui, ROW_HEIGHT, view.rows.len(), |ui, range| {
            for &index in &view.rows[range] {
                let Some(r) = core.history.records().get(index) else {
                    continue;
                };
                let n = &r.neighbor;
                let selected = view.selected == Some(index);
                let vlan = n
                    .native_vlan
                    .map(|v| format!("  ·  VLAN {v}"))
                    .unwrap_or_default();
                let title = format!(
                    "{}  ·  {} {}{vlan}",
                    n.display_name(),
                    tr("port"),
                    n.port_id
                );
                let subtitle = format!(
                    "{}  ·  {}  ·  {}  ·  {}",
                    r.local_time(),
                    n.protocol.label(),
                    r.adapter_name,
                    n.management_ip_text()
                );
                let size = vec2(ui.available_width(), ROW_HEIGHT);
                let name = format!("{title}, {subtitle}");
                let (response, inner) = widgets::surface(ui, size, selected, name);
                if response.clicked() {
                    view.selected = Some(index);
                }
                let w = inner.width();
                widgets::line(
                    ui,
                    inner.left_top() - vec2(0.0, 2.0),
                    w,
                    &title,
                    19.0,
                    theme::text(),
                );
                let at = inner.left_top() + vec2(0.0, 19.0);
                widgets::line(ui, at, w, &subtitle, 16.0, theme::muted());
            }
        });
    });
    shared
}
