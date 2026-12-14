//! Settings, driver status and demo mode.

use super::state::Core;
use super::theme::Theme;
use super::{theme, widgets};
use crate::brand;
use crate::capture::DRIVER_URL;
use crate::i18n::{Lang, tr, tr_known, trf};
use crate::platform;
use chrono::DateTime;
use egui::{ScrollArea, Ui};

/// Returns true when the user asks to clear history.
pub fn show(ui: &mut Ui, core: &mut Core) -> bool {
    let mut clear = false;
    egui::CentralPanel::default().show(ui, |ui| {
        ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.heading(tr("Capture driver"));
            match &core.driver {
                Ok(driver) => ui.colored_label(theme::green(), &driver.version),
                Err(e) => ui.colored_label(theme::amber(), tr_known(e)),
            };
            ui.hyperlink_to(
                if cfg!(windows) { "npcap.com" } else { "tcpdump.org" },
                DRIVER_URL,
            );
            if !core.is_mock() && widgets::follow_focus(ui.button(tr("Retry Detection (F5)"))).clicked()
            {
                core.retry_driver();
            }

            ui.separator();
            ui.heading(tr("Options"));
            // Both names, so it can be found in either language.
            let mut language = core.language;
            let name = |l: Option<Lang>| match l {
                None => tr("Same as Windows"),
                Some(Lang::En) => "English",
                Some(Lang::Fr) => "Français",
            };
            let combo = egui::ComboBox::from_label("Language / Langue")
                .selected_text(name(language))
                .show_ui(ui, |ui| {
                    for option in [None, Some(Lang::En), Some(Lang::Fr)] {
                        ui.selectable_value(&mut language, option, name(option));
                    }
                });
            widgets::follow_focus(combo.response);
            if language != core.language {
                core.set_language(language);
            }
            let mut chosen = core.settings.theme;
            let combo = egui::ComboBox::from_label(tr("Colour theme"))
                .selected_text(tr_known(chosen.name()))
                .show_ui(ui, |ui| {
                    for option in Theme::ALL {
                        ui.selectable_value(&mut chosen, option, tr_known(option.name()));
                    }
                });
            widgets::follow_focus(combo.response);
            if chosen != core.settings.theme {
                core.settings.theme = chosen;
                theme::set(chosen);
                theme::restyle(ui.ctx());
                core.save_settings();
            }
            let mut changed = widgets::follow_focus(ui.checkbox(
                &mut core.settings.show_virtual,
                tr("Show virtual network adapters"),
            ))
            .changed();
            changed |= widgets::follow_focus(
                ui.checkbox(&mut core.settings.reduce_motion, tr("Always reduce motion")),
            )
            .changed();
            if core.os_reduced_motion {
                ui.colored_label(theme::muted(), tr("Windows animation effects are off."));
            }
            if changed {
                core.save_settings();
            }
            let mut mock = core.is_mock();
            if widgets::follow_focus(
                ui.checkbox(&mut mock, tr("Demo mode (replay sample CDP and LLDP frames)")),
            )
            .changed()
            {
                core.set_mock(mock);
            }

            ui.separator();
            ui.heading(tr("Traffic analysis"));
            geo_database(ui, core, true);
            geo_database(ui, core, false);
            blacklist(ui, core);
            ui.add(
                egui::Label::new(tr(
                    "Databases in MaxMind DB format (.mmdb), for example GeoLite2 or DB-IP lite. None is bundled; they are read from your disk and nothing is sent.",
                ))
                .wrap(),
            );
            ui.horizontal_wrapped(|ui| {
                ui.label(tr("Free databases:"));
                ui.hyperlink_to(
                    "DB-IP lite (city)",
                    "https://db-ip.com/db/download/ip-to-city-lite",
                );
                ui.hyperlink_to(
                    "DB-IP lite (ASN)",
                    "https://db-ip.com/db/download/ip-to-asn-lite",
                );
                ui.hyperlink_to(
                    "MaxMind GeoLite2",
                    "https://dev.maxmind.com/geoip/geolite2-free-geolocation-data",
                );
            });
            ui.add(
                egui::Label::new(tr(
                    "Download the .mmdb file (unpack it first if it comes as .gz), then choose it above. Their licences ask for credit to the provider.",
                ))
                .wrap(),
            );
            let mut names = core.settings.reverse_dns;
            if widgets::follow_focus(ui.checkbox(
                &mut names,
                tr("Look up host names in DNS (tells your DNS server which addresses this PC contacts)"),
            ))
            .changed()
            {
                core.set_reverse_dns(names);
            }

            ui.separator();
            ui.heading(tr("Storage"));
            widgets::field(ui, tr("History"), &core.history.path().display().to_string());
            widgets::field(ui, tr("Settings"), &core.data_dir().display().to_string());
            widgets::field(ui, tr("Share cards"), &core.cards_dir().display().to_string());
            if widgets::follow_focus(ui.button(tr("Clear history…"))).clicked() {
                clear = true;
            }

            ui.separator();
            ui.heading(tr("Keyboard"));
            for (keys, action) in [
                ("Tab / Shift+Tab", tr("Move focus")),
                (tr("Space / Enter"), tr("Activate")),
                (
                    tr("Ctrl+1 to 8"),
                    tr("Discovery, Segmentation, Tools, Traffic, Map, History, Settings, Meraki"),
                ),
                ("Ctrl+M", tr("Compact window")),
                ("Ctrl+F", tr("Search history")),
                (tr("Up / Down"), tr("Select a history event")),
                ("F1", tr("Animated help")),
                ("F5", tr("Retry driver detection")),
                (tr("Esc"), tr("Close a dialog")),
            ] {
                widgets::field(ui, keys, action);
            }

            ui.separator();
            ui.heading(tr("About"));
            widgets::field(ui, tr("Product"), brand::APP_NAME);
            widgets::field(ui, tr("Version"), env!("CARGO_PKG_VERSION"));
            let built = env!("BUILD_EPOCH")
                .parse()
                .ok()
                .and_then(|s| DateTime::from_timestamp(s, 0))
                .map(|t| t.format("%Y%m%d.%H%M").to_string())
                .unwrap_or_default();
            widgets::field(ui, tr("Build"), &built);
            let packaged = platform::is_packaged();
            let channel = if packaged {
                tr("MSIX package")
            } else {
                tr("Portable (unpackaged)")
            };
            widgets::field(ui, tr("Installation"), channel);
            if !core.graphics.is_empty() {
                widgets::field(ui, tr("Graphics"), &core.graphics);
            }
            if packaged {
                ui.hyperlink_to(
                    tr("Check for updates in Microsoft Store"),
                    "ms-windows-store://downloadsandupdates",
                );
            }
            ui.add(
                egui::Label::new(tr(
                    "Discovery, history and the map only listen. The Tools tab and the DHCP probe transmit, and a traffic session captures packet headers. This is not a switch configuration tool, and an advertised VLAN is not a full trunk inventory. Use only on authorised networks. History, cards and exports contain network identifiers; review them before sharing.",
                ))
                .wrap(),
            );
        });
    });
    clear
}

/// One database file: its path, and buttons to choose or clear it.
fn geo_database(ui: &mut Ui, core: &mut Core, city: bool) {
    let (label, path) = if city {
        (
            tr("Country and city database"),
            core.settings.geo_city_db.clone(),
        )
    } else {
        (
            tr("Network owner (ASN) database"),
            core.settings.geo_asn_db.clone(),
        )
    };
    ui.horizontal_wrapped(|ui| {
        ui.label(label);
        ui.label(
            path.as_ref()
                .map_or_else(|| tr("None").to_owned(), |p| p.display().to_string()),
        );
        if widgets::follow_focus(ui.button(tr("Choose…"))).clicked() {
            core.choose_geo_database(city);
        }
        if path.is_some() && widgets::follow_focus(ui.button(tr("Remove"))).clicked() {
            core.set_geo_database(city, None);
        }
    });
}

/// The blacklist file: its path, how many entries it gave, and buttons.
fn blacklist(ui: &mut Ui, core: &mut Core) {
    let path = core.settings.blacklist_file.clone();
    ui.horizontal_wrapped(|ui| {
        ui.label(tr("Address blacklist"));
        ui.label(
            path.as_ref()
                .map_or_else(|| tr("None").to_owned(), |p| p.display().to_string()),
        );
        if widgets::follow_focus(ui.button(tr("Choose…"))).clicked() {
            core.choose_blacklist();
        }
        if path.is_some() && widgets::follow_focus(ui.button(tr("Remove"))).clicked() {
            core.set_blacklist(None);
        }
    });
    if path.is_some() {
        let l = core.blacklist_loaded;
        let mut text = trf("{} entries read", &[&l.entries]);
        if l.skipped > 0 {
            text += &format!("; {}", trf("{} lines ignored", &[&l.skipped]));
        }
        if l.truncated {
            text += &format!("; {}", tr("the list was cut"));
        }
        ui.colored_label(theme::muted(), text);
    }
    ui.add(
        egui::Label::new(tr(
            "A text file with one address or range (192.0.2.0/24, 2001:db8::/32) per line; # starts a comment. Hosts in it are highlighted in the Traffic tab. The file stays on your disk.",
        ))
        .wrap(),
    );
}
