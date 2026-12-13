//! Drives the real application headlessly in mock mode.

mod common;

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use network_toolbox::i18n::Lang;
use network_toolbox::settings::Dirs;
use network_toolbox::ui::{App, Options, Tab};
use std::path::PathBuf;

fn app(name: &str, mock: bool, size: [f32; 2]) -> Harness<'static, App> {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&root);
    let mut options = Options::new(Dirs {
        data: root.join("data"),
        cards: root.join("cards"),
    });
    options.mock = mock;
    // No music from a test run.
    options.silent = true;
    // Independent of the host's display language.
    options.system_language = Lang::En;
    let mut harness = Harness::builder()
        .with_size(size)
        .wgpu()
        .build_eframe(move |cc| App::new(&cc.egui_ctx, options));
    harness.run_steps(4);
    harness
}

fn screenshot(harness: &mut Harness<'static, App>, name: &str) {
    let image = harness.render().expect("render");
    image
        .save(PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}.png")))
        .expect("save screenshot");
}

#[test]
fn mock_mode_shows_both_protocols_and_all_statuses() {
    let mut h = app("ui-wide", true, [1280.0, 820.0]);
    h.get_by_label("SW-CORE-01.lab.example");
    // Two LLDP neighbors: one is shown, both are selectable.
    h.get_by_label_contains("aruba-access-3f (");
    h.get_by_label_contains("edge-sw-02 (");
    h.get_by_label("This adapter");
    assert!(h.query_all_by_label("Active").count() >= 2);
    assert!(h.query_all_by_label("Waiting for advertisements").count() >= 1);
    h.get_by_label("Capture unavailable");
    screenshot(&mut h, "discovery-wide");
}

#[test]
fn short_window_keeps_activity_visible() {
    let mut h = app("ui-short", true, [900.0, 480.0]);
    let activity = h.get_by_label_contains("CDP activity").rect();
    assert!(activity.max.y <= 480.0, "activity track is off screen");
    let local = h.get_by_label("This adapter").rect();
    let result = h.get_by_label("SW-CORE-01.lab.example").rect();
    assert!(
        local.min.y > result.max.y,
        "details must flow below results"
    );
    screenshot(&mut h, "discovery-short");
}

#[test]
fn keyboard_reaches_every_tab() {
    let mut h = app("ui-keys", true, [1280.0, 820.0]);
    for (key, tab, name) in [
        (egui::Key::Num2, Tab::Segmentation, "segmentation"),
        (egui::Key::Num3, Tab::Tools, "tools"),
        (egui::Key::Num4, Tab::Traffic, "traffic"),
        (egui::Key::Num5, Tab::Map, "map"),
        (egui::Key::Num6, Tab::History, "history"),
        (egui::Key::Num7, Tab::Settings, "settings"),
        (egui::Key::Num1, Tab::Discovery, "discovery-again"),
    ] {
        h.key_press_modifiers(egui::Modifiers::COMMAND, key);
        h.run_steps(3);
        assert_eq!(h.state().tab, tab);
        screenshot(&mut h, name);
    }
    // Tab moves focus; Enter activates the focused tab button.
    h.key_press(egui::Key::Tab);
    h.run_steps(2);
    h.key_press(egui::Key::Tab);
    h.run_steps(2);
    screenshot(&mut h, "focus-ring");
    h.key_press(egui::Key::Enter);
    h.run_steps(2);
    assert_eq!(h.state().tab, Tab::Segmentation);
}

#[test]
fn missing_driver_dialog_allows_continuing() {
    if network_toolbox::capture::Driver::detect().is_ok() {
        return; // This host has Npcap, so there is no dialog to test.
    }
    let mut h = app("ui-driver", false, [1000.0, 700.0]);
    assert!(h.state().driver_dialog);
    // Once in the dialog and once in the banner behind it.
    assert_eq!(h.query_all_by_label("Retry Detection").count(), 2);
    screenshot(&mut h, "npcap-missing");
    h.get_by_label("Continue Without Capture").click();
    h.run_steps(3);
    assert!(!h.state().driver_dialog);
    h.get_by_label("History").click();
    h.run_steps(3);
    assert_eq!(h.state().tab, Tab::History);
}

/// Skipped when a desktop session is present, so a test run never replaces the
/// developer's clipboard. Run with `env -u DISPLAY -u WAYLAND_DISPLAY`.
#[test]
fn share_saves_a_card_without_touching_history() {
    if std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some() {
        return;
    }
    let mut h = app("ui-share", true, [1280.0, 820.0]);
    let before = h.state().core.history.records().len();
    h.get_by_label("Share CDP result").click();
    h.run_steps(5);
    assert_eq!(h.state().core.history.records().len(), before);
    let cards = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("ui-share/cards");
    assert_eq!(std::fs::read_dir(cards).expect("cards folder").count(), 1);
    // On Windows the image must really be on the clipboard.
    if cfg!(windows) {
        let image = arboard::Clipboard::new()
            .and_then(|mut c| c.get_image())
            .expect("image on the clipboard");
        assert_eq!(
            (image.width, image.height),
            (
                network_toolbox::card::WIDTH as usize,
                network_toolbox::card::HEIGHT as usize
            )
        );
    }
    screenshot(&mut h, "share-preview");
}

/// The test harness panics on a character no font can draw.
#[test]
fn french_interface_renders_on_every_tab() {
    let mut h = app("ui-french", true, [1280.0, 820.0]);
    h.state_mut().core.set_language(Some(Lang::Fr));
    h.run_steps(4);
    h.get_by_label("Cette carte");
    assert!(
        h.query_all_by_label_contains("En attente d'annonces")
            .count()
            >= 1
    );
    for (key, name) in [
        (egui::Key::Num1, "fr-discovery"),
        (egui::Key::Num2, "fr-segmentation"),
        (egui::Key::Num3, "fr-tools"),
        (egui::Key::Num4, "fr-traffic"),
        (egui::Key::Num5, "fr-map"),
        (egui::Key::Num6, "fr-history"),
        (egui::Key::Num7, "fr-settings"),
    ] {
        h.key_press_modifiers(egui::Modifiers::COMMAND, key);
        h.run_steps(3);
        screenshot(&mut h, name);
    }
}

#[test]
fn segmentation_report_states_what_was_and_was_not_observed() {
    let h = app("ui-report", true, [1280.0, 820.0]);
    let core = &h.state().core;
    let adapters = core.adapters();
    let watched = core.segmentation_report(&adapters[0]);
    assert!(watched.contains("Host-only mask (/32)"));
    assert!(watched.contains("Listening since"));
    assert!(watched.contains("`00:50:56:00:00:FE`"));
    assert!(watched.contains("`SW-CORE-01.lab.example`"));
    assert!(watched.contains("SIMULATED SAMPLE DATA"));
    assert!(watched.contains("Not established by this report"));
    // The faulty demo adapter never listens, and the report must say so.
    let broken = core.segmentation_report(adapters.iter().find(|a| a.id == "mock-broken").unwrap());
    assert!(broken.contains("Capture is not running on this adapter"));
    assert!(!broken.contains("Listening since"));
}

#[test]
fn active_tests_stay_locked_until_confirmed() {
    let mut h = app("ui-tools", true, [1280.0, 820.0]);
    h.get_by_label("DEMO MODE: simulated data");
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::Num3);
    h.run_steps(3);
    assert_eq!(h.state().tab, Tab::Tools);
    assert!(!h.state().core.tools.unlocked);
    // Locked: a test cannot start, and nothing is journalled.
    h.state_mut()
        .core
        .start_test(network_toolbox::active::Test::Port {
            target: "127.0.0.1".into(),
            port: 9,
        });
    assert!(!h.state().core.tools.is_running());
    assert!(!h.state().core.data_dir().join("active.log").exists());
    screenshot(&mut h, "tools-locked");

    h.get_by_label("I am allowed to run active tests on this network")
        .click();
    h.run_steps(3);
    assert!(h.state().core.tools.unlocked);
    h.get_by_label("Active tests enabled");
    screenshot(&mut h, "tools-unlocked");

    // The DHCP probe needs a live adapter, so demo mode says so.
    let id = h.state().core.adapters()[0].id.clone();
    h.state_mut().core.start_dhcp_probe(&id);
    h.run_steps(2);
    assert!(matches!(
        h.state().core.probe_result,
        Some(network_toolbox::ui::state::ProbeResult::Failed(_))
    ));
    screenshot(&mut h, "tools-probe-demo");
}

#[test]
fn tools_show_result_journal_and_report_buttons() {
    let mut h = app("ui-tools-result", true, [1280.0, 820.0]);
    h.state_mut().core.set_language(Some(Lang::Fr));
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::Num3);
    h.run_steps(3);
    h.state_mut().core.tools.unlocked = true;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    h.state_mut()
        .core
        .start_test(network_toolbox::active::Test::Port {
            target: "127.0.0.1".into(),
            port,
        });
    for _ in 0..300 {
        h.run_steps(2);
        if h.state().core.tools.last.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    h.run_steps(3);
    assert!(h.state().core.tools_report().is_some());
    h.get_by_label("Copier les résultats");
    h.get_by_label("Enregistrer les résultats…");
    h.get_by_label_contains("Journal des tests").click();
    h.run_steps(3);
    // The button, and the journal line that records the run.
    assert!(h.query_all_by_label_contains("Tester le port").count() >= 2);
    screenshot(&mut h, "fr-tools-result");
}

#[test]
fn traffic_session_in_demo_shows_charts_and_connections() {
    let mut h = app("ui-traffic", true, [1280.0, 820.0]);
    h.state_mut().core.set_language(Some(Lang::Fr));
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::Num4);
    h.run_steps(3);
    assert_eq!(h.state().tab, Tab::Traffic);
    // Nothing runs until the user asks.
    assert!(h.state().core.traffic.is_none());
    h.get_by_label("Démarrer l'analyse").click();
    h.run_steps(3);
    assert!(h.state().core.traffic.is_some());
    h.get_by_label("Analyse du trafic en cours");

    for _ in 0..100 {
        h.run_steps(2);
        let seen = h
            .state()
            .core
            .traffic
            .as_ref()
            .and_then(|s| s.summary(10))
            .is_some_and(|s| s.connection_count >= 3);
        if seen {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(30));
    }
    h.run_steps(3);
    let summary = h
        .state()
        .core
        .traffic
        .as_ref()
        .unwrap()
        .summary(10)
        .unwrap();
    assert!(summary.total.packets > 0);
    assert!(!summary.series.is_empty());
    assert!(h.query_all_by_label_contains("HTTPS").count() >= 1);
    // Let the demo run for a while so the chart has a history to draw.
    for _ in 0..60 {
        h.run_steps(2);
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    screenshot(&mut h, "fr-traffic-running");

    h.get_by_label("Arrêter").click();
    h.run_steps(3);
    assert!(h.state().core.traffic.is_none());
}

#[test]
fn wifi_adapters_are_listed_with_a_hint_and_no_duplex() {
    let mut h = app("ui-wifi", true, [1280.0, 820.0]);
    let adapters = h.state().core.adapters();
    let wifi = adapters
        .iter()
        .find(|a| a.wireless)
        .expect("a Wi-Fi adapter");
    assert_eq!(wifi.name, "Wi-Fi (demo)");
    assert_eq!(wifi.duplex_text(), "Not applicable (Wi-Fi)");
    // Wired adapters keep their duplex.
    assert!(
        adapters
            .iter()
            .any(|a| !a.wireless && a.duplex_text() == "Full")
    );
    h.get_by_label("Wi-Fi (demo)");
    h.get_by_label_contains("CDP and LLDP rarely reach wireless clients");

    // Wi-Fi is available to the tools and to traffic analysis.
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::Num4);
    h.run_steps(3);
    h.get_by_label("Wi-Fi (demo)").click();
    h.run_steps(2);
    h.get_by_label("Start analysis").click();
    h.run_steps(3);
    assert_eq!(
        h.state()
            .core
            .traffic
            .as_ref()
            .map(|s| s.adapter_name.as_str()),
        Some("Wi-Fi (demo)")
    );

    // The association details come from Windows (simulated here).
    h.state_mut().tab = Tab::Discovery;
    h.run_steps(3);
    h.get_by_role_and_label(egui::accesskit::Role::ComboBox, "Profile")
        .click();
    h.run_steps(2);
    h.query_all_by_label("Wi-Fi (demo)")
        .last()
        .expect("the open list")
        .click();
    h.run_steps(3);
    h.get_by_label_contains("Lab-WiFi");
    h.get_by_label_contains("78 %");
    h.get_by_label_contains("Wi-Fi 5 (802.11ac)");
}

#[test]
fn traffic_table_explains_empty_columns_and_shows_locations() {
    let mut h = app("ui-traffic-geo", true, [1400.0, 2200.0]);
    h.state_mut().tab = Tab::Traffic;
    h.run_steps(3);
    h.get_by_label("Start analysis").click();
    for _ in 0..200 {
        h.run_steps(2);
        let n = h
            .state()
            .core
            .traffic
            .as_ref()
            .and_then(|s| s.summary(10))
            .map_or(0, |s| s.connection_count);
        if n >= 3 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(30));
    }
    h.run_steps(3);
    // A separate Reverse DNS column sits between the host and the service.
    h.get_by_label("Remote host");
    h.get_by_label("Reverse DNS");
    h.get_by_label("Where");
    // Without a database the user is told why, and can jump to the settings.
    h.get_by_label_contains("No location database is chosen");
    h.get_by_label_contains("Host names are not available in demo mode");
    assert!(h.query_all_by_label("FR, Paris").count() == 0);

    // With a database, the location appears for public addresses.
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("ui-traffic-geo-db");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("city.mmdb");
    std::fs::write(&file, common::city_database()).unwrap();
    h.state_mut().core.set_geo_database(true, Some(file));
    h.run_steps(4);
    assert!(h.query_all_by_label_contains("FR, Paris").count() >= 1);
    assert!(
        h.query_all_by_label_contains("No location database")
            .count()
            == 0
    );

    // The button may move while the demo traffic lays out, so retry the click.
    for _ in 0..10 {
        h.get_by_label("Open Settings").click();
        h.run_steps(3);
        if h.state().tab == Tab::Settings {
            break;
        }
    }
    assert_eq!(h.state().tab, Tab::Settings);
}

#[test]
fn flow_collector_starts_receives_and_stops() {
    let mut h = app("ui-flows", true, [1400.0, 1600.0]);
    h.state_mut().tab = Tab::Traffic;
    h.run_steps(3);
    h.get_by_label("Flow collector (IPFIX / NetFlow v9)")
        .click();
    h.run_steps(3);
    // A free port, chosen by asking the system and releasing it.
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    h.state_mut().core.start_flows(port, None);
    h.run_steps(3);
    assert!(h.state().core.flows.is_some());
    h.get_by_label_contains("Nothing received yet");

    // One IPFIX message: template 256 (src, dst, proto, dport, bytes), one record.
    let mut message = Vec::new();
    let mut set = Vec::new();
    set.extend_from_slice(&[1, 0, 0, 5]);
    for (e, l) in [(8u16, 4u16), (12, 4), (4, 1), (11, 2), (1, 4)] {
        set.extend_from_slice(&e.to_be_bytes());
        set.extend_from_slice(&l.to_be_bytes());
    }
    set[0..2].copy_from_slice(&256u16.to_be_bytes());
    let mut data = vec![10, 0, 0, 5, 93, 184, 216, 34, 6, 1, 187];
    data.extend_from_slice(&4096u32.to_be_bytes());
    let mut sets = Vec::new();
    for (id, body) in [(2u16, set), (256, data)] {
        sets.extend_from_slice(&id.to_be_bytes());
        sets.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
        sets.extend_from_slice(&body);
    }
    message.extend_from_slice(&10u16.to_be_bytes());
    message.extend_from_slice(&((sets.len() + 16) as u16).to_be_bytes());
    message.extend_from_slice(&[0; 12]);
    message.extend_from_slice(&sets);
    let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.send_to(&message, ("127.0.0.1", port)).unwrap();
    for _ in 0..100 {
        h.run_steps(2);
        if h.query_all_by_label_contains("93.184.216.34").count() >= 1 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(30));
    }
    h.get_by_label_contains("93.184.216.34");
    h.get_by_label_contains("HTTPS");
    assert!(h.query_all_by_label_contains("4.0 KB").count() >= 1);

    h.get_by_label("Stop collector").click();
    h.run_steps(3);
    assert!(h.state().core.flows.is_none());
}

#[test]
fn meraki_tab_walks_the_demo_dashboard() {
    let mut h = app("ui-meraki", true, [1400.0, 1600.0]);
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::Num8);
    h.run_steps(3);
    assert_eq!(h.state().tab, Tab::Meraki);
    h.get_by_label_contains("Read only");
    h.get_by_label("Connect").click();
    let wait = |h: &mut egui_kittest::Harness<'static, App>, text: &str| {
        for _ in 0..200 {
            h.run_steps(2);
            if h.query_all_by_label_contains(text).count() >= 1 {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
        panic!("{text} never appeared");
    };
    wait(&mut h, "Lab Org");
    h.get_by_label("Lab Org").click();
    wait(&mut h, "HQ switching");
    h.get_by_label("HQ switching").click();
    wait(&mut h, "Access switch 1");
    h.get_by_label_contains("Access switch 1").click();
    wait(&mut h, "Desk phone 12");
    h.get_by_label_contains("Port is flapping");
    h.get_by_label_contains("core-sw");

    h.get_by_label("Disconnect").click();
    h.run_steps(3);
    assert!(h.state().core.meraki.is_none());
}

#[test]
fn traffic_dashboard_shows_flags_for_located_hosts() {
    let mut h = app("ui-traffic-flags", true, [1400.0, 1500.0]);
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("ui-traffic-flags-db");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("city.mmdb");
    std::fs::write(&file, common::city_database()).unwrap();
    h.state_mut().core.set_geo_database(true, Some(file));
    h.state_mut().tab = Tab::Traffic;
    h.run_steps(3);
    h.get_by_label("Start analysis").click();
    for _ in 0..200 {
        h.run_steps(2);
        let n = h
            .state()
            .core
            .traffic
            .as_ref()
            .and_then(|s| s.summary(10))
            .map_or(0, |s| s.connection_count);
        if n >= 3 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(30));
    }
    for _ in 0..40 {
        h.run_steps(2);
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    // The test database places public addresses in France.
    assert!(h.query_all_by_label_contains("FR, Paris").count() >= 1);
    screenshot(&mut h, "traffic-flags");
}

#[test]
fn capture_file_is_analysed_in_the_traffic_tab() {
    let mut h = app("ui-capture-file", true, [1400.0, 1500.0]);
    h.state_mut().tab = Tab::Traffic;
    h.run_steps(3);
    // A small capture made on the spot.
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("ui-capture-file-in");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("small.pcap");
    let mut out = Vec::new();
    out.extend_from_slice(&0xA1B2_C3D4u32.to_le_bytes());
    out.extend_from_slice(&[
        2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0, 0, 1, 0, 0, 0,
    ]);
    let mut frame = vec![0u8; 14];
    frame[12] = 8;
    let mut ip = vec![
        0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 192, 168, 1, 10, 93, 184, 216, 34,
    ];
    ip.extend_from_slice(&[
        0xC7, 0x38, 0x01, 0xBB, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0, 0, 0, 0, 0, 0,
    ]);
    frame.extend(ip);
    for t in 0..3u32 {
        out.extend_from_slice(&t.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(&frame);
    }
    std::fs::write(&file, out).unwrap();
    h.state_mut().core.open_capture_file(&file);
    h.run_steps(4);
    let offline = h
        .state()
        .core
        .traffic
        .as_ref()
        .unwrap()
        .offline
        .clone()
        .unwrap();
    assert!(offline.ip_packets >= 3);
    h.get_by_label_contains("Capture file");
    h.get_by_label("Address of the PC that took the capture");
    h.run_steps(3);
    screenshot(&mut h, "traffic-capture-file");

    // A file that is not a capture is refused with a message and changes nothing.
    let junk = dir.join("junk.pcap");
    std::fs::write(&junk, b"this is not a capture").unwrap();
    h.state_mut().core.open_capture_file(&junk);
    h.run_steps(3);
    assert!(h.state().core.traffic.as_ref().unwrap().offline.is_some());
}

#[test]
fn traffic_dashboard_ranks_programs() {
    let mut h = app("ui-programs", true, [1400.0, 1500.0]);
    h.state_mut().tab = Tab::Traffic;
    h.run_steps(3);
    h.get_by_label("Start analysis").click();
    for _ in 0..12 {
        h.run_steps(3);
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    assert!(
        h.query_all_by_label("Program").count() >= 2,
        "ranking and column"
    );
    screenshot(&mut h, "traffic-programs");
}

#[test]
fn discovery_warns_when_the_switch_and_the_adapter_disagree() {
    let mut h = app("ui-link-mismatch", true, [1400.0, 1000.0]);
    h.state_mut().tab = Tab::Discovery;
    h.run_steps(3);
    // The mock neighbours arrive on adapters of 1 Gb/s and 100 Mb/s, both full duplex:
    // the switch port is described as 10 Mb/s half duplex.
    for live in h.state_mut().core.neighbors.values_mut() {
        live.record.neighbor.link_type = Some("10BASE-T".to_owned());
        live.record.neighbor.link_full_duplex = Some(false);
    }
    h.run_steps(4);
    assert!(
        h.query_all_by_label_contains("The switch port announces")
            .count()
            > 0,
        "a warning is shown"
    );
    assert!(h.query_all_by_label_contains("Port link").count() >= 1);
    screenshot(&mut h, "discovery-link-mismatch");
}

#[cfg(unix)]
#[test]
fn invalid_capture_filter_is_refused_before_the_session_starts() {
    let mut h = app("ui-capture-filter", true, [1400.0, 1500.0]);
    h.state_mut().tab = Tab::Traffic;
    h.run_steps(3);
    h.get_by_label("Capture filter");
    let id = h.state().core.adapters()[0].id.clone();
    h.state_mut().core.start_traffic(&id, "port (");
    h.run_steps(3);
    assert!(
        h.state().core.traffic.is_none(),
        "no session with a bad filter"
    );
    h.state_mut().core.start_traffic(&id, "tcp port 443");
    h.run_steps(3);
    assert!(h.state().core.traffic.is_some());
}

#[test]
fn clicking_a_connection_opens_its_details() {
    let mut h = app("ui-conn-details", true, [1400.0, 2200.0]);
    h.state_mut().tab = Tab::Traffic;
    h.run_steps(3);
    h.get_by_label("Start analysis").click();
    for _ in 0..10 {
        h.run_steps(3);
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    // The first remote host of the table.
    h.query_all_by_label("93.184.216.34")
        .last()
        .unwrap()
        .click();
    h.run_steps(4);
    h.get_by_label_contains("Connection with");
    screenshot(&mut h, "traffic-connection-details");
    h.get_by_label("Close").click();
    h.run_steps(3);
    assert_eq!(h.query_all_by_label_contains("Connection with").count(), 0);
}

#[test]
fn blacklisted_host_is_flagged_in_the_traffic_tab() {
    let mut h = app("ui-blacklist", true, [1400.0, 2200.0]);
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("ui-blacklist-file");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("bad.txt");
    std::fs::write(&file, "# demo\n93.184.216.0/24\nnot an address\n").unwrap();
    h.state_mut().core.set_blacklist(Some(file));
    assert_eq!(h.state().core.blacklist_loaded.entries, 1);
    assert_eq!(h.state().core.blacklist_loaded.skipped, 1);
    h.state_mut().tab = Tab::Traffic;
    h.run_steps(3);
    h.get_by_label("Start analysis").click();
    for _ in 0..10 {
        h.run_steps(3);
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    h.get_by_label_contains("Blacklisted hosts contacted");
    screenshot(&mut h, "traffic-blacklist");
    // It is read again at the next start, and removing it clears the alert.
    h.state_mut().core.set_blacklist(None);
    h.run_steps(3);
    assert_eq!(
        h.query_all_by_label_contains("Blacklisted hosts contacted")
            .count(),
        0
    );
}

#[test]
fn alert_rules_log_a_rate_crossing_in_the_traffic_tab() {
    let mut h = app("ui-alerts", true, [1400.0, 2200.0]);
    h.state_mut().core.settings.alerts.rate_kb = Some(1);
    h.state_mut().tab = Tab::Traffic;
    h.run_steps(3);
    h.get_by_label("Start analysis").click();
    for _ in 0..12 {
        h.run_steps(3);
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    // The demo traffic is several KB/s, well over the 1 KB/s threshold.
    assert!(!h.state().core.alerts.is_empty());
    h.get_by_label_contains("Alerts (").click();
    h.run_steps(3);
    h.get_by_label_contains("Traffic reached");
    screenshot(&mut h, "traffic-alerts");
}

#[test]
fn every_theme_draws_the_traffic_tab_and_the_choice_is_saved() {
    use network_toolbox::ui::theme::{self, Theme};
    let mut h = app("ui-themes", true, [1400.0, 1500.0]);
    h.state_mut().tab = Tab::Traffic;
    h.run_steps(3);
    h.get_by_label("Start analysis").click();
    for _ in 0..6 {
        h.run_steps(3);
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    for t in Theme::ALL {
        h.state_mut().core.settings.theme = t;
        theme::set(t);
        theme::restyle(&h.ctx);
        h.run_steps(3);
        // The palette is process-wide and every other test's App resets it, so
        // only the setting is asserted here.
        assert_eq!(h.state().core.settings.theme, t);
        screenshot(&mut h, &format!("theme-{t:?}").to_lowercase());
    }
    // Back to the original look, which the other tests expect.
    theme::set(Theme::Retro);
    theme::restyle(&h.ctx);
    h.state_mut().core.settings.theme = Theme::Retro;
    // The setting round-trips through the settings file.
    let json = serde_json::to_string(&network_toolbox::settings::Settings {
        theme: Theme::Paper,
        ..Default::default()
    })
    .unwrap();
    let back: network_toolbox::settings::Settings = serde_json::from_str(&json).unwrap();
    assert_eq!(back.theme, Theme::Paper);
    let old: network_toolbox::settings::Settings = serde_json::from_str("{}").unwrap();
    assert_eq!(
        old.theme,
        Theme::Retro,
        "files without the field keep the original look"
    );
}

#[test]
fn clicking_a_ranking_row_stars_it_and_keeps_it_on_top() {
    let mut h = app("ui-favorites", true, [1400.0, 1500.0]);
    h.state_mut().tab = Tab::Traffic;
    h.run_steps(3);
    h.get_by_label("Start analysis").click();
    for _ in 0..8 {
        h.run_steps(3);
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    h.state_mut().core.toggle_favorite("s:SSH");
    h.run_steps(3);
    assert!(h.state().core.settings.favorites.contains("s:SSH"));
    // SSH is one of the smallest services of the demo, yet it is listed first.
    screenshot(&mut h, "traffic-favorites");
    h.state_mut().core.toggle_favorite("s:SSH");
    assert!(h.state().core.settings.favorites.is_empty());
}

#[test]
fn compact_window_shows_the_rates_and_the_way_back() {
    let mut h = app("ui-compact", true, [360.0, 330.0]);
    h.state_mut().tab = Tab::Traffic;
    let id = h.state().core.adapters()[0].id.clone();
    h.state_mut().core.start_traffic(&id, "");
    for _ in 0..8 {
        h.run_steps(3);
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::M);
    h.run_steps(4);
    h.get_by_label("Normal window");
    screenshot(&mut h, "compact-window");
    h.get_by_label_contains("Incoming:");
    assert_eq!(h.query_all_by_label("Compact window").count(), 0);
    screenshot(&mut h, "compact-window");
    h.get_by_label("Normal window").click();
    h.run_steps(4);
    h.get_by_label("Compact window");
    // The session went on running while the window was small.
    assert!(h.state().core.traffic.is_some());
}

#[test]
fn file_dialogs_do_not_block_the_interface() {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    let mut h = app("ui-dialog", true, [1000.0, 700.0]);
    let (release, wait) = mpsc::channel::<()>();
    let chosen = std::rc::Rc::new(std::cell::RefCell::new(None));
    let seen = chosen.clone();
    // Windows runs the dialog on the caller's thread, so it is let go first.
    if cfg!(windows) {
        release.send(()).unwrap();
    }
    h.state_mut().core.ask_path(
        move || {
            wait.recv_timeout(Duration::from_secs(20)).ok()?;
            Some("picked.mmdb".into())
        },
        move |_, path| *seen.borrow_mut() = Some(path),
    );
    if !cfg!(windows) {
        // The dialog is still open and the interface keeps running.
        h.run_steps(3);
        assert!(chosen.borrow().is_none());
        release.send(()).unwrap();
    }
    let start = Instant::now();
    while chosen.borrow().is_none() && start.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(10));
        h.run_steps(1);
    }
    assert_eq!(chosen.borrow().as_deref(), Some("picked.mmdb".as_ref()));
}

#[test]
fn animated_help_opens_turns_pages_and_leads_to_a_tab() {
    let mut h = app("ui-help", true, [1280.0, 820.0]);
    // Animations never settle, so step instead of running to a standstill.
    h.key_press(egui::Key::F1);
    h.run_steps(3);
    assert!(h.state().help.is_open());
    h.get_by_label_contains("A guided tour of every tab");
    for page in 0..12 {
        assert_eq!(h.state().help.page(), page);
        // Long enough to finish the transition and type the text. Every
        // picture is uploaded at the next screenshot, which a machine without a
        // graphics card does slowly.
        h.run_steps(24);
        screenshot(&mut h, &format!("help-{page:02}"));
        h.key_press(egui::Key::ArrowRight);
        h.run_steps(3);
    }
    assert_eq!(h.state().help.page(), 0);
    h.key_press(egui::Key::ArrowRight);
    h.run_steps(3);
    h.get_by_label("Open this tab").click();
    h.run_steps(3);
    assert!(!h.state().help.is_open());
    assert_eq!(h.state().tab, Tab::Discovery);
}

#[test]
fn help_follows_the_current_tab_fits_a_small_french_window_and_closes() {
    let mut h = app("ui-help-small", true, [520.0, 400.0]);
    h.state_mut().core.set_language(Some(Lang::Fr));
    h.state_mut().tab = Tab::Traffic;
    h.run_steps(2);
    h.key_press(egui::Key::F1);
    h.run_steps(24);
    assert_eq!(h.state().help.page(), 4);
    screenshot(&mut h, "help-small-fr");
    // The music choice is remembered.
    h.key_press(egui::Key::M);
    h.run_steps(3);
    assert!(h.state().core.settings.help_muted);
    h.key_press(egui::Key::Escape);
    h.run_steps(3);
    assert!(!h.state().help.is_open());
    assert_eq!(h.state().tab, Tab::Traffic);
}

#[test]
fn help_turns_its_own_pages_unless_held_or_motion_is_reduced() {
    let mut h = app("ui-help-pages", true, [1000.0, 700.0]);
    // Independent of the host's animation setting.
    h.state_mut().core.os_reduced_motion = false;
    h.key_press(egui::Key::F1);
    h.run_steps(130);
    assert_eq!(h.state().help.page(), 1, "a page turns after a while");
    h.key_press(egui::Key::P);
    h.run_steps(130);
    assert_eq!(h.state().help.page(), 1, "held");
    h.key_press(egui::Key::P);
    h.state_mut().core.os_reduced_motion = true;
    h.run_steps(130);
    assert_eq!(h.state().help.page(), 1, "nothing moves by itself");
    assert!(h.query_by_label("Pause").is_none());
    h.get_by_label("Animate anyway").click();
    h.run_steps(130);
    assert_eq!(h.state().help.page(), 2, "unless the user asks");
}

fn radar(name: &str, size: [f32; 2]) -> Harness<'static, App> {
    let mut h = app(name, true, size);
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::Num9);
    h.run_steps(3);
    assert_eq!(h.state().tab, Tab::Radar);
    h
}

fn saved_settings(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::read_to_string(path.join("data/mock/settings.json")).expect("settings")
}

#[test]
fn radar_hides_the_chosen_network_until_asked() {
    let mut h = radar("ui-radar", [1280.0, 900.0]);
    assert!(h.state().core.settings.radar_hide_target);
    screenshot(&mut h, "radar-picker");
    h.get_by_label_contains("Lab-AP").click();
    h.run_steps(3);
    assert!(h.query_by_label_contains("Lab-AP").is_none());
    assert!(h.query_by_label_contains("02:00:00:00:10:01").is_none());
    h.get_by_label("Target: target locked");
    h.get_by_label("TARGET LOCKED");
    h.get_by_label("bssid hidden");

    h.get_by_label("Start hunt").click();
    h.run_steps(3);
    std::thread::sleep(std::time::Duration::from_millis(1500));
    h.run_steps(3);
    screenshot(&mut h, "radar-hunt");
    h.get_by_label("Calibrate here").click();
    h.run_steps(3);
    h.get_by_label("1 calibration points");

    // Turning it off on purpose shows the name again.
    h.get_by_label("Hide target name").click();
    h.run_steps(3);
    h.get_by_label("Target: Lab-AP");
    assert!(saved_settings("ui-radar").contains("\"radar_hide_target\": false"));
    h.get_by_label("Stop hunt").click();
    h.run_steps(3);
    h.get_by_label("Start hunt");
}

#[test]
fn radar_clicks_can_be_silenced_and_the_choice_is_saved() {
    let mut h = radar("ui-radar-sound", [1000.0, 700.0]);
    assert!(h.state().core.settings.geiger_sound);
    h.get_by_label("Geiger clicks (g)").click();
    h.run_steps(3);
    assert!(saved_settings("ui-radar-sound").contains("\"geiger_sound\": false"));
    h.key_press(egui::Key::G);
    h.run_steps(3);
    assert!(h.state().core.settings.geiger_sound);
}

#[test]
fn radar_hunts_a_bluetooth_device() {
    let mut h = radar("ui-radar-ble", [1280.0, 900.0]);
    h.get_by_label_contains("Lab-AP").click();
    h.run_steps(3);
    h.get_by_label("Bluetooth").click();
    h.run_steps(3);
    // Another radio starts over: no target, and the Wi-Fi list is gone.
    h.get_by_label("Target: none chosen");
    assert!(h.query_by_label_contains("Lab-AP").is_none());
    screenshot(&mut h, "radar-bluetooth-picker");
    h.get_by_label_contains("Demo tag").click();
    h.run_steps(3);
    h.get_by_label("address hidden");
    assert!(h.query_by_label_contains("02:00:00:00:20:01").is_none());
    h.get_by_label("Start hunt").click();
    h.run_steps(3);
    h.get_by_label("Stop hunt");
}

#[test]
fn radar_fits_a_small_french_window() {
    let mut h = radar("ui-radar-small", [520.0, 400.0]);
    h.state_mut().core.set_language(Some(Lang::Fr));
    h.run_steps(3);
    h.get_by_label_contains("Lab-AP").click();
    h.run_steps(3);
    screenshot(&mut h, "radar-small-fr");
    h.get_by_label("Lancer la chasse");
}
