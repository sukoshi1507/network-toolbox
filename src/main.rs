#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use network_toolbox::{
    brand, replay, retro,
    settings::Dirs,
    ui::{App, Options},
};

/// `--mock` replays the embedded samples; `--replay <file>` replays a pcap or pcapng.
fn options() -> Result<Options, String> {
    let mut options = Options::new(Dirs::default_for_user());
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--mock") => options.mock = true,
            Some("--replay") => {
                let path = args
                    .next()
                    .ok_or("--replay needs a .pcap or .pcapng file")?;
                let data = std::fs::read(&path).map_err(|e| format!("cannot read capture: {e}"))?;
                options.mock = true;
                options.frames = replay::frames(&data)?;
            }
            _ => return Err(format!("unknown argument: {}", arg.to_string_lossy())),
        }
    }
    Ok(options)
}

fn main() -> eframe::Result {
    // A release build has no console, so report argument errors in a dialog.
    let options = options().unwrap_or_else(|message| {
        eprintln!("{message}");
        rfd::MessageDialog::new()
            .set_title(brand::APP_NAME)
            .set_description(&message)
            .show();
        std::process::exit(2);
    });
    let native = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(brand::APP_NAME)
            // Matches the name of the Linux desktop entry, for its icon.
            .with_app_id("network-toolbox")
            .with_icon(egui::IconData {
                rgba: retro::icon(64),
                width: 64,
                height: 64,
            })
            // Maximized so it fits small or highly scaled screens; the size
            // applies when the window is restored.
            .with_maximized(true)
            .with_inner_size([1100.0, 680.0])
            .with_min_inner_size([520.0, 400.0]),
        ..Default::default()
    };
    eframe::run_native(
        brand::APP_NAME,
        native,
        Box::new(|cc| Ok(Box::new(App::new(&cc.egui_ctx, options)))),
    )
}
