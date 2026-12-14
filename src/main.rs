#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use eframe::egui_wgpu::WgpuConfiguration;
use network_toolbox::{
    brand, graphics,
    i18n::{self, trf},
    logger, platform, replay, retro,
    settings::{Dirs, Settings},
    ui::{App, Options},
};
use std::sync::{Arc, Mutex};

struct Command {
    options: Options,
    doctor: bool,
}

/// `--mock` replays the embedded samples; `--replay <file>` replays a pcap or pcapng; `--doctor` says whether the
/// window could be drawn, and with what.
fn command() -> Result<Command, String> {
    let mut options = Options::new(Dirs::default_for_user());
    let mut doctor = false;
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--mock") => options.mock = true,
            Some("--doctor") => doctor = true,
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
    Ok(Command { options, doctor })
}

fn dialog(message: &str) {
    rfd::MessageDialog::new()
        .set_title(brand::APP_NAME)
        .set_level(rfd::MessageLevel::Error)
        .set_description(message)
        .show();
}

/// Panics go to the log; in a Windows release, which has no console, the window thread also says so.
fn report_panics(log_file: String) {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        log::error!("{info}\n{}", std::backtrace::Backtrace::force_capture());
        default(info);
        if cfg!(all(windows, not(debug_assertions)))
            && std::thread::current().name() == Some("main")
        {
            dialog(&trf(
                "Network Toolbox stopped after an internal error. Details are in this file: {}",
                &[&log_file],
            ));
        }
    }));
}

fn native(wgpu_options: WgpuConfiguration) -> eframe::NativeOptions {
    eframe::NativeOptions {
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
        wgpu_options,
        ..Default::default()
    }
}

/// Starts the renderer as the window would, says what answered, and stops before showing anything.
fn doctor(log_file: &str) -> i32 {
    platform::attach_console();
    let options = graphics::options();
    let tried = graphics::enabled_backends(&options);
    let found = Arc::new(Mutex::new(None));
    let seen = found.clone();
    let mut native = native(options);
    native.viewport = native.viewport.with_visible(false).with_maximized(false);
    // No window system at all makes winit panic rather than answer.
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        eframe::run_native(
            brand::APP_NAME,
            native,
            Box::new(move |cc| {
                if let (Some(state), Ok(mut seen)) = (&cc.wgpu_render_state, seen.lock()) {
                    let line = graphics::describe(state);
                    *seen = Some(format!(
                        "adapter: {line}\nsurface format: {:?}",
                        state.target_format
                    ));
                }
                Err("nothing more to do".into())
            }),
        )
    }));
    let adapter = found.lock().ok().and_then(|mut f| f.take());
    let (report, code) = match (adapter, ran) {
        (Some(adapter), _) => (adapter, 0),
        (None, Ok(Err(e))) => (format!("no adapter: {e}"), 1),
        (None, _) => (
            String::from("no adapter: the window system did not answer"),
            1,
        ),
    };
    let report = format!(
        "{} {}\nbackends tried: {tried}\n{report}\nlog: {log_file}",
        brand::APP_NAME,
        env!("CARGO_PKG_VERSION")
    );
    log::info!("{report}");
    println!("{report}");
    code
}

fn main() {
    let data = Dirs::default_for_user().data;
    let log_file =
        logger::install(&data).map_or_else(|| String::from("-"), |path| path.display().to_string());
    report_panics(log_file.clone());
    log::info!("{} {} starting", brand::APP_NAME, env!("CARGO_PKG_VERSION"));

    // A release build has no console, so report argument errors in a dialog.
    let Command {
        options,
        doctor: asked,
    } = command().unwrap_or_else(|message| {
        eprintln!("{message}");
        dialog(&message);
        std::process::exit(2);
    });
    // The language of the messages shown before there is a window.
    i18n::set(
        Settings::load(&data.join("settings.json"))
            .language
            .unwrap_or(options.system_language),
    );
    if asked {
        std::process::exit(doctor(&log_file));
    }
    let started = eframe::run_native(
        brand::APP_NAME,
        native(graphics::options()),
        Box::new(|cc| {
            let mut app = App::new(&cc.egui_ctx, options);
            if let Some(state) = &cc.wgpu_render_state {
                app.core.graphics = graphics::describe(state);
                log::info!("graphics: {}", app.core.graphics);
            }
            Ok(Box::new(app))
        }),
    );
    if let Err(e) = started {
        log::error!("{e}");
        eprintln!("{e}");
        let message = trf("Network Toolbox could not start: {}", &[&e]);
        let hint = trf(
            "The graphics driver is the usual cause. Details are in this file: {}",
            &[&log_file],
        );
        dialog(&format!("{message}\n\n{hint}"));
        std::process::exit(1);
    }
}
