//! The renderer: what it asks of the system, and what it got.

use eframe::{egui_wgpu, wgpu};

/// The configuration of the window's renderer.
pub fn options() -> egui_wgpu::WgpuConfiguration {
    egui_wgpu::WgpuConfiguration::default()
}

/// The graphics APIs that will be tried.
pub fn enabled_backends(options: &egui_wgpu::WgpuConfiguration) -> String {
    match &options.wgpu_setup {
        egui_wgpu::WgpuSetup::CreateNew(setup) => {
            format!("{:?}", setup.instance_descriptor.backends)
        }
        _ => String::from("?"),
    }
}

fn name(backend: wgpu::Backend) -> &'static str {
    match backend {
        wgpu::Backend::Vulkan => "Vulkan",
        wgpu::Backend::Dx12 => "Direct3D 12",
        wgpu::Backend::Metal => "Metal",
        wgpu::Backend::Gl => "OpenGL",
        wgpu::Backend::BrowserWebGpu => "WebGPU",
        wgpu::Backend::Noop => "none",
    }
}

/// One line on the adapter in use: API, card, kind and driver.
pub fn describe(state: &egui_wgpu::RenderState) -> String {
    let info = state.adapter.get_info();
    let driver = format!("{} {}", info.driver, info.driver_info);
    let mut line = format!(
        "{} · {} ({:?})",
        name(info.backend),
        info.name,
        info.device_type
    );
    if !driver.trim().is_empty() {
        line.push_str(&format!(" · {}", driver.trim()));
    }
    line
}
