//! The renderer: what it asks of the system, and what it got.

use eframe::{egui_wgpu, wgpu};

/// Windows tries Direct3D 12 only: every Windows 10 and 11 has it (in software on a virtual machine or over Remote
/// Desktop), while wgpu would otherwise pick a Vulkan driver over it for the same card, and never come back to it when
/// that driver fails. `WGPU_BACKEND` overrides the choice.
fn backends(requested: Option<wgpu::Backends>) -> wgpu::Backends {
    requested.unwrap_or(if cfg!(windows) {
        wgpu::Backends::DX12
    } else {
        wgpu::Backends::VULKAN | wgpu::Backends::GL
    })
}

/// The configuration of the window's renderer.
pub fn options() -> egui_wgpu::WgpuConfiguration {
    let mut options = egui_wgpu::WgpuConfiguration::default();
    if let egui_wgpu::WgpuSetup::CreateNew(setup) = &mut options.wgpu_setup {
        setup.instance_descriptor.backends = backends(wgpu::Backends::from_env());
    }
    options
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_chooses_the_backend_unless_the_user_does() {
        let usual = backends(None);
        assert_eq!(usual.contains(wgpu::Backends::DX12), cfg!(windows));
        assert_eq!(usual.contains(wgpu::Backends::VULKAN), !cfg!(windows));
        assert_eq!(backends(Some(wgpu::Backends::GL)), wgpu::Backends::GL);
    }
}
