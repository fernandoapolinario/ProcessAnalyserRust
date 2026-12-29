//! Interface gráfica.

mod app;
mod chart;
mod theme;

use std::sync::Arc;

use eframe::egui;
use eframe::egui_wgpu::{WgpuConfiguration, WgpuSetupCreateNew};

pub fn run() -> eframe::Result {
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../../assets/icon.png")).unwrap_or_default();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("ProcessAnalyser")
            .with_icon(icon)
            .with_inner_size([1240.0, 820.0])
            .with_min_inner_size([900.0, 600.0]),
        centered: true,
        wgpu_options: WgpuConfiguration { wgpu_setup: graphics().into(), ..Default::default() },
        ..Default::default()
    };
    eframe::run_native("ProcessAnalyser", options, Box::new(|cc| Ok(Box::new(app::App::new(&cc.egui_ctx)))))
}

/// Um app de diagnóstico deve pesar pouco: prefere a GPU integrada e reserva pouca memória.
fn graphics() -> WgpuSetupCreateNew {
    let mut setup = WgpuSetupCreateNew::without_display_handle();
    setup.power_preference = wgpu::PowerPreference::LowPower;
    let default_device = setup.device_descriptor.clone();
    setup.device_descriptor = Arc::new(move |adapter| wgpu::DeviceDescriptor {
        memory_hints: wgpu::MemoryHints::MemoryUsage,
        ..default_device(adapter)
    });
    setup
}
