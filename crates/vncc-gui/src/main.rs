#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod fonts;
mod logic;
mod worker;

use std::path::PathBuf;

use app::VnccGuiApp;

fn main() -> eframe::Result<()> {
    let initial_paths: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("VN Character Counter (vncc)")
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([860.0, 560.0])
            .with_drag_and_drop(true),
        ..Default::default()
    };

    eframe::run_native(
        "VN Character Counter (vncc)",
        options,
        Box::new(move |cc| Ok(Box::new(VnccGuiApp::new(cc, initial_paths)))),
    )
}
