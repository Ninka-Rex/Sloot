//! sloot-gui: a small desktop front end for the `sloot` compressor.
//!
//! It never links the compressor: every action runs the `sloot` command-line program in a background
//! process (see `cli.rs`), so the window stays responsive and a Cancel button can stop the job.
//!
//! ```text
//! sloot-gui [archive.sloot]
//! ```
#![windows_subsystem = "windows"]

mod app;
mod archive;
mod benchmark;
mod cli;
mod cryptbench;
mod drag;
mod edit_dialog;
mod json;
#[path = "../../sloot/src/header.rs"]
#[allow(dead_code)]
mod header;
mod procctl;
mod knob_help;
mod largepages;
#[path = "../../sloot/src/localtime.rs"]
#[allow(unsafe_code)] // calls into the C library or Windows for the local time
mod localtime;
mod new_dialog;
mod new_more;
mod overwrite;
mod power;
mod properties;
mod settings;
mod style;
mod sysicon;
mod update;
#[cfg(windows)]
mod tray;
#[cfg(target_os = "linux")]
#[path = "tray_linux.rs"]
mod tray;
#[path = "../../sloot/src/wild.rs"]
mod wild;
#[cfg(windows)]
mod winicon;

use std::path::PathBuf;

fn main() {
    let first = std::env::args_os().nth(1).map(PathBuf::from);
    let viewport = egui::ViewportBuilder::default()
        .with_title("sloot-gui")
        .with_inner_size([720.0, 440.0])
        .with_min_inner_size([440.0, 280.0])
        .with_app_id("sloot-gui")
        .with_icon(style::icon())
        .with_drag_and_drop(true);
    #[allow(unused_mut)]
    let mut options = eframe::NativeOptions { viewport, renderer: eframe::Renderer::Glow, centered: true, ..Default::default() };
    // Dragging files out (drag.rs) speaks X11's drag protocol: on a Wayland session the window runs through
    // XWayland when it is there (SLOOT_GUI_WAYLAND=1 keeps it native; then dragging out is not available)
    #[cfg(target_os = "linux")]
    if std::env::var_os("DISPLAY").is_some() && std::env::var("SLOOT_GUI_WAYLAND").as_deref() != Ok("1") {
        options.event_loop_builder = Some(Box::new(|b| {
            use winit::platform::x11::EventLoopBuilderExtX11;
            b.with_x11();
        }));
    }
    drag::clean_old();
    let r = eframe::run_native("sloot-gui", options, Box::new(move |cc| Ok(Box::new(app::App::new(cc, first)))));
    if let Err(e) = r {
        let _ = rfd::MessageDialog::new()
            .set_title("sloot")
            .set_description(format!("Could not open a window: {}", e))
            .set_level(rfd::MessageLevel::Error)
            .show();
    }
}
