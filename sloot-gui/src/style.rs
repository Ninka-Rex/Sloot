//! Look and small formatting helpers.

use crate::settings::Theme;

pub fn apply_theme(ctx: &egui::Context, theme: Theme) {
    let pref = match theme {
        Theme::System => egui::ThemePreference::System,
        Theme::Light => egui::ThemePreference::Light,
        Theme::Dark => egui::ThemePreference::Dark,
    };
    ctx.set_theme(pref);
    ctx.all_styles_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8.0, 6.0);
        s.spacing.button_padding = egui::vec2(10.0, 4.0);
        s.spacing.interact_size.y = 24.0;
        let r = egui::CornerRadius::same(5);
        let w = &mut s.visuals.widgets;
        for x in [&mut w.noninteractive, &mut w.inactive, &mut w.hovered, &mut w.active, &mut w.open] {
            x.corner_radius = r;
        }
        s.visuals.menu_corner_radius = egui::CornerRadius::same(8);
        s.visuals.window_corner_radius = egui::CornerRadius::same(8);
    });
    // Windows 11 dark: neutral greys with a light blue accent
    ctx.style_mut_of(egui::Theme::Dark, |s| {
        let v = &mut s.visuals;
        v.panel_fill = egui::Color32::from_rgb(32, 32, 32);
        v.window_fill = egui::Color32::from_rgb(43, 43, 43);
        v.extreme_bg_color = egui::Color32::from_rgb(28, 28, 28);
        v.faint_bg_color = egui::Color32::from_rgb(38, 38, 38);
        v.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, egui::Color32::from_rgb(58, 58, 58));
        v.widgets.inactive.weak_bg_fill = egui::Color32::from_rgb(50, 50, 50);
        v.widgets.inactive.bg_fill = egui::Color32::from_rgb(50, 50, 50);
        v.widgets.hovered.weak_bg_fill = egui::Color32::from_rgb(60, 60, 60);
        v.widgets.hovered.bg_fill = egui::Color32::from_rgb(60, 60, 60);
        v.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, egui::Color32::from_rgb(80, 80, 80));
        v.widgets.active.bg_fill = egui::Color32::from_rgb(70, 70, 70);
        v.widgets.active.weak_bg_fill = egui::Color32::from_rgb(70, 70, 70);
        v.selection.bg_fill = egui::Color32::from_rgb(0, 84, 133);
        v.selection.stroke = egui::Stroke::new(1.0, egui::Color32::from_rgb(96, 205, 255));
        v.hyperlink_color = egui::Color32::from_rgb(96, 205, 255);
    });
}

/// The accent colour (light blue on dark, a deeper blue on light).
pub fn accent(ui: &egui::Ui) -> egui::Color32 {
    if ui.visuals().dark_mode { egui::Color32::from_rgb(96, 205, 255) } else { egui::Color32::from_rgb(0, 103, 192) }
}

/// "1.4 MB"
pub fn size(n: u64) -> String {
    const U: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    if n < 1024 {
        return format!("{} B", n);
    }
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if v >= 100.0 {
        format!("{:.0} {}", v, U[i])
    } else if v >= 10.0 {
        format!("{:.1} {}", v, U[i])
    } else {
        format!("{:.2} {}", v, U[i])
    }
}

/// "42 s", "3 min 12 s", "1 h 05 min", "2 days 3 h"
pub fn human(secs: f64) -> String {
    let s = secs.max(0.0).round() as u64;
    match s {
        0..60 => format!("{s} s"),
        60..3600 => format!("{} min {} s", s / 60, s % 60),
        3600..86400 => format!("{} h {:02} min", s / 3600, s / 60 % 60),
        _ => format!("{} days {} h", s / 86400, s / 3600 % 24),
    }
}

/// Time left, rounded the way people say it: "less than a minute", "about 12 min", "about 3 h 20 min",
/// "about 2 days 4 h".
pub fn human_left(secs: f64) -> String {
    let m = (secs / 60.0).round() as u64;
    match secs {
        s if s < 60.0 => "less than a minute".to_string(),
        s if s < 3600.0 => format!("about {} min", m.max(1)),
        s if s < 86400.0 => {
            let m5 = (secs / 300.0).round() as u64 * 5; // to 5 minutes
            if m5 % 60 == 0 { format!("about {} h", m5 / 60) } else { format!("about {} h {} min", m5 / 60, m5 % 60) }
        }
        _ => {
            let h = (secs / 3600.0).round() as u64;
            format!("about {} days {} h", h / 24, h % 24)
        }
    }
}

pub fn file_name(p: &std::path::Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| p.display().to_string())
}

/// The window icon for a new window. Windows: none (an empty icon tells eframe not to set its own; `winicon` loads the
/// exe's icons at the sizes the window asks for). Linux: the sloot archive icon.
pub fn icon() -> std::sync::Arc<egui::IconData> {
    app_icon(false)
}

/// `icon`, with a padlock when `locked` (the main window while an encrypted archive is open; Linux).
pub fn app_icon(locked: bool) -> std::sync::Arc<egui::IconData> {
    #[cfg(target_os = "linux")]
    {
        static ICONS: [std::sync::OnceLock<std::sync::Arc<egui::IconData>>; 2] = [std::sync::OnceLock::new(), std::sync::OnceLock::new()];
        ICONS[locked as usize].get_or_init(|| std::sync::Arc::new(render_icon(locked, 128).unwrap_or_default())).clone()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = locked;
        std::sync::Arc::new(egui::IconData::default())
    }
}

/// The archive icon at `px` x `px`, drawn from the SVG the Windows icons are made from.
#[cfg(target_os = "linux")]
pub fn render_icon(locked: bool, px: u32) -> Option<egui::IconData> {
    let svg = if locked { include_str!("../../sloot/assets/sloot-locked.svg") } else { include_str!("../../sloot/assets/sloot-archive.svg") };
    let tree = resvg::usvg::Tree::from_str(svg, &resvg::usvg::Options::default()).ok()?;
    let mut map = resvg::tiny_skia::Pixmap::new(px, px)?;
    let scale = px as f32 / tree.size().width().max(tree.size().height());
    resvg::render(&tree, resvg::tiny_skia::Transform::from_scale(scale, scale), &mut map.as_mut());
    // the pixel map keeps premultiplied alpha; icons want it straight
    let rgba = map.pixels().iter().flat_map(|p| {
        let c = p.demultiply();
        [c.red(), c.green(), c.blue(), c.alpha()]
    });
    Some(egui::IconData { rgba: rgba.collect(), width: px, height: px })
}

pub const OK: egui::Color32 = egui::Color32::from_rgb(46, 160, 67);
pub const ERR: egui::Color32 = egui::Color32::from_rgb(218, 54, 51);

/// Add system fonts as fallbacks, for symbols and for file names in other
/// scripts (egui's own fonts cover Latin text only).
pub fn install_fonts(ctx: &egui::Context) {
    let candidates: &[&str] = if cfg!(windows) {
        &[
            "C:/Windows/Fonts/seguisym.ttf",
            "C:/Windows/Fonts/segoeui.ttf",
            "C:/Windows/Fonts/msyh.ttc",
            "C:/Windows/Fonts/YuGothR.ttc",
            "C:/Windows/Fonts/malgun.ttf",
            "C:/Windows/Fonts/Nirmala.ttc",
        ]
    } else {
        &[
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
            "/usr/share/fonts/TTF/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/noto/NotoSansSymbols2-Regular.ttf",
            "/usr/share/fonts/google-noto/NotoSansSymbols2-Regular.ttf",
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
        ]
    };
    let mut fonts = egui::FontDefinitions::default();
    let mut added = 0;
    for path in candidates {
        // skip huge collections that would slow the start down
        let Ok(md) = std::fs::metadata(path) else { continue };
        if md.len() > 40 << 20 {
            continue;
        }
        let Ok(bytes) = std::fs::read(path) else { continue };
        let name = format!("fallback-{}", added);
        fonts.font_data.insert(name.clone(), std::sync::Arc::new(egui::FontData::from_owned(bytes)));
        for fam in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
            fonts.families.entry(fam).or_default().push(name.clone());
        }
        added += 1;
    }
    if added > 0 {
        ctx.set_fonts(fonts);
    }
}

/// A password field. Its undo history, which would hold copies of what was typed, is dropped every frame.
pub fn password_field(ui: &mut egui::Ui, secret: &mut crate::cli::Secret, shown: bool, hint: &str, width: f32) -> egui::Response {
    let mut out = egui::TextEdit::singleline(&mut **secret).password(!shown).hint_text(hint).desired_width(width).show(ui);
    out.state.clear_undoer();
    out.state.store(ui.ctx(), out.response.response.id);
    out.response.response
}
