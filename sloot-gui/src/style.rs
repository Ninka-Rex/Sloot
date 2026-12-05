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
/// exe's icons at the sizes the window asks for). Linux: the sloot icon.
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

/// The sloot icon at `px` x `px` (at most 256), from the 256 px pictures the Windows icons are made with
/// (`sloot/assets`, made from `docs/favicon.png`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn render_icon(locked: bool, px: u32) -> Option<egui::IconData> {
    let png: &[u8] = if locked { include_bytes!("../../sloot/assets/sloot-locked-256.png") } else { include_bytes!("../../sloot/assets/sloot-256.png") };
    let big = eframe::icon_data::from_png_bytes(png).ok()?;
    if px == 0 || px > big.width || big.width != big.height || big.rgba.len() != (big.width * big.height * 4) as usize {
        return None;
    }
    Some(egui::IconData { rgba: shrink(&big.rgba, big.width, px), width: px, height: px })
}

/// Square RGBA picture of side `from` reduced to side `to`: each new pixel is the average of the old pixels it
/// covers (weighted by the part of each it covers, colours weighted by alpha), so small icons stay smooth.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn shrink(rgba: &[u8], from: u32, to: u32) -> Vec<u8> {
    let (from, to) = (from as usize, to as usize);
    // the old pixels row or column `i` of the new picture covers, with their weights (in units of 1 / to)
    let spans: Vec<Vec<(usize, usize)>> = (0..to)
        .map(|i| {
            let (a, b) = (i * from, (i + 1) * from); // in units of 1 / to of an old pixel
            (a / to..b.div_ceil(to)).map(|k| (k, (b.min((k + 1) * to) - a.max(k * to)))).collect()
        })
        .collect();
    let mut out = Vec::with_capacity(to * to * 4);
    for ys in &spans {
        for xs in &spans {
            let (mut c, mut alpha, mut weight) = ([0u64; 3], 0u64, 0u64);
            for &(y, wy) in ys {
                for &(x, wx) in xs {
                    let p = &rgba[(y * from + x) * 4..][..4];
                    let w = (wy * wx) as u64;
                    let a = p[3] as u64 * w;
                    for k in 0..3 {
                        c[k] += p[k] as u64 * a;
                    }
                    alpha += a;
                    weight += w;
                }
            }
            for k in 0..3 {
                out.push(if alpha == 0 { 0 } else { ((c[k] + alpha / 2) / alpha) as u8 });
            }
            out.push(((alpha + weight / 2) / weight) as u8);
        }
    }
    out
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

#[cfg(test)]
mod icon_tests {
    /// The icon pictures decode, at the sizes the window and the tray ask for.
    #[test]
    fn icons_render() {
        for locked in [false, true] {
            for px in [16, 22, 24, 32, 48, 64, 128, 256] {
                let i = super::render_icon(locked, px).expect("icon");
                assert_eq!((i.width, i.height, i.rgba.len()), (px, px, (px * px * 4) as usize));
                // the snake covers part of it and the corners are clear
                assert!(i.rgba.chunks(4).any(|p| p[3] == 255) || px < 24);
                assert_eq!(i.rgba[3], 0);
            }
        }
        assert!(super::render_icon(false, 300).is_none());
    }

    /// Shrinking keeps a flat colour flat and averages coverage.
    #[test]
    fn shrink_averages() {
        let red = [200u8, 10, 10, 255].repeat(9);
        assert_eq!(super::shrink(&red, 3, 2), [200u8, 10, 10, 255].repeat(4));
        // left half opaque white, right half clear: one pixel of half alpha, white
        let half: Vec<u8> = (0..4).flat_map(|i| if i % 2 == 0 { [255, 255, 255, 255] } else { [0, 0, 0, 0] }).collect();
        assert_eq!(super::shrink(&half, 2, 1), [255, 255, 255, 128]);
    }
}
