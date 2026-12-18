//! Look and small formatting helpers.

use crate::settings::Theme;

/// The mint green of the snake icon, and a darker shade of it that reads on light backgrounds.
const MINT: egui::Color32 = egui::Color32::from_rgb(0x4F, 0xDE, 0xA9);
const MINT_DARK: egui::Color32 = egui::Color32::from_rgb(0x0E, 0x7C, 0x5A);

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
    // green accent in both themes (egui's own light theme is blue)
    ctx.style_mut_of(egui::Theme::Light, |s| {
        let v = &mut s.visuals;
        v.selection.bg_fill = egui::Color32::from_rgb(184, 240, 218);
        v.selection.stroke = egui::Stroke::new(1.0, egui::Color32::from_rgb(8, 90, 66));
        v.hyperlink_color = MINT_DARK;
        v.text_cursor.stroke.color = MINT_DARK;
    });
    // Windows 11 dark: neutral greys with a light green accent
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
        v.selection.bg_fill = egui::Color32::from_rgb(24, 100, 76);
        v.selection.stroke = egui::Stroke::new(1.0, egui::Color32::from_rgb(150, 240, 207));
        v.hyperlink_color = MINT;
        v.text_cursor.stroke.color = MINT;
    });
}

/// The accent colour: mint on dark, the darker shade on light.
pub fn accent(ui: &egui::Ui) -> egui::Color32 {
    if ui.visuals().dark_mode { MINT } else { MINT_DARK }
}

/// A padlock `h` high in the text colour, drawn rather than taken from a font (the emoji looked squashed on Linux).
pub fn padlock(ui: &mut egui::Ui, h: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(h * 0.8, h), egui::Sense::hover());
    let color = ui.visuals().text_color();
    let at = |x: f32, y: f32| egui::pos2(rect.left() + x * h, rect.top() + y * h);
    let p = ui.painter();
    // the shackle: two legs joined by a half circle
    let (cx, cy, r) = (0.4, 0.31, 0.21);
    let mut line = vec![at(cx - r, 0.52)];
    line.extend((0..=12).map(|k| {
        let a = std::f32::consts::PI * (1.0 + k as f32 / 12.0);
        at(cx + r * a.cos(), cy + r * a.sin())
    }));
    line.push(at(cx + r, 0.52));
    p.add(egui::Shape::line(line, egui::Stroke::new((h * 0.11).max(1.2), color)));
    // the body
    p.rect_filled(egui::Rect::from_min_max(at(0.06, 0.45), at(0.74, 0.98)), h * 0.1, color);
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
/// exe's icon at the sizes the window asks for). Linux: the sloot icon.
pub fn icon() -> std::sync::Arc<egui::IconData> {
    #[cfg(target_os = "linux")]
    {
        static ICON: std::sync::OnceLock<std::sync::Arc<egui::IconData>> = std::sync::OnceLock::new();
        ICON.get_or_init(|| std::sync::Arc::new(render_icon(128).unwrap_or_default())).clone()
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::sync::Arc::new(egui::IconData::default())
    }
}

/// The sloot icon at `px` x `px` (at most 256), from the 256 px picture the Windows icon is made with
/// (`sloot/assets`, made from `docs/favicon.png`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn render_icon(px: u32) -> Option<egui::IconData> {
    let png: &[u8] = include_bytes!("../../sloot/assets/sloot-256.png");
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

/// Success text ("Done", "OK"): the accent.
pub fn ok(ui: &egui::Ui) -> egui::Color32 {
    accent(ui)
}
pub const ERR: egui::Color32 = egui::Color32::from_rgb(218, 54, 51);

/// Explanatory caption text under form controls (a step larger than egui's 10 pt small text so it reads easily).
/// The width of a choice box that shows the longest of `texts` whole, with its arrow: as wide as it needs, no wider.
pub fn choice_width<'a>(ui: &egui::Ui, texts: impl IntoIterator<Item = &'a str>) -> f32 {
    let font = egui::TextStyle::Button.resolve(ui.style());
    let widest = texts.into_iter().map(|t| ui.painter().layout_no_wrap(t.to_string(), font.clone(), egui::Color32::WHITE).size().x).fold(0.0, f32::max);
    let s = &ui.style().spacing;
    (widest + 2.0 * s.button_padding.x + s.icon_width + s.icon_spacing).ceil()
}

/// A combo box of `labels` that sets `value` to the index of the one picked; `shown` is what the closed box says.
pub fn index_combo<'a>(ui: &mut egui::Ui, id: &str, shown: &str, width: f32, value: &mut usize, labels: impl IntoIterator<Item = &'a str>) -> egui::Response {
    egui::ComboBox::from_id_salt(id)
        .selected_text(shown)
        .width(width)
        .show_ui(ui, |ui| {
            for (i, label) in labels.into_iter().enumerate() {
                ui.selectable_value(value, i, label);
            }
        })
        .response
}

/// A `width` wide slot of one row's height, its content centred vertically and left to right.
pub fn row_cell<R>(ui: &mut egui::Ui, width: f32, add: impl FnOnce(&mut egui::Ui) -> R) -> egui::InnerResponse<R> {
    ui.allocate_ui_with_layout(egui::vec2(width, ui.spacing().interact_size.y), egui::Layout::left_to_right(egui::Align::Center), add)
}

/// Cut a long text to `max` characters with "..." at the end.
pub fn shorten(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut t: String = s.chars().take(max.saturating_sub(3)).collect();
    t.push_str("...");
    t
}

pub fn note(text: impl Into<String>) -> egui::RichText {
    egui::RichText::new(text).weak().size(12.0)
}

/// First non-empty line of a comment, with line count when there are multiple lines.
pub fn comment_preview(comment: &str) -> String {
    let lines: Vec<&str> = comment.lines().collect();
    let first = lines.iter().find(|s| !s.trim().is_empty()).copied().unwrap_or("").trim();
    if lines.len() > 1 {
        format!("{first} ({} lines)", lines.len())
    } else {
        first.to_string()
    }
}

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
    /// The icon picture decodes, at the sizes the window and the tray ask for.
    #[test]
    fn icons_render() {
        for px in [16, 22, 24, 32, 48, 64, 128, 256] {
            let i = super::render_icon(px).expect("icon");
            assert_eq!((i.width, i.height, i.rgba.len()), (px, px, (px * px * 4) as usize));
            // the snake covers part of it and the corners are clear
            assert!(i.rgba.chunks(4).any(|p| p[3] == 255) || px < 24);
            assert_eq!(i.rgba[3], 0);
        }
        assert!(super::render_icon(300).is_none());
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

/// Keep tooltips inside the window drawing now: egui lets them be 500 wide and cuts them off at the edge of a
/// narrower window (the progress window is 440). Called at the top of every window.
pub fn fit_tooltips(ctx: &egui::Context) {
    let w = (ctx.content_rect().width() - 24.0).clamp(120.0, 500.0);
    if ctx.global_style().spacing.tooltip_width != w {
        ctx.all_styles_mut(|s| s.spacing.tooltip_width = w);
    }
}

#[cfg(test)]
mod tooltip_tests {
    /// Hover a line of the progress window with the text that was cut off: every piece of text drawn stays in it.
    #[test]
    fn tooltips_stay_inside_a_narrow_window() {
        let ctx = egui::Context::default();
        super::apply_theme(&ctx, crate::settings::Theme::Dark);
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(440.0, 248.0));
        let tip = "10 blocks: 10 data, 0-67%
unwrapping formats: 2.14 GB of 3.09 GB, still on linuxmint-22.3-cinnamon-64bit.iso (3.09 GB, 13:50)";
        let (mut right, mut seen) = (0.0f32, false);
        for frame in 0..40 {
            let mut input = egui::RawInput::default();
            input.screen_rect = Some(screen);
            input.time = Some(frame as f64 * 0.1);
            if frame == 2 {
                input.events.push(egui::Event::PointerMoved(egui::pos2(20.0, 14.0)));
            }
            let mut out = ctx.run_ui(input, |ui| {
                super::fit_tooltips(ui.ctx());
                ui.label("10 blocks: 10 data, 0-67%").on_hover_text(tip);
            });
            for s in &out.shapes {
                if let egui::Shape::Text(t) = &s.shape {
                    if t.galley.text().starts_with("10 blocks") && t.galley.text().len() == tip.len() {
                        seen = true;
                        right = t.visual_bounding_rect().max.x;
                    }
                }
            }
            out.textures_delta.clear();
        }
        assert!(seen, "the tooltip never showed");
        assert!(right <= screen.max.x, "tooltip text ends at {right}, the window at {}", screen.max.x);
    }
}

/// For tests that lay the windows out: a context with the app's fonts and look, and the measures used.
#[cfg(test)]
pub mod testing {
    /// A context set up as the app's.
    pub fn ctx() -> egui::Context {
        let ctx = egui::Context::default();
        super::install_fonts(&ctx);
        super::apply_theme(&ctx, crate::settings::Theme::Dark);
        ctx
    }

    /// Run `f` on a few frames of a screen `w` x `h` (fonts are ready from the second; sizes settle after that):
    /// the last frame's answer.
    pub fn frames<T>(ctx: &egui::Context, w: f32, h: f32, mut f: impl FnMut(&mut egui::Ui) -> T) -> T {
        let mut last = None;
        for _ in 0..3 {
            let input = egui::RawInput { screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(w, h))), ..Default::default() };
            let _ = ctx.run_ui(input, |ui| last = Some(f(ui)));
        }
        last.expect("a frame ran")
    }

    /// Does `text` show whole in a choice box `width` wide (the box keeps room for its arrow and padding)?
    pub fn fits_box(ui: &egui::Ui, text: &str, width: f32) -> bool {
        let font = egui::TextStyle::Button.resolve(ui.style());
        let g = ui.painter().layout_no_wrap(text.to_string(), font, egui::Color32::WHITE);
        let s = &ui.style().spacing;
        g.size().x + 2.0 * s.button_padding.x + s.icon_width + s.icon_spacing <= width
    }

    /// The choices in `texts` that do not fit a box `width` wide.
    pub fn cut_off<'a>(ui: &egui::Ui, texts: impl IntoIterator<Item = &'a str>, width: f32) -> Vec<String> {
        texts.into_iter().filter(|t| !fits_box(ui, t, width)).map(|t| format!("{t:?} in {width}")).collect()
    }
}
