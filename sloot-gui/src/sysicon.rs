//! File and folder icons from the operating system: the shell's icon for each file type on Windows, the user's
//! icon theme on Linux (freedesktop icon theme and shared-mime-info specs). One texture per file type, made the first
//! time a type is shown. When the system has none, a plain folder or page drawn here.
#![allow(unsafe_code)]

use std::collections::HashMap;
use std::sync::Mutex;

/// Side of the icon images asked for (shown at 16 points: sharp up to 200 % scaling).
const PX: u32 = 32;

/// The icon to show beside `name` (a file or folder name; only its extension matters for files).
pub fn icon(ctx: &egui::Context, name: &str, dir: bool) -> egui::Image<'static> {
    static CACHE: Mutex<Option<HashMap<String, egui::TextureHandle>>> = Mutex::new(None);
    let key = if dir { "<dir>".to_string() } else { ext_of(name) };
    let mut c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let map = c.get_or_insert_with(HashMap::new);
    let tex = map
        .entry(key.clone())
        .or_insert_with(|| {
            let rgba = system_icon(&key, dir).unwrap_or_else(|| fallback(dir));
            let img = egui::ColorImage::from_rgba_unmultiplied([PX as usize, PX as usize], &rgba);
            ctx.load_texture(format!("icon-{key}"), img, egui::TextureOptions::LINEAR)
        })
        .clone();
    egui::Image::new((tex.id(), egui::vec2(16.0, 16.0))).fit_to_exact_size(egui::vec2(16.0, 16.0))
}

/// "photo.JPG" -> "jpg"; "" when there is none.
fn ext_of(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    match base.rsplit_once('.') {
        Some((stem, e)) if !stem.is_empty() && !e.is_empty() && e.len() <= 16 => e.to_ascii_lowercase(),
        _ => String::new(),
    }
}

/// A plain folder (amber) or page (light grey with a folded corner), PX x PX, RGBA.
fn fallback(dir: bool) -> Vec<u8> {
    let n = PX as usize;
    let mut v = vec![0u8; n * n * 4];
    let mut put = |x: usize, y: usize, c: [u8; 4]| {
        let i = (y * n + x) * 4;
        v[i..i + 4].copy_from_slice(&c);
    };
    if dir {
        let (body, tab) = ([0xE8, 0xB3, 0x4A, 255], [0xD4, 0x9A, 0x30, 255]);
        for y in 7..12 {
            for x in 2..14 {
                put(x, y, tab);
            }
        }
        for y in 10..28 {
            for x in 2..30 {
                put(x, y, body);
            }
        }
    } else {
        let (page, edge, fold) = ([0xEE, 0xEE, 0xEE, 255], [0x9A, 0x9A, 0x9A, 255], [0xC8, 0xC8, 0xC8, 255]);
        for y in 2usize..30 {
            for x in 6usize..26 {
                // the top-right corner folded over: cut away above the diagonal, the fold below it
                let c = if x >= 20 && y < 8 {
                    if x - 20 > y - 2 { continue } else { fold }
                } else if x == 6 || x == 25 || y == 2 || y == 29 {
                    edge
                } else {
                    page
                };
                put(x, y, c);
            }
        }
    }
    v
}

#[cfg(windows)]
fn system_icon(ext: &str, dir: bool) -> Option<Vec<u8>> {
    use windows::Win32::Graphics::Gdi::{BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, DeleteObject, GetDC, GetDIBits, ReleaseDC};
    use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL};
    use windows::Win32::UI::Shell::{SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON, SHGFI_USEFILEATTRIBUTES, SHGetFileInfoW};
    use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, ICONINFO};
    use windows::core::PCWSTR;
    // a name of that type (the file need not exist: SHGFI_USEFILEATTRIBUTES)
    let name: Vec<u16> = if dir { "folder".to_string() } else if ext.is_empty() { "file".to_string() } else { format!("file.{ext}") }.encode_utf16().chain(Some(0)).collect();
    let attr = if dir { FILE_ATTRIBUTE_DIRECTORY } else { FILE_ATTRIBUTE_NORMAL };
    let mut info = SHFILEINFOW::default();
    // SAFETY: a valid, NUL-terminated name and an out structure of the right size; the icon and the bitmaps it
    // hands out are released below
    unsafe {
        let r = SHGetFileInfoW(PCWSTR(name.as_ptr()), attr, Some(&mut info), std::mem::size_of::<SHFILEINFOW>() as u32, SHGFI_ICON | SHGFI_LARGEICON | SHGFI_USEFILEATTRIBUTES);
        if r == 0 || info.hIcon.is_invalid() {
            return None;
        }
        let mut ii = ICONINFO::default();
        let ok = GetIconInfo(info.hIcon, &mut ii).is_ok();
        let mut out = None;
        if ok && !ii.hbmColor.is_invalid() {
            let mut bmi = BITMAPINFO::default();
            bmi.bmiHeader = BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: PX as i32,
                biHeight: -(PX as i32), // top-down rows
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            };
            let mut px = vec![0u8; (PX * PX * 4) as usize];
            let dc = GetDC(None);
            let lines = GetDIBits(dc, ii.hbmColor, 0, PX, Some(px.as_mut_ptr() as *mut _), &mut bmi, DIB_RGB_COLORS);
            ReleaseDC(None, dc);
            if lines == PX as i32 {
                // BGRA -> RGBA; icons without an alpha channel (all 0) are opaque where they have colour
                let any_alpha = px.chunks_exact(4).any(|p| p[3] != 0);
                for p in px.chunks_exact_mut(4) {
                    p.swap(0, 2);
                    if !any_alpha {
                        p[3] = if p[0] | p[1] | p[2] != 0 { 255 } else { 0 };
                    }
                }
                out = Some(px);
            }
        }
        if ok {
            let _ = DeleteObject(ii.hbmColor.into());
            let _ = DeleteObject(ii.hbmMask.into());
        }
        let _ = DestroyIcon(info.hIcon);
        out
    }
}

#[cfg(target_os = "linux")]
fn system_icon(ext: &str, dir: bool) -> Option<Vec<u8>> {
    let names = linux::icon_names(ext, dir);
    let path = linux::find(&names)?;
    linux::load(&path)
}

#[cfg(not(any(windows, target_os = "linux")))]
fn system_icon(_ext: &str, _dir: bool) -> Option<Vec<u8>> {
    None
}

#[cfg(target_os = "linux")]
mod linux {
    use super::PX;
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;

    fn data_dirs() -> Vec<PathBuf> {
        let mut v = Vec::new();
        if let Some(h) = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share"))) {
            v.push(h);
        }
        let sys = std::env::var("XDG_DATA_DIRS").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "/usr/local/share:/usr/share".into());
        v.extend(sys.split(':').filter(|s| !s.is_empty()).map(PathBuf::from));
        v
    }

    /// Extension -> MIME type, from shared-mime-info's globs2 ("weight:type:*.ext").
    fn mime_of(ext: &str) -> Option<String> {
        static MAP: OnceLock<HashMap<String, String>> = OnceLock::new();
        let m = MAP.get_or_init(|| {
            let mut m: HashMap<String, (u32, String)> = HashMap::new();
            for d in data_dirs() {
                let Ok(t) = std::fs::read_to_string(d.join("mime/globs2")) else { continue };
                for l in t.lines().filter(|l| !l.starts_with('#')) {
                    let mut f = l.split(':');
                    let (Some(w), Some(ty), Some(g)) = (f.next(), f.next(), f.next()) else { continue };
                    let Some(e) = g.strip_prefix("*.") else { continue };
                    if e.contains(['*', '?', '[']) {
                        continue;
                    }
                    let w: u32 = w.parse().unwrap_or(50);
                    let e = e.to_ascii_lowercase();
                    if m.get(&e).is_none_or(|x| x.0 < w) {
                        m.insert(e, (w, ty.to_string()));
                    }
                }
            }
            m.into_iter().map(|(k, v)| (k, v.1)).collect()
        });
        m.get(ext).cloned()
    }

    /// Icon names to try, most specific first.
    pub fn icon_names(ext: &str, dir: bool) -> Vec<String> {
        if dir {
            return vec!["folder".into(), "inode-directory".into()];
        }
        let mut v = Vec::new();
        if let Some(m) = mime_of(ext) {
            v.push(m.replace('/', "-"));
            let top = m.split('/').next().unwrap_or("");
            match top {
                "text" => v.push("text-x-generic".into()),
                "image" => v.push("image-x-generic".into()),
                "audio" => v.push("audio-x-generic".into()),
                "video" => v.push("video-x-generic".into()),
                "font" => v.push("font-x-generic".into()),
                _ => {}
            }
            if m.contains("zip") || m.contains("compressed") || m.contains("tar") || m.contains("archive") {
                v.push("package-x-generic".into());
            }
        }
        v.push("text-x-generic".into());
        v.push("unknown".into());
        v
    }

    /// The user's icon theme (GTK or KDE settings), then the themes it inherits, then the fallbacks.
    fn themes() -> &'static [String] {
        static T: OnceLock<Vec<String>> = OnceLock::new();
        T.get_or_init(|| {
            let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
            let read = |p: PathBuf, key: &str| -> Option<String> {
                std::fs::read_to_string(p).ok()?.lines().find_map(|l| l.trim().strip_prefix(key).map(|v| v.trim().trim_matches('"').to_string())).filter(|v| !v.is_empty())
            };
            let first = read(home.join(".config/gtk-3.0/settings.ini"), "gtk-icon-theme-name=")
                .or_else(|| read(home.join(".config/gtk-4.0/settings.ini"), "gtk-icon-theme-name="))
                .or_else(|| read(home.join(".config/kdeglobals"), "Theme="));
            let mut out: Vec<String> = Vec::new();
            let mut queue: Vec<String> = first.into_iter().collect();
            while let Some(t) = queue.pop() {
                if out.contains(&t) || out.len() > 8 {
                    continue;
                }
                let parents = theme_dirs(&t).iter().find_map(|d| read(d.join("index.theme"), "Inherits=")).unwrap_or_default();
                out.push(t);
                queue.extend(parents.split(',').rev().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));
            }
            for f in ["Adwaita", "breeze", "hicolor"] {
                if !out.iter().any(|t| t == f) {
                    out.push(f.into());
                }
            }
            out
        })
    }

    fn theme_dirs(theme: &str) -> Vec<PathBuf> {
        let mut v = Vec::new();
        if let Some(h) = std::env::var_os("HOME") {
            v.push(PathBuf::from(&h).join(".icons").join(theme));
        }
        v.extend(data_dirs().into_iter().map(|d| d.join("icons").join(theme)));
        v.into_iter().filter(|d| d.is_dir()).collect()
    }

    /// The best file for the first name any theme has: the size nearest PX, a PNG or an SVG.
    pub fn find(names: &[String]) -> Option<PathBuf> {
        for theme in themes() {
            for dir in theme_dirs(theme) {
                let Ok(index) = std::fs::read_to_string(dir.join("index.theme")) else { continue };
                let subdirs: Vec<String> = index.lines().find_map(|l| l.strip_prefix("Directories=")).unwrap_or("").split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
                for name in names {
                    let mut best: Option<(u32, PathBuf)> = None;
                    for sd in &subdirs {
                        // the size from the directory name ("32x32/mimetypes", "mimetypes/32", "scalable/...")
                        let size = sd.split(['/', 'x', '@']).find_map(|p| p.parse::<u32>().ok()).unwrap_or(if sd.contains("scalable") { PX } else { 48 });
                        for e in ["png", "svg"] {
                            let p = dir.join(sd).join(format!("{name}.{e}"));
                            if p.is_file() {
                                let d = size.abs_diff(PX) + if e == "svg" { 1 } else { 0 };
                                if best.as_ref().is_none_or(|b| d < b.0) {
                                    best = Some((d, p));
                                }
                            }
                        }
                    }
                    if let Some((_, p)) = best {
                        return Some(p);
                    }
                }
            }
        }
        names.iter().find_map(|n| ["png", "svg"].iter().map(|e| Path::new("/usr/share/pixmaps").join(format!("{n}.{e}"))).find(|p| p.is_file()))
    }

    /// PX x PX RGBA from a PNG or SVG file.
    pub fn load(p: &Path) -> Option<Vec<u8>> {
        let bytes = std::fs::read(p).ok()?;
        if p.extension().is_some_and(|e| e == "svg") {
            let tree = resvg::usvg::Tree::from_data(&bytes, &resvg::usvg::Options::default()).ok()?;
            let mut pm = resvg::tiny_skia::Pixmap::new(PX, PX)?;
            let s = tree.size();
            let k = PX as f32 / s.width().max(s.height());
            resvg::render(&tree, resvg::tiny_skia::Transform::from_scale(k, k), &mut pm.as_mut());
            // tiny-skia pixels are premultiplied: back to straight alpha
            let mut v = pm.take();
            for px in v.chunks_exact_mut(4) {
                let a = px[3] as u32;
                if a > 0 && a < 255 {
                    for c in &mut px[..3] {
                        *c = ((*c as u32 * 255 + a / 2) / a).min(255) as u8;
                    }
                }
            }
            return Some(v);
        }
        let d = eframe::icon_data::from_png_bytes(&bytes).ok()?;
        Some(scale(&d.rgba, d.width, d.height))
    }

    /// Nearest-neighbour resize to PX x PX (theme PNGs are mostly 16..64 px).
    fn scale(src: &[u8], w: u32, h: u32) -> Vec<u8> {
        let mut v = vec![0u8; (PX * PX * 4) as usize];
        for y in 0..PX {
            for x in 0..PX {
                let (sx, sy) = ((x * w / PX).min(w - 1), (y * h / PX).min(h - 1));
                let s = ((sy * w + sx) * 4) as usize;
                let d = ((y * PX + x) * 4) as usize;
                v[d..d + 4].copy_from_slice(&src[s..s + 4]);
            }
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extensions_and_fallbacks() {
        assert_eq!(ext_of("a/b/Photo.JPG"), "jpg");
        assert_eq!(ext_of(".bashrc"), "");
        assert_eq!(ext_of("README"), "");
        assert_eq!(fallback(true).len(), (PX * PX * 4) as usize);
        assert_eq!(fallback(false).len(), (PX * PX * 4) as usize);
    }

    #[cfg(windows)]
    #[test]
    fn windows_shell_icons() {
        for (e, d) in [("txt", false), ("", true), ("zip", false)] {
            let v = system_icon(e, d).unwrap_or_else(|| panic!("no shell icon for {e:?} dir {d}"));
            assert_eq!(v.len(), (PX * PX * 4) as usize);
            assert!(v.chunks_exact(4).any(|p| p[3] > 0), "icon for {e:?} is empty");
        }
    }
}
