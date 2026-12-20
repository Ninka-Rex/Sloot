//! Dragging files out of the window into the file manager (or any other drop target).
//!
//! The files are real files in a temporary folder (unpacked there first by `sloot x --only=...`); the platform drag
//! hands their paths to the drop target, which copies them. Windows: OLE `DoDragDrop` with a `CF_HDROP` data object.
//! Linux: the X11 drag-and-drop protocol (XDND) with a `text/uri-list`, on a connection of its own (on a Wayland
//! session the window runs through XWayland for this, see `main.rs`).
//!
//! The drag starts at once; the files are unpacked only when they are dropped somewhere that takes them (`prepare`,
//! run as the mouse button is let go, before the drop target is told). A drag that is cancelled, or ends on a place
//! that takes nothing or on this app's own window, unpacks nothing.

use std::path::{Path, PathBuf};

pub enum Outcome {
    Dropped,
    Cancelled,
}

/// Folder that holds the unpacked files of drags (removed at the start of the next session).
pub fn temp_root() -> PathBuf {
    std::env::temp_dir().join("sloot-gui-drag")
}

/// A new empty folder under `temp_root` for one drag.
pub fn new_temp() -> std::io::Result<PathBuf> {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    let d = temp_root().join(format!("{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d)?;
    Ok(d)
}

/// Remove what earlier sessions left (their drops are long done). Folders of this process are kept, and so are those
/// changed in the last hour (another copy of the app may be running, its drop still being copied) and those still in
/// use.
pub fn clean_old() {
    let me = format!("{}-", std::process::id());
    if let Ok(rd) = std::fs::read_dir(temp_root()) {
        for e in rd.flatten() {
            let recent = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_none_or(|a| a.as_secs() < 3600);
            if !e.file_name().to_string_lossy().starts_with(&me) && !recent {
                remove_if_unused(&e.path());
            }
        }
    }
}

/// Delete a drag folder unless a program still has a file in it open. Windows does not rename a folder while a file
/// in it is open (checked with the copy engine Explorer uses: CopyFileW), so a rename comes first: a copy of many
/// files that is still going (the files it has not reached yet would be deleted under it) keeps the folder. Linux
/// allows the rename; there a file that is open stays readable after the delete anyway. True: gone.
pub fn remove_if_unused(dir: &Path) -> bool {
    if !dir.exists() {
        return true;
    }
    let Some(name) = dir.file_name() else { return false };
    let gone = dir.with_file_name(format!("{}.del", name.to_string_lossy()));
    let _ = std::fs::remove_dir_all(&gone);
    match std::fs::rename(dir, &gone) {
        Ok(()) => {
            let _ = std::fs::remove_dir_all(&gone);
            true
        }
        Err(_) => false,
    }
}

/// Delete one drag's folder later. The files in it are plain copies, decrypted when the archive is encrypted, so
/// they must not stay until the next start; but the program they were dropped on may still be copying them for a
/// while after the drop (Explorer copies in the background). Fifteen minutes after the drop, then every two minutes
/// while a file in it is still open (a long copy), or when the app closes (`clean_mine`); `clean_old` at the next
/// start takes what is left.
pub fn clean_later(dir: PathBuf) {
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(15 * 60));
        // (at most a day: what is left then goes at the next start)
        for _ in 0..720 {
            if remove_if_unused(&dir) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_secs(120));
        }
    });
}

/// Remove this session's drag folders (on exit). A folder still being copied from is left for `clean_old`.
pub fn clean_mine() {
    let me = format!("{}-", std::process::id());
    if let Ok(rd) = std::fs::read_dir(temp_root()) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().starts_with(&me) {
                remove_if_unused(&e.path());
            }
        }
    }
}

/// True for a path inside the drag folder: a drag that ended on this very window must not start a new archive.
pub fn is_ours(p: &Path) -> bool {
    let root = temp_root();
    p.starts_with(&root) || std::fs::canonicalize(p).ok().zip(std::fs::canonicalize(&root).ok()).is_some_and(|(a, b)| a.starts_with(b))
}

/// Makes the dragged files, given a progress callback (0..1; false = stop). Run at the drop.
/// Linux, KDE: told the folder the target dropped on and wants the files unpacked into (Ark's drop handshake, see
/// `drag_x11`). Called from another thread, after the drop; it must return at once (the app makes a job of it).
pub type ExtractTo = std::sync::Arc<dyn Fn(&Path) + Send + Sync>;

pub type Prepare<'a> = &'a mut dyn FnMut(&mut dyn FnMut(f64) -> bool) -> Result<(), String>;

/// Run the platform drag for these files (blocks until the drop or the cancel). The files need not exist yet:
/// `prepare` makes them when they are dropped.
pub fn drag_files(files: &[PathBuf], prepare: Prepare, extract_to: ExtractTo) -> Result<Outcome, String> {
    if files.is_empty() {
        return Ok(Outcome::Cancelled);
    }
    #[cfg(target_os = "linux")]
    return imp::drag_files(files, prepare, extract_to);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = extract_to;
        imp::drag_files(files, prepare)
    }
}

#[cfg(windows)]
#[path = "drag_windows.rs"]
mod imp;

#[cfg(target_os = "linux")]
#[path = "drag_x11.rs"]
mod imp;

#[cfg(not(any(windows, target_os = "linux")))]
mod imp {
    pub fn drag_files(_: &[std::path::PathBuf], _: super::Prepare) -> Result<super::Outcome, String> {
        Err("Dragging files out is not available on this system; use Extract.".into())
    }
}

/// Where `sloot x` writes the archive path `p` (below its output folder): on Windows, names it cannot hold
/// (`12:00.log`, `aux.c`, a trailing dot) are rewritten with `_`.
pub fn disk_path(p: &str) -> String {
    p.split('/').filter(|c| !c.is_empty()).map(|c| disk_name(c, cfg!(windows))).collect::<Vec<_>>().join("/")
}

/// A copy of `disk_name` in sloot's `src/archive/read.rs`: keep the two in step.
fn disk_name(c: &str, windows: bool) -> String {
    if !windows {
        return c.to_string();
    }
    let mut s: String = c.chars().map(|x| if x < ' ' || "\\:<>\"|?*".contains(x) { '_' } else { x }).collect();
    let kept = s.trim_end_matches(['.', ' ']).len();
    if kept < s.len() {
        let tail = s.len() - kept;
        s.truncate(kept);
        s.extend(std::iter::repeat_n('_', tail));
    }
    // device names open the device whatever the extension
    let stem = s.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    let numbered = (stem.starts_with("COM") || stem.starts_with("LPT")) && matches!(stem.get(3..), Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "\u{b9}" | "\u{b2}" | "\u{b3}"));
    if numbered || matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
        s.insert(0, '_');
    }
    s
}

/// Two dragged rows that would land on one name on Windows (they differ only in case, or only in characters
/// Windows rewrites): `sloot x` numbers the second (` (2)`), so the drag could not name it. The first such row.
pub fn name_clash(paths: &[String]) -> Option<&str> {
    if !cfg!(windows) {
        return None;
    }
    let mut seen = std::collections::HashSet::new();
    paths.iter().find(|p| !seen.insert(disk_path(p).to_lowercase())).map(|p| p.as_str())
}

/// `file://` URI of an absolute path, percent-encoded (RFC 8089; what file managers expect in text/uri-list).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn file_uri(p: &Path) -> String {
    let s = p.to_string_lossy();
    let mut o = String::from("file://");
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"/-_.~".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

/// Decode a `file://` URI (e.g. from XDS `XdndDirectSave0`) into a local path.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn parse_file_uri(uri: &str) -> Option<PathBuf> {
    let s = uri.trim_end_matches(['\r', '\n', '\0']).strip_prefix("file://")?;
    let s = s.strip_prefix("localhost").unwrap_or(s);
    if !s.starts_with('/') {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |b: u8| match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                b'A'..=b'F' => Some(b - b'A' + 10),
                _ => None,
            };
            if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Some(PathBuf::from(std::ffi::OsString::from_vec(out)))
    }
    #[cfg(not(unix))]
    {
        Some(PathBuf::from(String::from_utf8_lossy(&out).into_owned()))
    }
}

#[cfg(test)]
mod tests {
    /// Dragged rows are named as `sloot x` writes them.
    #[test]
    fn drag_names_follow_sloot() {
        use super::{disk_path, name_clash};
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        if cfg!(windows) {
            assert_eq!(disk_path("logs/12:00.log"), "logs/12_00.log");
            assert_eq!(disk_path("src/aux.c"), "src/_aux.c");
            assert_eq!(disk_path("notes./"), "notes_");
            assert_eq!(name_clash(&v(&["a/Make", "a/make"])), Some("a/make"));
            assert_eq!(name_clash(&v(&["a/x:y", "a/x_y"])), Some("a/x_y"));
        } else {
            assert_eq!(disk_path("logs/12:00.log"), "logs/12:00.log");
            assert_eq!(name_clash(&v(&["a/Make", "a/make"])), None);
        }
        assert_eq!(disk_path("a/b.txt"), "a/b.txt");
        assert_eq!(name_clash(&v(&["a/b.txt", "a/c.txt"])), None);
    }

    use super::*;

    /// A drag folder with a file still open is kept (Windows), and goes once nothing is open.
    #[test]
    fn a_folder_in_use_is_kept() {
        let d = std::env::temp_dir().join(format!("sloot-gui-drag-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("a.txt"), b"a").unwrap();
        std::fs::write(d.join("b.txt"), b"b").unwrap();
        let open = std::fs::File::open(d.join("b.txt")).unwrap();
        if cfg!(windows) {
            assert!(!super::remove_if_unused(&d));
            assert!(d.join("a.txt").exists());
        }
        drop(open);
        assert!(super::remove_if_unused(&d));
        assert!(!d.exists());
    }

    #[test]
    fn uri_escapes() {
        assert_eq!(file_uri(Path::new("/tmp/a b/ü#1.txt")), "file:///tmp/a%20b/%C3%BC%231.txt");
        assert_eq!(parse_file_uri("file:///tmp/a%20b/%C3%BC%231.txt\r\n"), Some(PathBuf::from("/tmp/a b/ü#1.txt")));
        assert_eq!(parse_file_uri("file://localhost/home/u/Desktop/sloot-drop"), Some(PathBuf::from("/home/u/Desktop/sloot-drop")));
        assert_eq!(parse_file_uri("http://example.com/a"), None);
    }

    #[test]
    fn own_files_recognised() {
        let d = new_temp().unwrap();
        let f = d.join("x.txt");
        std::fs::write(&f, b"x").unwrap();
        assert!(is_ours(&f));
        assert!(!is_ours(Path::new("/definitely/not/ours")));
        let _ = std::fs::remove_dir_all(d);
    }
}
