//! Dragging files out of the window into the file manager (or any other drop target).
//!
//! The files are real files in a temporary folder (unpacked there first by `sloot x --only=...`); the platform drag
//! hands their paths to the drop target, which copies them. Windows: OLE `DoDragDrop` with a `CF_HDROP` data object.
//! Linux: the X11 drag-and-drop protocol (XDND) with a `text/uri-list`, on a connection of its own (on a Wayland
//! session the window runs through XWayland for this, see `main.rs`).
//!
//! The drag starts when the files are ready. If the mouse button was let go in the meantime, the files are dropped
//! where the pointer is.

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

/// Remove what earlier sessions left (their drops are long done). Folders of this process are kept.
pub fn clean_old() {
    let me = format!("{}-", std::process::id());
    if let Ok(rd) = std::fs::read_dir(temp_root()) {
        for e in rd.flatten() {
            if !e.file_name().to_string_lossy().starts_with(&me) {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
}

/// True for a path inside the drag folder: a drag that ended on this very window must not start a new archive.
pub fn is_ours(p: &Path) -> bool {
    let root = temp_root();
    p.starts_with(&root) || std::fs::canonicalize(p).ok().zip(std::fs::canonicalize(&root).ok()).is_some_and(|(a, b)| a.starts_with(b))
}

/// Run the platform drag for these files (blocks until the drop or the cancel).
pub fn drag_files(files: &[PathBuf]) -> Result<Outcome, String> {
    if files.is_empty() {
        return Ok(Outcome::Cancelled);
    }
    imp::drag_files(files)
}

#[cfg(windows)]
#[path = "drag_windows.rs"]
mod imp;

#[cfg(target_os = "linux")]
#[path = "drag_x11.rs"]
mod imp;

#[cfg(not(any(windows, target_os = "linux")))]
mod imp {
    pub fn drag_files(_: &[std::path::PathBuf]) -> Result<super::Outcome, String> {
        Err("Dragging files out is not available on this system; use Extract.".into())
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_escapes() {
        assert_eq!(file_uri(Path::new("/tmp/a b/ü#1.txt")), "file:///tmp/a%20b/%C3%BC%231.txt");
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
