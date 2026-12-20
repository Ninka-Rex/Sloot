//! File system features beyond plain files and folders (format 94): symbolic links and junctions, hard links, NTFS
//! file streams, exact times and access times.
//!
//! - A symbolic link or junction is stored as a link (its target), not as what it points to (`Link`). On Windows
//!   making a symbolic link needs Developer Mode or the right to create them; a junction does not.
//! - Hard links: two names of one file are found by the file's identity (`link_id`) and the second is stored as a
//!   link to the first, with its data as well (deduplication makes that free), so it can still be unpacked alone.
//! - NTFS file streams (alternate data streams) are extra named data of a file, such as `Zone.Identifier`, the mark
//!   Windows puts on downloaded files. Only Windows has them.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Link kinds as the index stores them (never renumber).
pub const SYMLINK_FILE: u8 = 1;
pub const SYMLINK_DIR: u8 = 2;
pub const JUNCTION: u8 = 3;
pub const HARD: u8 = 4;

/// What a stored link is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub kind: u8,
    /// symbolic link: the target as the link holds it, with `/` between names whatever the system (Windows'
    /// backslashes are turned into `/` when stored and back when the link is made); junction: the target folder;
    /// `inside` set: an archive path
    /// (the target was below the archived folder: it is recreated below the output folder). Hard link: the archive
    /// path of the entry this one shares its data with.
    pub target: String,
    pub inside: bool,
}

/// Milliseconds from 1601-01-01 (the first time Windows has) to 1970-01-01. Entries keep their times from 1601, so a
/// file dated 1970-01-01 00:00 (what reproducible builds and some tools give) or earlier keeps its date: from 1970,
/// 0 was the date and "no time" at once, and earlier dates were dropped.
pub const MS_1601_TO_1970: u64 = 11_644_473_600_000;

/// 1601-01-01 00:00 UTC, where entry times count from.
fn base() -> Option<SystemTime> {
    UNIX_EPOCH.checked_sub(Duration::from_millis(MS_1601_TO_1970))
}

/// (milliseconds since 1601, nanoseconds past those) of a time, or zeros when there is none (or it is before 1601).
pub fn time_parts(t: Option<SystemTime>) -> (u64, u32) {
    match t.zip(base()).and_then(|(t, b)| t.duration_since(b).ok()) {
        Some(d) => (d.as_millis() as u64, d.subsec_nanos() % 1_000_000),
        None => (0, 0),
    }
}

/// `s` as Windows compares names, without regard to case: letter by letter (`str::to_lowercase` makes a capital
/// sigma at the end of a word `ς`, so `ΟΔΟΣ` and `οδοσ`, one file on NTFS, would differ).
pub fn fold_case(s: &str) -> String {
    s.chars().flat_map(char::to_lowercase).collect()
}

/// Maximum UTF-8 byte length of a single path component in `dir` on Unix (None on Windows).
/// On Linux, queries `pathconf(_PC_NAME_MAX)` on `dir` or its nearest existing ancestor, which returns 143 on
/// eCryptfs (encrypted home folders) and 255 on ext4 / btrfs / tmpfs.
pub fn name_max(dir: &Path) -> Option<usize> {
    #[cfg(windows)]
    {
        let _ = dir;
        None
    }
    #[cfg(not(windows))]
    {
        #[cfg(target_os = "linux")]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            extern "C" {
                fn pathconf(path: *const std::ffi::c_char, name: std::ffi::c_int) -> std::ffi::c_long;
            }
            const PC_NAME_MAX: std::ffi::c_int = 3;
            let mut cur = Some(dir);
            while let Some(p) = cur {
                let q = if p.as_os_str().is_empty() { Path::new(".") } else { p };
                if q.exists() {
                    if let Ok(c) = CString::new(q.as_os_str().as_bytes()) {
                        // SAFETY: `c` is a valid NUL-terminated path string.
                        let n = unsafe { pathconf(c.as_ptr(), PC_NAME_MAX) };
                        if n > 0 {
                            return Some((n as usize).clamp(32, 4096));
                        }
                    }
                    break;
                }
                cur = p.parent();
            }
        }
        Some(255)
    }
}

/// The time `time_parts` split, or None for zero (not stored).
pub fn time_of(ms: u64, ns: u32) -> Option<SystemTime> {
    if ms == 0 && ns == 0 {
        return None;
    }
    base()?.checked_add(Duration::from_millis(ms) + Duration::from_nanos(ns.min(999_999) as u64))
}

/// Set the times of `p` that are given (a folder too); the others are left as they are.
pub fn set_times(p: &Path, modified: Option<SystemTime>, created: Option<SystemTime>, accessed: Option<SystemTime>, dir: bool) {
    let mut t = std::fs::FileTimes::new();
    if let Some(m) = modified {
        t = t.set_modified(m);
    }
    if let Some(a) = accessed {
        t = t.set_accessed(a);
    }
    #[cfg(windows)]
    if let Some(c) = created {
        use std::os::windows::fs::FileTimesExt;
        t = t.set_created(c);
    }
    #[cfg(not(windows))]
    let _ = created;
    if let Ok(f) = open_for_times(p, dir) {
        let _ = f.set_times(t);
    }
}

/// A handle that may set the times of `p`, whatever its read-only flag (Windows: only the right to change
/// attributes is asked for, so a read-only file or a folder opens too).
fn open_for_times(p: &Path, dir: bool) -> std::io::Result<std::fs::File> {
    #[cfg(windows)]
    {
        let _ = dir;
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_WRITE_ATTRIBUTES; FILE_FLAG_BACKUP_SEMANTICS (folders)
        std::fs::File::options().access_mode(0x100).custom_flags(0x0200_0000).open(p)
    }
    // (Unix sets times through a handle opened for reading: the owner may)
    #[cfg(not(windows))]
    {
        let _ = dir;
        std::fs::File::open(p)
    }
}

#[cfg(windows)]
mod win {
    pub type Handle = *mut core::ffi::c_void;
    pub const INVALID: Handle = -1isize as Handle;

    #[repr(C)]
    pub struct FindData {
        pub attrs: u32,
        pub times: [u32; 6],
        pub size_high: u32,
        pub size_low: u32,
        pub reserved0: u32, // the reparse tag of a reparse point
        pub reserved1: u32,
        pub name: [u16; 260],
        pub alt: [u16; 14],
    }

    #[repr(C)]
    pub struct StreamData {
        pub size: i64,
        pub name: [u16; 296],
    }

    #[repr(C)]
    pub struct ByHandle {
        pub attrs: u32,
        pub times: [u32; 6],
        pub volume: u32,
        pub size_high: u32,
        pub size_low: u32,
        pub links: u32,
        pub index_high: u32,
        pub index_low: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn FindFirstFileW(name: *const u16, data: *mut FindData) -> Handle;
        pub fn FindFirstStreamW(name: *const u16, level: u32, data: *mut StreamData, flags: u32) -> Handle;
        pub fn FindNextStreamW(h: Handle, data: *mut StreamData) -> i32;
        pub fn FindClose(h: Handle) -> i32;
        pub fn GetFileInformationByHandle(h: Handle, info: *mut ByHandle) -> i32;
        pub fn DeviceIoControl(h: Handle, code: u32, inb: *const u8, inl: u32, outb: *mut u8, outl: u32, ret: *mut u32, ov: *mut core::ffi::c_void) -> i32;
    }

    pub fn wide(p: &std::path::Path) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    }

    pub const TAG_SYMLINK: u32 = 0xA000_000C;
    pub const TAG_MOUNT_POINT: u32 = 0xA000_0003;
}

/// A link's target as it is written to the index: Windows' `\\?\` prefix taken off an ordinary drive path (a
/// junction's target reads back with it).
pub fn plain_target(t: &Path) -> Option<String> {
    let s = t.to_str()?;
    Some(match (s.strip_prefix(r"\\?\UNC\"), s.strip_prefix(r"\\?\")) {
        (Some(r), _) => format!(r"\\{r}"),
        (None, Some(r)) if r.as_bytes().get(1) == Some(&b':') => r.to_string(),
        _ => s.to_string(),
    })
}

/// The link at `p` (`md`: its own metadata, not its target's): kind and target. Err: a link that cannot be stored
/// (a kind sloot does not know, or a target that is not valid text), with the reason.
pub fn read_link(p: &Path, md: &std::fs::Metadata) -> Result<Link, String> {
    let target = std::fs::read_link(p).map_err(|e| e.to_string())?;
    let target = plain_target(&target).ok_or("its target is not valid text")?;
    let target = if cfg!(windows) { target.replace('\\', "/") } else { target };
    #[cfg(windows)]
    let kind = {
        use std::os::windows::fs::FileTypeExt;
        let mut d: win::FindData = unsafe { std::mem::zeroed() };
        let h = unsafe { win::FindFirstFileW(win::wide(p).as_ptr(), &mut d) };
        if h == win::INVALID {
            return Err(std::io::Error::last_os_error().to_string());
        }
        unsafe { win::FindClose(h) };
        match d.reserved0 {
            win::TAG_MOUNT_POINT => JUNCTION,
            win::TAG_SYMLINK if md.file_type().is_symlink_dir() => SYMLINK_DIR,
            win::TAG_SYMLINK => SYMLINK_FILE,
            t => return Err(format!("a kind of link sloot does not store (tag {t:08X})")),
        }
    };
    #[cfg(not(windows))]
    let kind = {
        let _ = md;
        if std::fs::metadata(p).is_ok_and(|m| m.is_dir()) { SYMLINK_DIR } else { SYMLINK_FILE }
    };
    Ok(Link { kind, target, inside: false })
}

/// Make a link of `kind` at `p` to `target` (`/` between names, as stored). Something already at `p` is not
/// replaced: the caller decides.
pub fn make_link(p: &Path, kind: u8, target: &str) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let native = target.replace('/', "\\");
        let target = Path::new(&native);
        match kind {
            SYMLINK_FILE => std::os::windows::fs::symlink_file(target, p),
            SYMLINK_DIR => std::os::windows::fs::symlink_dir(target, p),
            JUNCTION => make_junction(p, target),
            _ => Err(std::io::Error::other("not a link kind")),
        }
    }
    #[cfg(not(windows))]
    {
        match kind {
            SYMLINK_FILE | SYMLINK_DIR | JUNCTION => std::os::unix::fs::symlink(Path::new(target), p),
            _ => Err(std::io::Error::other("not a link kind")),
        }
    }
}

/// A junction (a folder that leads to another folder on a local drive; no special right needed).
#[cfg(windows)]
fn make_junction(p: &Path, target: &Path) -> std::io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    let t = plain_target(target).ok_or_else(|| std::io::Error::other("target is not valid text"))?;
    if !Path::new(&t).is_absolute() {
        return Err(std::io::Error::other("a junction needs a full path"));
    }
    let sub: Vec<u16> = format!(r"\??\{t}").encode_utf16().collect();
    let print: Vec<u16> = t.encode_utf16().collect();
    let path_bytes = (sub.len() + 1 + print.len() + 1) * 2;
    if path_bytes + 16 > 16 * 1024 {
        return Err(std::io::Error::other("target too long for a junction"));
    }
    let mut b: Vec<u8> = Vec::with_capacity(16 + path_bytes);
    b.extend_from_slice(&win::TAG_MOUNT_POINT.to_le_bytes());
    b.extend_from_slice(&((8 + path_bytes) as u16).to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes()); // substitute name at 0
    b.extend_from_slice(&((sub.len() * 2) as u16).to_le_bytes());
    b.extend_from_slice(&(((sub.len() + 1) * 2) as u16).to_le_bytes()); // print name after it and its NUL
    b.extend_from_slice(&((print.len() * 2) as u16).to_le_bytes());
    for c in sub.iter().chain(&[0]).chain(&print).chain(&[0]) {
        b.extend_from_slice(&c.to_le_bytes());
    }
    std::fs::create_dir(p)?;
    // FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS
    let r = std::fs::File::options().write(true).custom_flags(0x0020_0000 | 0x0200_0000).open(p).and_then(|f| {
        let mut ret = 0u32;
        // FSCTL_SET_REPARSE_POINT
        let ok = unsafe { win::DeviceIoControl(f.as_raw_handle() as win::Handle, 0x0009_00A4, b.as_ptr(), b.len() as u32, std::ptr::null_mut(), 0, &mut ret, std::ptr::null_mut()) };
        if ok == 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
    });
    if r.is_err() {
        let _ = std::fs::remove_dir(p);
    }
    r
}

/// The identity of an open file that has more than one name (hard links): (volume, file number). None: one name.
pub fn link_id(f: &std::fs::File) -> Option<(u64, u64)> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        let mut i: win::ByHandle = unsafe { std::mem::zeroed() };
        if unsafe { win::GetFileInformationByHandle(f.as_raw_handle() as win::Handle, &mut i) } == 0 || i.links < 2 {
            return None;
        }
        Some((i.volume as u64, (i.index_high as u64) << 32 | i.index_low as u64))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = f.metadata().ok()?;
        (m.nlink() > 1).then(|| (m.dev(), m.ino()))
    }
}

/// The NTFS file streams of `p` other than its main data: (name, size). Empty elsewhere than Windows.
pub fn streams(p: &Path) -> Vec<(String, u64)> {
    #[cfg(windows)]
    {
        let mut out = Vec::new();
        let mut d: win::StreamData = unsafe { std::mem::zeroed() };
        let h = unsafe { win::FindFirstStreamW(win::wide(p).as_ptr(), 0, &mut d, 0) };
        if h == win::INVALID {
            return out;
        }
        loop {
            let n = d.name.iter().position(|&c| c == 0).unwrap_or(d.name.len());
            // ":name:$DATA"; the main data is "::$DATA"
            if let Ok(s) = String::from_utf16(&d.name[..n]) {
                if let Some(name) = s.strip_prefix(':').and_then(|r| r.strip_suffix(":$DATA")) {
                    if !name.is_empty() {
                        out.push((name.to_string(), d.size.max(0) as u64));
                    }
                }
            }
            if unsafe { win::FindNextStreamW(h, &mut d) } == 0 {
                break;
            }
        }
        unsafe { win::FindClose(h) };
        out
    }
    #[cfg(not(windows))]
    {
        let _ = p;
        Vec::new()
    }
}

/// The path of stream `name` of `p` (`file:name`, as Windows opens it).
pub fn stream_path(p: &Path, name: &str) -> PathBuf {
    let mut s = p.as_os_str().to_os_string();
    s.push(":");
    s.push(name);
    PathBuf::from(s)
}

/// Can a stream name be written safely? (No path separators or second colon: it must stay a stream of its file.)
pub fn stream_name_ok(name: &str) -> bool {
    !name.is_empty() && !name.contains(['/', '\\', ':', '\0'])
}

/// The "downloaded from the internet" mark of a file (its Zone.Identifier stream), if it has one.
pub fn zone_of(p: &Path) -> Option<Vec<u8>> {
    if cfg!(windows) {
        std::fs::read(stream_path(p, "Zone.Identifier")).ok().filter(|z| !z.is_empty() && z.len() < 64 << 10)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_split_and_join_exactly() {
        let t = UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_700);
        let (ms, ns) = time_parts(Some(t));
        assert_eq!((ms, ns), (MS_1601_TO_1970 + 1_700_000_000_123, 456_700));
        assert_eq!(time_of(ms, ns), Some(t));
        assert_eq!(time_parts(None), (0, 0));
        assert_eq!(time_of(0, 0), None);
        // 1970-01-01 00:00 itself and a time before it are times too, not "none"
        assert_eq!(time_parts(Some(UNIX_EPOCH)), (MS_1601_TO_1970, 0));
        assert_eq!(time_of(MS_1601_TO_1970, 0), Some(UNIX_EPOCH));
        let old = UNIX_EPOCH - Duration::new(315_619_200, 500_000_000);
        assert_eq!(time_of(time_parts(Some(old)).0, time_parts(Some(old)).1), Some(old));
    }

    #[test]
    fn link_targets_lose_the_long_path_prefix() {
        assert_eq!(plain_target(Path::new(r"\\?\C:\x\y")).unwrap(), r"C:\x\y");
        assert_eq!(plain_target(Path::new(r"\\?\UNC\srv\s")).unwrap(), r"\\srv\s");
        assert_eq!(plain_target(Path::new(r"..\rel")).unwrap(), r"..\rel");
        assert!(stream_name_ok("Zone.Identifier") && !stream_name_ok("a:b") && !stream_name_ok("../x") && !stream_name_ok(""));
    }

    /// Links, junctions, hard links and streams as this system makes them (what it cannot make is skipped).
    #[test]
    fn links_and_streams_round_trip() {
        let dir = std::env::temp_dir().join(format!("sloot-fsx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("folder")).unwrap();
        std::fs::write(dir.join("folder").join("f.txt"), b"data").unwrap();
        // hard link: the same identity under both names
        std::fs::hard_link(dir.join("folder").join("f.txt"), dir.join("h.txt")).unwrap();
        let a = link_id(&std::fs::File::open(dir.join("h.txt")).unwrap());
        let b = link_id(&std::fs::File::open(dir.join("folder").join("f.txt")).unwrap());
        assert!(a.is_some() && a == b);
        std::fs::write(dir.join("one.txt"), b"x").unwrap();
        assert_eq!(link_id(&std::fs::File::open(dir.join("one.txt")).unwrap()), None);
        // a symbolic link to a file (Windows may not allow it: then it is not tested)
        if make_link(&dir.join("s.txt"), SYMLINK_FILE, "folder/f.txt").is_ok() {
            let md = std::fs::symlink_metadata(dir.join("s.txt")).unwrap();
            let l = read_link(&dir.join("s.txt"), &md).unwrap();
            assert_eq!(l.kind, SYMLINK_FILE);
            assert_eq!(l.target, "folder/f.txt");
            assert_eq!(std::fs::read(dir.join("s.txt")).unwrap(), b"data");
        }
        if cfg!(windows) {
            let abs = std::fs::canonicalize(dir.join("folder")).unwrap();
            let abs = plain_target(&abs).unwrap().replace('\\', "/");
            make_link(&dir.join("j"), JUNCTION, &abs).unwrap();
            let md = std::fs::symlink_metadata(dir.join("j")).unwrap();
            assert!(md.file_type().is_symlink());
            let l = read_link(&dir.join("j"), &md).unwrap();
            assert_eq!(l.kind, JUNCTION);
            assert_eq!(l.target, abs);
            assert_eq!(std::fs::read(dir.join("j").join("f.txt")).unwrap(), b"data");
            // a stream
            std::fs::write(stream_path(&dir.join("one.txt"), "note"), b"hidden").unwrap();
            assert_eq!(streams(&dir.join("one.txt")), [("note".to_string(), 6)]);
            assert_eq!(std::fs::read(dir.join("one.txt")).unwrap(), b"x");
            let _ = std::fs::remove_dir(dir.join("j"));
        } else {
            assert!(streams(&dir.join("one.txt")).is_empty());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
