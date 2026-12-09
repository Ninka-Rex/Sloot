//! File system metadata beyond size and modification time: creation time, attributes, NTFS security.
//!
//! - Windows attributes (read-only, hidden, system, archive, ...) and Unix mode bits are stored for every entry
//!   (`Entry::attrs`) and set again on unpacking.
//! - Creation time is stored for every entry (Windows; on Unix the birth time when the file system has one). `fsx`
//!   reads and sets the times.
//! - NTFS security descriptors (owner, group, access list) are stored only when asked (`--acl`, like rar -ow) and
//!   set again only when asked: restoring an owner needs the right privileges, and a foreign access list can lock
//!   the user out of their own files. Descriptors are kept once per distinct value in the index.

use std::path::Path;

#[cfg(windows)]
mod win {
    #[link(name = "advapi32")]
    extern "system" {
        pub fn GetFileSecurityW(name: *const u16, info: u32, sd: *mut u8, len: u32, needed: *mut u32) -> i32;
        pub fn SetFileSecurityW(name: *const u16, info: u32, sd: *const u8) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        pub fn SetFileAttributesW(name: *const u16, attrs: u32) -> i32;
    }
    /// Parts of a security descriptor: owner, group, access list.
    pub const OWNER: u32 = 1;
    pub const GROUP: u32 = 2;
    pub const DACL: u32 = 4;
    pub fn wide(p: &std::path::Path) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    }
}

/// The security descriptor of `p` (self-relative: owner, group, access list), if the platform has one.
pub fn security(p: &Path) -> Option<Vec<u8>> {
    #[cfg(windows)]
    unsafe {
        use win::{DACL, GROUP, OWNER};
        let w = win::wide(p);
        let mut need = 0u32;
        win::GetFileSecurityW(w.as_ptr(), OWNER | GROUP | DACL, std::ptr::null_mut(), 0, &mut need);
        if need == 0 || need > 1 << 20 {
            return None;
        }
        let mut b = vec![0u8; need as usize];
        if win::GetFileSecurityW(w.as_ptr(), OWNER | GROUP | DACL, b.as_mut_ptr(), need, &mut need) == 0 {
            return None;
        }
        b.truncate(need as usize);
        Some(b)
    }
    #[cfg(not(windows))]
    {
        let _ = p;
        None
    }
}

/// Set a stored descriptor: owner + group + access list, or the access list alone when the owner may not be set.
pub fn set_security(p: &Path, sd: &[u8]) -> bool {
    #[cfg(windows)]
    unsafe {
        use win::{DACL, GROUP, OWNER};
        let w = win::wide(p);
        win::SetFileSecurityW(w.as_ptr(), OWNER | GROUP | DACL, sd.as_ptr()) != 0 || win::SetFileSecurityW(w.as_ptr(), DACL, sd.as_ptr()) != 0
    }
    #[cfg(not(windows))]
    {
        let _ = (p, sd);
        false
    }
}

/// Let an existing file be written over: clear read-only (and, on Windows, hidden and system, which also stop a
/// plain overwrite). The archive's attributes are set again after writing.
pub fn make_writable(p: &Path) -> bool {
    #[cfg(windows)]
    unsafe {
        win::SetFileAttributesW(win::wide(p).as_ptr(), 0x80) != 0 // FILE_ATTRIBUTE_NORMAL
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let Ok(md) = std::fs::metadata(p) else { return false };
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(md.permissions().mode() | 0o200)).is_ok()
    }
}

/// Attributes / mode bits after the contents and times are written (read-only last, or the times could not be set).
pub fn set_attrs(p: &Path, attrs: u64) {
    #[cfg(windows)]
    unsafe {
        // read-only, hidden, system, archive, not-content-indexed; the others (compressed, sparse, ...) are not
        // plain attributes
        let a = (attrs as u32) & (0x1 | 0x2 | 0x4 | 0x20 | 0x2000);
        if a != 0x20 && a != 0 {
            win::SetFileAttributesW(win::wide(p).as_ptr(), a);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if attrs != 0 {
            // without set-user-id / set-group-id: an archive from somebody else must not create programs that run as
            // whoever unpacked it
            let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode((attrs & 0o1777) as u32));
        }
    }
}

/// Read a line from the terminal without echoing it (a password).
pub fn read_secret(prompt: &str) -> std::io::Result<zeroize::Zeroizing<String>> {
    use std::io::Write;
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    #[cfg(windows)]
    let restore = unsafe {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetStdHandle(n: u32) -> *mut core::ffi::c_void;
            fn GetConsoleMode(h: *mut core::ffi::c_void, m: *mut u32) -> i32;
            fn SetConsoleMode(h: *mut core::ffi::c_void, m: u32) -> i32;
        }
        let h = GetStdHandle(-10i32 as u32); // STD_INPUT_HANDLE
        let mut m = 0u32;
        if GetConsoleMode(h, &mut m) != 0 {
            SetConsoleMode(h, m & !0x4); // ENABLE_ECHO_INPUT off
            Some((h, m))
        } else {
            None
        }
    };
    #[cfg(unix)]
    let restore = std::process::Command::new("stty").arg("-echo").stdin(std::process::Stdio::inherit()).status().ok().filter(|s| s.success()).map(|_| ());
    // room up front: a string that grows leaves its old copy behind
    let mut s = zeroize::Zeroizing::new(String::with_capacity(1024));
    let r = std::io::stdin().read_line(&mut s);
    #[cfg(windows)]
    if let Some((h, m)) = restore {
        unsafe {
            #[link(name = "kernel32")]
            extern "system" {
                fn SetConsoleMode(h: *mut core::ffi::c_void, m: u32) -> i32;
            }
            SetConsoleMode(h, m);
        }
    }
    #[cfg(unix)]
    if restore.is_some() {
        let _ = std::process::Command::new("stty").arg("echo").stdin(std::process::Stdio::inherit()).status();
    }
    say!();
    r?;
    let n = s.trim_end_matches(['\r', '\n']).len();
    s.truncate(n);
    Ok(s)
}
