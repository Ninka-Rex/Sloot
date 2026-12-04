//! Windows: title bar and taskbar icons from the exe's resources (../sloot/assets/sloot.rc: 1 = the sloot archive
//! icon, 2 = the same with a padlock), loaded at the sizes the window asks for at its DPI (a single bitmap handed
//! over with eframe's `with_icon` is scaled by Windows and looks soft). Every window gets icon 1; the main window
//! gets icon 2 while the open archive is encrypted.
#![allow(unsafe_code)]

use std::sync::Mutex;

#[link(name = "user32")]
unsafe extern "system" {
    fn GetDpiForWindow(hwnd: isize) -> u32;
    fn GetSystemMetricsForDpi(index: i32, dpi: u32) -> i32;
    fn LoadImageW(inst: isize, name: *const u16, kind: u32, cx: i32, cy: i32, flags: u32) -> isize;
    fn SendMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> isize;
}

/// Windows already given an icon, and which one.
static DONE: Mutex<Vec<(isize, u16)>> = Mutex::new(Vec::new());

fn set(hwnd: isize, id: u16) {
    // SAFETY: plain Win32 calls on this thread's own window; the icon handles stay with the window for its life
    unsafe {
        let dpi = GetDpiForWindow(hwnd).max(96);
        let inst = GetModuleHandleW(std::ptr::null());
        // SM_CXSMICON = 49 (title bar, ICON_SMALL = 0), SM_CXICON = 11 (taskbar, alt-tab, ICON_BIG = 1)
        for (metric, which) in [(49, 0usize), (11, 1usize)] {
            let n = GetSystemMetricsForDpi(metric, dpi).max(16);
            let icon = LoadImageW(inst, id as usize as *const u16, 1, n, n, 0);
            if icon != 0 {
                SendMessageW(hwnd, 0x0080, which, icon); // WM_SETICON
            }
        }
    }
}

/// Give windows that have no icon yet the plain one, leaving the others alone (a Working window opened while the main
/// window was not drawing frames had none).
pub fn sync_new() {
    let wins = crate::tray::windows();
    let mut done = DONE.lock().unwrap_or_else(|e| e.into_inner());
    for h in wins {
        if !done.iter().any(|(d, _)| *d == h) {
            set(h, 1);
            done.push((h, 1));
        }
    }
}

/// Give every window of this thread its icon (cheap when nothing changed: call once a frame).
pub fn sync(main_locked: bool) {
    let main = crate::tray::main_window();
    let wins = crate::tray::windows();
    let mut done = DONE.lock().unwrap_or_else(|e| e.into_inner());
    done.retain(|(h, _)| wins.contains(h));
    for h in wins {
        let id = if h == main && main_locked { 2 } else { 1 };
        match done.iter_mut().find(|(d, _)| *d == h) {
            Some(d) if d.1 == id => {}
            Some(d) => {
                set(h, id);
                d.1 = id;
            }
            None => {
                set(h, id);
                done.push((h, id));
            }
        }
    }
}
