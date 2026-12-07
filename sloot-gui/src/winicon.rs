//! Windows: title bar and taskbar icons from the exe's resource (../sloot/assets/sloot.rc: 1 = the sloot archive
//! icon), loaded at the sizes the window asks for at its DPI (a single bitmap handed over with eframe's `with_icon`
//! is scaled by Windows and looks soft). Title bars are kept light or dark like the app here too: winit only sets a
//! flag, which a window already on screen does not show (extra windows kept the system's dark title bar in the light
//! theme).
#![allow(unsafe_code)]

use std::sync::Mutex;

#[link(name = "user32")]
unsafe extern "system" {
    fn GetDpiForWindow(hwnd: isize) -> u32;
    fn GetSystemMetricsForDpi(index: i32, dpi: u32) -> i32;
    fn LoadImageW(inst: isize, name: *const u16, kind: u32, cx: i32, cy: i32, flags: u32) -> isize;
    fn SendMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn GetActiveWindow() -> isize;
}
#[link(name = "dwmapi")]
unsafe extern "system" {
    fn DwmSetWindowAttribute(hwnd: isize, attr: u32, value: *const i32, size: u32) -> i32;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> isize;
}

/// Title bars already set, and whether to dark.
static BARS: Mutex<Vec<(isize, bool)>> = Mutex::new(Vec::new());

fn title_bars(wins: &[isize], dark: bool) {
    let mut bars = BARS.lock().unwrap_or_else(|e| e.into_inner());
    bars.retain(|(h, _)| wins.contains(h));
    for &h in wins {
        if bars.iter().any(|&b| b == (h, dark)) {
            continue;
        }
        bars.retain(|(b, _)| *b != h);
        bars.push((h, dark));
        let value = dark as i32;
        // SAFETY: plain Win32 calls on this thread's own window; `value` lives through the call
        unsafe {
            DwmSetWindowAttribute(h, 20, &value, 4); // DWMWA_USE_IMMERSIVE_DARK_MODE
            // draw the title bar again: WM_NCACTIVATE, the other state and then the true one
            let active = (GetActiveWindow() == h) as usize;
            SendMessageW(h, 0x0086, 1 - active, 0);
            SendMessageW(h, 0x0086, active, 0);
        }
    }
}

/// Windows already given an icon.
static DONE: Mutex<Vec<isize>> = Mutex::new(Vec::new());

fn set(hwnd: isize) {
    // SAFETY: plain Win32 calls on this thread's own window; the icon handles stay with the window for its life
    unsafe {
        let dpi = GetDpiForWindow(hwnd).max(96);
        let inst = GetModuleHandleW(std::ptr::null());
        // SM_CXSMICON = 49 (title bar, ICON_SMALL = 0), SM_CXICON = 11 (taskbar, alt-tab, ICON_BIG = 1)
        for (metric, which) in [(49, 0usize), (11, 1usize)] {
            let n = GetSystemMetricsForDpi(metric, dpi).max(16);
            let icon = LoadImageW(inst, 1usize as *const u16, 1, n, n, 0);
            if icon != 0 {
                SendMessageW(hwnd, 0x0080, which, icon); // WM_SETICON
            }
        }
    }
}

/// Give windows that have no icon yet the sloot icon, leaving the others alone (a Working window opened while the main
/// window was not drawing frames had none).
pub fn sync_new(dark: bool) {
    let wins = crate::tray::windows();
    title_bars(&wins, dark);
    let mut done = DONE.lock().unwrap_or_else(|e| e.into_inner());
    for h in wins {
        if !done.contains(&h) {
            set(h);
            done.push(h);
        }
    }
}

/// Give every window of this thread its icon and title bar colour (cheap when nothing changed: call once a frame).
pub fn sync(dark: bool) {
    let wins = crate::tray::windows();
    title_bars(&wins, dark);
    let mut done = DONE.lock().unwrap_or_else(|e| e.into_inner());
    done.retain(|h| wins.contains(h));
    for h in wins {
        if !done.contains(&h) {
            set(h);
            done.push(h);
        }
    }
}
