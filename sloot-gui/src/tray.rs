//! Windows: minimize to the notification area ("tray").
//!
//! `hide` (File > Hide to tray, the Working window's button, the quit question) hides every visible window of the
//! app and puts an icon in the notification area; the first time in a session a notification says where the app
//! went. With the setting on, the main window's minimize command does the same (it is subclassed for that).
//! Clicking the icon brings the windows back; its right-click menu has Show and Quit (Quit goes through the main
//! window's normal close, so the "a job is running" question still comes up). The icon exists only while hidden.
//!
//! Plain Win32 on the UI thread: winit's message loop dispatches the messages of the small hidden window that owns
//! the icon, so nothing here runs on another thread.
#![allow(unsafe_code)]

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::Shell::{DefSubclassProc, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIIF_NOSOUND, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW, SetWindowSubclass, Shell_NotifyIconW};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, EnumThreadWindows, GetCursorPos, GetSystemMetrics, HICON, IMAGE_ICON, IDI_APPLICATION, IsIconic, IsWindowVisible, LoadIconW, LR_DEFAULTCOLOR, LoadImageW, MF_STRING, PostMessageW, RegisterClassW,
    RegisterWindowMessageW, SC_MINIMIZE, SM_CXSMICON, SW_HIDE, SW_RESTORE, SW_SHOW, SetForegroundWindow, ShowWindow, TPM_BOTTOMALIGN, TPM_RIGHTBUTTON, TrackPopupMenu, WINDOW_EX_STYLE, WM_APP, WM_CLOSE, WM_COMMAND, WM_LBUTTONDBLCLK,
    WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WM_SYSCOMMAND, WNDCLASSW, WS_OVERLAPPED,
};
use windows::core::{BOOL, PCWSTR, w};

/// Minimize goes to the tray (the setting, off unless the user turns it on); read by the subclass procedure.
static ENABLED: AtomicBool = AtomicBool::new(false);
/// The "still running" notification was shown this session.
static NOTIFIED: AtomicBool = AtomicBool::new(false);
static MAIN: AtomicIsize = AtomicIsize::new(0);
static OWNER: AtomicIsize = AtomicIsize::new(0);
static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);
/// The windows hidden by the last minimize (empty: nothing is in the tray).
static HIDDEN: Mutex<Vec<isize>> = Mutex::new(Vec::new());

const WM_TRAY: u32 = WM_APP + 1;
const ID_SHOW: usize = 1;
const ID_QUIT: usize = 2;

/// The "Hide to tray" buttons are offered.
pub fn available() -> bool {
    true
}

pub fn set_enabled(on: bool) {
    ENABLED.store(on, Ordering::Relaxed);
}

fn hwnd(v: isize) -> HWND {
    HWND(v as *mut core::ffi::c_void)
}

/// Hook the main window (`main`: its handle, from the frame it became active). Called once.
pub fn attach(main: isize) {
    if main == 0 || MAIN.load(Ordering::Relaxed) != 0 {
        return;
    }
    // SAFETY: plain Win32 calls on the UI thread with handles this process owns
    unsafe {
        let Ok(inst) = GetModuleHandleW(None) else { return };
        // an attach that failed to hook the window already made the owner window
        if OWNER.load(Ordering::Relaxed) == 0 {
            let class = w!("sloot-gui-tray");
            let wc = WNDCLASSW { lpfnWndProc: Some(owner_proc), hInstance: inst.into(), lpszClassName: class, ..Default::default() };
            RegisterClassW(&wc);
            // a never-shown top-level window: owns the icon and its menu (a message-only window cannot take the foreground
            // the menu needs to close on a click elsewhere)
            let Ok(owner) = CreateWindowExW(WINDOW_EX_STYLE(0), class, w!("sloot-gui"), WS_OVERLAPPED, 0, 0, 0, 0, None, None, Some(inst.into()), None) else { return };
            OWNER.store(owner.0 as isize, Ordering::Relaxed);
            TASKBAR_CREATED.store(RegisterWindowMessageW(w!("TaskbarCreated")), Ordering::Relaxed);
        }
        if SetWindowSubclass(hwnd(main), Some(main_proc), 1, 0).as_bool() {
            MAIN.store(main, Ordering::Relaxed);
        }
    }
}

/// The handle of this thread's active window (0 if none yet).
pub fn active_window() -> isize {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetActiveWindow() -> isize;
    }
    // SAFETY: no arguments, returns a handle or 0
    unsafe { GetActiveWindow() }
}

unsafe extern "system" fn main_proc(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM, _id: usize, _data: usize) -> LRESULT {
    if msg == WM_SYSCOMMAND && (wp.0 as u32 & 0xFFF0) == SC_MINIMIZE && ENABLED.load(Ordering::Relaxed) {
        if to_tray() {
            return LRESULT(0);
        }
    }
    // SAFETY: the next procedure in the chain, same arguments
    unsafe { DefSubclassProc(h, msg, wp, lp) }
}

/// This thread's visible windows (not the tray's hidden owner window).
pub fn windows() -> Vec<isize> {
    let mut list: Vec<isize> = Vec::new();
    // SAFETY: `collect` writes into `list`, alive for the enumeration
    unsafe {
        let _ = EnumThreadWindows(GetCurrentThreadId(), Some(collect), LPARAM(&mut list as *mut Vec<isize> as isize));
    }
    list
}

/// The main window's handle (0 before `attach`).
pub fn main_window() -> isize {
    MAIN.load(Ordering::Relaxed)
}

unsafe extern "system" fn collect(h: HWND, lp: LPARAM) -> BOOL {
    // SAFETY: `lp` is the address of the Vec in `to_tray`, alive for the enumeration
    unsafe {
        if IsWindowVisible(h).as_bool() && h.0 as isize != OWNER.load(Ordering::Relaxed) {
            (*(lp.0 as *mut Vec<isize>)).push(h.0 as isize);
        }
    }
    BOOL(1)
}

/// Hide the app's windows behind a tray icon (false: no notification area, nothing was hidden).
pub fn hide() -> bool {
    if MAIN.load(Ordering::Relaxed) == 0 {
        // the first frame's attach can miss (app not in the foreground at start, or the command-line job window):
        // the window whose button was just clicked is the active one now
        attach(active_window());
    }
    MAIN.load(Ordering::Relaxed) != 0 && to_tray()
}

/// Hide the app's windows behind a tray icon. False when there is no notification area (Explorer not running):
/// then the window minimizes as usual instead of disappearing with nothing to bring it back.
fn to_tray() -> bool {
    let mut hidden = HIDDEN.lock().unwrap_or_else(|e| e.into_inner());
    if !hidden.is_empty() {
        return true;
    }
    // SAFETY: plain Win32 calls on the UI thread
    unsafe {
        let mut list: Vec<isize> = Vec::new();
        let _ = EnumThreadWindows(GetCurrentThreadId(), Some(collect), LPARAM(&mut list as *mut Vec<isize> as isize));
        if !add_icon() {
            return false;
        }
        for &h in &list {
            let _ = ShowWindow(hwnd(h), SW_HIDE);
        }
        *hidden = list;
        tip_updates();
        if !NOTIFIED.swap(true, Ordering::Relaxed) {
            let mut d = icon_data();
            d.uFlags = NIF_INFO;
            d.dwInfoFlags = NIIF_INFO | NIIF_NOSOUND;
            put(&mut d.szInfoTitle, "sloot-gui is still running");
            put(&mut d.szInfo, "It is here in the notification area, and its jobs keep running. Click the icon to bring it back.");
            let _ = Shell_NotifyIconW(NIM_MODIFY, &d);
        }
    }
    true
}

/// While the icon is there, its tooltip shows the jobs' progress, refreshed every two seconds (from a thread of its
/// own: hidden windows get no frames). The tray copies the text, so this needs no other thread's help.
fn tip_updates() {
    static RUNNING: AtomicBool = AtomicBool::new(false);
    if RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(|| {
        let mut last = String::new();
        while !HIDDEN.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
            let tip = crate::cli::tray_tip();
            if tip != last {
                let mut d = icon_data();
                d.uFlags = NIF_TIP;
                put(&mut d.szTip, &tip);
                // SAFETY: modifies our own icon; the call copies the data
                let _ = unsafe { Shell_NotifyIconW(NIM_MODIFY, &d) };
                last = tip;
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
        RUNNING.store(false, Ordering::SeqCst);
    });
}

/// Copy `s` into a fixed UTF-16 field, cut to fit with the closing 0.
fn put(dst: &mut [u16], s: &str) {
    let n = dst.len() - 1;
    for (d, c) in dst.iter_mut().zip(s.encode_utf16().take(n)) {
        *d = c;
    }
}

fn icon_data() -> NOTIFYICONDATAW {
    let mut d = NOTIFYICONDATAW { cbSize: size_of::<NOTIFYICONDATAW>() as u32, hWnd: hwnd(OWNER.load(Ordering::Relaxed)), uID: 1, ..Default::default() };
    put(&mut d.szTip, &crate::cli::tray_tip());
    d
}

fn add_icon() -> bool {
    // SAFETY: the icon comes from the exe's resource 1 (build.rs links it); Shell_NotifyIconW copies the data
    unsafe {
        let Ok(inst) = GetModuleHandleW(None) else { return false };
        let n = GetSystemMetrics(SM_CXSMICON).max(16);
        // the exe's own icon if it has one, else the stock application icon (the exe carries no icon since the
        // icons were removed: without this fallback the icon was never added and Hide to tray did nothing)
        let icon = match LoadImageW(Some(inst.into()), PCWSTR(1 as *const u16), IMAGE_ICON, n, n, LR_DEFAULTCOLOR) {
            Ok(h) => HICON(h.0),
            Err(_) => match LoadIconW(None, IDI_APPLICATION) {
                Ok(h) => h,
                Err(_) => return false,
            },
        };
        let mut d = icon_data();
        d.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        d.uCallbackMessage = WM_TRAY;
        d.hIcon = icon;
        Shell_NotifyIconW(NIM_ADD, &d).as_bool()
    }
}

/// Bring back the windows the last minimize hid and remove the tray icon.
pub fn restore() {
    let list = std::mem::take(&mut *HIDDEN.lock().unwrap_or_else(|e| e.into_inner()));
    if list.is_empty() {
        return;
    }
    let main = MAIN.load(Ordering::Relaxed);
    // SAFETY: plain Win32 calls on the UI thread; a window closed meanwhile just makes a call fail
    unsafe {
        let _ = Shell_NotifyIconW(NIM_DELETE, &icon_data());
        for &h in &list {
            let _ = ShowWindow(hwnd(h), SW_SHOW);
        }
        if IsIconic(hwnd(main)).as_bool() {
            let _ = ShowWindow(hwnd(main), SW_RESTORE);
        }
        let _ = SetForegroundWindow(hwnd(main));
    }
}

fn menu(owner: HWND) {
    // SAFETY: a popup menu owned and destroyed here; the owner must be foreground for the menu to close on a click
    // elsewhere, and the posted WM_NULL is the documented fix for the menu's second-open glitch
    unsafe {
        let Ok(m) = CreatePopupMenu() else { return };
        let _ = AppendMenuW(m, MF_STRING, ID_SHOW, w!("Show sloot-gui"));
        let _ = AppendMenuW(m, MF_STRING, ID_QUIT, w!("Quit"));
        let mut p = POINT::default();
        let _ = GetCursorPos(&mut p);
        let _ = SetForegroundWindow(owner);
        let _ = TrackPopupMenu(m, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, p.x, p.y, None, owner, None);
        let _ = PostMessageW(Some(owner), WM_NULL, WPARAM(0), LPARAM(0));
        let _ = DestroyMenu(m);
    }
}

unsafe extern "system" fn owner_proc(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_TRAY => {
            match lp.0 as u32 & 0xFFFF {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => restore(),
                WM_RBUTTONUP => menu(h),
                _ => {}
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            match wp.0 & 0xFFFF {
                ID_SHOW => restore(),
                ID_QUIT => {
                    restore();
                    // the main window's own close: the app asks first if a job is running
                    // SAFETY: posting to our own window
                    let _ = unsafe { PostMessageW(Some(hwnd(MAIN.load(Ordering::Relaxed))), WM_CLOSE, WPARAM(0), LPARAM(0)) };
                }
                _ => {}
            }
            LRESULT(0)
        }
        // Explorer restarted while hidden: its tray forgot the icon
        m if m != 0 && m == TASKBAR_CREATED.load(Ordering::Relaxed) => {
            if !HIDDEN.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
                add_icon();
            }
            LRESULT(0)
        }
        // SAFETY: default handling, same arguments
        _ => unsafe { DefWindowProcW(h, msg, wp, lp) },
    }
}

/// Remove the icon if it is there (app exit; Quit from the tray restores first, so this is a backstop).
pub fn remove() {
    if !HIDDEN.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
        // SAFETY: deleting our own icon; a missing icon just makes the call fail
        let _ = unsafe { Shell_NotifyIconW(NIM_DELETE, &icon_data()) };
    }
}
