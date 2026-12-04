//! Linux: "Hide to tray". `hide` puts a StatusNotifierItem in the system tray (KDE Plasma, and desktops with an
//! AppIndicator extension) and unmaps every window of this process; clicking the item, or Show in its menu, maps
//! them again. Quit goes through the main window's normal close, so the "a job is running" question still comes up.
//!
//! The windows are handled directly over X11 (the app runs through XWayland on a Wayland session, see main.rs), not
//! through egui: a hidden window gets no frames, so egui could not be relied on to show itself again. With no tray
//! to receive the item, nothing is hidden.

use ksni::blocking::{Handle, TrayMethods};
use std::sync::{Mutex, MutexGuard, OnceLock};
use x11rb::connection::Connection;
use x11rb::protocol::xproto::{AtomEnum, ClientMessageData, ClientMessageEvent, ConnectionExt, EventMask, UNMAP_NOTIFY_EVENT, UnmapNotifyEvent, Window};

static CTX: OnceLock<egui::Context> = OnceLock::new();
/// The tray item and the windows it stands for (None: nothing is hidden).
static HIDDEN: Mutex<Option<(Handle<Item>, Vec<Window>)>> = Mutex::new(None);

/// Remember the app's context: Show and Quit wake the window with it.
pub fn attach(ctx: &egui::Context) {
    let _ = CTX.set(ctx.clone());
}

/// Hiding needs X11: not offered in a native Wayland window (the same rule as main.rs).
pub fn available() -> bool {
    std::env::var_os("DISPLAY").is_some() && std::env::var("SLOOT_GUI_WAYLAND").as_deref() != Ok("1")
}

fn hidden() -> MutexGuard<'static, Option<(Handle<Item>, Vec<Window>)>> {
    HIDDEN.lock().unwrap_or_else(|e| e.into_inner())
}

/// The tray item; its text is the tooltip (the jobs' progress, see `tip_updates`).
struct Item(String);

impl ksni::Tray for Item {
    fn id(&self) -> String {
        "sloot-gui".into()
    }

    fn title(&self) -> String {
        "sloot-gui".into()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        [22, 32, 48]
            .into_iter()
            .filter_map(|n| {
                let i = crate::style::render_icon(false, n)?;
                // ARGB, high byte first
                let data = i.rgba.chunks_exact(4).flat_map(|p| [p[3], p[0], p[1], p[2]]).collect();
                Some(ksni::Icon { width: n as i32, height: n as i32, data })
            })
            .collect()
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip { title: "sloot-gui".into(), description: self.0.clone(), ..Default::default() }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        restore();
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::StandardItem;
        vec![
            StandardItem { label: "Show".into(), activate: Box::new(|_: &mut Self| restore()), ..Default::default() }.into(),
            StandardItem {
                label: "Quit".into(),
                activate: Box::new(|_: &mut Self| {
                    restore();
                    if let Some(c) = CTX.get() {
                        c.send_viewport_cmd_to(egui::ViewportId::ROOT, egui::ViewportCommand::Close);
                        c.request_repaint_of(egui::ViewportId::ROOT);
                    }
                }),
                ..Default::default()
            }
            .into(),
        ]
    }

    /// The tray went away (the desktop shell restarting or closed): show the windows rather than leave them lost.
    fn watcher_offline(&self, _reason: ksni::OfflineReason) -> bool {
        show(&mut hidden().as_mut().map(|h| std::mem::take(&mut h.1)).unwrap_or_default());
        true
    }
}

fn atom(c: &impl Connection, name: &str) -> Option<u32> {
    Some(c.intern_atom(false, name.as_bytes()).ok()?.reply().ok()?.atom)
}

/// This process's top-level windows, as the window manager lists them.
fn own_windows(c: &impl Connection, root: Window) -> Option<Vec<Window>> {
    let list = atom(c, "_NET_CLIENT_LIST")?;
    let pid = atom(c, "_NET_WM_PID")?;
    let all = c.get_property(false, root, list, AtomEnum::WINDOW, 0, 4096).ok()?.reply().ok()?;
    Some(
        all.value32()?
            .filter(|&w| {
                let p = c.get_property(false, w, pid, AtomEnum::CARDINAL, 0, 1).ok().and_then(|r| r.reply().ok());
                p.and_then(|r| r.value32().and_then(|mut v| v.next())) == Some(std::process::id())
            })
            .collect(),
    )
}

/// Wait until the server has handled everything sent on `c`. Our connections are closed right after use, and a
/// server may drop requests it has not read from a connection that is gone (flushing alone is not enough).
fn sync(c: &impl Connection) -> Option<()> {
    c.get_input_focus().ok()?.reply().ok()?;
    Some(())
}

/// Take the windows off the screen and out of the task bar (ICCCM "withdraw": unmap, and tell the window manager).
fn withdraw(c: &impl Connection, root: Window, windows: &[Window]) -> Option<()> {
    for &w in windows {
        if let Err(e) = c.unmap_window(w).ok()?.check() {
            eprintln!("sloot-gui: hide to tray: the display server refused: {e}");
            return None;
        }
        let e = UnmapNotifyEvent { response_type: UNMAP_NOTIFY_EVENT, sequence: 0, event: root, window: w, from_configure: false };
        c.send_event(false, root, EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY, e).ok()?;
    }
    sync(c)
}

/// Map the windows again and bring them to the front.
fn show(windows: &mut Vec<Window>) {
    let Ok((c, screen)) = x11rb::connect(None) else { return };
    let root = c.setup().roots[screen].root;
    let activate = atom(&c, "_NET_ACTIVE_WINDOW");
    for &w in windows.iter() {
        let _ = c.map_window(w);
        if let Some(a) = activate {
            // source indication 2: asked for by the user, so the window may take the front
            let e = ClientMessageEvent::new(32, w, a, ClientMessageData::from([2, 0, 0, 0, 0]));
            let _ = c.send_event(false, root, EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY, e);
        }
    }
    let _ = sync(&c);
    windows.clear();
    if let Some(c) = CTX.get() {
        c.request_repaint();
    }
}

/// Hide the app's windows behind a tray icon (false: no tray or no X11, nothing was hidden).
pub fn hide() -> bool {
    // (not held while the item is made: the tray's thread takes this lock too)
    if hidden().as_ref().is_some_and(|h| !h.1.is_empty()) {
        return true;
    }
    if !available() {
        return false;
    }
    let Ok((c, screen)) = x11rb::connect(None) else { return false };
    let root = c.setup().roots[screen].root;
    let Some(windows) = own_windows(&c, root).filter(|w| !w.is_empty()) else { return false };
    // the icon first: if there is no tray to take it, the windows stay
    let Ok(handle) = Item(crate::cli::tray_tip()).spawn() else { return false };
    if withdraw(&c, root, &windows).is_none() {
        let _ = handle.shutdown();
        return false;
    }
    if let Some((old, _)) = hidden().replace((handle, windows)) {
        let _ = old.shutdown();
    }
    tip_updates();
    true
}

/// While hidden, the item's tooltip follows the jobs' progress (every two seconds, from a thread of its own: hidden
/// windows get no frames).
fn tip_updates() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static RUNNING: AtomicBool = AtomicBool::new(false);
    if RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(|| {
        loop {
            std::thread::sleep(std::time::Duration::from_secs(2));
            let tip = crate::cli::tray_tip();
            // (the handle is cloned out: `update` waits for the tray's thread, which may want this lock)
            let Some(h) = hidden().as_ref().map(|h| h.0.clone()) else { break };
            h.update(|i: &mut Item| {
                if i.0 != tip {
                    i.0 = tip.clone();
                }
            });
        }
        RUNNING.store(false, Ordering::SeqCst);
    });
}

/// Bring back the windows `hide` took away and remove the tray icon.
pub fn restore() {
    let taken = hidden().take();
    if let Some((handle, mut windows)) = taken {
        show(&mut windows);
        // (not waited for: this may run on the tray's own thread)
        let _ = handle.shutdown();
    }
}

pub fn remove() {
    if let Some((handle, _)) = hidden().take() {
        let _ = handle.shutdown();
    }
}
