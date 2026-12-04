//! Linux: XDND drag source (freedesktop.org XDND protocol, version 5) on a connection of its own.
//!
//! The pointer is not grabbed (the window toolkit holds the implicit grab of the button press); the pointer
//! position and button state are polled instead, the window under the pointer that announces `XdndAware` is the
//! target, and the files are offered as `text/uri-list` through the `XdndSelection`.

use super::Outcome;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use x11rb::connection::Connection;
use x11rb::protocol::Event;
use x11rb::protocol::xproto::{
    AtomEnum, ClientMessageData, ClientMessageEvent, ConnectionExt, CreateWindowAux, EventMask, KeyButMask, PropMode, SelectionNotifyEvent, Window, WindowClass,
    SELECTION_NOTIFY_EVENT, CLIENT_MESSAGE_EVENT,
};
use x11rb::wrapper::ConnectionExt as _;

const VERSION: u32 = 5;

struct Atoms {
    aware: u32,
    proxy: u32,
    enter: u32,
    position: u32,
    status: u32,
    leave: u32,
    drop: u32,
    finished: u32,
    selection: u32,
    copy: u32,
    uri_list: u32,
    pid: u32,
}

fn atoms(c: &impl Connection) -> Result<Atoms, String> {
    let get = |n: &str| -> Result<u32, String> { Ok(c.intern_atom(false, n.as_bytes()).map_err(|e| e.to_string())?.reply().map_err(|e| e.to_string())?.atom) };
    Ok(Atoms {
        aware: get("XdndAware")?,
        proxy: get("XdndProxy")?,
        enter: get("XdndEnter")?,
        position: get("XdndPosition")?,
        status: get("XdndStatus")?,
        leave: get("XdndLeave")?,
        drop: get("XdndDrop")?,
        finished: get("XdndFinished")?,
        selection: get("XdndSelection")?,
        copy: get("XdndActionCopy")?,
        uri_list: get("text/uri-list")?,
        pid: get("_NET_WM_PID")?,
    })
}

/// A drop target: the window that announces XdndAware, where to send its messages (its proxy, if any), and the
/// protocol version to speak with it.
#[derive(Clone, Copy, PartialEq)]
struct Target {
    window: Window,
    send_to: Window,
    version: u32,
}

fn prop_u32(c: &impl Connection, w: Window, prop: u32, ty: impl Into<u32>) -> Option<u32> {
    let r = c.get_property(false, w, prop, ty, 0, 1).ok()?.reply().ok()?;
    r.value32()?.next()
}

fn aware(c: &impl Connection, a: &Atoms, w: Window) -> Option<Target> {
    // a proxy window carries XdndAware for the window that points at it
    let proxy = prop_u32(c, w, a.proxy, AtomEnum::WINDOW).filter(|&p| prop_u32(c, p, a.proxy, AtomEnum::WINDOW) == Some(p));
    let probe = proxy.unwrap_or(w);
    let v = prop_u32(c, probe, a.aware, AtomEnum::ATOM)?;
    // this app's own window takes nothing it drags out
    if prop_u32(c, w, a.pid, AtomEnum::CARDINAL) == Some(std::process::id()) {
        return None;
    }
    (v >= 3).then_some(Target { window: w, send_to: probe, version: v.min(VERSION) })
}

/// Pointer position and button 1 state, and the deepest window under it that is a drop target.
fn under_pointer(c: &impl Connection, a: &Atoms, root: Window) -> Result<(i16, i16, bool, Option<Target>), String> {
    let r = c.query_pointer(root).map_err(|e| e.to_string())?.reply().map_err(|e| e.to_string())?;
    let (x, y) = (r.root_x, r.root_y);
    let down = u16::from(r.mask) & u16::from(KeyButMask::BUTTON1) != 0;
    let mut found = None;
    let mut w = r.child;
    // walk down: frame window -> client window -> ...; the deepest aware window wins
    for _ in 0..16 {
        if w == x11rb::NONE {
            break;
        }
        if let Some(t) = aware(c, a, w) {
            found = Some(t);
        }
        let q = c.query_pointer(w).map_err(|e| e.to_string())?.reply().map_err(|e| e.to_string())?;
        w = q.child;
    }
    Ok((x, y, down, found))
}

fn send(c: &impl Connection, to: &Target, ty: u32, data: [u32; 5]) -> Result<(), String> {
    let ev = ClientMessageEvent { response_type: CLIENT_MESSAGE_EVENT, format: 32, sequence: 0, window: to.window, type_: ty, data: ClientMessageData::from(data) };
    c.send_event(false, to.send_to, EventMask::NO_EVENT, ev).map_err(|e| e.to_string())?;
    c.flush().map_err(|e| e.to_string())
}

pub fn drag_files(files: &[PathBuf], prepare: super::Prepare) -> Result<Outcome, String> {
    let (c, screen) = x11rb::connect(None).map_err(|e| format!("no X11 display for the drag ({e}); use Extract"))?;
    let root = c.setup().roots[screen].root;
    let a = atoms(&c)?;
    // the source window: owns the selection and receives the target's replies
    let src = c.generate_id().map_err(|e| e.to_string())?;
    c.create_window(0, src, root, -10, -10, 1, 1, 0, WindowClass::INPUT_ONLY, 0, &CreateWindowAux::new()).map_err(|e| e.to_string())?;
    c.set_selection_owner(src, a.selection, x11rb::CURRENT_TIME).map_err(|e| e.to_string())?;
    let list: String = files.iter().map(|f| super::file_uri(f) + "\r\n").collect();
    c.flush().map_err(|e| e.to_string())?;

    let mut target: Option<Target> = None;
    let mut accepted = false;
    let mut last_pos = (i16::MIN, i16::MIN);
    let mut waiting_status: Option<Instant> = None; // a position sent, its status not back yet
    let mut dropped_at: Option<Instant> = None;
    let result = loop {
        let mut finished = false;
        // replies and data requests
        while let Some(ev) = c.poll_for_event().map_err(|e| e.to_string())? {
            match ev {
                Event::ClientMessage(m) if m.type_ == a.status => {
                    let d = m.data.as_data32();
                    if target.is_some_and(|t| t.window == d[0]) {
                        accepted = d[1] & 1 != 0;
                        waiting_status = None;
                    }
                }
                Event::ClientMessage(m) if m.type_ == a.finished => finished = dropped_at.is_some(),
                Event::SelectionRequest(r) if r.selection == a.selection => {
                    let ok = r.target == a.uri_list || r.target == u32::from(AtomEnum::STRING);
                    let prop = if r.property == x11rb::NONE { r.target } else { r.property };
                    if ok {
                        let _ = c.change_property8(PropMode::REPLACE, r.requestor, prop, r.target, list.as_bytes());
                    }
                    let n = SelectionNotifyEvent { response_type: SELECTION_NOTIFY_EVENT, sequence: 0, time: r.time, requestor: r.requestor, selection: r.selection, target: r.target, property: if ok { prop } else { x11rb::NONE } };
                    let _ = c.send_event(false, r.requestor, EventMask::NO_EVENT, n);
                    let _ = c.flush();
                }
                _ => {}
            }
        }
        if finished {
            break Ok(Outcome::Dropped);
        }
        if let Some(t0) = dropped_at {
            // after the drop: serve the data until the target says it is done (some never do: give up after 10 s)
            if t0.elapsed() > Duration::from_secs(10) {
                break Ok(Outcome::Dropped);
            }
            std::thread::sleep(Duration::from_millis(5));
            continue;
        }
        let (x, y, down, under) = under_pointer(&c, &a, root)?;
        if under != target {
            if let Some(t) = target {
                send(&c, &t, a.leave, [src, 0, 0, 0, 0])?;
            }
            target = under;
            accepted = false;
            waiting_status = None;
            last_pos = (i16::MIN, i16::MIN);
            if let Some(t) = target {
                send(&c, &t, a.enter, [src, t.version << 24, a.uri_list, 0, 0])?;
            }
        }
        if let Some(t) = target
            && (x, y) != last_pos
            && waiting_status.is_none_or(|t0| t0.elapsed() > Duration::from_millis(500))
        {
            send(&c, &t, a.position, [src, 0, ((x as u16 as u32) << 16) | y as u16 as u32, x11rb::CURRENT_TIME, a.copy])?;
            last_pos = (x, y);
            waiting_status = Some(Instant::now());
        }
        if !down {
            // button up: drop if the target took the offer (a target that has not answered yet gets a moment)
            match target {
                Some(t) if accepted => {
                    // the files are made now, before the target is told to take them
                    if let Err(e) = prepare(&mut |_| true) {
                        send(&c, &t, a.leave, [src, 0, 0, 0, 0])?;
                        break Err(e);
                    }
                    send(&c, &t, a.drop, [src, 0, x11rb::CURRENT_TIME, 0, 0])?;
                    dropped_at = Some(Instant::now());
                    continue;
                }
                Some(_) if waiting_status.is_some_and(|t0| t0.elapsed() < Duration::from_secs(1)) => {}
                Some(t) => {
                    send(&c, &t, a.leave, [src, 0, 0, 0, 0])?;
                    break Ok(Outcome::Cancelled);
                }
                None => break Ok(Outcome::Cancelled),
            }
        }
        std::thread::sleep(Duration::from_millis(8));
    };
    let _ = c.destroy_window(src);
    let _ = c.flush();
    result
}
