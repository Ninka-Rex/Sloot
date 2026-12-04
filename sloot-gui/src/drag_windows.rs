//! Windows: OLE drag source with a `CF_HDROP` data object (the format Explorer uses for files).
#![allow(unsafe_code)]

use super::Outcome;
use std::cell::{Cell, RefCell};
use std::mem::ManuallyDrop;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use windows::Win32::Foundation::{DATA_S_SAMEFORMATETC, DRAGDROP_S_CANCEL, DRAGDROP_S_DROP, DRAGDROP_S_USEDEFAULTCURSORS, DV_E_FORMATETC, E_NOTIMPL, OLE_E_ADVISENOTSUPPORTED, S_OK};
use windows::Win32::System::Com::{DATADIR_GET, DVASPECT_CONTENT, FORMATETC, IAdviseSink, IDataObject, IDataObject_Impl, IEnumFORMATETC, IEnumSTATDATA, STGMEDIUM, STGMEDIUM_0, TYMED_HGLOBAL};
use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows::Win32::System::Ole::{CF_HDROP, DROPEFFECT, DROPEFFECT_COPY, DoDragDrop, IDropSource, IDropSource_Impl, OleInitialize};
use windows::Win32::System::SystemServices::{MK_LBUTTON, MODIFIERKEYS_FLAGS};
use windows::Win32::UI::Shell::SHCreateStdEnumFmtEtc;
use windows::core::{BOOL, HRESULT, Ref, Result, implement};

fn hdrop_format() -> FORMATETC {
    FORMATETC { cfFormat: CF_HDROP.0, ptd: std::ptr::null_mut(), dwAspect: DVASPECT_CONTENT.0, lindex: -1, tymed: TYMED_HGLOBAL.0 as u32 }
}

fn is_hdrop(f: *const FORMATETC) -> bool {
    // SAFETY: OLE passes a valid FORMATETC (or null, checked)
    !f.is_null() && unsafe { (*f).cfFormat == CF_HDROP.0 && (*f).tymed & TYMED_HGLOBAL.0 as u32 != 0 }
}

/// DROPFILES header (pFiles = 20, pt = 0, fNC = 0, fWide = 1), then the wide paths, each 0-terminated, then a 0.
fn hdrop_bytes(files: &[PathBuf]) -> Vec<u8> {
    let mut v = Vec::new();
    for x in [20u32, 0, 0, 0, 1] {
        v.extend_from_slice(&x.to_le_bytes());
    }
    for f in files {
        for u in f.as_os_str().encode_wide().chain([0]) {
            v.extend_from_slice(&u.to_le_bytes());
        }
    }
    v.extend_from_slice(&[0, 0]);
    v
}

#[implement(IDataObject)]
struct Files {
    hdrop: Vec<u8>,
}

impl IDataObject_Impl for Files_Impl {
    fn GetData(&self, f: *const FORMATETC) -> Result<STGMEDIUM> {
        if !is_hdrop(f) {
            return Err(DV_E_FORMATETC.into());
        }
        // SAFETY: a fresh movable block of the right size, filled while locked; the receiver frees it
        unsafe {
            let h = GlobalAlloc(GMEM_MOVEABLE, self.hdrop.len())?;
            let p = GlobalLock(h) as *mut u8;
            if p.is_null() {
                return Err(windows::core::Error::from_thread());
            }
            std::ptr::copy_nonoverlapping(self.hdrop.as_ptr(), p, self.hdrop.len());
            let _ = GlobalUnlock(h); // "fails" with NO_ERROR once the lock count is 0
            Ok(STGMEDIUM { tymed: TYMED_HGLOBAL.0 as u32, u: STGMEDIUM_0 { hGlobal: h }, pUnkForRelease: ManuallyDrop::new(None) })
        }
    }
    fn GetDataHere(&self, _: *const FORMATETC, _: *mut STGMEDIUM) -> Result<()> {
        Err(E_NOTIMPL.into())
    }
    fn QueryGetData(&self, f: *const FORMATETC) -> HRESULT {
        if is_hdrop(f) { S_OK } else { DV_E_FORMATETC }
    }
    fn GetCanonicalFormatEtc(&self, _: *const FORMATETC, out: *mut FORMATETC) -> HRESULT {
        if !out.is_null() {
            // SAFETY: caller-provided output structure
            unsafe { (*out).ptd = std::ptr::null_mut() };
        }
        DATA_S_SAMEFORMATETC
    }
    fn SetData(&self, _: *const FORMATETC, _: *const STGMEDIUM, _: BOOL) -> Result<()> {
        // Explorer offers shell formats (drop description, performed effect): not needed
        Err(E_NOTIMPL.into())
    }
    fn EnumFormatEtc(&self, dir: u32) -> Result<IEnumFORMATETC> {
        if dir == DATADIR_GET.0 as u32 {
            // SAFETY: plain call with a slice of one valid FORMATETC
            unsafe { SHCreateStdEnumFmtEtc(&[hdrop_format()]) }
        } else {
            Err(E_NOTIMPL.into())
        }
    }
    fn DAdvise(&self, _: *const FORMATETC, _: u32, _: Ref<IAdviseSink>) -> Result<u32> {
        Err(OLE_E_ADVISENOTSUPPORTED.into())
    }
    fn DUnadvise(&self, _: u32) -> Result<()> {
        Err(OLE_E_ADVISENOTSUPPORTED.into())
    }
    fn EnumDAdvise(&self) -> Result<IEnumSTATDATA> {
        Err(OLE_E_ADVISENOTSUPPORTED.into())
    }
}

/// What the drop needs: the unpack (run once, at the drop) and its outcome.
struct Pending<'a> {
    prepare: super::Prepare<'a>,
    error: Option<String>,
}

#[implement(IDropSource)]
struct Source {
    /// The effect the target under the pointer last offered (none: nothing would be dropped).
    effect: Cell<u32>,
    /// (a raw pointer: COM objects must be 'static; it outlives the drag, see `drag_files`)
    pending: RefCell<*mut Pending<'static>>,
}

/// Whether the window under the pointer belongs to this process (a drop back onto the app takes nothing).
fn over_own_window() -> bool {
    use windows::Win32::Foundation::POINT;
    use windows::Win32::UI::WindowsAndMessaging::{GetCursorPos, GetWindowThreadProcessId, WindowFromPoint};
    let mut p = POINT::default();
    // SAFETY: plain calls with valid out parameters
    unsafe {
        if GetCursorPos(&mut p).is_err() {
            return false;
        }
        let w = WindowFromPoint(p);
        let mut pid = 0u32;
        GetWindowThreadProcessId(w, Some(&mut pid));
        pid == std::process::id()
    }
}

/// The standard Windows progress window (it runs on a thread of its own, so it keeps drawing while this thread
/// waits for the unpack).
fn with_progress_window(prepare: super::Prepare) -> std::result::Result<(), String> {
    use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
    use windows::Win32::UI::Shell::{IProgressDialog, PROGDLG_AUTOTIME, PROGDLG_NORMAL};
    // CLSID_ProgressDialog
    const PROGRESS_DIALOG: windows::core::GUID = windows::core::GUID::from_u128(0xF8383852_FCD3_11d1_A6B9_006097DF5BD4);
    use windows::core::HSTRING;
    // SAFETY: COM calls on this (OLE-initialised) thread
    let dlg: Option<IProgressDialog> = unsafe { CoCreateInstance(&PROGRESS_DIALOG, None, CLSCTX_INPROC_SERVER).ok() };
    if let Some(d) = &dlg {
        unsafe {
            let _ = d.SetTitle(&HSTRING::from("sloot-gui"));
            let _ = d.SetLine(1, &HSTRING::from("Unpacking the dropped files"), false, None);
            let _ = d.StartProgressDialog(None, None, PROGDLG_NORMAL | PROGDLG_AUTOTIME, None);
        }
    }
    let r = prepare(&mut |f| {
        let Some(d) = &dlg else { return true };
        // SAFETY: as above
        unsafe {
            let _ = d.SetProgress64((f * 10000.0) as u64, 10000);
            !d.HasUserCancelled().as_bool()
        }
    });
    if let Some(d) = &dlg {
        unsafe {
            let _ = d.StopProgressDialog();
        }
    }
    r
}

impl IDropSource_Impl for Source_Impl {
    fn QueryContinueDrag(&self, esc: BOOL, keys: MODIFIERKEYS_FLAGS) -> HRESULT {
        if esc.as_bool() {
            return DRAGDROP_S_CANCEL;
        }
        if keys.0 & MK_LBUTTON.0 != 0 {
            return S_OK;
        }
        // button up: unpack now, then let the target have the files (nothing is unpacked for a drop that would
        // take nothing, or onto this app)
        if self.effect.get() == 0 || over_own_window() {
            return DRAGDROP_S_CANCEL;
        }
        let p = *self.pending.borrow();
        // SAFETY: points at `drag_files`' local, which lives until DoDragDrop returns
        let pending = unsafe { &mut *p };
        match with_progress_window(&mut *pending.prepare) {
            Ok(()) => DRAGDROP_S_DROP,
            Err(e) => {
                pending.error = Some(e);
                DRAGDROP_S_CANCEL
            }
        }
    }
    fn GiveFeedback(&self, effect: DROPEFFECT) -> HRESULT {
        self.effect.set(effect.0);
        DRAGDROP_S_USEDEFAULTCURSORS
    }
}

pub fn drag_files(files: &[PathBuf], prepare: super::Prepare) -> std::result::Result<Outcome, String> {
    let mut pending = Pending { prepare, error: None };
    // SAFETY: only the lifetime is erased; the Source is dropped (with `source` below) before `pending` goes
    let raw: *mut Pending<'static> = (&mut pending as *mut Pending<'_>).cast();
    let data: IDataObject = Files { hdrop: hdrop_bytes(files) }.into();
    let source: IDropSource = Source { effect: Cell::new(0), pending: RefCell::new(raw) }.into();
    let mut effect = DROPEFFECT(0);
    // SAFETY: OLE on the window's (UI) thread; winit has already initialised it there (then this is a no-op)
    let hr = unsafe {
        let _ = OleInitialize(None);
        DoDragDrop(&data, &source, DROPEFFECT_COPY, &mut effect)
    };
    drop(source);
    drop(data);
    if let Some(e) = pending.error {
        return Err(e);
    }
    if hr == DRAGDROP_S_DROP {
        Ok(Outcome::Dropped)
    } else if hr == DRAGDROP_S_CANCEL {
        Ok(Outcome::Cancelled)
    } else {
        Err(format!("drag failed ({hr:?})"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hdrop_layout() {
        let b = hdrop_bytes(&[PathBuf::from(r"C:\a"), PathBuf::from(r"C:\bc")]);
        assert_eq!(&b[..4], &20u32.to_le_bytes());
        assert_eq!(&b[16..20], &1u32.to_le_bytes());
        let w: Vec<u16> = b[20..].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        assert_eq!(String::from_utf16_lossy(&w), "C:\\a\0C:\\bc\0\0");
    }
}
