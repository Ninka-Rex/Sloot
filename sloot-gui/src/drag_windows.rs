//! Windows: OLE drag source with a `CF_HDROP` data object (the format Explorer uses for files).
#![allow(unsafe_code)]

use super::Outcome;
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

#[implement(IDropSource)]
struct Source;

impl IDropSource_Impl for Source_Impl {
    fn QueryContinueDrag(&self, esc: BOOL, keys: MODIFIERKEYS_FLAGS) -> HRESULT {
        if esc.as_bool() {
            DRAGDROP_S_CANCEL
        } else if keys.0 & MK_LBUTTON.0 == 0 {
            // button up: drop here (also when it was let go before the files were ready)
            DRAGDROP_S_DROP
        } else {
            S_OK
        }
    }
    fn GiveFeedback(&self, _: DROPEFFECT) -> HRESULT {
        DRAGDROP_S_USEDEFAULTCURSORS
    }
}

pub fn drag_files(files: &[PathBuf]) -> std::result::Result<Outcome, String> {
    let data: IDataObject = Files { hdrop: hdrop_bytes(files) }.into();
    let source: IDropSource = Source.into();
    let mut effect = DROPEFFECT(0);
    // SAFETY: OLE on the window's (UI) thread; winit has already initialised it there (then this is a no-op)
    let hr = unsafe {
        let _ = OleInitialize(None);
        DoDragDrop(&data, &source, DROPEFFECT_COPY, &mut effect)
    };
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
