//! Model state snapshots: a model's state written to bytes and read back in place (in-memory model copies).
//!
//! One `snap` method per type walks its fields in a fixed order and either writes them or reads them back in place,
//! so the save and load paths cannot drift apart. Loading targets a predictor freshly built with the same Params and
//! knobs, so fixed-size buffers and configuration already match; every length is checked anyway.

/// Writer or in-place reader of model state.
pub enum Snapper<'a> {
    W(Vec<u8>),
    R { b: &'a [u8], p: usize, ok: bool },
}

impl Snapper<'_> {
    pub fn raw(&mut self, v: &mut [u8]) {
        match self {
            Snapper::W(o) => o.extend_from_slice(v),
            Snapper::R { b, p, ok } => {
                if *ok && *p + v.len() <= b.len() {
                    v.copy_from_slice(&b[*p..*p + v.len()]);
                    *p += v.len();
                } else {
                    *ok = false;
                }
            }
        }
    }

    /// A length or tag that must match between the snapshot and the freshly built model.
    pub fn check(&mut self, n: usize) {
        let mut v = (n as u64).to_le_bytes();
        self.raw(&mut v);
        if let Snapper::R { ok, .. } = self {
            if u64::from_le_bytes(v) != n as u64 {
                *ok = false;
            }
        }
    }

    /// Length of a vector that may differ (e.g. a growing buffer): returns the length to use.
    pub fn len(&mut self, n: usize) -> usize {
        let mut v = (n as u64).to_le_bytes();
        self.raw(&mut v);
        u64::from_le_bytes(v) as usize
    }

    pub fn ok(&self) -> bool {
        match self {
            Snapper::W(_) => true,
            Snapper::R { b, p, ok } => *ok && *p == b.len(),
        }
    }
}

pub trait Snap {
    fn snap(&mut self, s: &mut Snapper);
}

/// Plain integer data (no padding, every bit pattern valid): copied as raw bytes.
pub unsafe trait Pod: Copy {}
unsafe impl Pod for u8 {}
unsafe impl Pod for u16 {}
unsafe impl Pod for u32 {}
unsafe impl Pod for u64 {}
unsafe impl Pod for usize {}
unsafe impl Pod for i16 {}
unsafe impl Pod for i32 {}
unsafe impl Pod for i64 {}
unsafe impl Pod for f32 {}
unsafe impl<T: Pod, const N: usize> Pod for [T; N] {}

fn bytes_of<T: Pod>(v: &mut [T]) -> &mut [u8] {
    // SAFETY: T is Pod (plain integers, no padding, any bit pattern valid)
    unsafe { std::slice::from_raw_parts_mut(v.as_mut_ptr() as *mut u8, std::mem::size_of_val(v)) }
}

impl<T: Pod> Snap for T {
    fn snap(&mut self, s: &mut Snapper) {
        s.raw(bytes_of(std::slice::from_mut(self)));
    }
}

impl<T: Pod> Snap for Vec<T> {
    fn snap(&mut self, s: &mut Snapper) {
        let n = s.len(self.len());
        if n > self.len() {
            if n > 1 << 34 {
                if let Snapper::R { ok, .. } = s {
                    *ok = false;
                }
                return;
            }
            // SAFETY: Pod values are valid for any bit pattern; filled by the read below
            self.resize(n, unsafe { std::mem::zeroed() });
        } else {
            self.truncate(n);
        }
        s.raw(bytes_of(&mut self[..]));
    }
}

impl Snap for bool {
    fn snap(&mut self, s: &mut Snapper) {
        let mut v = *self as u8;
        v.snap(s);
        *self = v != 0;
    }
}

impl<T: Snap> Snap for Option<T> {
    fn snap(&mut self, s: &mut Snapper) {
        s.check(self.is_some() as usize);
        if let Some(x) = self {
            x.snap(s);
        }
    }
}

impl<A: Snap, B: Snap> Snap for (A, B) {
    fn snap(&mut self, s: &mut Snapper) {
        self.0.snap(s);
        self.1.snap(s);
    }
}

/// Vectors of non-Pod structs: length check + each element.
pub fn snap_each<T: Snap>(v: &mut [T], s: &mut Snapper) {
    s.check(v.len());
    for x in v {
        x.snap(s);
    }
}

/// `snap_fields!(self, s, a, b, c)` = a.snap(s); b.snap(s); ...
#[macro_export]
macro_rules! snap_fields {
    ($self:ident, $s:ident, $($f:ident),* $(,)?) => { $( $crate::cm::snap::Snap::snap(&mut $self.$f, $s); )* };
}
