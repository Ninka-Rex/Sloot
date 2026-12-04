//! The global allocator.

/// Large blocks are handed out 64-byte aligned, so SIMD loads from the model tables do not straddle cache lines.
/// No effect on results.
struct Aligned;

impl Aligned {
    #[inline(always)]
    fn up(l: std::alloc::Layout) -> std::alloc::Layout {
        if l.size() >= 4096 && l.align() < 64 {
            unsafe { std::alloc::Layout::from_size_align_unchecked(l.size(), 64) }
        } else {
            l
        }
    }
}

unsafe impl std::alloc::GlobalAlloc for Aligned {
    unsafe fn alloc(&self, l: std::alloc::Layout) -> *mut u8 {
        unsafe { std::alloc::System.alloc(Self::up(l)) }
    }
    unsafe fn alloc_zeroed(&self, l: std::alloc::Layout) -> *mut u8 {
        unsafe { std::alloc::System.alloc_zeroed(Self::up(l)) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: std::alloc::Layout) {
        unsafe { std::alloc::System.dealloc(p, Self::up(l)) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: std::alloc::Layout, new: usize) -> *mut u8 {
        unsafe {
            if l.size() < 4096 && new < 4096 {
                return std::alloc::System.realloc(p, l, new);
            }
            let nl = std::alloc::Layout::from_size_align_unchecked(new, l.align());
            let q = std::alloc::System.alloc(Self::up(nl));
            if !q.is_null() {
                std::ptr::copy_nonoverlapping(p, q, l.size().min(new));
                std::alloc::System.dealloc(p, Self::up(l));
            }
            q
        }
    }
}

// blocks of 32 MB and more (model tables) from VirtualAlloc, on large pages where the account may lock memory
// (`bigpage`); the rest as before. Linux: the same blocks on transparent huge pages (madvise)
#[cfg(any(windows, target_os = "linux"))]
#[global_allocator]
static ALLOC: crate::bigpage::Big<Aligned> = crate::bigpage::Big(Aligned);
#[cfg(not(any(windows, target_os = "linux")))]
#[global_allocator]
static ALLOC: Aligned = Aligned;
