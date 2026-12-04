//! Bit-history state machine (sloot's own table, generated at compile time).
//! A state approximates (n0, n1, last bit): counts of 0s and 1s seen in a context, with the count of the
//! opposite bit discounted when a bit arrives (old evidence decays -> nonstationary modeling).
//! State 0 = never seen. 251 states total.

/// max(n0,n1) allowed given min(n0,n1)
const BOUNDS: [u8; 6] = [40, 24, 12, 8, 6, 5];

const fn allowed(n0: u32, n1: u32) -> bool {
    let (a, b) = if n0 < n1 { (n0, n1) } else { (n1, n0) };
    a <= 5 && b <= BOUNDS[a as usize] as u32
}

/// Count of the opposite bit after a bit arrives (nonstationary discount).
const fn discount(no: u32) -> u32 {
    if no >= 3 { no / 2 + 1 } else { no }
}

pub struct StateTable {
    pub next: [[u8; 2]; 256],
    pub n0: [u8; 256],
    pub n1: [u8; 256],
}

const fn build() -> StateTable {
    let mut n0 = [0u8; 256];
    let mut n1 = [0u8; 256];
    // index lookup [n0][n1][last]
    let mut idx = [[[0u8; 2]; 49]; 49];
    let mut count = 0usize;
    let mut total = 0u32;
    while total <= 60 {
        let mut b1 = 0u32;
        while b1 <= total {
            let b0 = total - b1;
            if b0 <= 48 && b1 <= 48 && allowed(b0, b1) {
                let both = b0 >= 1 && b1 >= 1;
                let mut l = 0;
                while l < (if both { 2 } else { 1 }) {
                    n0[count] = b0 as u8;
                    n1[count] = b1 as u8;
                    idx[b0 as usize][b1 as usize][l] = count as u8;
                    if !both {
                        idx[b0 as usize][b1 as usize][1] = count as u8;
                    }
                    count += 1;
                    l += 1;
                }
            }
            b1 += 1;
        }
        total += 1;
    }
    let mut next = [[0u8; 2]; 256];
    let mut s = 0;
    while s < count {
        let mut y = 0;
        while y < 2 {
            let (mut ny, mut no) = if y == 1 { (n1[s] as u32, n0[s] as u32) } else { (n0[s] as u32, n1[s] as u32) };
            ny += 1;
            no = discount(no);
            loop {
                let (a, b) = if y == 1 { (no, ny) } else { (ny, no) };
                if a <= 48 && b <= 48 && allowed(a, b) {
                    break;
                }
                if no > 0 {
                    no -= 1;
                } else {
                    ny -= 1;
                }
            }
            let (a, b) = if y == 1 { (no, ny) } else { (ny, no) };
            next[s][y] = idx[a as usize][b as usize][y];
            y += 1;
        }
        s += 1;
    }
    StateTable { next, n0, n1 }
}

/// The bit-history state table.
pub static STATES: StateTable = build();

/// `FLAGS` widened for AVX2 gathers (model/ctxin.rs).
pub static FLAGS32: [i32; 256] = {
    let mut o = [0i32; 256];
    let mut i = 0;
    while i < 256 {
        o[i] = FLAGS[i] as i32;
        i += 1;
    }
    o
};

/// Per-state flags for the context inputs: bit 0 = young (at most one observation), bit 1 = only zeros seen,
/// bit 2 = only ones seen.
pub static FLAGS: [u8; 256] = {
    let mut f = [0u8; 256];
    let mut s = 1;
    while s < 256 {
        let (n0, n1) = (STATES.n0[s] as u32, STATES.n1[s] as u32);
        f[s] = ((n0 + n1 <= 1) as u8) | ((n1 == 0) as u8) << 1 | ((n0 == 0) as u8) << 2;
        s += 1;
    }
    f
};

#[inline(always)]
pub fn next(s: u8, y: u32) -> u8 {
    STATES.next[s as usize][y as usize]
}

/// Replacement priority of a slot (total observations in its first state).
#[inline(always)]
pub fn priority(s: u8) -> u32 {
    STATES.n0[s as usize] as u32 + STATES.n1[s as usize] as u32
}
