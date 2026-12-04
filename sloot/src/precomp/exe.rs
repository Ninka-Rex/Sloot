//! Executables: PE code-section ranges, x86 relative operands -> absolute (tracker-based CALL / JMP / Jcc /
//! RIP-relative), ARM64 BL and opcode-first word order.

/// Reverse the byte order of every whole 32-bit word (ARM64 words become big-endian: opcode byte first). Involution.
pub(crate) fn swap_words(d: &mut [u8]) {
    for w in d.chunks_exact_mut(4) {
        w.reverse();
    }
}

/// x86 relative operands -> absolute addresses, found with the instruction-boundary tracker: x64 RIP-relative
/// disp32 (ModRM mod=00 rm=101) and Jcc rel32 (0F 80-8F), relative to the end of the instruction. The tracker only
/// reads prefix / opcode / ModRM / SIB bytes and merely counts displacement and immediate bytes, and only those are
/// rewritten (after the instruction ends), so the forward and inverse passes see the same parse: exactly invertible.
pub fn x86_rel(d: &mut [u8], base: u32, x64: bool, fwd: bool) {
    use crate::model::x86::{St, X86};
    let mut x = X86::default();
    let mut at: [Option<usize>; 2] = [None, None];
    for i in 0..d.len() {
        let before = x.st;
        let b = d[i];
        x.update(b, x64);
        if x64 && before == St::ModRm && b >> 6 == 0 && b & 7 == 5 && x.st == St::Disp {
            at[0] = Some(i + 1);
        }
        if (before == St::Op2 && (0x180..=0x18F).contains(&x.op) || before == St::Start && (x.op == 0xE8 || x.op == 0xE9)) && x.st == St::Imm {
            at[1] = Some(i + 1);
        }
        if x.st == St::Start && x.pos == 0 {
            let ip = base.wrapping_add(i as u32 + 1);
            for p in at.iter_mut() {
                if let Some(q) = p.take() {
                    if q + 4 <= i + 1 {
                        // forward: relative LE -> absolute big-endian (the high, predictable bytes first)
                        let w = [d[q], d[q + 1], d[q + 2], d[q + 3]];
                        let v = if fwd { u32::from_le_bytes(w) } else { u32::from_be_bytes(w) };
                        let y = if fwd { v.wrapping_add(ip) } else { v.wrapping_sub(ip) };
                        d[q..q + 4].copy_from_slice(&if fwd { y.to_be_bytes() } else { y.to_le_bytes() });
                    }
                }
            }
        }
    }
}

/// ARM64 BL (100101 imm26): relative word offset -> absolute word address (mod 2^26), exactly invertible.
pub fn arm64_bl(d: &mut [u8], base: u32, fwd: bool) {
    let mut i = 0;
    while i + 4 <= d.len() {
        let w = u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]);
        if w >> 26 == 0x25 {
            let pc = base.wrapping_add(i as u32) >> 2;
            let v = w & 0x03ff_ffff;
            let x = if fwd { v.wrapping_add(pc) } else { v.wrapping_sub(pc) } & 0x03ff_ffff;
            d[i..i + 4].copy_from_slice(&(0x9400_0000 | x).to_le_bytes());
        }
        i += 4;
    }
}

/// PE (x86 / x64) code sections: (file offset, size, RVA).
pub(crate) fn pe_code_ranges(d: &[u8]) -> Vec<(usize, usize, u32, u8)> {
    let mut v = Vec::new();
    let rd16 = |o: usize| -> Option<usize> { Some(u16::from_le_bytes(d.get(o..o + 2)?.try_into().ok()?) as usize) };
    let rd32 = |o: usize| -> Option<usize> { Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?) as usize) };
    let mut f = || -> Option<()> {
        if d.get(0..2)? != b"MZ" {
            return None;
        }
        let pe = rd32(0x3c)?;
        if d.get(pe..pe + 4)? != b"PE\0\0" || !matches!(rd16(pe + 4)?, 0x14c | 0x8664 | 0xAA64) {
            return None;
        }
        let arch = match rd16(pe + 4)? {
            0x14c => 0u8,
            0x8664 => 1,
            _ => 2,
        };
        let nsec = rd16(pe + 6)?;
        let opt = rd16(pe + 20)?;
        // .NET assemblies (CLR runtime header, data directory 14) hold IL, not x86: leave them alone
        let dd = pe + 24 + if rd16(pe + 24)? == 0x20b { 112 } else { 96 };
        if opt >= dd - pe - 24 + 15 * 8 && rd32(dd + 14 * 8)? != 0 {
            return None;
        }
        let st = pe + 24 + opt;
        for k in 0..nsec.min(96) {
            let sh = st + 40 * k;
            let (vaddr, rsize, rptr, ch) = (rd32(sh + 12)?, rd32(sh + 16)?, rd32(sh + 20)?, rd32(sh + 36)?);
            if ch & 0x20 != 0 && rsize >= 4096 && rptr + rsize <= d.len() {
                v.push((rptr, rsize, vaddr as u32, arch));
            }
        }
        Some(())
    };
    f();
    v.sort();
    v.dedup_by(|a, b| a.0 < b.0 + b.1); // drop overlaps
    v
}
