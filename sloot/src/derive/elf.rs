//! ELF executables, shared libraries (`.so`), and object files (`.o`):
//!
//! * **Relocation tables** (`SHT_RELA` / `SHT_REL`): `r_offset` is sorted and usually advances by a
//!   constant stride (pointer width, vtable/GOT entry size). Storing `r_offset - (prev_off + prev_step)`
//!   turns 8-byte (or 4-byte) virtual addresses into mostly zeros with no flag overhead.
//! * **Symbol tables** (`SHT_SYMTAB` / `SHT_DYNSYM`): `st_name` is an offset into the linked string table
//!   (`sh_link`) and almost always points to the string right after the previous symbol's NUL terminator;
//!   `st_value` of adjacent symbols often equals `prev_value + prev_size`.

use super::Fields;

fn u16le(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?))
}

fn u32le(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

fn u64le(d: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(at..at + 8)?.try_into().ok()?))
}

struct Shdr {
    ty: u32,
    off: usize,
    size: usize,
    link: usize,
    entsize: usize,
}

const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_RELA: u32 = 4;
const SHT_REL: u32 = 9;
const SHT_DYNSYM: u32 = 11;

pub fn run(f: &mut Fields) -> Option<()> {
    let n = f.len();
    if n < 64 || f.data().get(..4)? != b"\x7fELF" {
        return None;
    }
    let (is64, shdrs) = {
        let d = f.data();
        let class = d[4];
        let endian = d[5];
        if endian != 1 || (class != 1 && class != 2) {
            return None; // only little-endian ELF32/ELF64
        }
        let is64 = class == 2;
        let (shoff, shentsize, shnum) = if is64 {
            (u64le(d, 40)? as usize, u16le(d, 58)? as usize, u16le(d, 60)? as usize)
        } else {
            (u32le(d, 32)? as usize, u16le(d, 46)? as usize, u16le(d, 48)? as usize)
        };
        let min_ent = if is64 { 64 } else { 40 };
        if shoff == 0 || shnum == 0 || shnum > 4096 || shentsize < min_ent {
            return None;
        }
        if shoff.checked_add(shnum.checked_mul(shentsize)?)? > n {
            return None;
        }
        let mut shdrs = Vec::with_capacity(shnum);
        for k in 0..shnum {
            let p = shoff + k * shentsize;
            let ty = u32le(d, p + 4)?;
            let (off, size, link, entsize) = if is64 {
                (
                    u64le(d, p + 24)? as usize,
                    u64le(d, p + 32)? as usize,
                    u32le(d, p + 40)? as usize,
                    u64le(d, p + 56)? as usize,
                )
            } else {
                (
                    u32le(d, p + 16)? as usize,
                    u32le(d, p + 20)? as usize,
                    u32le(d, p + 24)? as usize,
                    u32le(d, p + 36)? as usize,
                )
            };
            shdrs.push(Shdr { ty, off, size, link, entsize });
        }
        (is64, shdrs)
    };

    let w = if is64 { 8usize } else { 4usize };
    let mut touched = false;

    for s in &shdrs {
        if s.size == 0 || s.off.checked_add(s.size).is_none_or(|e| e > n) {
            continue;
        }
        match s.ty {
            SHT_RELA | SHT_REL => {
                let want_ent = if s.ty == SHT_RELA { 3 * w } else { 2 * w };
                if s.entsize != want_ent || s.size % want_ent != 0 {
                    continue;
                }
                let count = s.size / want_ent;
                if count < 2 {
                    continue;
                }
                let mut prev_off = if is64 { u64le(f.data(), s.off)? } else { u32le(f.data(), s.off)? as u64 };
                let mut prev_step = w as u64;
                for k in 1..count {
                    let at = s.off + k * want_ent;
                    let cur = f.sub_le(at, w, prev_off.wrapping_add(prev_step));
                    prev_step = cur.wrapping_sub(prev_off);
                    prev_off = cur;
                }
                touched = true;
            }
            SHT_SYMTAB | SHT_DYNSYM => {
                let want_ent = if is64 { 24 } else { 16 };
                if s.entsize != want_ent || s.size % want_ent != 0 {
                    continue;
                }
                let strtab = shdrs
                    .get(s.link)
                    .filter(|st| st.ty == SHT_STRTAB && st.off.checked_add(st.size).is_some_and(|e| e <= n))
                    .map(|st| (st.off, st.size));
                let count = s.size / want_ent;
                if count < 2 {
                    continue;
                }
                let mut pred_name = 1u64;
                let mut prev_val = 0u64;
                let mut prev_sz = 0u64;
                for k in 0..count {
                    let at = s.off + k * want_ent;
                    if let Some((so, ss)) = strtab {
                        let name_off = if k > 0 {
                            f.le(at, 4, pred_name) as usize
                        } else {
                            u32le(f.data(), at)? as usize
                        };
                        if name_off < ss {
                            let rest = &f.data()[so + name_off..so + ss];
                            if let Some(z) = memchr::memchr(0, rest) {
                                pred_name = (name_off + z + 1) as u64;
                            }
                        }
                    }
                    let (val_at, sz_at) = if is64 { (at + 8, at + 16) } else { (at + 4, at + 8) };
                    let val = if prev_val != 0 && prev_sz != 0 {
                        f.le(val_at, w, prev_val.wrapping_add(prev_sz))
                    } else if is64 {
                        u64le(f.data(), val_at)?
                    } else {
                        u32le(f.data(), val_at)? as u64
                    };
                    let sz = if is64 { u64le(f.data(), sz_at)? } else { u32le(f.data(), sz_at)? as u64 };
                    if val != 0 {
                        prev_val = val;
                        prev_sz = sz;
                    }
                }
                touched = true;
            }
            _ => {}
        }
    }

    touched.then_some(())
}

#[cfg(test)]
mod tests {
    use crate::derive::{analyse, rebuild};

    #[test]
    fn elf64_deriver_roundtrip() {
        // Minimal ELF64 with .strtab (1), .symtab (2), .rela.dyn (3)
        let mut buf = vec![0u8; 64];
        buf[..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELF64
        buf[5] = 1; // LE
        buf[6] = 1; // version

        let strtab_off = buf.len();
        buf.extend_from_slice(b"\0alpha\0beta\0gamma\0delta\0");
        let strtab_sz = buf.len() - strtab_off;

        let symtab_off = buf.len();
        let names = [0u32, 1, 7, 12, 18];
        let vals = [0u64, 0x1000, 0x1040, 0x1080, 0x1100];
        let szs = [0u64, 0x40, 0x40, 0x80, 0x20];
        for i in 0..names.len() {
            buf.extend_from_slice(&names[i].to_le_bytes());
            buf.extend_from_slice(&[0u8; 4]);
            buf.extend_from_slice(&vals[i].to_le_bytes());
            buf.extend_from_slice(&szs[i].to_le_bytes());
        }
        let symtab_sz = buf.len() - symtab_off;

        let rela_off = buf.len();
        for i in 0..8u64 {
            let r_off = 0x200000 + i * 8;
            buf.extend_from_slice(&r_off.to_le_bytes());
            buf.extend_from_slice(&8u64.to_le_bytes());
            buf.extend_from_slice(&(0x1000 + i * 16).to_le_bytes());
        }
        let rela_sz = buf.len() - rela_off;

        let shoff = buf.len();
        let push_shdr = |b: &mut Vec<u8>, ty: u32, off: usize, sz: usize, link: u32, ent: usize| {
            b.extend_from_slice(&0u32.to_le_bytes()); // sh_name
            b.extend_from_slice(&ty.to_le_bytes());
            b.extend_from_slice(&0u64.to_le_bytes()); // flags
            b.extend_from_slice(&0u64.to_le_bytes()); // addr
            b.extend_from_slice(&(off as u64).to_le_bytes());
            b.extend_from_slice(&(sz as u64).to_le_bytes());
            b.extend_from_slice(&link.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes()); // info
            b.extend_from_slice(&8u64.to_le_bytes()); // align
            b.extend_from_slice(&(ent as u64).to_le_bytes());
        };
        push_shdr(&mut buf, 0, 0, 0, 0, 0);
        push_shdr(&mut buf, 3, strtab_off, strtab_sz, 0, 0);
        push_shdr(&mut buf, 2, symtab_off, symtab_sz, 1, 24);
        push_shdr(&mut buf, 4, rela_off, rela_sz, 2, 24);

        buf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&4u16.to_le_bytes());

        let (plain, recon) = analyse(&buf).expect("elf deriver should trigger");
        assert_ne!(plain, buf);
        let back = rebuild(&plain, &recon).expect("elf deriver rebuild should succeed");
        assert_eq!(back, buf);
    }
}
