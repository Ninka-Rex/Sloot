//! Split archives (`a --volume=<size>`): the archive file cut into parts of a set size, `name.part1.sloot`,
//! `name.part2.sloot`, ... (numbers padded to the same width, so the parts sort in order).
//!
//! Each part is a piece of the archive file followed by a 16-byte trailer:
//! `set id:6  part:u16le (from 1)  parts:u16le  "SLVOL1"`. The first part starts with the archive's own settings
//! header, so what reads only the start of a file (the app's format check) sees the archive. Reading joins the parts
//! in memory, after checking that every part is there and belongs to the same set. A split archive is not changed
//! in place: unpack it and archive again.

use std::path::{Path, PathBuf};

const TAG: &[u8; 6] = b"SLVOL1";
const TRAILER: usize = 16;
/// The smallest part size (a mistyped `--volume=100` would make a file every 100 bytes).
pub const MIN_PART: u64 = 64 << 10;

/// A part size: a number with K, M, G or T after it (KB, MB, ... and binary units mean the same), or bytes.
pub fn parse_size(s: &str) -> Result<u64, String> {
    let t = s.trim().to_ascii_lowercase();
    let t = t.strip_suffix("ib").or_else(|| t.strip_suffix('b')).unwrap_or(&t);
    let (num, mul) = match t.chars().last() {
        Some('k') => (&t[..t.len() - 1], 1u64 << 10),
        Some('m') => (&t[..t.len() - 1], 1 << 20),
        Some('g') => (&t[..t.len() - 1], 1 << 30),
        Some('t') => (&t[..t.len() - 1], 1 << 40),
        _ => (t, 1),
    };
    // ("inf" and "nan" parse as numbers, but are not sizes)
    let n: f64 = num.trim().parse().ok().filter(|n: &f64| n.is_finite()).ok_or_else(|| format!("{s:?} is not a size (for example 100M, 4.7G, 650MB)"))?;
    let b = n * mul as f64;
    if b < MIN_PART as f64 {
        return Err(format!("a part must be at least 64 KB (got {s:?})"));
    }
    if b > (1u64 << 50) as f64 {
        return Err(format!("a part can be at most 1024 TB (got {s:?})"));
    }
    Ok(b as u64)
}

/// The name of part `k` (from 1) of `total`: `name.part1.sloot` (`name.part01.sloot` when there are 10 or more).
pub fn part_name(path: &Path, k: usize, total: usize) -> PathBuf {
    let w = total.to_string().len();
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let n = match name.rfind('.').filter(|&d| d > 0) {
        Some(d) => format!("{}.part{k:0w$}{}", &name[..d], &name[d..]),
        None => format!("{name}.part{k:0w$}"),
    };
    path.with_file_name(n)
}

/// (set id, part, parts) from a part's trailer.
fn trailer(t: &[u8]) -> Option<([u8; 6], usize, usize)> {
    if t.len() != TRAILER || &t[10..] != TAG {
        return None;
    }
    let part = u16::from_le_bytes([t[6], t[7]]) as usize;
    let total = u16::from_le_bytes([t[8], t[9]]) as usize;
    (part >= 1 && part <= total).then(|| (t[..6].try_into().unwrap(), part, total))
}

fn trailer_of(p: &Path) -> Option<([u8; 6], usize, usize)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(p).ok()?;
    if f.seek(SeekFrom::End(0)).ok()? < TRAILER as u64 {
        return None;
    }
    f.seek(SeekFrom::End(-(TRAILER as i64))).ok()?;
    let mut t = [0u8; TRAILER];
    f.read_exact(&mut t).ok()?;
    trailer(&t)
}

/// The archive name a part's name comes from (`x.part2.sloot` -> `x.sloot`) and the digits' width.
fn base_of(p: &Path) -> Option<(PathBuf, usize)> {
    let name = p.file_name()?.to_str()?;
    let at = name.rfind(".part")?;
    let rest = &name[at + 5..];
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let ext = &rest[digits..];
    if digits == 0 || !(ext.is_empty() || ext.starts_with('.') && !ext[1..].contains('.')) {
        return None;
    }
    Some((p.with_file_name(format!("{}{ext}", &name[..at])), digits))
}

/// The parts of the split archive `path` names (a part, or the archive's name without `.partN`), in order; None if
/// it is not a split archive. Err: a split archive with a part missing or from another set.
pub fn parts_of(path: &Path) -> Result<Option<Vec<PathBuf>>, String> {
    let (base, total, id) = match trailer_of(path) {
        Some((id, _, total)) => match base_of(path) {
            Some((b, _)) => (b, total, id),
            None => return Err(format!("{}: a part of a split archive under a changed name; give it its .partN name back", path.display())),
        },
        None if path.exists() => return Ok(None),
        None => {
            // `x.sloot` for `x.part1.sloot`, `x.part01.sloot`, ...
            let first = (1..=5).map(|w| part_name(path, 1, 10usize.pow(w - 1))).find(|p| p.exists());
            match first.and_then(|p| trailer_of(&p).map(|t| (t, p))) {
                Some(((id, _, total), _)) => (path.to_path_buf(), total, id),
                None => return Ok(None),
            }
        }
    };
    let mut out = Vec::with_capacity(total);
    for k in 1..=total {
        let p = part_name(&base, k, total);
        match trailer_of(&p) {
            Some((i, n, t)) if i == id && n == k && t == total => out.push(p),
            Some(_) => return Err(format!("{}: this part belongs to another split archive", p.display())),
            None if p.exists() => return Err(format!("{}: not a part of a split archive", p.display())),
            None => return Err(format!("part {k} of {total} is missing ({})", p.display())),
        }
    }
    Ok(Some(out))
}

/// The archive file the parts hold, joined.
pub fn join(parts: &[PathBuf]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for p in parts {
        let b = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
        out.extend_from_slice(&b[..b.len() - TRAILER]);
    }
    Ok(out)
}

/// Cut the archive file at `path` into parts of `size` bytes (the trailer included) next to it, then remove it.
/// The parts are read back before the whole file goes; on an error the parts written are removed and the whole
/// file stays. Returns the parts.
pub fn split(path: &Path, size: u64) -> Result<Vec<PathBuf>, String> {
    use std::io::{Read, Write};
    let len = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?.len();
    let piece = size - TRAILER as u64;
    let total = len.div_ceil(piece).max(1);
    if total > u16::MAX as u64 {
        return Err(format!("that would make {total} parts; at most {} are allowed: give a larger part size", u16::MAX));
    }
    let total = total as usize;
    for k in 1..=total {
        let p = part_name(path, k, total);
        if p.exists() {
            return Err(format!("{} already exists", p.display()));
        }
    }
    let mut id = [0u8; 6];
    super::crypt::random(&mut id);
    let mut written = Vec::new();
    let r = (|| -> Result<(), String> {
        let mut src = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut buf = vec![0u8; 1 << 20];
        for k in 1..=total {
            let p = part_name(path, k, total);
            let err = |e: std::io::Error| format!("{}: {e}", p.display());
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&p).map_err(err)?;
            written.push(p.clone());
            let mut left = piece.min(len - (k as u64 - 1) * piece);
            while left > 0 {
                let n = src.read(&mut buf[..left.min(1 << 20) as usize]).map_err(|e| format!("{}: {e}", path.display()))?;
                if n == 0 {
                    return Err(format!("{}: the file got shorter while it was split", path.display()));
                }
                f.write_all(&buf[..n]).map_err(err)?;
                left -= n as u64;
            }
            let mut t = Vec::with_capacity(TRAILER);
            t.extend_from_slice(&id);
            t.extend_from_slice(&(k as u16).to_le_bytes());
            t.extend_from_slice(&(total as u16).to_le_bytes());
            t.extend_from_slice(TAG);
            f.write_all(&t).map_err(err)?;
            f.sync_all().map_err(err)?;
        }
        // read back: the parts must join to the file
        let joined = join(&parts_of(&written[0])?.ok_or("internal error: the parts were not found")?)?;
        let whole = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if joined != whole {
            return Err("the parts written do not read back as the archive".into());
        }
        Ok(())
    })();
    match r {
        Ok(()) => {
            std::fs::remove_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
            Ok(written)
        }
        Err(e) => {
            for p in &written {
                let _ = std::fs::remove_file(p);
            }
            Err(format!("{e}; the archive was kept whole as {}", path.display()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_and_names() {
        assert_eq!(parse_size("100M").unwrap(), 100 << 20);
        assert_eq!(parse_size("4.5gb").unwrap(), (4.5 * (1u64 << 30) as f64) as u64);
        assert_eq!(parse_size("650 MiB").unwrap(), 650 << 20);
        assert_eq!(parse_size("70000").unwrap(), 70000);
        for bad in ["", "100", "1k", "x", "-5M", "nanM", "infG"] {
            assert!(parse_size(bad).is_err(), "{bad:?}");
        }
        // each refusal says what is wrong
        assert!(parse_size("infG").unwrap_err().contains("not a size"));
        assert!(parse_size("1k").unwrap_err().contains("at least"));
        assert!(parse_size("99999T").unwrap_err().contains("at most"));
        assert_eq!(part_name(Path::new("d/b.sloot"), 3, 9), Path::new("d/b.part3.sloot"));
        assert_eq!(part_name(Path::new("d/b.sloot"), 3, 12), Path::new("d/b.part03.sloot"));
        assert_eq!(part_name(Path::new("b"), 1, 2), Path::new("b.part1"));
        assert_eq!(base_of(Path::new("d/b.part03.sloot")), Some((PathBuf::from("d/b.sloot"), 2)));
        assert_eq!(base_of(Path::new("b.part7")), Some((PathBuf::from("b"), 1)));
        assert_eq!(base_of(Path::new("b.partx.sloot")), None);
    }

    #[test]
    fn split_and_join() {
        let dir = std::env::temp_dir().join(format!("sloot-volume-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let data: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let a = dir.join("a.sloot");
        std::fs::write(&a, &data).unwrap();
        let parts = split(&a, MIN_PART).unwrap();
        assert_eq!(parts.len(), 5);
        assert!(!a.exists());
        assert!(parts.iter().all(|p| std::fs::metadata(p).unwrap().len() <= MIN_PART));
        // found from the archive's name or any part
        for p in [&a, &parts[0], &parts[3]] {
            assert_eq!(join(&parts_of(p).unwrap().unwrap()).unwrap(), data);
        }
        // a missing part, and a part of another set
        let p3 = std::fs::read(&parts[2]).unwrap();
        std::fs::remove_file(&parts[2]).unwrap();
        assert!(parts_of(&a).unwrap_err().contains("part 3 of 5 is missing"));
        let mut other = p3.clone();
        other[p3.len() - 16] ^= 1;
        std::fs::write(&parts[2], &other).unwrap();
        assert!(parts_of(&parts[0]).unwrap_err().contains("another split archive"));
        std::fs::write(&parts[2], &p3).unwrap();
        // splitting again over the parts is refused, and the file stays whole
        std::fs::write(&a, &data).unwrap();
        assert!(split(&a, MIN_PART).unwrap_err().contains("already exists"));
        assert!(a.exists());
        // a plain file is not a split archive
        assert_eq!(parts_of(&a).unwrap(), None);
        assert_eq!(parts_of(&dir.join("none.sloot")).unwrap(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
