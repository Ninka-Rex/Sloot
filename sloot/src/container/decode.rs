//! Decoding a stream tree (every method), the deflate layer, and the leaf listing for `sloot info` / `sloot l -v`.

use super::*;

/// How deep streams may hold streams: the encoder goes to about 8, so 32 is room enough. A damaged or crafted archive
/// that nests further would overflow the stack of the decoder.
const MAX_NEST: u32 = 32;

thread_local! {
    static NEST: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// One level of nesting, given back when it goes out of scope.
struct Nest(u32);

impl Nest {
    fn enter() -> Result<Nest, String> {
        let d = NEST.with(|n| n.get());
        if d >= MAX_NEST {
            return Err("streams nested too deeply: the archive is damaged".into());
        }
        NEST.with(|n| n.set(d + 1));
        Ok(Nest(d))
    }
}

impl Drop for Nest {
    fn drop(&mut self) {
        NEST.with(|n| n.set(self.0));
    }
}

/// Run `f` (in another thread) at the nesting depth `depth` of the thread that started it.
fn at_depth<T>(depth: u32, f: impl FnOnce() -> T) -> T {
    let _back = Nest(NEST.with(|n| n.replace(depth)));
    f()
}

fn depth() -> u32 {
    NEST.with(|n| n.get())
}

pub(super) fn decode_defl(s: &Stream) -> Result<Vec<u8>, String> {
    if s.params.first() != Some(&DEFL_REV) {
        return Err(format!("deflate layer revision {:?} not supported", s.params.first()));
    }
    let mut outer = Rd { b: &s.payload, p: 0 };
    let table = decode_stream(&de_stream(&mut outer)?)?;
    let mut r = Rd { b: &table, p: 0 };
    let n = r.var()? as usize;
    let mut segs = Vec::with_capacity(n.min(1 << 20));
    let mut nimg = 0;
    for _ in 0..n {
        let (gap, pl, rl) = (r.var()? as usize, r.var()? as usize, r.var()? as usize);
        let img = r.bytes(1)?[0] == 1;
        if img {
            r.bytes(1)?;
            r.var()?;
            nimg += 1;
        }
        segs.push((gap, pl, rl, img));
    }
    let r = &mut outer;
    let (a, b, c) = (de_stream(r)?, de_stream(r)?, de_stream(r)?);
    let mut ist = Vec::with_capacity(nimg);
    for _ in 0..nimg {
        ist.push(de_stream(r)?);
    }
    // the decoders produce these streams instead of the stream's own bytes (see `progress::resized`)
    crate::progress::resized(s.raw_len, a.raw_len.saturating_add(b.raw_len).saturating_add(c.raw_len).saturating_add(ist.iter().fold(0u64, |t, s| t.saturating_add(s.raw_len))));
    let d = depth();
    let (main, plains, recons, imgs) = std::thread::scope(|sc| {
        let ha = crate::knobs::paced(sc.spawn(crate::progress::carry(part(|| at_depth(d, || decode_stream(&a))))));
        let hc = crate::knobs::paced(sc.spawn(crate::progress::carry(part(|| at_depth(d, || decode_stream(&c))))));
        let hi: Vec<_> = ist.iter().map(|s| crate::knobs::paced(sc.spawn(crate::progress::carry(part(move || at_depth(d, || decode_stream(s))))))).collect();
        let b = decode_stream(&b);
        let _lent = crate::archive::lend_work_slot();
        (ha.join().unwrap(), b, hc.join().unwrap(), hi.into_iter().map(|h| h.join().unwrap()).collect::<Vec<_>>())
    });
    let (main, plains, recons) = (main?, plains?, recons?);
    let imgs = imgs.into_iter().collect::<Result<Vec<_>, _>>()?;
    // pieces first, then every segment rebuilt in parallel, then the output in order
    let (mut mp, mut pp, mut rp, mut ip) = (0usize, 0usize, 0usize, 0usize);
    let mut gaps = Vec::with_capacity(segs.len());
    let mut items: Vec<(&[u8], &[u8])> = Vec::with_capacity(segs.len());
    for (gap, pl, rl, img) in segs {
        let plain: &[u8] = if img {
            ip += 1;
            imgs.get(ip - 1).map(|v| &v[..]).ok_or("corrupt deflate layer")?
        } else {
            // (checked sums: a crafted segment table wrapped them past these tests; external review, exp 180)
            if pp.checked_add(pl).is_none_or(|e| e > plains.len()) {
                return Err("corrupt deflate layer".into());
            }
            pp += pl;
            &plains[pp - pl..pp]
        };
        if mp.checked_add(gap).is_none_or(|e| e > main.len()) || rp.checked_add(rl).is_none_or(|e| e > recons.len()) || plain.len() != pl {
            return Err("corrupt deflate layer".into());
        }
        gaps.push((mp, gap));
        mp += gap;
        items.push((plain, &recons[rp..rp + rl]));
        rp += rl;
    }
    let built = crate::precomp::rebuild_all(&items);
    let mut out = Vec::with_capacity(crate::container::cap(s.raw_len));
    for ((m, gap), z) in gaps.into_iter().zip(built) {
        out.extend_from_slice(&main[m..m + gap]);
        out.extend_from_slice(&z.map_err(|_| "deflate rebuild failed")?);
    }
    out.extend_from_slice(&main[mp..]);
    Ok(out)
}

/// Names of the three context-mixing engines, lightest first. Used in `sloot info` and the Method column:
/// `cm-<weight>-<what it holds>`, for example "cm-medium-x86" or "cm-full-text".
///  - light:  the fast engine at level 1 (Medium profile, and typed data under the LZ profiles)
///  - medium: the fast engine at level 2 (High profile)
///  - full:   the full predictor in `model/` (Ultra profile)
const LIGHT: &str = "cm-light";
const MEDIUM: &str = "cm-medium";
const FULL: &str = "cm-full";

/// A method label as stored in an archive, in today's names. Archives made before the names changed hold
/// "cm-fast-1", "cm-x86-fast-2", "cm-text" or "cm"; they are shown as "cm-light", "cm-medium-x86", "cm-full-text" and
/// "cm-full". Any other label (and every new one) is shown as it is.
pub fn current_name(m: &str) -> String {
    // (a block's label may join several coders with a plus)
    if m.contains('+') {
        return m.split('+').map(current_name).collect::<Vec<_>>().join("+");
    }
    if m.starts_with("cm-light") || m.starts_with("cm-medium") || m.starts_with("cm-full") {
        return m.to_string();
    }
    for (old, new) in [("-fast-1", LIGHT), ("-fast-2", MEDIUM)] {
        match m.strip_suffix(old).and_then(|k| k.strip_prefix("cm")) {
            Some(kind) if kind.is_empty() || kind.starts_with('-') => return format!("{new}{kind}"),
            _ => {}
        }
    }
    match m.strip_prefix("cm") {
        Some(kind) if kind.is_empty() || (kind.starts_with('-') && !kind.contains("fast")) => format!("{FULL}{kind}"),
        _ => m.to_string(),
    }
}

/// A fast-engine stream by what it holds (`params[3]`) and its level (`params[1]`): "cm-light-text",
/// "cm-medium-x86". The engine codes text and source code alike, so both are "text".
fn fast_name(params: &[u8]) -> String {
    let kind = match params.get(3) {
        Some(1..=4) => "-image",
        Some(0xA0) => "-audio",
        Some(0xA3) => "-mp3",
        Some(0xD0) => "-jpeg",
        Some(0xE0 | 0xE1) => "-x86",
        Some(0xE2) => "-arm64",
        Some(0xF0) => "-font",
        Some(0x43) => "-text",
        Some(0x4E) => "-numbers",
        Some(0x50) => "-pdftext",
        Some(0x57) => "-worddict",
        _ => "",
    };
    let weight = match params.get(1) {
        Some(1) => LIGHT,
        Some(2) => MEDIUM,
        _ => "cm-fast", // not a level this build writes
    };
    format!("{weight}{kind}")
}

/// Leaf streams of a stream tree: (role, method name, raw bytes, payload bytes). For analysis (`sloot info`).
pub fn leaves(s: &Stream, role: &str, out: &mut Vec<(String, String, u64, usize)>) -> Result<(), String> {
    let _nest = Nest::enter()?;
    match s.method {
        M_DEFL => {
            let mut outer = Rd { b: &s.payload, p: 0 };
            let ts = de_stream(&mut outer)?;
            out.push((role.to_string() + "/table", "seg-table".into(), ts.raw_len, ts.payload.len()));
            leaves(&de_stream(&mut outer)?, "main", out)?;
            leaves(&de_stream(&mut outer)?, "inflated", out)?;
            leaves(&de_stream(&mut outer)?, "recon", out)?;
            // one stream per image segment follows, and nothing else: they are counted by reading to the end instead
            // of decoding the segment table (that built a whole context-mixing model per table: 5 s and 1.3 GB for
            // `sloot info` on an enwik8 Max archive)
            while outer.p < outer.b.len() {
                leaves(&de_stream(&mut outer)?, "image", out)?;
            }
        }
        M_CM | M_GANG => {
            // the model the params pick
            let model: String = match s.params.len() {
                8.. => format!("{FULL}-image"),
                4 => match s.params[3] {
                    0xD0 => format!("{FULL}-jpeg"),
                    0xA3 => format!("{FULL}-mp3"),
                    0xE2 => format!("{FULL}-arm64"),
                    0xF0 => format!("{FULL}-font"),
                    0xB0 => format!("{FULL}-text"),
                    0xB5 => format!("{FULL}-code"),
                    0xB7 => format!("{FULL}-dotnet"),
                    0xB8 => format!("{FULL}-worddict"),
                    0xBA => format!("{FULL}-pyc"),
                    0xE0 | 0xE1 => format!("{FULL}-x86"),
                    _ => FULL.into(),
                },
                6 => format!("{FULL}-audio"),
                _ => FULL.into(),
            };
            out.push((role.into(), model, s.raw_len, s.payload.len()))
        }
        M_SPLIT => {
            let mut r = Rd::new(&s.payload);
            let n = r.var()?;
            if n > s.payload.len() as u64 {
                return Err("bad piece count".into());
            }
            for _ in 0..n {
                leaves(&de_stream(&mut r)?, role, out)?;
            }
        }
        M_DERIVE => {
            let mut r = Rd::new(&s.payload);
            let n = r.var()? as usize;
            r.bytes(n)?;
            leaves(&de_stream(&mut r)?, role, out)?;
        }
        M_ROWS => {
            let mut r = Rd::new(&s.payload);
            r.var()?;
            r.var()?;
            for _ in 0..r.var()? {
                r.var()?;
            }
            leaves(&de_stream(&mut r)?, &(role.to_string() + "/rows"), out)?;
        }
        M_LZ | M_LZFAR => out.push((role.into(), "lz".into(), s.raw_len, s.payload.len())),
        M_BROT => out.push((role.into(), "brotli".into(), s.raw_len, s.payload.len())),
        M_LZMA => out.push((role.into(), "lzma".into(), s.raw_len, s.payload.len())),
        M_PIX => out.push((role.into(), "samples".into(), s.raw_len, s.payload.len())),
        M_BILEVEL => out.push((role.into(), "bilevel".into(), s.raw_len, s.payload.len())),
        M_FSTAG => out.push((role.into(), format!("{}x{}", fast_name(&s.params), s.params.get(7).copied().unwrap_or(0)), s.raw_len, s.payload.len())),
        M_PPM => out.push((role.into(), "ppm".into(), s.raw_len, s.payload.len())),
        M_BWT => out.push((role.into(), "bwt".into(), s.raw_len, s.payload.len())),
        M_FAST => out.push((role.into(), fast_name(&s.params), s.raw_len, s.payload.len())),
        _ => out.push((role.into(), "stored".into(), s.raw_len, s.payload.len())),
    }
    Ok(())
}

/// `decode_stream`, again up to twice on a checksum mismatch: decoding is deterministic, so on a valid archive that
/// can only be a transient compute fault (said on stderr).
pub fn decode_retry(s: &Stream) -> Result<Vec<u8>, String> {
    let mut d = decode_stream(s);
    for _ in 0..2 {
        match &d {
            Err(e) if e.contains("checksum mismatch") => {
                eprintln!("sloot: {e}; retrying decode");
                d = decode_stream(s);
            }
            _ => break,
        }
    }
    d
}

pub fn decode_stream(s: &Stream) -> Result<Vec<u8>, String> {
    let _nest = Nest::enter()?;
    // An arithmetic coder with 12 to 16 bit probabilities gives at most about 45,000 bytes for each byte it writes. A
    // header that claims 4 million times its data is damaged or crafted, and without this the decoder would run on
    // past the end of the data (a coder reads zeros there) until the memory ran out. The big-text fork uses the same
    // coder, and the BWT codes at least one decision a byte with one, so the bound holds for them too; before, their
    // decoders reserved what the header claimed (`Vec::with_capacity`, `vec![0; n]`) and a damaged size aborted.
    if matches!(s.method, M_CM | M_GANG | M_FAST | M_FSTAG | M_BWT | M_BILEVEL) && s.raw_len > (s.payload.len() as u64 + 64) << 22 {
        return Err("damaged stream: its size does not fit its data".into());
    }
    let out = match s.method {
        M_STORED => {
            crate::progress::credit(s.raw_len);
            s.payload.clone()
        }
        M_DEFL => decode_defl(s)?,
        M_ROWS => rows_rebuild(s)?,
        M_DERIVE => {
            let mut r = Rd::new(&s.payload);
            let n = r.var()? as usize;
            let recon = r.bytes(n)?;
            let inner = de_stream(&mut r)?;
            crate::progress::resized(s.raw_len, inner.raw_len);
            let plain = decode_stream(&inner)?;
            crate::derive::rebuild(&plain, recon)?
        }
        M_FAST => crate::fast::decompress(&s.params, &s.payload, s.raw_len as usize)?,
        M_LZ => crate::lz::decompress(&s.params, &s.payload, s.raw_len as usize)?,
        M_BROT => super::brotli_unpack(&s.payload, s.raw_len as usize)?,
        M_LZMA => super::lzma_unpack(&s.params, &s.payload, s.raw_len as usize)?,
        M_PIX => crate::pix::decompress(&s.params, &s.payload, s.raw_len as usize)?,
        M_BILEVEL => crate::bilevel::decompress(&s.params, &s.payload, s.raw_len as usize)?,
        M_FSTAG => {
            crate::archive::with_extra(crate::fast::stag_mem_params(&s.params, s.raw_len as usize), || crate::fast::stag_decompress(&s.params, &s.payload, s.raw_len as usize))?
        }
        M_PPM => crate::ppm::decompress(&s.params, &s.payload, s.raw_len as usize)?,
        M_BWT => crate::bwt::decompress(&s.params, &s.payload, s.raw_len as usize)?,
        M_LZFAR => {
            let mut r = Rd::new(&s.payload);
            let mut pieces = Vec::new();
            let mut sum = 0u64;
            for _ in 0..r.var()? {
                let len = r.var()? as usize;
                let np = r.var()? as usize;
                let params = r.bytes(np)?;
                let nb = r.var()? as usize;
                let body = r.bytes(nb)?;
                sum = sum.saturating_add(len as u64);
                if sum > s.raw_len {
                    return Err("piece sizes do not add up".into());
                }
                pieces.push((len, params, body));
            }
            let out = crate::lz::decompress_pieces(&pieces)?;
            if out.len() as u64 != s.raw_len {
                return Err("piece sizes do not add up".into());
            }
            out
        }
        M_SPLIT => {
            let mut r = Rd::new(&s.payload);
            let n = r.var()? as usize;
            if n > s.payload.len() {
                return Err("bad piece count".into());
            }
            let parts = (0..n).map(|_| de_stream(&mut r)).collect::<Result<Vec<_>, _>>()?;
            if parts.iter().try_fold(0u64, |a, p| a.checked_add(p.raw_len)) != Some(s.raw_len) {
                return Err("piece sizes do not add up".into());
            }
            // pieces of the main model need its memory each, and PPMd pieces theirs (as when packing): as many at once
            // as fit (fast-engine pieces count their own, `fast::coder_slot`)
            let weights: Vec<u64> = parts
                .iter()
                .map(|p| match p.method {
                    M_CM | M_DEFL | M_ROWS => crate::archive::block_mem(p.raw_len),
                    M_PPM => ((crate::ppm::mem_mb(p.raw_len as usize) as u64) << 20) + p.raw_len * 2,
                    _ => 0,
                })
                .collect();
            let d = depth();
            let done = crate::archive::par_map_mem(&weights, |k| at_depth(d, || decode_stream(&parts[k])));
            let mut out = Vec::with_capacity(crate::container::cap(s.raw_len));
            for d in done {
                out.extend_from_slice(&d?);
            }
            out
        }
        M_CM | M_GANG => {
            let p = cm_params(&s.params)?;
            let gang = s.method == M_GANG;
            if gang { cm::decompress_gang(&s.payload, s.raw_len as usize, p)? } else { cm::decompress(&s.payload, s.raw_len as usize, p) }
        }
        m => return Err(format!("unknown method id {m}")),
    };
    if out.len() as u64 != s.raw_len || crc32(&out) != s.crc {
        return Err("stream checksum mismatch".into());
    }
    Ok(out)
}

/// The main model's settings as the decoder reads them from a CM stream's params. The encoder parses the params it
/// writes with this too (`container::cm_stream`): a setting the params cannot express would make the decoder run a
/// different model (rev 59 bug: a text-like .NET stream was coded with the IL model and stored as plain code).
pub(super) fn cm_params(params: &[u8]) -> Result<Params, String> {
    if params.len() < 3 || !(crate::model::MIN_MODEL_REV..=MODEL_REV).contains(&params[0]) {
        return Err(format!(
            "stream uses CM model revision {:?}; this build implements revisions {}..={}",
            params.first(),
            crate::model::MIN_MODEL_REV,
            MODEL_REV
        ));
    }
    // rev 33 (sloot 0.1.5 and 0.1.6) ran the PPM input in the mixer when the archive's knob `ppm_mixer` was set (the
    // app's "Extra text predictor"). Rev 34 made that model integer only, so such a stream can no longer be decoded
    // exactly: refused, rather than unpacked wrong
    if params[0] == 33 && crate::header::parse(&crate::knobs::config_now().knobs).is_ok_and(|v| v.iter().any(|(k, v)| k == "ppm_mixer" && *v != 0)) {
        return Err("this stream was made by sloot 0.1.5 or 0.1.6 with ppm_mixer=1 (Extra text predictor); unpack it with sloot 0.1.6".into());
    }
    let img = if params.len() >= 8 {
        Some((u32::from_le_bytes(params[4..8].try_into().unwrap()), params[3]))
    } else {
        None
    };
    let marker = if params.len() == 4 { params[3] } else { 0 };
    Ok(Params {
        tbits: params[1] & 0x1F,
        mmbits: params[2] & 0x1F,
        num: params[2] & 0x80 != 0,
        img,
        x86: matches!(marker, 0xE0 | 0xE1).then_some(marker == 0xE1),
        jpeg: marker == 0xD0,
        mp3: marker == 0xA3,
        arm: marker == 0xE2,
        ttf: marker == 0xF0,
        audio: (params.len() == 6 && params[3] == 0xA0).then(|| (params[4], params[5])),
        text: matches!(marker, 0xB0 | 0xB5 | 0xB8),
        code: marker == 0xB5,
        net: marker == 0xB7,
        wd: marker == 0xB8,
        pyc: marker == 0xBA,
        ppmx: params[0] >= 34 && params[2] & 0x40 != 0,
        lite: false,
    })
}

#[cfg(test)]
mod name_tests {
    use super::current_name;

    /// Labels stored by earlier builds are shown in today's names; new and unrelated labels are left alone.
    #[test]
    fn old_labels_are_shown_in_the_new_names() {
        for (old, new) in [
            ("cm-fast-1", "cm-light"),
            ("cm-fast-2", "cm-medium"),
            ("cm-x86-fast-2", "cm-medium-x86"),
            ("cm-text-fast-1", "cm-light-text"),
            ("cm", "cm-full"),
            ("cm-jpeg", "cm-full-jpeg"),
            ("cm-fast-2+lzma", "cm-medium+lzma"),
            ("cm-medium-text", "cm-medium-text"),
            ("cm-light", "cm-light"),
            ("cm-full-image", "cm-full-image"),
            ("lzma2", "lzma2"),
            ("stored", "stored"),
            ("cmx", "cmx"),
        ] {
            assert_eq!(current_name(old), new, "{old}");
        }
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;
    use crate::container::{put_var, ser_stream};

    /// `depth` derive streams one inside the other, the innermost stored.
    fn nested(depth: usize) -> Stream {
        let mut s = Stream { method: M_STORED, params: vec![], raw_len: 0, crc: 0, payload: vec![] };
        for _ in 0..depth {
            let mut payload = Vec::new();
            put_var(&mut payload, 0); // no recon bytes
            ser_stream(&mut payload, &s);
            s = Stream { method: M_DERIVE, params: vec![], raw_len: 0, crc: 0, payload };
        }
        s
    }

    #[test]
    fn streams_nested_too_deeply_are_an_error_not_a_stack_overflow() {
        // 10,000 levels, as a crafted archive of 100 KB would hold
        let s = nested(10_000);
        let e = decode_stream(&s).unwrap_err();
        assert!(e.contains("nested too deeply"), "{e}");
        let mut v = Vec::new();
        assert!(leaves(&s, "", &mut v).unwrap_err().contains("nested too deeply"));
        // and the count is back to zero afterwards, so a normal stream still goes through
        assert_eq!(NEST.with(|n| n.get()), 0);
        let ok = Stream { method: M_STORED, params: vec![], raw_len: 3, crc: crc32(b"abc"), payload: b"abc".to_vec() };
        assert_eq!(decode_stream(&ok).unwrap(), b"abc");
    }

    #[test]
    fn a_size_that_does_not_fit_the_data_is_refused() {
        for m in [M_CM, M_GANG, M_FAST, M_FSTAG, M_BWT] {
            let s = Stream { method: m, params: vec![], raw_len: 1 << 40, crc: 0, payload: vec![0; 8] };
            let e = decode_stream(&s).unwrap_err();
            assert!(e.contains("does not fit"), "{m}: {e}");
        }
        // M_LZ gets as far as its allocation: a size the memory cannot hold is an error too
        let s = Stream { method: M_LZFAR, params: vec![], raw_len: u64::MAX / 2, crc: 0, payload: vec![] };
        assert!(decode_stream(&s).is_err());
    }

    #[test]
    fn split_sizes_that_wrap_are_refused() {
        let part = |n: u64| Stream { method: M_STORED, params: vec![], raw_len: n, crc: 0, payload: vec![] };
        let mut payload = Vec::new();
        put_var(&mut payload, 2);
        ser_stream(&mut payload, &part(u64::MAX));
        ser_stream(&mut payload, &part(2));
        let s = Stream { method: M_SPLIT, params: vec![], raw_len: 1, crc: 0, payload };
        assert!(decode_stream(&s).is_err());
    }
}
