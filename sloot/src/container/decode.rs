//! Decoding a stream tree (every method), the deflate layer, and the leaf listing for `sloot info` / `sloot l -v`.

use super::*;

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
    crate::progress::resized(s.raw_len, a.raw_len + b.raw_len + c.raw_len + ist.iter().map(|s| s.raw_len).sum::<u64>());
    let (main, plains, recons, imgs) = std::thread::scope(|sc| {
        let ha = crate::knobs::paced(sc.spawn(crate::progress::carry(|| decode_stream(&a))));
        let hc = crate::knobs::paced(sc.spawn(crate::progress::carry(|| decode_stream(&c))));
        let hi: Vec<_> = ist.iter().map(|s| crate::knobs::paced(sc.spawn(crate::progress::carry(move || decode_stream(s))))).collect();
        let b = decode_stream(&b);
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

/// A fast-engine stream by what it holds (`params[3]`) and its level (`params[1]`), named like the main model's
/// streams: "cm-x86-fast-2". The engine codes text and source code alike, so both are "text".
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
        Some(0x57) => "-worddict",
        _ => "",
    };
    format!("cm{kind}-fast-{}", params.get(1).copied().unwrap_or(0))
}

/// Leaf streams of a stream tree: (role, method name, raw bytes, payload bytes). For analysis (`sloot info`).
pub fn leaves(s: &Stream, role: &str, out: &mut Vec<(String, String, u64, usize)>) -> Result<(), String> {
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
                8.. => "cm-image".into(),
                4 => match s.params[3] {
                    0xD0 => "cm-jpeg".into(),
                    0xA3 => "cm-mp3".into(),
                    0xE2 => "cm-arm64".into(),
                    0xF0 => "cm-font".into(),
                    0xB0 => "cm-text".into(),
                    0xB5 => "cm-code".into(),
                    0xB7 => "cm-dotnet".into(),
                    0xB8 => "cm-worddict".into(),
                    0xBA => "cm-pyc".into(),
                    0xE0 | 0xE1 => "cm-x86".into(),
                    _ => "cm".into(),
                },
                6 => "cm-audio".into(),
                _ => "cm".into(),
            };
            out.push((role.into(), model, s.raw_len, s.payload.len()))
        }
        M_SPLIT => {
            let mut r = Rd::new(&s.payload);
            for _ in 0..r.var()? {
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
        M_FSTAG => out.push((role.into(), format!("{}x{}", fast_name(&s.params), s.params.get(7).copied().unwrap_or(0)), s.raw_len, s.payload.len())),
        M_PPM => out.push((role.into(), "ppm".into(), s.raw_len, s.payload.len())),
        M_BWT => out.push((role.into(), "bwt".into(), s.raw_len, s.payload.len())),
        M_FAST => out.push((role.into(), fast_name(&s.params), s.raw_len, s.payload.len())),
        _ => out.push((role.into(), "stored".into(), s.raw_len, s.payload.len())),
    }
    Ok(())
}

pub fn decode_stream(s: &Stream) -> Result<Vec<u8>, String> {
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
            if parts.iter().map(|p| p.raw_len).sum::<u64>() != s.raw_len {
                return Err("piece sizes do not add up".into());
            }
            // pieces of the main model need its memory each: as many at once as fit
            let weights: Vec<u64> = parts.iter().map(|p| if matches!(p.method, M_CM | M_DEFL | M_ROWS) { crate::archive::block_mem(p.raw_len) } else { 0 }).collect();
            let done = crate::archive::par_map_mem(&weights, crate::archive::mem_budget(), |k| decode_stream(&parts[k]));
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
    if params.len() < 3 || params[0] != MODEL_REV {
        return Err(format!(
            "stream uses CM model revision {:?}; this build implements revision {}",
            params.first(),
            MODEL_REV
        ));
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
        lite: false,
    })
}
