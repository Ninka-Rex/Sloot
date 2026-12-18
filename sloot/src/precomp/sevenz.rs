//! 7z, XZ, and standalone `.lzma` container parsers for `precomp`: locates raw LZMA1/LZMA2 payloads inside
//! validated archives so `relzma` can unpack and recompress them without touching surrounding container framing.

use super::relzma::{self, LzmaSpec};

const MIN_SEG: usize = 256;
const MAX_7Z_HDR: usize = 32 << 20;

#[derive(Clone, Copy)]
pub(crate) struct LzmaSeg {
    pub off: usize,
    pub clen: usize,
    pub spec: LzmaSpec,
}

fn r7_u64(d: &[u8], p: &mut usize) -> Option<u64> {
    let b0 = *d.get(*p)?;
    *p += 1;
    let mut mask = 0x80u8;
    let mut val = 0u64;
    for n in 0..8 {
        if b0 & mask == 0 {
            val |= ((b0 & (mask - 1)) as u64) << (8 * n);
            return Some(val);
        }
        val |= (*d.get(*p)? as u64) << (8 * n);
        *p += 1;
        mask >>= 1;
    }
    Some(val)
}

fn xz_uvar(d: &[u8], p: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    for i in 0..9 {
        let b = *d.get(*p)?;
        *p += 1;
        val |= ((b & 0x7f) as u64) << (7 * i);
        if b & 0x80 == 0 {
            return (i == 0 || b != 0).then_some(val);
        }
    }
    None
}

fn lzma2_dict(prop: u8) -> Option<u32> {
    if prop > 40 {
        return None;
    }
    if prop == 40 {
        return Some(u32::MAX);
    }
    let base = (2 | (prop & 1)) as u32;
    Some(base << (prop / 2 + 11))
}

fn parse_7z_crc_vec(d: &[u8], p: &mut usize, count: usize) -> Option<()> {
    let all = *d.get(*p)?;
    *p += 1;
    let n_crc = if all != 0 {
        count
    } else {
        let nbits = count.div_ceil(8);
        let bm = d.get(*p..p.checked_add(nbits)?)?;
        *p += nbits;
        (0..count).filter(|&i| (bm[i / 8] >> (7 - (i & 7))) & 1 != 0).count()
    };
    *p = p.checked_add(n_crc.checked_mul(4)?)?;
    (d.len() >= *p).then_some(())
}

struct SevenZStreams {
    packs: Vec<(usize, usize)>, // (offset_from_32, size)
    segs: Vec<LzmaSeg>,
}

/// Parse 7z `StreamsInfo` (`PackInfo` + `UnpackInfo` + optional `SubStreamsInfo` + `End`).
fn parse_streams_info(d: &[u8], p: &mut usize, min_seg: usize) -> Option<SevenZStreams> {
    let mut pack_pos = 0usize;
    let mut pack_sizes = Vec::new();
    let mut tag = *d.get(*p)?;
    *p += 1;
    if tag == 0x06 {
        pack_pos = usize::try_from(r7_u64(d, p)?).ok()?;
        let npack = usize::try_from(r7_u64(d, p)?).ok()?;
        if npack > 100_000 {
            return None;
        }
        loop {
            let sub = *d.get(*p)?;
            *p += 1;
            match sub {
                0x00 => break,
                0x09 => {
                    pack_sizes.reserve(npack);
                    for _ in 0..npack {
                        pack_sizes.push(usize::try_from(r7_u64(d, p)?).ok()?);
                    }
                }
                0x0a => parse_7z_crc_vec(d, p, npack)?,
                _ => return None,
            }
        }
        tag = *d.get(*p)?;
        *p += 1;
    }
    let mut packs = Vec::with_capacity(pack_sizes.len());
    let mut cur = pack_pos;
    for sz in pack_sizes {
        packs.push((cur, sz));
        cur = cur.checked_add(sz)?;
    }

    let mut segs = Vec::new();
    let mut nf = 0usize;
    if tag == 0x07 {
        if *d.get(*p)? != 0x0b {
            return None;
        }
        *p += 1;
        nf = usize::try_from(r7_u64(d, p)?).ok()?;
        let ext = r7_u64(d, p)?;
        if ext != 0 || nf > 100_000 {
            return None;
        }
        struct FolderInfo {
            coders: Vec<(Vec<u8>, Vec<u8>, u64, u64)>, // (id, props, nin, nout)
            pack_in_idxs: Vec<u64>,
            total_out: usize,
        }
        let mut folders = Vec::with_capacity(nf);
        for _ in 0..nf {
            let nc = usize::try_from(r7_u64(d, p)?).ok()?;
            if nc == 0 || nc > 64 {
                return None;
            }
            let mut coders = Vec::with_capacity(nc);
            let mut total_in = 0u64;
            let mut total_out = 0u64;
            for _ in 0..nc {
                let fl = *d.get(*p)?;
                *p += 1;
                if fl & 0x80 != 0 {
                    return None;
                }
                let id_len = (fl & 0x0f) as usize;
                let id = d.get(*p..*p + id_len)?.to_vec();
                *p += id_len;
                let (nin, nout) = if fl & 0x10 != 0 { (r7_u64(d, p)?, r7_u64(d, p)?) } else { (1, 1) };
                if nin == 0 || nout == 0 || nin > 16 || nout > 16 {
                    return None;
                }
                let props = if fl & 0x20 != 0 {
                    let pl = usize::try_from(r7_u64(d, p)?).ok()?;
                    if pl > 1024 {
                        return None;
                    }
                    let pr = d.get(*p..p.checked_add(pl)?)?.to_vec();
                    *p += pl;
                    pr
                } else {
                    Vec::new()
                };
                total_in = total_in.checked_add(nin)?;
                total_out = total_out.checked_add(nout)?;
                if total_in > 256 || total_out > 256 {
                    return None;
                }
                coders.push((id, props, nin, nout));
            }
            if total_out == 0 || total_in < total_out {
                return None;
            }
            let nbinds = (total_out - 1) as usize;
            let mut bound_in = vec![false; total_in as usize];
            for _ in 0..nbinds {
                let bi = usize::try_from(r7_u64(d, p)?).ok()?;
                let _bo = r7_u64(d, p)?;
                *bound_in.get_mut(bi)? = true;
            }
            let npacked = (total_in - (total_out - 1)) as usize;
            let pack_in_idxs = if npacked == 1 {
                let idx = bound_in.iter().position(|&b| !b)?;
                vec![idx as u64]
            } else {
                let mut v = Vec::with_capacity(npacked);
                for _ in 0..npacked {
                    v.push(r7_u64(d, p)?);
                }
                v
            };
            folders.push(FolderInfo { coders, pack_in_idxs, total_out: total_out as usize });
        }
        if *d.get(*p)? != 0x0c {
            return None;
        }
        *p += 1;
        let mut pack_cursor = 0usize;
        for f in &folders {
            let mut out_sizes = Vec::with_capacity(f.total_out);
            for _ in 0..f.total_out {
                out_sizes.push(usize::try_from(r7_u64(d, p)?).ok()?);
            }
            for &pi in &f.pack_in_idxs {
                let (rel_off, pk_len) = *packs.get(pack_cursor)?;
                pack_cursor += 1;
                if pk_len < min_seg {
                    continue;
                }
                // Find coder owning global input `pi`
                let mut in_base = 0u64;
                let mut out_base = 0usize;
                for (cid, props, nin, nout) in &f.coders {
                    if pi >= in_base && pi < in_base + *nin {
                        if *nin == 1 && *nout == 1 {
                            let unpack_size = *out_sizes.get(out_base)?;
                            if cid.as_slice() == [0x03, 0x01, 0x01] && props.len() == 5 {
                                let dict = u32::from_le_bytes([props[1], props[2], props[3], props[4]]);
                                segs.push(LzmaSeg { off: 32 + rel_off, clen: pk_len, spec: LzmaSpec::Lzma1 { props: props[0], dict, unpack_size } });
                            } else if cid.as_slice() == [0x21] && props.len() == 1 {
                                if let Some(dict) = lzma2_dict(props[0]) {
                                    segs.push(LzmaSeg { off: 32 + rel_off, clen: pk_len, spec: LzmaSpec::Lzma2 { dict } });
                                }
                            }
                        }
                        break;
                    }
                    in_base += *nin;
                    out_base += *nout as usize;
                }
            }
        }
        let nxt = *d.get(*p)?;
        *p += 1;
        if nxt == 0x0a {
            parse_7z_crc_vec(d, p, nf)?;
            if *d.get(*p)? != 0x00 {
                return None;
            }
            *p += 1;
        } else if nxt != 0x00 {
            return None;
        }
        tag = *d.get(*p)?;
        *p += 1;
    }
    if tag == 0x08 {
        // SubStreamsInfo: consume up to outer End so callers (`0x03 AdditionalStreamsInfo`) stay aligned.
        let mut nunpack = vec![1usize; nf];
        let mut total_sub = nf;
        loop {
            let sub = *d.get(*p)?;
            *p += 1;
            match sub {
                0x00 => break,
                0x0d => {
                    total_sub = 0;
                    for slot in &mut nunpack {
                        let c = usize::try_from(r7_u64(d, p)?).ok()?;
                        total_sub = total_sub.checked_add(c)?;
                        *slot = c;
                    }
                }
                0x09 => {
                    for &c in &nunpack {
                        for _ in 0..c.saturating_sub(1) {
                            r7_u64(d, p)?;
                        }
                    }
                }
                0x0a => parse_7z_crc_vec(d, p, total_sub)?,
                _ => return None,
            }
        }
        tag = *d.get(*p)?;
        *p += 1;
    }
    if tag != 0x00 {
        return None;
    }
    Some(SevenZStreams { packs, segs })
}

fn skip_7z_props(d: &[u8], p: &mut usize) -> Option<()> {
    loop {
        let id = *d.get(*p)?;
        *p += 1;
        if id == 0x00 {
            return Some(());
        }
        let sz = usize::try_from(r7_u64(d, p)?).ok()?;
        *p = p.checked_add(sz)?;
        if *p > d.len() {
            return None;
        }
    }
}

/// Inspect a `.7z` archive starting at `d[0..]`; returns `(archive_len, lzma_segments)`.
pub(crate) fn scan_7z(d: &[u8]) -> Option<(usize, Vec<LzmaSeg>)> {
    if d.len() < 32 || d[..6] != [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c] || d[6] != 0 || d[7] > 4 {
        return None;
    }
    let start_crc = u32::from_le_bytes([d[8], d[9], d[10], d[11]]);
    if crate::container::crc32(&d[12..32]) != start_crc {
        return None;
    }
    let nh_off = usize::try_from(u64::from_le_bytes(d[12..20].try_into().ok()?)).ok()?;
    let nh_sz = usize::try_from(u64::from_le_bytes(d[20..28].try_into().ok()?)).ok()?;
    let nh_crc = u32::from_le_bytes([d[28], d[29], d[30], d[31]]);
    let nh_abs = 32usize.checked_add(nh_off)?;
    let end = nh_abs.checked_add(nh_sz)?;
    let nh = d.get(nh_abs..end)?;
    if crate::container::crc32(nh) != nh_crc {
        return None;
    }

    let mut segs = Vec::new();
    let decoded_hdr: Option<Vec<u8>>;
    let hdr_bytes: &[u8] = match *nh.first()? {
        0x01 => nh,
        0x17 => {
            let mut p = 1usize;
            let st = parse_streams_info(nh, &mut p, 0)?;
            if st.segs.len() != 1 || st.packs.len() != 1 {
                return Some((end, segs));
            }
            let eh_seg = st.segs[0];
            if eh_seg.off < 32 || eh_seg.off.checked_add(eh_seg.clen)? > nh_abs {
                return None;
            }
            if let LzmaSpec::Lzma1 { unpack_size, .. } = eh_seg.spec {
                if unpack_size > MAX_7Z_HDR {
                    return None;
                }
            }
            let (plain_hdr, _) = relzma::describe(d.get(eh_seg.off..eh_seg.off + eh_seg.clen)?, eh_seg.spec)?;
            if eh_seg.clen >= MIN_SEG {
                segs.push(eh_seg);
            }
            decoded_hdr = Some(plain_hdr);
            decoded_hdr.as_deref()?
        }
        _ => return Some((end, segs)),
    };

    if *hdr_bytes.first()? == 0x01 {
        let mut p = 1usize;
        loop {
            let Some(&id) = hdr_bytes.get(p) else { break };
            p += 1;
            match id {
                0x00 | 0x05 => break, // End or FilesInfo (we don't need FilesInfo)
                0x02 => {
                    if skip_7z_props(hdr_bytes, &mut p).is_none() {
                        break;
                    }
                }
                0x03 => {
                    if parse_streams_info(hdr_bytes, &mut p, MIN_SEG).is_none() {
                        break;
                    }
                }
                0x04 => {
                    if let Some(st) = parse_streams_info(hdr_bytes, &mut p, MIN_SEG) {
                        for seg in st.segs {
                            if seg.off.checked_add(seg.clen).is_some_and(|e| e <= nh_abs) {
                                segs.push(seg);
                            }
                        }
                    }
                    break;
                }
                _ => break,
            }
        }
    }
    segs.sort_by_key(|s| s.off);
    segs.dedup_by(|a, b| a.off < b.off + b.clen);
    Some((end, segs))
}

/// Find the exact byte length of an LZMA2 payload by scanning its chunk framing up to `0x00`.
fn lzma2_payload_len(s: &[u8]) -> Option<usize> {
    let mut p = 0usize;
    while p < s.len() {
        let b = s[p];
        p += 1;
        if b == 0 {
            return Some(p);
        }
        if b >= 0x80 {
            if p + 4 > s.len() {
                return None;
            }
            let pk = u16::from_be_bytes([s[p + 2], s[p + 3]]) as usize + 1;
            p += 4 + usize::from((b >> 5) & 3 >= 2);
            p = p.checked_add(pk)?;
        } else if b <= 2 {
            if p + 2 > s.len() {
                return None;
            }
            let un = u16::from_be_bytes([s[p], s[p + 1]]) as usize + 1;
            p = p.checked_add(2 + un)?;
        } else {
            return None;
        }
    }
    None
}

/// Inspect an `.xz` stream starting at `d[0..]`; returns `(consumed_end, lzma2_segments)`.
pub(crate) fn scan_xz(d: &[u8]) -> Option<(usize, Vec<LzmaSeg>)> {
    if d.len() < 24 || d[..6] != [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00] {
        return None;
    }
    if crate::container::crc32(&d[6..8]) != u32::from_le_bytes([d[8], d[9], d[10], d[11]]) {
        return None;
    }
    let check_size = match d[7] & 0x0f {
        0 => 0usize,
        1 => 4,
        4 => 8,
        10 => 32,
        _ => return None,
    };
    let mut p = 12usize;
    let mut segs = Vec::new();
    let mut saw_index = false;
    while p < d.len() {
        let hzb = d[p];
        if hzb == 0 {
            saw_index = true;
            break; // Stream Index reached
        }
        let hlen = (hzb as usize + 1) * 4;
        if !(8..=1024).contains(&hlen) || p + hlen > d.len() {
            return None;
        }
        let hb = &d[p..p + hlen];
        if crate::container::crc32(&hb[..hlen - 4]) != u32::from_le_bytes([hb[hlen - 4], hb[hlen - 3], hb[hlen - 2], hb[hlen - 1]]) {
            return None;
        }
        let fl = hb[1];
        let nf = ((fl & 0x03) + 1) as usize;
        let mut hp = 2usize;
        if fl & 0x40 != 0 {
            xz_uvar(hb, &mut hp)?;
        }
        if fl & 0x80 != 0 {
            xz_uvar(hb, &mut hp)?;
        }
        let mut lzma2_prop = None;
        for fi in 0..nf {
            let fid = xz_uvar(hb, &mut hp)?;
            let plen = usize::try_from(xz_uvar(hb, &mut hp)?).ok()?;
            let pr = hb.get(hp..hp.checked_add(plen)?)?;
            hp += plen;
            if fi + 1 == nf && fid == 0x21 && pr.len() == 1 {
                lzma2_prop = Some(pr[0]);
            }
        }
        let payload_off = p + hlen;
        let plen = lzma2_payload_len(d.get(payload_off..)?)?;
        if let Some(dp) = lzma2_prop.filter(|_| plen >= MIN_SEG) {
            if let Some(dict) = lzma2_dict(dp) {
                segs.push(LzmaSeg { off: payload_off, clen: plen, spec: LzmaSpec::Lzma2 { dict } });
            }
        }
        let pad = (4 - (plen & 3)) & 3;
        p = payload_off.checked_add(plen)?.checked_add(pad)?.checked_add(check_size)?;
        if p > d.len() {
            return None;
        }
    }
    (saw_index && !segs.is_empty()).then_some((p, segs))
}

/// Inspect a standalone `.lzma` file at offset 0 (`d.len() >= 18 + MIN_SEG`).
pub(crate) fn scan_lzma_whole(d: &[u8]) -> Option<LzmaSeg> {
    if d.len() < 13 + MIN_SEG || d[0] >= 225 || d[13] != 0 {
        return None;
    }
    let dict = u32::from_le_bytes([d[1], d[2], d[3], d[4]]);
    if !(4096..=(128 << 20)).contains(&dict) || (!dict.is_power_of_two() && dict != (1 << 20) * 3) {
        return None;
    }
    let usz = u64::from_le_bytes(d[5..13].try_into().ok()?);
    if usz == 0 || usz == u64::MAX || usz > (64 << 20) {
        return None;
    }
    Some(LzmaSeg { off: 13, clen: d.len() - 13, spec: LzmaSpec::Lzma1 { props: d[0], dict, unpack_size: usz as usize } })
}

#[cfg(test)]
mod tests {
    use super::*;
    use lzma_rust2::{LzmaOptions, LzmaWriter, XzOptions, XzWriter};
    use std::io::Write;

    #[test]
    fn scan_and_roundtrip_xz_and_lzma() {
        let mut data = Vec::new();
        for i in 0..25_000usize {
            data.extend_from_slice(format!("entry {:05}: lorem ipsum dolor sit amet {:04x}\n", i, i * 13).as_bytes());
        }

        // XZ round-trip
        let mut xz = Vec::new();
        {
            let opt = XzOptions::with_preset(6);
            let mut w = XzWriter::new(&mut xz, opt).unwrap();
            w.write_all(&data).unwrap();
            w.finish().unwrap();
        }
        let (_, segs) = scan_xz(&xz).unwrap();
        assert_eq!(segs.len(), 1);
        let seg = segs[0];
        let (plain, recon) = relzma::describe(&xz[seg.off..seg.off + seg.clen], seg.spec).unwrap();
        assert_eq!(plain, data);
        assert_eq!(relzma::rebuild(&plain, &recon).unwrap(), &xz[seg.off..seg.off + seg.clen]);

        // Standalone .lzma round-trip
        let mut lzma = Vec::new();
        {
            let opt = LzmaOptions::with_preset(5);
            let mut w = LzmaWriter::new_use_header(&mut lzma, &opt, Some(data.len() as u64)).unwrap();
            w.write_all(&data).unwrap();
            w.finish().unwrap();
        }
        let lseg = scan_lzma_whole(&lzma).unwrap();
        let (lp, lr) = relzma::describe(&lzma[lseg.off..lseg.off + lseg.clen], lseg.spec).unwrap();
        assert_eq!(lp, data);
        assert_eq!(relzma::rebuild(&lp, &lr).unwrap(), &lzma[lseg.off..lseg.off + lseg.clen]);
    }
}
