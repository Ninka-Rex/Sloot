//! MediaWiki XML dumps (precomp kind 22): page metadata as columns, article texts in link-chasing order. A dump, or a
//! piece of one that starts at a `<page>`.
//!
//! plain = head | titles | page id deltas | revision id deltas | timestamps | contributors | extras | texts | tail
//!
//! The texts are not in file order: starting from the first page, the pages linked from a text follow it (breadth
//! first, each page once), so related articles sit together. The decoder has the titles before the first text and
//! every text decoded so far, so it follows the same links: the order costs no bytes.
//!
//! XML entities in the texts (`&quot; &lt; &gt; &amp;`) are turned back into the characters they stand for when that
//! is reversible for the whole dump: no raw `"` `<` `>` in any text, every `&` starts one of the four, and no decoded
//! text contains `</text>` (exp 055). The texts get ~2 % shorter and markup such as
//! `&lt;ref&gt;` reads as the `<ref>` the model knows from other XML / HTML.
//!
//! A page's own title inside its text (as a whole word, also with a lower-case first letter) becomes one byte, 4 or 5
//! (exp 055; only when no text holds a byte 4 or 5, titles of 4+ bytes): the decoder knows
//! which page a text belongs to, so the title is derived instead of coded.
//!
//! Timestamps are written as steps in seconds, pages taken in revision-id order (exp 058):
//! revision ids are handed out in time order, so the steps are small.
//!
//! Recon: `[22] head_len:var tail_len:var [flags:var]` (flags bit 0: entities decoded, bit 1: titles as tokens,
//! bit 2: timestamps as steps; the field is left out when no bit is set).

use super::put_var;
use super::redeflate::Rd;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

#[derive(Default)]
struct FxHasher(u64);

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        let mut chunks = bytes.chunks_exact(8);
        for c in &mut chunks {
            let v = u64::from_le_bytes(c.try_into().unwrap());
            h = (h.rotate_left(5) ^ v).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
        for &b in chunks.remainder() {
            h = (h.rotate_left(5) ^ b as u64).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
        self.0 = h;
    }
}

type FastMap<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;

const P0: &[u8] = b"<page>\n    <title>";
const P1: &[u8] = b"</title>\n    <id>";
const P2: &[u8] = b"</id>\n";
const P3: &[u8] = b"    <revision>\n      <id>";
const P4: &[u8] = b"</id>\n      <timestamp>";
const P5: &[u8] = b"</timestamp>\n      <contributor>\n";
const P6: &[u8] = b"      </contributor>\n";
const P7: &[u8] = b"      <text xml:space=\"preserve\"";
const P8: &[u8] = b"</revision>\n  </page>\n";
const TEND: &[u8] = b"</text>\n    ";
const TEMPTY: &[u8] = b" />\n    ";

/// First `pat` at or after `from` (SIMD search; exp 051: the byte loop made the transform 3.8 s per GB).
fn find(d: &[u8], pat: &[u8], from: usize) -> Option<usize> {
    memchr::memmem::find(d.get(from..)?, pat).map(|k| from + k)
}

fn num(s: &[u8]) -> Option<i64> {
    if s.is_empty() || s.len() > 15 || (s[0] == b'0' && s.len() > 1) || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(s).ok()?.parse().ok()
}

/// title, id, restrictions, revision id, timestamp, contributor, extra, text
type Page<'a> = (&'a [u8], i64, &'a [u8], i64, &'a [u8], &'a [u8], &'a [u8], &'a [u8]);

fn parse(p: &[u8]) -> Option<Page<'_>> {
    if !p.starts_with(P0) || !p.ends_with(P8) {
        return None;
    }
    let a = P0.len();
    let b = find(p, P1, a)?;
    let c = find(p, P2, b + P1.len())?;
    let d = find(p, P3, c + P2.len())?;
    let e = find(p, P4, d + P3.len())?;
    let f = find(p, P5, e + P4.len())?;
    let g = find(p, P6, f + P5.len())?;
    let h = find(p, P7, g + P6.len())?;
    let x = &p[h + P7.len()..p.len() - P8.len()];
    let ok_text = x == TEMPTY || (x.starts_with(b">") && x.ends_with(TEND) && find(x, TEND, 0) == Some(x.len() - TEND.len()));
    let (title, restr, ts, contrib, extra) = (&p[a..b], &p[c + P2.len()..d], &p[e + P4.len()..f], &p[f + P5.len()..g], &p[g + P6.len()..h]);
    let clean = |s: &[u8]| !s.iter().any(|&b| b <= 2);
    if !ok_text || title.contains(&b'\n') || ts.contains(&b'\n') || !clean(title) || !clean(restr) || !clean(ts) || !clean(contrib) || !clean(extra) {
        return None;
    }
    Some((title, num(&p[b + P1.len()..c])?, restr, num(&p[d + P3.len()..e])?, ts, contrib, extra, x))
}

/// Calls `f` with every link target of a text, normalised like a title.
fn links(text: &[u8], buf: &mut Vec<u8>, mut f: impl FnMut(&[u8])) {
    let mut i = 0;
    while let Some(k) = find(text, b"[[", i) {
        let s = k + 2;
        let e = s + text[s..].iter().position(|&b| matches!(b, b']' | b'|' | b'#' | b'\n')).unwrap_or(text.len() - s);
        let mut t = &text[s..e];
        while t.first() == Some(&b' ') {
            t = &t[1..];
        }
        while t.last() == Some(&b' ') {
            t = &t[..t.len() - 1];
        }
        if !t.is_empty() && t.len() < 256 {
            buf.clear();
            buf.extend(t.iter().map(|&b| if b == b'_' { b' ' } else { b }));
            buf[0] = buf[0].to_ascii_uppercase();
            f(buf);
        }
        i = e.max(s);
    }
}

/// The content of a text field (between `>` and `</text>`), or None for an empty text (` />`).
fn content(t: &[u8]) -> Option<&[u8]> {
    if t.first() == Some(&b'>') && t.ends_with(TEND) { Some(&t[1..t.len() - TEND.len()]) } else { None }
}

/// `&quot; &lt; &gt; &amp;` -> `" < > &`; None if the text is not in that exact form (a raw `" < >`, another entity).
fn ent_decode(c: &[u8]) -> Option<Vec<u8>> {
    let mut o = Vec::with_capacity(c.len());
    let mut i = 0;
    while let Some(rel) = memchr::memchr3(b'&', b'<', b'>', &c[i..]) {
        let span = &c[i..i + rel];
        if memchr::memchr(b'"', span).is_some() || c[i + rel] != b'&' {
            return None;
        }
        o.extend_from_slice(span);
        let r = &c[i + rel..];
        let (ch, l) = if r.starts_with(b"&quot;") {
            (b'"', 6)
        } else if r.starts_with(b"&lt;") {
            (b'<', 4)
        } else if r.starts_with(b"&gt;") {
            (b'>', 4)
        } else if r.starts_with(b"&amp;") {
            (b'&', 5)
        } else {
            return None;
        };
        o.push(ch);
        i += rel + l;
    }
    let tail = &c[i..];
    if memchr::memchr(b'"', tail).is_some() {
        return None;
    }
    o.extend_from_slice(tail);
    if memchr::memmem::find(&o, b"</text>").is_some() {
        return None;
    }
    Some(o)
}

/// `2006-03-04T05:06:07Z` -> seconds since 1970, if the text has exactly that form (and comes back from them).
fn ts_parse(t: &[u8]) -> Option<i64> {
    if t.len() != 20 || t[4] != b'-' || t[7] != b'-' || t[10] != b'T' || t[13] != b':' || t[16] != b':' || t[19] != b'Z' {
        return None;
    }
    let n = |a: usize, b: usize| t[a..b].iter().all(u8::is_ascii_digit).then(|| t[a..b].iter().fold(0i64, |v, &c| v * 10 + (c - b'0') as i64));
    let (y, m, d, h, mi, s) = (n(0, 4)?, n(5, 7)?, n(8, 10)?, n(11, 13)?, n(14, 16)?, n(17, 19)?);
    // days from the civil date (proleptic Gregorian)
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let days = era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
    let v = days * 86400 + h * 3600 + mi * 60 + s;
    (ts_format(v) == t).then_some(v)
}

fn ts_format(v: i64) -> Vec<u8> {
    let (days, r) = (v.div_euclid(86400), v.rem_euclid(86400));
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + (m <= 2) as i64;
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, r / 3600, r / 60 % 60, r % 60).into_bytes()
}

/// Page indices in revision-id order (ties: file order).
fn ts_order(rev: &[i64]) -> Vec<usize> {
    let mut o: Vec<usize> = (0..rev.len()).collect();
    o.sort_by_key(|&i| (rev[i], i));
    o
}

const TTOK: u8 = 4; // this page's title
const TTOKL: u8 = 5; // the same with a lower-case first letter

/// The title as it appears in a text (entities decoded when the texts are), if long enough for a token.
fn self_title(title: &[u8], ent: bool) -> Option<Vec<u8>> {
    let t = if ent { ent_decode(title)? } else { title.to_vec() };
    (t.len() >= 4 && !t.contains(&TTOK) && !t.contains(&TTOKL)).then_some(t)
}

fn wordy(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b >= 0x80
}

/// Whole-word occurrences of `t` (and of `t` with a lower-case first letter) -> TTOK / TTOKL.
/// Returns `None` when no replacement occurred, avoiding allocation and copy.
fn title_sub_wrapped(x: &[u8], t: &[u8], wrap: bool) -> Option<Vec<u8>> {
    let first = t[0];
    let lower0 = first.is_ascii_uppercase().then(|| first.to_ascii_lowercase());
    let rest = &t[1..];
    let tlen = t.len();
    let mut o: Option<Vec<u8>> = None;
    let mut last = 0usize;
    let mut i = 0usize;
    while i < x.len() {
        let rel = match lower0 {
            Some(l0) => memchr::memchr2(first, l0, &x[i..]),
            None => memchr::memchr(first, &x[i..]),
        };
        let Some(rel) = rel else { break };
        let pos = i + rel;
        let end = pos + tlen;
        if (pos == 0 || !wordy(x[pos - 1])) && end <= x.len() && &x[pos + 1..end] == rest && x.get(end).is_none_or(|&b| !wordy(b)) {
            let tok = if x[pos] == first { TTOK } else { TTOKL };
            let dst = o.get_or_insert_with(|| {
                let mut v = Vec::with_capacity(x.len() + if wrap { 1 + TEND.len() } else { 0 });
                if wrap {
                    v.push(b'>');
                }
                v
            });
            dst.extend_from_slice(&x[last..pos]);
            dst.push(tok);
            i = end;
            last = end;
            continue;
        }
        i = pos + 1;
    }
    o.map(|mut dst| {
        dst.extend_from_slice(&x[last..]);
        if wrap {
            dst.extend_from_slice(TEND);
        }
        dst
    })
}

#[cfg(test)]
fn title_sub(x: &[u8], t: &[u8]) -> Vec<u8> {
    title_sub_wrapped(x, t, false).unwrap_or_else(|| x.to_vec())
}

fn title_unsub(x: &[u8], t: &[u8]) -> Vec<u8> {
    let mut o = Vec::with_capacity(x.len() + 64);
    let mut i = 0;
    while let Some(rel) = memchr::memchr2(TTOK, TTOKL, &x[i..]) {
        o.extend_from_slice(&x[i..i + rel]);
        let b = x[i + rel];
        if b == TTOK {
            o.extend_from_slice(t);
        } else {
            o.push(t[0].to_ascii_lowercase());
            o.extend_from_slice(&t[1..]);
        }
        i += rel + 1;
    }
    o.extend_from_slice(&x[i..]);
    o
}

fn ent_encode(c: &[u8], o: &mut Vec<u8>) {
    for &b in c {
        match b {
            b'"' => o.extend_from_slice(b"&quot;"),
            b'<' => o.extend_from_slice(b"&lt;"),
            b'>' => o.extend_from_slice(b"&gt;"),
            b'&' => o.extend_from_slice(b"&amp;"),
            _ => o.push(b),
        }
    }
}

/// Breadth-first link chasing over `n` pages; `text(i)` yields the text of page i when it is visited.
fn chase<'a>(titles: &[&[u8]], mut text: impl FnMut(usize) -> Option<&'a [u8]>) -> Option<()> {
    let n = titles.len();
    let mut ids: FastMap<&[u8], u32> = FastMap::with_capacity_and_hasher(n, Default::default());
    for (i, t) in titles.iter().enumerate() {
        ids.entry(t).or_insert(i as u32);
    }
    let mut seen = vec![false; n];
    let mut q = VecDeque::new();
    let mut buf = Vec::new();
    for s in 0..n {
        if seen[s] {
            continue;
        }
        seen[s] = true;
        q.push_back(s);
        while let Some(i) = q.pop_front() {
            let t = text(i)?;
            links(t, &mut buf, |l| {
                if let Some(&j) = ids.get(l) {
                    if !seen[j as usize] {
                        seen[j as usize] = true;
                        q.push_back(j as usize);
                    }
                }
            });
        }
    }
    Some(())
}

pub fn analyse(d: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    // a whole dump, or a piece of one cut at a page (exp 055: such pieces are common, e.g. the
    // corpus' enwik9 slices); the bytes before the first page and after the last whole page are kept as they are
    let frag = d.starts_with(b"<page>\n");
    if d.len() < 1 << 16 || !(d.starts_with(b"<mediawiki") || frag) {
        return None;
    }
    let a = find(d, b"<page>\n", 0)?;
    let threads = crate::knobs::threads().max(1);
    let mut pages = Vec::new();
    let mut p = a;
    if threads > 1 && d.len() - a >= 4 << 20 {
        let mut starts = vec![a];
        for k in 1..threads {
            let at = (a + (d.len() - a) * k / threads).max(*starts.last().unwrap() + 1);
            if let Some(pos) = find(d, b"  <page>\n", at) {
                let s = pos + 2;
                if s > *starts.last().unwrap() {
                    starts.push(s);
                }
            }
        }
        let nc = starts.len();
        let parsed = crate::archive::par_map_work(nc, threads.min(nc), |ci| {
            let start = starts[ci];
            let end = if ci + 1 < nc { starts[ci + 1] } else { d.len() };
            let mut local = Vec::new();
            let mut q = start;
            let mut stopped = false;
            loop {
                let st = if ci == 0 && local.is_empty() {
                    q
                } else if ci > 0 && local.is_empty() {
                    start
                } else if q + 2 == end && ci + 1 < nc {
                    break;
                } else if q >= end {
                    break;
                } else if d[q..].starts_with(b"  <page>\n") {
                    q + 2
                } else {
                    stopped = true;
                    break;
                };
                let Some(e) = find(d, b"</page>\n", st) else {
                    stopped = true;
                    break;
                };
                let e = e + 8;
                let Some(pg) = parse(&d[st..e]) else {
                    stopped = true;
                    break;
                };
                local.push(pg);
                q = e;
            }
            (local, q, stopped)
        });
        let mut need_tail = false;
        for (ci, (mut local, next_pos, stopped)) in parsed.into_iter().enumerate() {
            if ci > 0 && p + 2 != starts[ci] {
                need_tail = true;
                break;
            }
            pages.append(&mut local);
            p = next_pos;
            if stopped {
                break;
            }
        }
        if need_tail {
            loop {
                let st = if pages.is_empty() { p } else if d[p..].starts_with(b"  <page>\n") { p + 2 } else { break };
                let Some(e) = find(d, b"</page>\n", st) else { break };
                let e = e + 8;
                let Some(pg) = parse(&d[st..e]) else { break };
                pages.push(pg);
                p = e;
            }
        }
    } else {
        // the first page starts at `a`; the following ones carry their two-space indent
        loop {
            let st = if pages.is_empty() { p } else if d[p..].starts_with(b"  <page>\n") { p + 2 } else { break };
            let Some(e) = find(d, b"</page>\n", st) else { break };
            let e = e + 8;
            let Some(pg) = parse(&d[st..e]) else { break };
            pages.push(pg);
            p = e;
        }
    }
    if pages.len() < 64 {
        return None;
    }
    let n = pages.len();
    let mut out = Vec::with_capacity(d.len());
    out.extend_from_slice(&d[..a]);
    for pg in &pages {
        out.extend_from_slice(pg.0);
        out.push(b'\n');
    }
    out.push(0);
    for col in [1usize, 3] {
        let mut prev = 0i64;
        for pg in &pages {
            let v = if col == 1 { pg.1 } else { pg.3 };
            out.extend_from_slice((v - prev).to_string().as_bytes());
            out.push(b'\n');
            prev = v;
        }
    }
    // timestamps: revision ids are handed out in time order, so in revision-id order the timestamps rise and the
    // steps between them are small (exp 058). All or none: every timestamp must have the usual form.
    let secs: Option<Vec<i64>> = pages.iter().map(|pg| ts_parse(pg.4)).collect();
    match &secs {
        Some(sv) => {
            let mut prev = 0i64;
            for i in ts_order(&pages.iter().map(|pg| pg.3).collect::<Vec<_>>()) {
                out.extend_from_slice((sv[i] - prev).to_string().as_bytes());
                out.push(b'\n');
                prev = sv[i];
            }
        }
        None => {
            for pg in &pages {
                out.extend_from_slice(pg.4);
                out.push(b'\n');
            }
        }
    }
    for pg in &pages {
        out.extend_from_slice(pg.5);
        out.push(1);
    }
    for pg in &pages {
        out.extend_from_slice(pg.2);
        out.push(2);
        out.extend_from_slice(pg.6);
        out.push(1);
    }
    let titles: Vec<&[u8]> = pages.iter().map(|p| p.0).collect();
    // texts with their entities decoded (all or none: one flag for the dump), parallelized per chunk
    let target_chunks = if threads > 1 && n >= 256 { (threads * 4).min(n) } else { 1 };
    let chunk_sz = n.div_ceil(target_chunks);
    let n_chunks = n.div_ceil(chunk_sz);
    let ent_ok = AtomicBool::new(true);
    let tt_dec_ok = AtomicBool::new(true);
    let dec_parts: Vec<Vec<Vec<u8>>> = crate::archive::par_map_work(n_chunks, threads.min(n_chunks), |ci| {
        let lo = ci * chunk_sz;
        let hi = (lo + chunk_sz).min(n);
        let mut local = Vec::with_capacity(hi - lo);
        for pg in &pages[lo..hi] {
            if !ent_ok.load(Relaxed) {
                local.clear();
                break;
            }
            match content(pg.7) {
                None => {
                    if memchr::memchr2(TTOK, TTOKL, pg.7).is_some() {
                        tt_dec_ok.store(false, Relaxed);
                    }
                    local.push(pg.7.to_vec());
                }
                Some(c) => match ent_decode(c) {
                    Some(x) => {
                        if memchr::memchr2(TTOK, TTOKL, &x).is_some() {
                            tt_dec_ok.store(false, Relaxed);
                        }
                        let mut t = Vec::with_capacity(x.len() + 1 + TEND.len());
                        t.push(b'>');
                        t.extend_from_slice(&x);
                        t.extend_from_slice(TEND);
                        local.push(t);
                    }
                    None => {
                        ent_ok.store(false, Relaxed);
                        local.clear();
                        break;
                    }
                },
            }
        }
        local
    });
    let ent = ent_ok.load(Relaxed);
    let mut dec: Vec<Vec<u8>> = if ent {
        let mut v = Vec::with_capacity(n);
        for mut part in dec_parts {
            v.append(&mut part);
        }
        v
    } else {
        Vec::new()
    };
    // the page's own title as a token (all texts free of the token bytes)
    let tt = if ent {
        tt_dec_ok.load(Relaxed)
    } else {
        let tt_raw_ok = AtomicBool::new(true);
        crate::archive::par_map_work(n_chunks, threads.min(n_chunks), |ci| {
            let lo = ci * chunk_sz;
            let hi = (lo + chunk_sz).min(n);
            for pg in &pages[lo..hi] {
                if !tt_raw_ok.load(Relaxed) {
                    break;
                }
                if memchr::memchr2(TTOK, TTOKL, pg.7).is_some() {
                    tt_raw_ok.store(false, Relaxed);
                    break;
                }
            }
        });
        tt_raw_ok.load(Relaxed)
    };
    // when tt && ent, update only pages where the title actually matches (zero alloc for misses);
    // when tt && !ent, store Option<Vec<u8>> so misses stay borrowed from pages[i].7.
    let mut dec_opt: Vec<Option<Vec<u8>>> = Vec::new();
    if tt {
        if ent {
            let parts: Vec<Vec<(usize, Vec<u8>)>> = crate::archive::par_map_work(n_chunks, threads.min(n_chunks), |ci| {
                let lo = ci * chunk_sz;
                let hi = (lo + chunk_sz).min(n);
                let mut hits = Vec::new();
                for i in lo..hi {
                    if let (Some(c), Some(title)) = (content(&dec[i]), self_title(pages[i].0, true)) {
                        if let Some(v) = title_sub_wrapped(c, &title, true) {
                            hits.push((i, v));
                        }
                    }
                }
                hits
            });
            for part in parts {
                for (i, v) in part {
                    dec[i] = v;
                }
            }
        } else {
            let parts: Vec<Vec<Option<Vec<u8>>>> = crate::archive::par_map_work(n_chunks, threads.min(n_chunks), |ci| {
                let lo = ci * chunk_sz;
                let hi = (lo + chunk_sz).min(n);
                let mut local = Vec::with_capacity(hi - lo);
                for pg in &pages[lo..hi] {
                    local.push(match (content(pg.7), self_title(pg.0, false)) {
                        (Some(c), Some(title)) => title_sub_wrapped(c, &title, true),
                        _ => None,
                    });
                }
                local
            });
            dec_opt.reserve(n);
            for mut part in parts {
                dec_opt.append(&mut part);
            }
        }
    }
    let mut cnt = 0;
    chase(&titles, |i| {
        let t: &[u8] = if ent {
            &dec[i]
        } else if tt {
            dec_opt[i].as_deref().unwrap_or(pages[i].7)
        } else {
            pages[i].7
        };
        out.extend_from_slice(t);
        cnt += 1;
        Some(t)
    })?;
    debug_assert_eq!(cnt, n);
    out.extend_from_slice(&d[p..]);
    let mut recon = vec![22u8];
    put_var(&mut recon, a as u64);
    put_var(&mut recon, (d.len() - p) as u64);
    let flags = ent as u64 | (tt as u64) << 1 | (secs.is_some() as u64) << 2;
    if flags != 0 {
        put_var(&mut recon, flags);
    }
    Some((out, recon))
}

pub fn rebuild(plain: &[u8], recon: &[u8]) -> Result<Vec<u8>, ()> {
    let mut r = Rd { b: recon, p: 1 };
    let hl = r.var()? as usize;
    let tl = r.var()? as usize;
    let flags = if r.p < recon.len() { r.var()? } else { 0 };
    if flags >= 8 || hl.checked_add(tl).is_none_or(|e| e > plain.len()) {
        return Err(());
    }
    let body = &plain[hl..plain.len() - tl];
    let mut p = 0;
    let mut titles: Vec<&[u8]> = Vec::new();
    loop {
        if *body.get(p).ok_or(())? == 0 {
            p += 1;
            break;
        }
        let e = p + body[p..].iter().position(|&b| b == b'\n').ok_or(())?;
        titles.push(&body[p..e]);
        p = e + 1;
    }
    let n = titles.len();
    let line = |p: &mut usize, end: u8| -> Result<&[u8], ()> {
        let e = *p + body.get(*p..).ok_or(())?.iter().position(|&b| b == end).ok_or(())?;
        let s = &body[*p..e];
        *p = e + 1;
        Ok(s)
    };
    let mut ids = vec![[0i64; 2]; n];
    for col in 0..2 {
        let mut prev = 0i64;
        for id in ids.iter_mut() {
            let s = line(&mut p, b'\n')?;
            prev = prev.checked_add(std::str::from_utf8(s).map_err(|_| ())?.parse::<i64>().map_err(|_| ())?).ok_or(())?;
            id[col] = prev;
        }
    }
    let mut ts: Vec<Vec<u8>> = vec![Vec::new(); n];
    if flags & 4 != 0 {
        let mut prev = 0i64;
        for i in ts_order(&ids.iter().map(|x| x[1]).collect::<Vec<_>>()) {
            let s = line(&mut p, b'\n')?;
            prev = prev.checked_add(std::str::from_utf8(s).map_err(|_| ())?.parse::<i64>().map_err(|_| ())?).ok_or(())?;
            ts[i] = ts_format(prev);
        }
    } else {
        for t in ts.iter_mut() {
            *t = line(&mut p, b'\n')?.to_vec();
        }
    }
    let mut contrib = Vec::with_capacity(n);
    for _ in 0..n {
        contrib.push(line(&mut p, 1)?);
    }
    let mut extra = Vec::with_capacity(n);
    for _ in 0..n {
        let a = line(&mut p, 2)?;
        extra.push((a, line(&mut p, 1)?));
    }
    // texts in chase order
    let mut texts: Vec<&[u8]> = vec![&[]; n];
    let mut bad = false;
    chase(&titles, |i| {
        let rest = &body[p.min(body.len())..];
        let l = if rest.starts_with(TEMPTY) {
            TEMPTY.len()
        } else {
            match find(rest, TEND, 0) {
                Some(k) => k + TEND.len(),
                None => {
                    bad = true;
                    return None;
                }
            }
        };
        texts[i] = &rest[..l];
        p += l;
        Some(texts[i])
    });
    if bad || p != body.len() {
        return Err(());
    }
    let mut out = Vec::with_capacity(plain.len() + n * 300);
    out.extend_from_slice(&plain[..hl]);
    for i in 0..n {
        if i > 0 {
            out.extend_from_slice(b"  ");
        }
        out.extend_from_slice(P0);
        out.extend_from_slice(titles[i]);
        out.extend_from_slice(P1);
        out.extend_from_slice(ids[i][0].to_string().as_bytes());
        out.extend_from_slice(P2);
        out.extend_from_slice(extra[i].0);
        out.extend_from_slice(P3);
        out.extend_from_slice(ids[i][1].to_string().as_bytes());
        out.extend_from_slice(P4);
        out.extend_from_slice(&ts[i]);
        out.extend_from_slice(P5);
        out.extend_from_slice(contrib[i]);
        out.extend_from_slice(P6);
        out.extend_from_slice(extra[i].1);
        out.extend_from_slice(P7);
        match content(texts[i]) {
            Some(c) if flags & 3 != 0 => {
                let un;
                let c = match self_title(titles[i], flags & 1 != 0) {
                    Some(t) if flags & 2 != 0 => {
                        un = title_unsub(c, &t);
                        &un[..]
                    }
                    _ => c,
                };
                out.push(b'>');
                if flags & 1 != 0 {
                    ent_encode(c, &mut out);
                } else {
                    out.extend_from_slice(c);
                }
                out.extend_from_slice(TEND);
            }
            _ => out.extend_from_slice(texts[i]),
        }
        out.extend_from_slice(P8);
    }
    out.extend_from_slice(&plain[plain.len() - tl..]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small dump: 80 pages linking to each other, texts with entities (and one empty text).
    fn dump(raw_quote: bool) -> Vec<u8> {
        let mut d = b"<mediawiki xmlns=\"x\">\n  <siteinfo>\n  </siteinfo>\n  ".to_vec();
        for i in 0..80 {
            if i > 0 {
                d.extend_from_slice(b"  ");
            }
            d.extend_from_slice(format!("<page>\n    <title>Page {i}</title>\n    <id>{}</id>\n", 10 + i).as_bytes());
            d.extend_from_slice(format!("    <revision>\n      <id>{}</id>\n      <timestamp>2006-01-01T00:00:00Z</timestamp>\n      <contributor>\n        <username>u</username>\n      </contributor>\n", 1000 + 3 * i).as_bytes());
            if i == 7 {
                d.extend_from_slice(b"      <text xml:space=\"preserve\" />\n    </revision>\n  </page>\n");
                continue;
            }
            let q = if raw_quote && i == 40 { "\"" } else { "&quot;" };
            let body = format!("'''Page {i}''' links to [[Page {}]] and [[Page {}]]. A &lt;ref&gt;note&lt;/ref&gt; with {q}quotes{q} &amp; more &amp;nbsp; text. {}", (i * 7) % 80, (i + 1) % 80, "filler words ".repeat(80));
            d.extend_from_slice(format!("      <text xml:space=\"preserve\">{body}</text>\n    </revision>\n  </page>\n").as_bytes());
        }
        d.extend_from_slice(b"</mediawiki>\n");
        d
    }

    #[test]
    fn entities_round_trip() {
        for raw in [false, true] {
            let d = dump(raw);
            let (plain, recon) = analyse(&d).expect("wiki dump");
            // decoded only when every text allows it
            assert_eq!(*recon.last().unwrap(), (!raw) as u8 | 6, "flags: entities iff no raw quote, titles and timestamp steps always");
            assert_eq!(memchr::memmem::find(&plain, b"&quot;").is_none(), !raw);
            assert_eq!(rebuild(&plain, &recon).unwrap(), d);
            assert!(plain.contains(&TTOK), "own titles became tokens");
        }
        // small multi-chunk dump (260 pages) to catch chunk_sz rounding (n_chunks * chunk_sz > n)
        let mut d = b"<mediawiki xmlns=\"x\">\n  <siteinfo>\n  </siteinfo>\n  ".to_vec();
        for i in 0..260 {
            if i > 0 {
                d.extend_from_slice(b"  ");
            }
            d.extend_from_slice(format!("<page>\n    <title>Page {i}</title>\n    <id>{}</id>\n", 10 + i).as_bytes());
            d.extend_from_slice(format!("    <revision>\n      <id>{}</id>\n      <timestamp>2006-01-01T00:00:00Z</timestamp>\n      <contributor>\n        <username>u</username>\n      </contributor>\n", 1000 + 3 * i).as_bytes());
            let body = format!("'''Page {i}''' links to [[Page {}]]. {}", (i + 1) % 260, "word ".repeat(60));
            d.extend_from_slice(format!("      <text xml:space=\"preserve\">{body}</text>\n    </revision>\n  </page>\n").as_bytes());
        }
        d.extend_from_slice(b"</mediawiki>\n");
        let (plain, recon) = analyse(&d).expect("260-page wiki dump");
        assert_eq!(rebuild(&plain, &recon).unwrap(), d);
    }

    #[test]
    fn title_tokens() {
        let t = b"Page 12";
        let x = b"Page 12 is not Page 123 nor xPage 12; page 12 and [[Page 12]].";
        let s = title_sub(x, t);
        assert_eq!(s, b" is not Page 123 nor xPage 12;  and [[]].".to_vec());
        assert_eq!(title_unsub(&s, t), x.to_vec());
        assert_eq!(self_title(b"AT&amp;T Corp", true).unwrap(), b"AT&T Corp".to_vec());
        assert!(self_title(b"Abc", false).is_none());
    }
}
