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
    while i < c.len() {
        let b = c[i];
        match b {
            b'"' | b'<' | b'>' => return None,
            b'&' => {
                let r = &c[i..];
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
                i += l;
            }
            _ => {
                o.push(b);
                i += 1;
            }
        }
    }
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
fn title_sub(x: &[u8], t: &[u8]) -> Vec<u8> {
    let lower = t[0].is_ascii_uppercase().then(|| {
        let mut l = t.to_vec();
        l[0] = l[0].to_ascii_lowercase();
        l
    });
    let mut o = Vec::with_capacity(x.len());
    let mut i = 0;
    while i < x.len() {
        if i == 0 || !wordy(x[i - 1]) {
            let hit = |p: &[u8]| x[i..].starts_with(p) && x.get(i + p.len()).is_none_or(|&b| !wordy(b));
            if hit(t) {
                o.push(TTOK);
                i += t.len();
                continue;
            }
            if let Some(l) = lower.as_deref().filter(|l| hit(l)) {
                o.push(TTOKL);
                i += l.len();
                continue;
            }
        }
        o.push(x[i]);
        i += 1;
    }
    o
}

fn title_unsub(x: &[u8], t: &[u8]) -> Vec<u8> {
    let mut o = Vec::with_capacity(x.len() + 64);
    for &b in x {
        match b {
            TTOK => o.extend_from_slice(t),
            TTOKL => {
                o.push(t[0].to_ascii_lowercase());
                o.extend_from_slice(&t[1..]);
            }
            _ => o.push(b),
        }
    }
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
    let mut ids: HashMap<&[u8], u32> = HashMap::with_capacity(n);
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
    let mut pages = Vec::new();
    let mut p = a;
    // the first page starts at `a`; the following ones carry their two-space indent
    loop {
        let st = if pages.is_empty() { p } else if d[p..].starts_with(b"  <page>\n") { p + 2 } else { break };
        let Some(e) = find(d, b"</page>\n", st) else { break };
        let e = e + 8;
        let Some(pg) = parse(&d[st..e]) else { break };
        pages.push(pg);
        p = e;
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
    // texts with their entities decoded (all or none: one flag for the dump)
    let mut dec: Vec<Vec<u8>> = Vec::new();
    for pg in &pages {
        match content(pg.7) {
            None => dec.push(pg.7.to_vec()),
            Some(c) => match ent_decode(c) {
                Some(x) => {
                    let mut t = Vec::with_capacity(x.len() + 1 + TEND.len());
                    t.push(b'>');
                    t.extend_from_slice(&x);
                    t.extend_from_slice(TEND);
                    dec.push(t);
                }
                None => {
                    dec.clear();
                    break;
                }
            },
        }
    }
    let ent = dec.len() == n;
    // the page's own title as a token (all texts free of the token bytes)
    let tt = {
        let free = |t: &[u8]| !t.contains(&TTOK) && !t.contains(&TTOKL);
        if ent { dec.iter().all(|t| free(t)) } else { pages.iter().all(|p| free(p.7)) }
    };
    if tt {
        let mut out2 = Vec::with_capacity(n);
        for (i, pg) in pages.iter().enumerate() {
            let t: &[u8] = if ent { &dec[i] } else { pg.7 };
            out2.push(match (content(t), self_title(pg.0, ent)) {
                (Some(c), Some(title)) => {
                    let x = title_sub(c, &title);
                    let mut v = Vec::with_capacity(x.len() + 1 + TEND.len());
                    v.push(b'>');
                    v.extend_from_slice(&x);
                    v.extend_from_slice(TEND);
                    v
                }
                _ => t.to_vec(),
            });
        }
        dec = out2;
    }
    let sub = ent || tt;
    let mut cnt = 0;
    chase(&titles, |i| {
        let t: &[u8] = if sub { &dec[i] } else { pages[i].7 };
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
