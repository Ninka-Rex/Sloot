//! Reading an archive through the `sloot` program.
//!
//! There is no machine-readable listing, so the text of `sloot l` is parsed (format in `list` of
//! sloot/src/archive/cli.rs):
//!
//! ```text
//! comment:                                  (only with a comment; then the text, then an empty line)
//! <text>
//!
//!   {size:>12}  {YYYY-MM-DD HH:MM:16}  {path}      one line per entry, a folder has no size and ends with '/'
//! F<TAB>size<TAB>packed<TAB>crc32 hex<TAB>method<TAB>time<TAB>path     the same with `sloot l -v` (D for a folder)
//! {n} entries, {raw} bytes ({stored} unwrapped and deduplicated) in {blocks} blocks, {packed} bytes packed
//! {n} entries, {raw} bytes, {packed} bytes packed      (names-only listing of an encrypted archive)
//! {n} blocks ({bytes} bytes) are no longer used: `sloot compact` drops them
//! encrypted: {cipher}, Argon2id {m} MB x {t}, names {readable|encrypted}
//! recovery record: {p}% ({m} parity shards of {s} bytes: up to {b} damaged bytes in place)
//! {n} distinct NTFS permission sets stored
//! ```
//!
//! The comment is found by counting back from the summary line (`n` entries precede it), so a comment may hold
//! any text. A one-file archive (made by `sloot c`) is not a folder archive: `sloot info` is used for it
//! (`role<TAB>method<TAB>raw<TAB>compressed` per stream, `settings: <profile> <knobs>` on stderr).

use crate::cli::{self, Cmd};
use std::io::Read;
use std::path::Path;

pub const EXT: &str = "sloot";

pub fn is_archive(p: &Path) -> bool {
    p.extension().is_some_and(|e| e.eq_ignore_ascii_case(EXT))
}

/// What the first bytes of a file say (`header.rs` in sloot, then the archive: `SLT` + format version).
#[derive(Clone, Default)]
pub struct Header {
    /// Build number that made the archive (None: not a sloot archive file).
    pub rev: Option<u8>,
    /// Profile and stored knobs (None: an archive of a build this one cannot read).
    pub profile: Option<usize>,
    pub knobs: String,
    /// Folder archive (format 2: `sloot a`).
    pub folder: bool,
}

pub fn probe(path: &Path) -> Header {
    let mut buf = Vec::new();
    if let Ok(f) = std::fs::File::open(path) {
        let mut t = f.take(70_000);
        let _ = t.read_to_end(&mut buf);
    }
    let mut b: &[u8] = &buf;
    let mut h = Header::default();
    if b.len() >= 4 && &b[..3] == b"SLR" {
        h.rev = Some(b[3]);
        if let Ok((Some((profile, knobs)), rest)) = crate::header::read(b) {
            h.profile = Some(profile);
            h.knobs = knobs.to_string();
            b = rest;
        } else {
            // an older build's header: `SLZ` + length + packed settings, or nothing
            b = &b[4..];
            if b.len() >= 5 && &b[..3] == b"SLZ" {
                b = b.get(5 + u16::from_le_bytes([b[3], b[4]]) as usize..).unwrap_or(&[]);
            }
        }
    }
    h.folder = b.len() > 3 && &b[..3] == b"SLT" && b[3] == 2;
    h
}

#[derive(Clone)]
pub struct Entry {
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    /// "YYYY-MM-DD HH:MM" (UTC, as `sloot l` prints it), empty if unknown.
    pub modified: String,
    /// Share of the compressed blocks this file uses (`sloot l -v` only; an estimate for files in a solid block).
    pub packed: Option<u64>,
    pub crc: Option<u32>,
    /// How the file's data was coded ("lz", "cm", "ppm", "cm-text-fast-2", ...); empty if unknown.
    pub method: String,
}

impl Entry {
    pub fn name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }

    pub fn kind(&self) -> String {
        if self.is_dir {
            return "File folder".into();
        }
        match self.name().rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() && ext.len() <= 10 => format!("{} file", ext.to_uppercase()),
            _ => "File".into(),
        }
    }
}

#[derive(Default)]
pub struct Listing {
    pub entries: Vec<Entry>,
    pub comment: String,
    /// Sum of the file sizes.
    pub raw: u64,
    /// After unwrapping and deduplication (full listing only).
    pub stored: Option<u64>,
    pub blocks: Option<u64>,
    /// Size of the archive file as sloot counts it (includes a recovery record).
    pub packed: u64,
    /// Blocks no longer used: (count, bytes).
    pub unused: Option<(u64, u64)>,
    /// The `encrypted: ...` line.
    pub encrypted: Option<String>,
    /// The `recovery record: ...` line.
    pub recovery: Option<String>,
    pub acl_sets: Option<u64>,
}

impl Listing {
    /// Encrypted with readable names, listed without (the right) password: names, sizes and times only; packed
    /// size, method and CRC need the password.
    pub fn locked(&self) -> bool {
        self.encrypted.is_some() && self.stored.is_none()
    }

    pub fn files(&self) -> usize {
        self.entries.iter().filter(|e| !e.is_dir).count()
    }
    pub fn folders(&self) -> usize {
        self.entries.iter().filter(|e| e.is_dir).count()
    }
}

pub struct Stream {
    pub role: String,
    pub method: String,
    pub raw: u64,
    pub comp: u64,
}

pub enum Loaded {
    Folder(Listing),
    Single { streams: Vec<Stream> },
}

pub enum LoadOutcome {
    Ok(Loaded),
    NeedPassword { wrong: bool },
    Err(String),
}

fn digit_runs(s: &str) -> Vec<u64> {
    let mut v = Vec::new();
    let mut cur = String::new();
    for c in s.chars().chain(std::iter::once(' ')) {
        if c.is_ascii_digit() {
            cur.push(c);
        } else if !cur.is_empty() {
            if let Ok(n) = cur.parse() {
                v.push(n);
            }
            cur.clear();
        }
    }
    v
}

/// `{n} entries, ...` -> the numbers in it.
fn summary_numbers(line: &str) -> Option<Vec<u64>> {
    let (head, rest) = line.split_once(" entries, ")?;
    head.parse::<u64>().ok()?;
    Some(digit_runs(&format!("{} {}", head, rest)))
}

/// One entry line: size right-aligned in 12 columns (blank for a folder), two spaces, a 16-column time, two spaces, path.
fn parse_entry(s: &str) -> Option<Entry> {
    let b = s.as_bytes();
    let lead = b.iter().take_while(|&&c| c == b' ').count();
    let (size, base) = if lead >= 12 {
        (None, 12)
    } else {
        let digits = b[lead..].iter().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        (Some(s[lead..lead + digits].parse::<u64>().ok()?), lead + digits)
    };
    let modified = s.get(base + 2..base + 18)?.trim().to_string();
    let path = s.get(base + 20..)?;
    if path.is_empty() {
        return None;
    }
    Some(Entry { path: path.trim_end_matches('/').to_string(), is_dir: size.is_none(), size: size.unwrap_or(0), modified, packed: None, crc: None, method: String::new() })
}

/// One `sloot l -v` line: `F|D \t size \t packed \t crc \t method \t time \t path`.
fn parse_detail(s: &str) -> Option<Entry> {
    let f: Vec<&str> = s.splitn(7, '\t').collect();
    if f.len() != 7 || !(f[0] == "F" || f[0] == "D") || f[6].is_empty() {
        return None;
    }
    let dir = f[0] == "D";
    Some(Entry {
        path: f[6].trim_end_matches('/').to_string(),
        is_dir: dir,
        size: f[1].parse().ok()?,
        modified: f[5].to_string(),
        packed: if dir { None } else { f[2].parse().ok() },
        crc: if dir { None } else { u32::from_str_radix(f[3], 16).ok() },
        method: f[4].to_string(),
    })
}

pub fn parse_list(text: &str) -> Result<Listing, String> {
    let lines: Vec<&str> = text.lines().collect();
    let (sum, nums) = lines.iter().enumerate().rev().find_map(|(i, l)| summary_numbers(l).map(|n| (i, n))).ok_or("unrecognised listing (no summary line)")?;
    let mut l = Listing::default();
    let n = nums[0] as usize;
    if lines[sum].contains("unwrapped") && nums.len() >= 5 {
        l.stored = Some(nums[2]);
        l.blocks = Some(nums[3]);
        l.packed = nums[4];
    } else {
        l.packed = *nums.last().unwrap_or(&0);
    }
    let start = sum.saturating_sub(n);
    let mut bad = 0;
    for line in &lines[start..sum] {
        match parse_detail(line).or_else(|| parse_entry(line)) {
            Some(e) => l.entries.push(e),
            None => bad += 1,
        }
    }
    if n > 0 && l.entries.is_empty() {
        return Err(format!("could not read the listing (first line: {:?})", lines.get(start).unwrap_or(&"")));
    }
    let _ = bad;
    l.raw = l.entries.iter().map(|e| e.size).sum();
    if lines.first() == Some(&"comment:") && start >= 2 {
        l.comment = lines[1..start.saturating_sub(1).max(1)].join("\n");
    }
    for line in &lines[sum + 1..] {
        if line.contains("are no longer used") {
            let r = digit_runs(line);
            if r.len() >= 2 {
                l.unused = Some((r[0], r[1]));
            }
        } else if line.starts_with("encrypted: ") {
            l.encrypted = Some(line.to_string());
        } else if line.starts_with("recovery record: ") {
            l.recovery = Some(line.to_string());
        } else if line.ends_with("distinct NTFS permission sets stored") {
            l.acl_sets = digit_runs(line).first().copied();
        }
    }
    Ok(l)
}

fn parse_info(stdout: &str) -> Vec<Stream> {
    stdout
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            if f.len() != 4 {
                return None;
            }
            Some(Stream { role: f[0].into(), method: f[1].into(), raw: f[2].parse().ok()?, comp: f[3].parse().ok()? })
        })
        .collect()
}

/// Bytes the coders saw in a folder archive: after unwrapping, derivable fields cut and text transforms (MediaWiki
/// markup, the word dictionary), so usually less than the files' size. The leaf streams of `sloot info` added up;
/// reads every block, so call it off the UI thread. None: this sloot cannot `info` a folder archive (before build
/// 61), or it failed.
pub fn coded_bytes(exe: &Path, path: &Path, rev: Option<u8>, password: Option<&str>) -> Option<u64> {
    let exe = cli::exe_for(exe, rev);
    let c = run(&exe, &cli::folder_info_cmd(path, password)).ok().filter(|c| c.ok)?;
    let s = parse_info(&c.stdout);
    (!s.is_empty()).then(|| s.iter().filter(|s| s.role != "overhead").map(|s| s.raw).sum())
}

fn run(exe: &Path, cmd: &Cmd) -> Result<cli::Captured, String> {
    cli::capture(exe, cmd)
}

/// Read an archive: its header bytes, then `sloot l` (folder archive) or `sloot info` (one-file archive).
/// Runs in a background thread; it never asks for a password on a terminal.
pub fn load(exe: &Path, path: &Path, password: Option<&str>) -> (Header, LoadOutcome) {
    let header = probe(path);
    let exe = cli::exe_for(exe, header.rev);
    let mut first = match run(&exe, &cli::list_cmd(path, password, true)) {
        Ok(c) => c,
        Err(e) => return (header, LoadOutcome::Err(e)),
    };
    if !first.ok && cli::last_error(&first.stderr).contains("unknown option") {
        // an older sloot build: plain listing, no packed size / CRC / method
        first = match run(&exe, &cli::list_cmd(path, password, false)) {
            Ok(c) => c,
            Err(e) => return (header, LoadOutcome::Err(e)),
        };
    }
    if first.ok {
        return match parse_list(&first.stdout) {
            Ok(l) => (header, LoadOutcome::Ok(Loaded::Folder(l))),
            Err(e) => (header, LoadOutcome::Err(e)),
        };
    }
    let msg = cli::last_error(&first.stderr);
    if msg.to_lowercase().contains("password") {
        return (header, LoadOutcome::NeedPassword { wrong: password.is_some_and(|p| !p.is_empty()) });
    }
    if !header.folder
        && let Ok(info) = run(&exe, &cli::info_cmd(path))
        && info.ok
    {
        let streams = parse_info(&info.stdout);
        if !streams.is_empty() {
            return (header, LoadOutcome::Ok(Loaded::Single { streams }));
        }
    }
    (header, LoadOutcome::Err(msg))
}

#[cfg(test)]
mod tests {
    use super::*;

    // real `sloot l` output (comment, folders, unicode name, encrypted + recovery record)
    const LIST: &str = "comment:\nline1\n\nline3\n\n              2026-11-14 06:17  in/\n       24185  2026-11-14 06:17  in/a.txt\n              2026-11-14 06:17  in/emptydir/\n          14  2026-11-14 06:17  in/sub/deep/ünï cödé.txt\n4 entries, 24199 bytes (24199 unwrapped and deduplicated) in 1 blocks, 17203 bytes packed\nencrypted: AES-256-GCM, Argon2id 256 MB x 3, names encrypted\nrecovery record: 3.0% (1 parity shards of 512 bytes: up to 512 damaged bytes in place)\n";

    #[test]
    fn parses_real_listing() {
        let l = parse_list(LIST).unwrap();
        assert_eq!(l.entries.len(), 4);
        assert_eq!(l.comment, "line1\n\nline3");
        assert_eq!(l.raw, 24199);
        assert_eq!(l.packed, 17203);
        assert_eq!(l.blocks, Some(1));
        assert_eq!(l.files(), 2);
        assert_eq!(l.folders(), 2);
        assert!(l.entries[0].is_dir && l.entries[0].path == "in");
        assert_eq!(l.entries[3].path, "in/sub/deep/ünï cödé.txt");
        assert_eq!(l.entries[3].modified, "2026-11-14 06:17");
        assert!(l.encrypted.unwrap().contains("names encrypted"));
        assert!(l.recovery.is_some());
    }

    #[test]
    fn parses_short_summary_and_big_size() {
        let t = "1234567890123  2026-01-01 00:00  big.bin\n1 entries, 1234567890123 bytes, 99 bytes packed\n";
        let l = parse_list(t).unwrap();
        assert_eq!(l.entries[0].size, 1234567890123);
        assert_eq!(l.packed, 99);
        assert!(parse_list("nonsense").is_err());
    }

    #[test]
    fn parses_details() {
        let t = "D\t0\t0\t\t\t2026-11-14 06:17\tin\nF\t24185\t7668\t0A1B2C3D\tlz\t2026-11-14 06:17\tin/a b.txt\n2 entries, 24185 bytes (24185 unwrapped and deduplicated) in 1 blocks, 8000 bytes packed\n";
        let l = parse_list(t).unwrap();
        assert_eq!(l.entries.len(), 2);
        assert!(l.entries[0].is_dir && l.entries[0].path == "in");
        assert_eq!(l.entries[1].packed, Some(7668));
        assert_eq!(l.entries[1].crc, Some(0x0A1B2C3D));
        assert_eq!(l.entries[1].method, "lz");
        assert_eq!(l.entries[1].path, "in/a b.txt");
    }

    #[test]
    fn parses_info() {
        let s = parse_info("top\tlz\t24185\t7668\noverhead\t-\t0\t41\n");
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].comp, 7668);
    }

    #[test]
    fn probes_scratch_archives_if_present() {
        let d = Path::new("target/scratch");
        if let Some(h) = d.join("plain.sloot").exists().then(|| probe(&d.join("plain.sloot"))) {
            assert_eq!(h.rev, Some(55));
            assert!(h.folder);
        }
        if d.join("single.sloot").exists() {
            assert!(!probe(&d.join("single.sloot")).folder);
        }
    }
}
