//! sloot: lossless compressor and archiver. Command-line front end.
//!
//! Layout: `archive` (folder archives) -> `container` (stream layer) -> `precomp` / `derive` (format transforms) ->
//! the coders: `lz`, `ppm`, `bwt`, `fast` (light context mixing) and `cm` + `model` (the full model).

/// `eprintln!` for messages that may hold names from an archive or a disk: control characters other than line breaks
/// and tabs (a terminal escape, which Linux allows in names) are shown as `?` (`printable`).
macro_rules! say {
    () => {
        eprintln!()
    };
    ($($t:tt)*) => {
        eprintln!("{}", $crate::printable(&format!($($t)*), &['\n', '\t']))
    };
}

#[macro_use]
mod isa;
mod alloc;
mod archive;
#[cfg(any(windows, target_os = "linux"))]
mod bigpage;
mod bilevel;
mod bwt;
mod cm;
mod container;
mod cpu;
mod derive;
mod fast;
mod header;
mod knobs;
mod localtime;
mod lz;
mod memcli;
mod model;
mod onefile;
mod ppm;
mod ppmi;
mod pix;
mod precomp;
mod progress;
mod wild;

use std::path::Path;

/// `sloot help`: what most people need. Every command and option is in `sloot help archive`.
const USAGE: &str = "Usage:
  sloot a [options] <archive.sloot> <file or folder>...   create an archive (or add to an existing one)
  sloot x [options] <archive.sloot> [folder]             extract (default: the current folder)
  sloot l [options] <archive.sloot>                      list what is inside
  sloot t [options] <archive.sloot>                      test: decode everything, check every checksum

Profiles (-p):
  fastest   LZ, for when time matters most
  fast      LZ + PPMd text, images and code modelled
  normal    the same with JPEG / MP3 recompression
  medium    light context mixing
  high      context mixing (the default)
  ultra     the full model: smallest, slowest

Options:
  -p <profile>             compression profile (default high)
  -e[=cipher]              encrypt with a password: aes256 (default), chacha, twofish, serpent, camellia,
                           threefish, cascade
  --show-names             with -e: names, sizes and dates stay readable without the password
  --password=<pw>          the password (else SLOOT_PASSWORD, else asked)
  --rr=<percent>           add a recovery record (e.g. 3): damaged archives can be repaired
  --sfx                    make a self-extracting program
  --only=<path>            with x: extract only this file or folder (repeatable)

Examples:
  sloot a backup.sloot Documents Photos
  sloot a -p ultra -e --rr=3 safe.sloot Projects
  sloot x backup.sloot restored

More: sloot help archive (every command and option), sloot --version

Single files and information:
  sloot c [-p <profile>] <in> <out.sloot>   compress one file (one stream, no folder)
  sloot d <in.sloot> <out>                  decompress a one-file archive
  sloot info <a.sloot>                      the streams of an archive: method, raw and packed bytes
  sloot mem <profile>                       the most memory a run with this profile takes
  sloot cpus                                the CPU cores sloot sees and uses
  sloot cryptbench [MiB]                    speed of each encryption cipher on one core";

/// "sloot 0.1.0 (archive format 86, windows x86_64)"
fn title() -> String {
    format!("sloot {} (archive format {}, {} {})", env!("CARGO_PKG_VERSION"), knobs::BUILD_REV, std::env::consts::OS, std::env::consts::ARCH)
}

/// Text as sloot prints it: control characters (a newline, tab or terminal escape, which Linux allows in names) shown
/// as `?`, as `ls` does, so a crafted archive can neither send codes to the terminal nor add lines to what a front end
/// reads. `keep` lists the ones left as they are.
pub fn printable<'a>(s: &'a str, keep: &[char]) -> std::borrow::Cow<'a, str> {
    if s.chars().any(|c| c.is_control() && !keep.contains(&c)) {
        s.chars().map(|c| if c.is_control() && !keep.contains(&c) { '?' } else { c }).collect::<String>().into()
    } else {
        s.into()
    }
}

/// Print the end-of-run note on memory pages, then the error if there is one.
fn finish(r: Result<(), String>) {
    #[cfg(any(windows, target_os = "linux"))]
    bigpage::report();
    if let Err(e) = r {
        say!("sloot: {e}");
        std::process::exit(1);
    }
}

/// The command line as text. `--args-temp=<file>` (before any `--`) is replaced by the arguments stored in that file,
/// which is then deleted: programs that start sloot (sloot-gui) use it when the command line would be too long
/// (Windows takes 32767 characters; thousands of selected files are more). The file holds each argument followed by a
/// 0 terminator: UTF-16 code units on Windows, bytes elsewhere. An argument that is not valid text is an error
/// (before, it was a crash).
fn arguments(raw: Vec<std::ffi::OsString>) -> Result<Vec<String>, String> {
    let text = |o: std::ffi::OsString| o.into_string().map_err(|o| format!("an argument is not valid text: {}", o.to_string_lossy()));
    let mut out = Vec::with_capacity(raw.len());
    let mut options = true;
    for o in raw {
        let s = text(o)?;
        if s == "--" {
            options = false;
        }
        match s.strip_prefix("--args-temp=") {
            Some(f) if options && !out.is_empty() => {
                let bytes = std::fs::read(f).map_err(|e| format!("{f}: {e}"))?;
                // deleted only once it reads as an argument file: a wrong name must not cost someone a file
                let args = args_from_bytes(&bytes).ok_or_else(|| format!("{f}: not an argument file (it was left as it is)"))?;
                let _ = std::fs::remove_file(f);
                for a in args {
                    let a = text(a)?;
                    if a == "--" {
                        options = false;
                    }
                    out.push(a);
                }
            }
            _ => out.push(s),
        }
    }
    Ok(out)
}

/// The arguments of an `--args-temp` file (see `arguments`); None when it is not one (no final terminator).
fn args_from_bytes(bytes: &[u8]) -> Option<Vec<std::ffi::OsString>> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        if bytes.len() % 2 != 0 {
            return None;
        }
        let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let (last, body) = units.split_last()?;
        (*last == 0).then(|| body.split(|&u| u == 0).map(std::ffi::OsString::from_wide).collect())
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::ffi::OsStringExt;
        let (last, body) = bytes.split_last()?;
        (*last == 0).then(|| body.split(|&b| b == 0).map(|a| std::ffi::OsString::from_vec(a.to_vec())).collect())
    }
}

fn usage_error() -> ! {
    eprintln!("{}\n\n{USAGE}", title());
    std::process::exit(2);
}

fn main() {
    cpu::no_eco_qos();
    cpu::apply();
    cpu::watch_control();
    let mut a = match arguments(std::env::args_os().collect()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("sloot: {e}");
            std::process::exit(2);
        }
    };
    match a.get(1).map(|s| s.as_str()) {
        Some("--version" | "-V" | "version") => return println!("{}", title()),
        Some("--help" | "-h" | "help" | "/?") => {
            return match a.get(2).map(|s| s.as_str()) {
                Some("archive") => println!("{}\n\nCommands:\n{}", title(), archive::cli::USAGE),
                _ => println!("{}\n\n{USAGE}", title()),
            };
        }
        _ => {}
    }
    // sloot c [-p profile] <in> <out>; no profile given: high
    if a.get(1).is_some_and(|c| c == "c") {
        let profile = if a.len() == 6 && a[2] == "-p" {
            let p = a[3].clone();
            a.drain(2..4);
            p
        } else {
            "high".to_string()
        };
if let Err(e) = knobs::set_named(&profile, &knobs::env()) {
            eprintln!("sloot: {e}");
            std::process::exit(2);
        }
    }
    // a self-extracting archive started without arguments
    if a.len() == 1 {
        if let Some(r) = archive::cli::sfx_main() {
            std::process::exit(if r.is_ok() { 0 } else { 1 });
        }
    }
    if let Some(r) = archive::cli::run(&a[1..]) {
        return finish(r);
    }
    finish(match (a.get(1).map(|s| s.as_str()), a.len()) {
        (Some("c"), 4) => onefile::compress(Path::new(&a[2]), Path::new(&a[3])),
        (Some("d"), 4) => onefile::decompress(Path::new(&a[2]), Path::new(&a[3])),
        (Some("info"), 3) => onefile::info(Path::new(&a[2])),
        (Some("mem"), 3) => memcli::run(&a[2]),
        (Some("cpus"), 2) => cpu::cli(),
        (Some("cryptbench"), 2 | 3) => archive::crypt::bench_cli(a.get(2).and_then(|s| s.parse().ok()).unwrap_or(16)),
        _ => usage_error(),
    })
}

#[cfg(test)]
mod args_tests {
    use std::ffi::OsString;

    /// What sloot-gui writes (`args_file` in its cli.rs).
    fn file_of(args: &[&str]) -> Vec<u8> {
        let mut b = Vec::new();
        for a in args {
            #[cfg(windows)]
            for u in a.encode_utf16().chain([0]) {
                b.extend_from_slice(&u.to_le_bytes());
            }
            #[cfg(not(windows))]
            {
                b.extend_from_slice(a.as_bytes());
                b.push(0);
            }
        }
        b
    }

    /// `--args-temp` is replaced by the file's arguments (empty ones and names with spaces kept) and the file is
    /// deleted; after `--` it is a file name like any other.
    #[test]
    fn args_from_a_file() {
        let f = std::env::temp_dir().join(format!("sloot-args-test-{}", std::process::id()));
        let inside = ["a", "-p", "fast", "--", "out file.sloot", "", "d\u{e9}j\u{e0} vu", "--args-temp=x"];
        std::fs::write(&f, file_of(&inside)).unwrap();
        let raw = |v: &[&str]| v.iter().map(OsString::from).collect::<Vec<_>>();
        let got = super::arguments(raw(&["sloot", &format!("--args-temp={}", f.display())])).unwrap();
        assert_eq!(got, ["sloot", "a", "-p", "fast", "--", "out file.sloot", "", "d\u{e9}j\u{e0} vu", "--args-temp=x"]);
        assert!(!f.exists());
        // after "--" it is not read
        let plain = super::arguments(raw(&["sloot", "a", "--", "o.sloot", "--args-temp=nothing"])).unwrap();
        assert_eq!(plain.last().unwrap(), "--args-temp=nothing");
        // a missing file or a damaged one is an error, not a crash
        assert!(super::arguments(raw(&["sloot", "--args-temp=no such file"])).is_err());
        // a file that is not an argument file is an error, and it is kept (a wrong name must not delete a file)
        for other in [&b"abc"[..], b"some notes\r\n"] {
            std::fs::write(&f, other).unwrap();
            assert!(super::arguments(raw(&["sloot", &format!("--args-temp={}", f.display())])).is_err());
            assert_eq!(std::fs::read(&f).unwrap(), other);
        }
        let _ = std::fs::remove_file(&f);
    }

    /// An argument that is not valid text is an error.
    #[test]
    fn bad_text_is_an_error() {
        #[cfg(windows)]
        let bad = {
            use std::os::windows::ffi::OsStringExt;
            OsString::from_wide(&[0x61, 0xD800])
        };
        #[cfg(not(windows))]
        let bad = {
            use std::os::unix::ffi::OsStringExt;
            OsString::from_vec(vec![0x61, 0xFF])
        };
        assert!(super::arguments(vec![OsString::from("sloot"), bad]).is_err());
    }
}
