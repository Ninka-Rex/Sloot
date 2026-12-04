//! sloot: lossless compressor and archiver. Command-line front end.
//!
//! Layout: `archive` (folder archives) -> `container` (stream layer) -> `precomp` / `derive` (format transforms) ->
//! the coders: `lz`, `ppm`, `bwt`, `fast` (light context mixing) and `cm` + `model` (the full model).

#[macro_use]
mod isa;
mod alloc;
mod archive;
#[cfg(any(windows, target_os = "linux"))]
mod bigpage;
mod bwt;
mod cm;
mod container;
mod cpu;
mod derive;
mod fast;
mod header;
mod knobs;
mod lz;
mod memcli;
mod model;
mod onefile;
mod ppm;
mod ppmi;
mod pix;
mod precomp;
mod progress;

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
  sloot mem <profile> <file or folder>...   roughly how much memory packing these takes
  sloot cpus                                the CPU cores sloot sees and uses
  sloot cryptbench [MiB]                    speed of each encryption cipher on one core";

/// "sloot 0.1.0 (archive format 86, windows x86_64)"
fn title() -> String {
    format!("sloot {} (archive format {}, {} {})", env!("CARGO_PKG_VERSION"), knobs::BUILD_REV, std::env::consts::OS, std::env::consts::ARCH)
}

/// Print the end-of-run note on memory pages, then the error if there is one.
fn finish(r: Result<(), String>) {
    #[cfg(any(windows, target_os = "linux"))]
    bigpage::report();
    if let Err(e) = r {
        eprintln!("sloot: {e}");
        std::process::exit(1);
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
    let mut a: Vec<String> = std::env::args().collect();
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
        (Some("mem"), 4..) => memcli::run(&a[2], &a[3..]),
        (Some("cpus"), 2) => cpu::cli(),
        (Some("cryptbench"), 2 | 3) => archive::crypt::bench_cli(a.get(2).and_then(|s| s.parse().ok()).unwrap_or(16)),
        _ => usage_error(),
    })
}
