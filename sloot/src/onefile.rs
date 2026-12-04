//! One-file archives (`sloot c` / `d` / `info`): one stream, no folder.

use crate::container::{self, FileEntry, Stream};
use crate::{archive, knobs, progress};
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

fn meta(path: &Path) -> (u64, u64) {
    let md = std::fs::metadata(path).ok();
    let mtime = md
        .as_ref()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    #[cfg(windows)]
    let attrs = {
        use std::os::windows::fs::MetadataExt;
        md.map(|m| m.file_attributes() as u64).unwrap_or(0)
    };
    #[cfg(unix)]
    let attrs = {
        use std::os::unix::fs::PermissionsExt;
        md.map(|m| m.permissions().mode() as u64).unwrap_or(0)
    };
    (mtime, attrs)
}

/// End-of-run summary (interactive only): sizes, ratio, time, and every leaf stream with its method.
fn summary(verb: &str, name: &str, raw: usize, comp: usize, t: std::time::Instant, stream: &Stream) {
    if !progress::enabled() {
        return;
    }
    let el = t.elapsed().as_secs_f64();
    eprintln!(
        "{verb} {name}: {raw} -> {comp} bytes  ratio {:.3}  ({:.1}% of input)  {:.1} s  {:.1} KB/s",
        raw as f64 / comp.max(1) as f64,
        100.0 * comp as f64 / raw.max(1) as f64,
        el,
        raw as f64 / 1e3 / el.max(1e-3)
    );
    let mut v = Vec::new();
    if container::leaves(stream, "top", &mut v).is_ok() && v.len() > 1 {
        for (role, method, r, c) in v {
            eprintln!("    {role:9} {method:16} {r:>11} -> {c:>10}  ({:.3})", r as f64 / c.max(1) as f64);
        }
    }
}

/// `sloot c`
pub fn compress(inp: &Path, out: &Path) -> Result<(), String> {
    let data = std::fs::read(inp).map_err(|e| format!("{}: {e}", inp.display()))?;
    let (mtime_ms, attrs) = meta(inp);
    let name = inp.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let t0 = std::time::Instant::now();
    progress::expect(data.len() as u64);
    let mut rep = progress::start("compressing", name.clone());
    let s: Stream = container::encode_stream(&data);
    let files = [FileEntry { name: name.clone(), size: data.len() as u64, mtime_ms, attrs, stream: 0 }];
    let arc = container::write(&files, std::slice::from_ref(&s));
    let mut full = knobs::prefix();
    full.extend_from_slice(&arc);
    std::fs::write(out, &full).map_err(|e| format!("{}: {e}", out.display()))?;
    rep.stop();
    summary("compressed", &name, data.len(), arc.len(), t0, &s);
    Ok(())
}

/// `sloot d`
pub fn decompress(inp: &Path, out: &Path) -> Result<(), String> {
    let b = std::fs::read(inp).map_err(|e| format!("{}: {e}", inp.display()))?;
    // settings stored with the archive win over the environment
    let (stored, b) = knobs::strip(&b)?;
    if let Some((profile, k)) = stored {
        knobs::set(profile, k)?;
    }
    if archive::is_v2(b) {
        return Err("this is a folder archive: unpack it with `sloot x <archive> [folder]`".into());
    }
    let (files, streams) = container::read(b)?;
    if files.len() != 1 || streams.len() != 1 {
        return Err("expected a one-file archive".into());
    }
    let t0 = std::time::Instant::now();
    let mut rep = progress::start("decompressing", files[0].name.clone());
    // Decoding is deterministic, so a checksum mismatch on a valid archive can only come from a transient compute
    // fault; retry before giving up.
    let mut data = container::decode_stream(&streams[0]);
    for _ in 0..2 {
        match &data {
            Err(e) if e.contains("checksum mismatch") => {
                eprintln!("sloot: {e}; retrying decode");
                data = container::decode_stream(&streams[0]);
            }
            _ => break,
        }
    }
    rep.stop();
    let data = data?;
    summary("decompressed", &files[0].name, data.len(), b.len(), t0, &streams[0]);
    if data.len() as u64 != files[0].size {
        return Err("size mismatch".into());
    }
    std::fs::write(out, &data).map_err(|e| format!("{}: {e}", out.display()))?;
    if files[0].mtime_ms > 0 {
        if let Ok(f) = std::fs::File::options().write(true).open(out) {
            let _ = f.set_modified(UNIX_EPOCH + Duration::from_millis(files[0].mtime_ms));
        }
    }
    Ok(())
}

/// `sloot info` (one-file archive; a folder archive is read by `archive::cli`)
pub fn info(inp: &Path) -> Result<(), String> {
    let b = std::fs::read(inp).map_err(|e| format!("{}: {e}", inp.display()))?;
    let (stored, b) = knobs::strip(&b)?;
    if let Some((profile, k)) = stored {
        eprintln!("settings: {} {k}", knobs::PROFILES[profile]);
        // nested streams are decoded to list their leaves: the stored settings apply
        let _ = knobs::set(profile, k);
    }
    let (_, streams) = container::read(b)?;
    let mut v = Vec::new();
    for s in &streams {
        container::leaves(s, "top", &mut v)?;
    }
    for (role, method, raw, comp) in &v {
        println!("{role}\t{method}\t{raw}\t{comp}");
    }
    let coded: usize = v.iter().map(|x| x.3).sum();
    println!("overhead\t-\t0\t{}", b.len() - coded);
    Ok(())
}
