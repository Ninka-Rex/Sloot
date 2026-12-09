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

/// Is `a` the same file as `b`? (False when either does not exist.)
fn same_file(a: &Path, b: &Path) -> bool {
    matches!((std::fs::canonicalize(a), std::fs::canonicalize(b)), (Ok(x), Ok(y)) if x == y)
}

/// Write `data` as the whole content of `out`: to a file beside it first, flushed, then renamed over it, so a full
/// disk or a stop leaves what was there before (`std::fs::write` cut the old file to nothing first).
fn write_whole(out: &Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let err = |e: std::io::Error| format!("{}: {e}", out.display());
    let name = out.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let nanos = std::time::SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    // `<name>.<number>.sloot-tmp`: the app removes these when it stops a job
    let tmp = out.with_file_name(format!("{name}.{:x}{:x}.sloot-tmp", std::process::id(), nanos));
    let r = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, out)
    })();
    if let Err(e) = r {
        let _ = std::fs::remove_file(&tmp);
        return Err(err(e));
    }
    Ok(())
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
    if same_file(inp, out) {
        return Err(format!("{}: the input and the output are the same file", out.display()));
    }
    // a file that is there is replaced only if it is a sloot archive: `sloot c archive.sloot notes.txt` (the names the
    // wrong way round) used to replace notes.txt
    if let Ok(mut f) = std::fs::File::open(out) {
        let mut head = [0u8; 4];
        let n = std::io::Read::read(&mut f, &mut head).unwrap_or(0);
        if n > 0 && !crate::precomp::is_sloot(&head[..n]) {
            return Err(format!("{}: this file exists and is not a sloot archive, so it was not replaced (the input comes first: sloot c <file> <archive>)", out.display()));
        }
    }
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
    write_whole(out, &full)?;
    rep.stop();
    summary("compressed", &name, data.len(), arc.len(), t0, &s);
    Ok(())
}

/// `sloot d`
pub fn decompress(inp: &Path, out: &Path) -> Result<(), String> {
    if same_file(inp, out) {
        return Err(format!("{}: the archive and the file to write are the same file", out.display()));
    }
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
    let data = container::decode_retry(&streams[0]);
    rep.stop();
    let data = data?;
    summary("decompressed", &files[0].name, data.len(), b.len(), t0, &streams[0]);
    if data.len() as u64 != files[0].size {
        return Err("size mismatch".into());
    }
    write_whole(out, &data)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// `c` and `d` never replace a file that is not a sloot archive (`c`), nor the input itself, and a result is
    /// written whole.
    #[test]
    fn one_file_commands_protect_files() {
        let dir = std::env::temp_dir().join(format!("sloot-onefile-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (txt, arc, back) = (dir.join("notes.txt"), dir.join("notes.sloot"), dir.join("back.txt"));
        std::fs::write(&txt, b"precious notes, precious notes, precious notes").unwrap();
        compress(&txt, &arc).unwrap();
        // again over the archive it made: fine
        compress(&txt, &arc).unwrap();
        // the names the wrong way round: the text file must stay
        assert!(compress(&arc, &txt).unwrap_err().contains("not a sloot archive"));
        assert_eq!(std::fs::read(&txt).unwrap(), b"precious notes, precious notes, precious notes");
        // input and output the same file
        assert!(compress(&txt, &txt).unwrap_err().contains("same file"));
        assert!(decompress(&arc, &arc).unwrap_err().contains("same file"));
        assert!(std::fs::read(&arc).unwrap().starts_with(b"SLR"));
        // unpacking replaces what is there (a copy of it, by the name the user gave), and leaves no temporary file
        std::fs::write(&back, b"old").unwrap();
        decompress(&arc, &back).unwrap();
        assert_eq!(std::fs::read(&back).unwrap(), std::fs::read(&txt).unwrap());
        let mut names: Vec<String> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, ["back.txt", "notes.sloot", "notes.txt"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
