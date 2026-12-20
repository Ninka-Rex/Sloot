//! Finding and running the `sloot` program: command lines, environment, background jobs with progress.
//!
//! Conventions: the password travels in the `SLOOT_PASSWORD`
//! environment variable (never on the command line), extra knobs in `SLOOT_KNOBS`, and `SLOOT_PROGRESS=1` makes
//! sloot print a live status line on stderr, which `parse_progress` reads.

use crate::style;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// (name for `-p`, label), in the order of `header::PROFILES` (a test checks).
pub const PROFILES: &[(&str, &str)] = &[
    ("fastest", "Fastest (~5x faster)"),
    ("fast", "Fast (~1.5x faster)"),
    ("normal", "Normal"),
    ("medium", "Medium (~1.5x slower)"),
    ("high", "High (~5x slower)"),
    ("ultra", "Ultra (full model, ~30x slower)"),
];

/// Knob strings are `name=value,name=value`: names sloot knows, whole numbers.
pub fn valid_knobs(s: &str) -> bool {
    crate::header::parse(s).is_ok()
}

/// The parts of a knob string sloot knows (saved settings from an older build may name knobs that are gone).
pub fn known_knobs(s: &str) -> String {
    s.split(',').filter(|kv| !kv.trim().is_empty() && valid_knobs(kv)).collect::<Vec<_>>().join(",")
}

// ---------- finding the program ----------

fn gui_dir() -> Option<PathBuf> {
    std::env::current_exe().ok()?.parent().map(Path::to_path_buf)
}

fn plain_name() -> String {
    format!("sloot{}", std::env::consts::EXE_SUFFIX)
}

/// The highest `sloot-rev<N>[.exe]` in a folder (the frozen builds the Python GUI keeps next to itself).
fn newest_rev(dir: &Path) -> Option<PathBuf> {
    let mut best: Option<(u32, PathBuf)> = None;
    for e in std::fs::read_dir(dir).ok()?.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(rest) = name.strip_prefix("sloot-rev") else { continue };
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        let Ok(n) = digits.parse::<u32>() else { continue };
        if &rest[digits.len()..] != std::env::consts::EXE_SUFFIX {
            continue;
        }
        if best.as_ref().is_none_or(|b| n > b.0) {
            best = Some((n, e.path()));
        }
    }
    best.map(|b| b.1)
}

/// True if `p` is this GUI's own executable. Running it as the compressor would start another GUI, which
/// would do the same on its first listing: a chain of windows (user report: a settings path pointing at
/// sloot-gui.exe, then a .sloot dropped on the window).
pub fn is_self(p: &Path) -> bool {
    let canon = |q: &Path| std::fs::canonicalize(q).ok();
    match (canon(p), std::env::current_exe().ok().and_then(|e| canon(&e))) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Next to the GUI first, then the path from the settings, then PATH. Never the GUI itself.
pub fn find_exe(configured: &str) -> Option<PathBuf> {
    find_exe_any(configured).filter(|p| !is_self(p))
}

fn find_exe_any(configured: &str) -> Option<PathBuf> {
    if let Some(dir) = gui_dir() {
        let p = dir.join(plain_name());
        if p.is_file() {
            return Some(p);
        }
        if let Some(p) = newest_rev(&dir) {
            return Some(p);
        }
    }
    let c = configured.trim();
    if !c.is_empty() {
        let p = PathBuf::from(c);
        if p.is_file() && !is_self(&p) {
            return Some(p);
        }
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(plain_name())).find(|p| p.is_file())
}

/// The build that made an archive can be a frozen `sloot-rev<N>` next to the GUI (or next to the default program).
pub fn exe_for(default: &Path, rev: Option<u8>) -> PathBuf {
    if let Some(r) = rev {
        let name = format!("sloot-rev{}{}", r, std::env::consts::EXE_SUFFIX);
        for d in [gui_dir(), default.parent().map(Path::to_path_buf)].into_iter().flatten() {
            let p = d.join(&name);
            if p.is_file() {
                return p;
            }
        }
    }
    default.to_path_buf()
}

// ---------- command lines ----------

/// Given when the user has not typed a password, so sloot never stops to ask on a terminal. An unencrypted
/// archive ignores it; an encrypted one answers "wrong password" and the GUI asks.
pub const NO_PASSWORD: &str = "sloot-gui:no-password-given";

/// A password, or another value handed to sloot with one: wiped when dropped.
pub type Secret = zeroize::Zeroizing<String>;

pub struct Cmd {
    pub args: Vec<OsString>,
    pub env: Vec<(&'static str, Secret)>,
}

impl Cmd {
    /// Add an option right after the command word (`x`, `a`, ...): before `--` and the paths.
    pub fn insert_option(&mut self, opt: &str) {
        self.args.insert(1.min(self.args.len()), os(opt));
    }
}

fn pw_env(password: Option<&str>) -> Vec<(&'static str, Secret)> {
    vec![("SLOOT_PASSWORD", password.filter(|p| !p.is_empty()).unwrap_or(NO_PASSWORD).to_string().into())]
}

fn os(s: &str) -> OsString {
    OsString::from(s)
}

/// `sloot l`: the listing (text on stdout).
/// `sloot l`; with `details`, `-v`: one tab-separated line per entry with packed size, CRC-32 and method
/// (builds before 56 do not know `-v`; the caller falls back to the plain listing).
pub fn list_cmd(archive: &Path, password: Option<&str>, details: bool) -> Cmd {
    let mut args = vec![os("l")];
    if details {
        args.push(os("-v"));
    }
    args.extend([os("--"), archive.into()]);
    Cmd { args, env: pw_env(password) }
}

/// `sloot info`: leaf streams of a one-file archive (TSV on stdout, `settings: ...` on stderr).
pub fn info_cmd(archive: &Path) -> Cmd {
    Cmd { args: vec![os("info"), archive.into()], env: Vec::new() }
}

/// `sloot info` on a folder archive (build 61 and later): every block's leaf streams, same TSV.
pub fn folder_info_cmd(archive: &Path, password: Option<&str>) -> Cmd {
    Cmd { args: vec![os("info"), archive.into()], env: pw_env(password) }
}

/// `sloot x`: unpack a folder archive.
pub fn extract_cmd(archive: &Path, dest: &Path, password: Option<&str>) -> Cmd {
    Cmd { args: vec![os("x"), os("--"), archive.into(), dest.into()], env: pw_env(password) }
}

/// `sloot x --only=<path>...`: unpack just these entries (files or folders, archive paths) into `dest`.
/// `from`: the archive folder being browsed; the entries land directly in `dest`, not under their whole path.
pub fn extract_only_cmd(archive: &Path, dest: &Path, password: Option<&str>, only: &[String], from: &str) -> Cmd {
    let mut args = vec![os("x")];
    args.extend(only.iter().map(|p| os(&format!("--only={p}"))));
    if !from.is_empty() {
        args.push(os(&format!("--from={from}")));
    }
    args.extend([os("--"), archive.into(), dest.into()]);
    Cmd { args, env: pw_env(password) }
}

/// `sloot t`: decode everything and check every checksum.
pub fn test_cmd(archive: &Path, password: Option<&str>) -> Cmd {
    Cmd { args: vec![os("t"), os("--"), archive.into()], env: pw_env(password) }
}

/// `sloot repair`: rebuild damaged bytes from the recovery record, in place (the old file is kept as `<name>-bak`).
pub fn repair_cmd(archive: &Path) -> Cmd {
    Cmd { args: vec![os("repair"), archive.into()], env: Vec::new() }
}

/// The profile name for the profile number an archive stores.
pub fn profile_name(index: Option<usize>) -> Option<&'static str> {
    crate::header::PROFILES.get(index?).copied()
}

/// `sloot a [-p profile] -- <archive> <paths...>`: add to an existing archive (same path = replaced).
pub fn add_cmd(archive: &Path, paths: &[PathBuf], profile: Option<&str>, password: Option<&str>) -> Cmd {
    let mut args = vec![os("a")];
    if let Some(p) = profile {
        args.extend([os("-p"), os(p)]);
    }
    args.extend([os("--"), archive.into()]);
    args.extend(paths.iter().map(|p| p.clone().into_os_string()));
    Cmd { args, env: pw_env(password) }
}

/// `sloot rm [--purge] -- <archive> <paths...>`: remove files or folders (archive paths as `sloot l` prints them);
/// `purge`: their data too (the archive is rewritten).
pub fn remove_cmd(archive: &Path, paths: &[String], password: Option<&str>, purge: bool) -> Cmd {
    let mut args = vec![os("rm")];
    if purge {
        args.push(os("--purge"));
    }
    args.extend([os("--"), archive.into()]);
    args.extend(paths.iter().map(|p| os(p)));
    Cmd { args, env: pw_env(password) }
}

/// `sloot rr <archive> <percent>`: add or change the recovery record (0 removes it).
pub fn rr_cmd(archive: &Path, percent: u32, password: Option<&str>) -> Cmd {
    Cmd { args: vec![os("rr"), archive.into(), os(&percent.to_string())], env: pw_env(password) }
}

/// `sloot encrypt [-e=cipher] [--show-names] <archive>`; the new password goes in SLOOT_PASSWORD.
pub fn encrypt_cmd(archive: &Path, cipher: &str, show_names: bool, password: &str) -> Cmd {
    let mut args = vec![os("encrypt"), os(&format!("-e={cipher}"))];
    if show_names {
        args.push(os("--show-names"));
    }
    args.push(archive.into());
    Cmd { args, env: vec![("SLOOT_PASSWORD", password.to_string().into())] }
}

/// `sloot decrypt <archive>`; the password goes in SLOOT_PASSWORD.
pub fn decrypt_cmd(archive: &Path, password: &str) -> Cmd {
    Cmd { args: vec![os("decrypt"), archive.into()], env: vec![("SLOOT_PASSWORD", password.to_string().into())] }
}

/// `sloot comment --comment-file=<file> -- <archive>`: set the archive comment from a file ("" clears it); a long
/// text does not fit the Windows command line.
pub fn comment_cmd(archive: &Path, comment_file: &Path, password: Option<&str>) -> Cmd {
    let mut flag = OsString::from("--comment-file=");
    flag.push(comment_file);
    Cmd { args: vec![os("comment"), flag, os("--"), archive.into()], env: pw_env(password) }
}

/// `sloot d`: decompress a one-file archive (made by `sloot c`).
pub fn single_extract_cmd(archive: &Path, out: &Path) -> Cmd {
    Cmd { args: vec![os("d"), archive.into(), out.into()], env: Vec::new() }
}

#[derive(Clone, Default)]
pub struct NewOpts {
    pub profile: String,
    pub password: Secret,
    /// aes256 / chacha / twofish / serpent / camellia / threefish / cascade
    pub cipher: String,
    pub hide_names: bool,
    /// recovery record percent ("" = none)
    pub rr: String,
    pub comment: String,
    pub comment_file: Option<PathBuf>,
    pub knobs: String,
    pub threads: u32,
    /// normal / low / idle
    pub priority: String,
    /// all / p / e / lpe
    pub cores: String,
    /// Files and folders of the inputs to leave out (`--exclude=`)
    pub exclude: Vec<PathBuf>,
    /// Names to leave out wherever they are, with or without wildcards (`--exclude-name=`: Thumbs.db, *.tmp)
    pub exclude_names: Vec<String>,
    /// Only files whose name matches one of these (`--include=`: *.pdf)
    pub include: Vec<String>,
    /// Only files modified at or after / before this (`--newer=` / `--older=`: a date or an age as sloot takes
    /// them, 2026-12-01 or 7d); empty: any time
    pub newer: String,
    pub older: String,
    /// store / follow / skip (`--links=`); empty: sloot's default (store)
    pub links: String,
    /// Store NTFS file streams (`--streams`) and last access times (`--atime`)
    pub streams: bool,
    pub atime: bool,
    /// Split into parts of this size (`--volume=`: 700M); empty: one file
    pub volume: String,
    /// Give the archive file the time of its newest file (`--archive-time=newest`)
    pub newest_time: bool,
    /// Delete the files once they are in the archive and it tested OK (`--move`)
    pub move_files: bool,
    /// The archive exists and this adds to it. It keeps its own profile and stored knobs, so neither is passed
    /// (sloot refuses a different profile). A typed password still goes with `-e`: sloot then refuses to add files
    /// unencrypted to an archive that is not encrypted, rather than leave them readable.
    pub add_to_existing: bool,
    /// With `add_to_existing`: newer / fresh / sync (`--update=`); empty adds everything
    pub update: String,
    /// With `add_to_existing`: keep a replaced file as an earlier version, at most this many of each
    /// (`--versions=N`); 0 = do not keep them
    pub versions: u32,
}

/// The knobs of `knobs` ("name=value,...") that only change this run (`header::RUNTIME`): the others are stored in
/// the archive, and an archive that is added to keeps its own.
pub fn runtime_knobs(knobs: &str) -> String {
    knobs
        .split(',')
        .map(str::trim)
        .filter(|kv| kv.split_once('=').is_some_and(|(k, _)| crate::header::RUNTIME.contains(&k.trim())))
        .collect::<Vec<_>>()
        .join(",")
}

/// `sloot a [-p profile] [-e=cipher [--show-names]] [--rr=N] [--comment=text] [choices of files] -- <out> <inputs...>`
pub fn create_cmd(out: &Path, inputs: &[PathBuf], o: &NewOpts) -> Cmd {
    let mut args = vec![os("a")];
    if !o.profile.is_empty() && !o.add_to_existing {
        args.push(os("-p"));
        args.push(os(&o.profile));
    }
    let mut env = Vec::new();
    if !o.password.is_empty() {
        args.push(os(&format!("-e={}", o.cipher)));
        if !o.hide_names {
            args.push(os("--show-names"));
        }
        env.push(("SLOOT_PASSWORD", o.password.clone()));
    } else if o.add_to_existing {
        // an encrypted archive then answers "wrong password" instead of asking on a terminal there is none of
        env.push(("SLOOT_PASSWORD", NO_PASSWORD.to_string().into()));
    }
    if !o.rr.is_empty() {
        args.push(os(&format!("--rr={}", o.rr)));
    }
    if let Some(cf) = &o.comment_file {
        let mut a = os("--comment-file=");
        a.push(cf);
        args.push(a);
    } else if !o.comment.trim().is_empty() {
        args.push(os(&format!("--comment={}", o.comment.trim())));
    }
    for x in &o.exclude {
        let mut a = os("--exclude=");
        a.push(x);
        args.push(a);
    }
    args.extend(o.exclude_names.iter().map(|m| os(&format!("--exclude-name={m}"))));
    args.extend(o.include.iter().map(|m| os(&format!("--include={m}"))));
    for (flag, v) in [("--newer", &o.newer), ("--older", &o.older), ("--links", &o.links), ("--volume", &o.volume)] {
        if !v.trim().is_empty() {
            args.push(os(&format!("{flag}={}", v.trim())));
        }
    }
    for (flag, on) in [("--streams", o.streams), ("--atime", o.atime), ("--archive-time=newest", o.newest_time), ("--move", o.move_files)] {
        if on {
            args.push(os(flag));
        }
    }
    if o.add_to_existing {
        if !o.update.is_empty() {
            args.push(os(&format!("--update={}", o.update)));
        }
        if o.versions > 0 {
            args.push(os(&format!("--versions={}", o.versions)));
        }
    }
    args.push(os("--"));
    args.push(out.into());
    args.extend(inputs.iter().map(|p| p.clone().into_os_string()));
    // SLOOT_KNOBS goes in front of the profile's knobs (the first occurrence of a name wins)
    let mut knobs = o.knobs.trim().replace(' ', "");
    if o.add_to_existing {
        knobs = runtime_knobs(&knobs);
    }
    if o.threads > 0 {
        if !knobs.is_empty() {
            knobs.push(',');
        }
        knobs += &format!("threads={}", o.threads);
    }
    if !knobs.is_empty() {
        env.push(("SLOOT_KNOBS", knobs.into()));
    }
    // sloot applies these to itself (cpu.rs): priority, and which kind of core it may use
    if matches!(o.priority.as_str(), "low" | "idle") {
        env.push(("SLOOT_PRIORITY", o.priority.clone().into()));
    }
    if matches!(o.cores.as_str(), "p" | "e" | "lpe") {
        env.push(("SLOOT_CORES", o.cores.clone().into()));
    }
    Cmd { args, env }
}

/// Longest command line given as it is (in bytes, a little over its length on Windows): Windows takes 32767
/// characters; Linux far more, but not without end.
const ARGS_INLINE: usize = if cfg!(windows) { 30_000 } else { 1 << 20 };

/// Give `c` the arguments `args`: on its command line, or, when they would make it too long (thousands of selected
/// files), in a temporary file sloot reads and deletes (`--args-temp`, sloot's main.rs). Before, such a job failed to
/// start ("The filename or extension is too long").
pub fn add_args(c: &mut Command, args: &[OsString]) {
    let len = c.get_program().len() + args.iter().map(|a| a.len() + 3).sum::<usize>();
    if len > ARGS_INLINE
        && let Some(f) = args_file(args)
    {
        let mut a = OsString::from("--args-temp=");
        a.push(f);
        c.arg(a);
    } else {
        c.args(args);
    }
}

/// `args` written for `--args-temp`: each followed by a 0, as UTF-16 on Windows and bytes elsewhere.
fn args_bytes(args: &[OsString]) -> Vec<u8> {
    let mut b = Vec::new();
    for a in args {
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            for u in a.encode_wide().chain([0]) {
                b.extend_from_slice(&u.to_le_bytes());
            }
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::ffi::OsStrExt;
            b.extend_from_slice(a.as_bytes());
            b.push(0);
        }
    }
    b
}

/// A new temporary file holding `args` (None if it cannot be written).
fn args_file(args: &[OsString]) -> Option<PathBuf> {
    static N: AtomicU64 = AtomicU64::new(0);
    let f = std::env::temp_dir().join(format!("sloot-gui-{}-args{}.bin", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    std::fs::write(&f, args_bytes(args)).ok()?;
    Some(f)
}

pub fn command(exe: &Path, cmd: &Cmd, low_priority: bool, progress: bool) -> Command {
    // last line of defence against starting the GUI itself (see is_self): run nothing, the spawn fails
    let exe = if is_self(exe) { Path::new("sloot-gui-refuses-to-run-itself") } else { exe };
    let mut c = Command::new(exe);
    add_args(&mut c, &cmd.args);
    c.env_remove("SLOOT_KNOBS").env_remove("SLOOT_PASSWORD").env_remove("SLOOT_PRIORITY").env_remove("SLOOT_CORES").env_remove("SLOOT_NOLARGE");
    if crate::largepages::disabled() {
        c.env("SLOOT_NOLARGE", "1");
    }
    c.env("SLOOT_PROGRESS", if progress { "1" } else { "0" });
    // sloot lowers its own priority: the Windows flag below covers the start only, and elsewhere it is the only way
    if low_priority && !cmd.env.iter().any(|(k, _)| *k == "SLOOT_PRIORITY") {
        c.env("SLOOT_PRIORITY", "low");
    }
    for (k, v) in &cmd.env {
        c.env(k, v);
    }
    c.stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW, and BELOW_NORMAL_PRIORITY_CLASS when asked
        c.creation_flags(0x0800_0000 | if low_priority { 0x0000_4000 } else { 0 });
    }
    #[cfg(not(windows))]
    {
        let _ = low_priority;
    }
    c
}

/// Run sloot to the end on this thread, for work that must be done before something else can go on (the unpack
/// behind a drag, done at the drop). `tick` gets the progress (0..1) about five times a second and returns false to
/// stop the run. The error is sloot's last message.
pub fn run_waiting(exe: &Path, cmd: &Cmd, low_priority: bool, tick: &mut dyn FnMut(f64) -> bool) -> Result<(), String> {
    let status = std::env::temp_dir().join(format!("sloot-gui-wait-{}-{:?}.status", std::process::id(), std::thread::current().id()));
    let mut c = command(exe, cmd, low_priority, false)
        .env("SLOOT_STATUS", &status)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run {}: {}", exe.display(), e))?;
    // (read on a thread of its own: a full pipe would stop sloot)
    let err = c.stderr.take();
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        if let Some(mut e) = err {
            let _ = e.read_to_string(&mut s);
        }
        s
    });
    let code = loop {
        if let Some(code) = c.try_wait().map_err(|e| e.to_string())? {
            break Some(code);
        }
        let done = std::fs::read_to_string(&status).ok().and_then(|s| status_fraction(&s)).unwrap_or(0.0);
        if !tick(done) {
            let _ = c.kill();
            let _ = c.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let _ = std::fs::remove_file(&status);
    let text = reader.join().unwrap_or_default();
    match code {
        None => Err("Cancelled.".into()),
        Some(s) if s.success() => Ok(()),
        Some(s) => Err(text.lines().rev().find(|l| !l.trim().is_empty()).map(|l| l.strip_prefix("sloot: ").unwrap_or(l).to_string()).unwrap_or_else(|| format!("sloot stopped with {s}"))),
    }
}

/// Logical processors by kind and in all, from `sloot cpus` (run once): (performance, efficiency, low power efficiency, all).
pub fn cpu_kinds(exe: &Path) -> (u32, u32, u32, u32) {
    static K: std::sync::OnceLock<(u32, u32, u32, u32)> = std::sync::OnceLock::new();
    *K.get_or_init(|| {
        let all = std::thread::available_parallelism().map_or(1, |n| n.get() as u32);
        let mut k = (0, 0, 0, all);
        let mut c = Command::new(exe);
        c.arg("cpus").stdin(Stdio::null()).stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            c.creation_flags(0x0800_0000);
        }
        if let Ok(o) = c.output() {
            for w in String::from_utf8_lossy(&o.stdout).split_whitespace() {
                let num = |p: &str| w.strip_prefix(p).and_then(|v| v.parse::<u32>().ok());
                if let Some(n) = num("p=") {
                    k.0 = n;
                } else if let Some(n) = num("e=") {
                    k.1 = n;
                } else if let Some(n) = num("lpe=") {
                    k.2 = n;
                }
            }
            // `cpus <logical> ...`
            if let Some(n) = String::from_utf8_lossy(&o.stdout).split_whitespace().nth(1).and_then(|v| v.parse::<u32>().ok()) {
                k.3 = n.max(1);
            }
        }
        k
    })
}

/// The share of the job done, from sloot's status line ("unpacking x  12.3%  ..."): the last percentage before
/// " elapsed" (the archive's name comes first and may hold one, "Report 50%.sloot"; the activity after it has its own).
fn status_fraction(s: &str) -> Option<f64> {
    let line = s.lines().next()?;
    let head = line.find(" elapsed, ETA ").map_or(line, |at| &line[..at]);
    head.split_whitespace().filter_map(|w| w.strip_suffix('%')?.parse::<f64>().ok()).last().map(|p| (p / 100.0).clamp(0.0, 1.0))
}

// ---------- short runs whose output is read (list, info) ----------

pub struct Captured {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
}

pub fn capture(exe: &Path, cmd: &Cmd) -> Result<Captured, String> {
    let o = command(exe, cmd, false, false).output().map_err(|e| format!("cannot run {}: {}", exe.display(), e))?;
    Ok(Captured {
        ok: o.status.success(),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    })
}

/// Last non-empty line of sloot's stderr, without the "sloot: " prefix.
pub fn last_error(stderr: &str) -> String {
    let l = stderr.lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap_or("sloot failed");
    l.strip_prefix("sloot: ").unwrap_or(l).to_string()
}

/// Show a folder in the file manager.
pub fn open_folder(p: &Path) {
    #[cfg(windows)]
    let prog = "explorer";
    #[cfg(not(windows))]
    let prog = if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
    let _ = Command::new(prog).arg(p).spawn();
}

// ---------- long runs with progress ----------

#[derive(Clone)]
pub enum JobTag {
    /// Created this archive (or added to it from the New archive window); opened when done if the first flag is set
    /// (not when the window made one archive per input), and tested when done if the second flag is set.
    Create(PathBuf, bool, bool),
    /// Unpacked into this folder.
    Extract(PathBuf),
    Test,
    /// Repaired this archive in place.
    Repair(PathBuf),
    /// Changed this archive in place (comment, add, remove, ...): reload it.
    Edit(PathBuf),
}

#[derive(Clone)]
pub struct Finish {
    pub ok: bool,
    pub cancelled: bool,
    pub message: String,
    pub tail: Vec<String>,
    pub secs: f64,
}

#[derive(Default)]
struct Shared {
    pct: f32,
    stats: String,
    activity: String,
    /// The stage sloot reports ("coding block 34 of 292", "unwrapping formats: ..."), also while coders run.
    phase: String,
    tail: Vec<String>,
    /// What sloot left out of a new archive (links, pipes, devices: "sloot: skipping ..."), all of them: the tail
    /// keeps only the last lines, and a link to a folder can hide a whole tree the user expects to be there.
    skipped: Vec<String>,
    /// Files sloot left out of a new archive because they could not be read ("name: why"), all of them.
    left_out: Vec<String>,
    /// A file sloot could not read and asks about, until the person answers: (its number, name, why). See
    /// `watch_questions`.
    question: Option<(u32, String, String)>,
    done: Option<Finish>,
}

/// The guard of `m`, also when a thread that held it panicked.
pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Number of the next job: each job's Working window is a viewport of its own, keyed by it.
static NEXT_JOB: AtomicU64 = AtomicU64::new(0);

pub struct Job {
    /// Unique per job: the id of its Working window (several jobs can run at once).
    id: u64,
    ctx: egui::Context,
    exe: PathBuf,
    /// What to run, while the job waits in the queue (`pump_queue` starts it).
    pending: Option<(Cmd, Option<(PathBuf, PathBuf)>)>,
    /// The file sloot reads for live changes (`SLOOT_CONTROL`): priority and cores.
    control: PathBuf,
    /// Where sloot puts a question about a file it cannot read (`SLOOT_ASK`; the answer goes to `<it>.answer`).
    ask: PathBuf,
    /// The box "Do this for all files that cannot be read" in the question.
    ask_all: bool,
    /// Priority chosen in the window: 0 normal, 1 low, 2 lowest.
    pub prio: u8,
    /// Cores chosen in the window: `all`, `p`, `e`, `lpe`, or `all:N`.
    pub cores: String,
    /// Live compression profile for `Create` jobs (changed via `SLOOT_CONTROL` for upcoming blocks).
    pub profile: Option<String>,
    /// No Working window: it waited in the queue. The Jobs window and the status bar show it.
    pub hidden: bool,
    /// Jobs already on screen when this one started: its window opens that many steps down and right of the others.
    pub stack: usize,
    pub title: String,
    pub tag: JobTag,
    /// Set by the app once it has reacted to the end of the job.
    pub handled: bool,
    shared: Arc<Mutex<Shared>>,
    child: Arc<Mutex<Option<Child>>>,
    cancelled: Arc<AtomicBool>,
    started: Instant,
    low_priority: bool,
    /// Window hidden, process at idle priority; the main window's status bar shows the progress.
    pub background: bool,
    /// Window hidden until the job ends, priority unchanged (a test right after creating, while the new archive is
    /// open); the status bar shows the progress and a Show button, like `background`.
    pub aside: bool,
    /// The password the command was given (a test chained after creating an encrypted archive needs it too).
    password: Option<Secret>,
    paused_at: Option<Instant>,
    paused_for: Duration,
    /// Adaptive, straggler-fused, anti-jitter ETA tracker.
    eta: EtaTracker,
    pos: Option<egui::Pos2>,
    /// Close was clicked in the Working window (it runs as its own viewport; the app picks this up).
    close_req: bool,
    /// Cancel was clicked in the Working window: it asks before stopping the job.
    cancel_ask: bool,
    /// Temporary files created for this job (e.g. multiline comment file) removed on finish/drop.
    temps: Vec<PathBuf>,
    /// The job deletes the files it archives (`--move`): a partial file left after a failure or Cancel is kept, not
    /// deleted (see `keep_written`).
    keep_written: bool,
}

/// Adaptive, anti-jitter ETA estimator for `sloot-gui`.
///
/// Fuses `sloot`'s straggler-aware CLI ETA (which sees per-block active tasks) with a rolling 30 s
/// progress-velocity window, responds quickly after live priority/core/background changes, freezes cleanly
/// during pauses, and uses a small deadband so the countdown never flickers.
#[derive(Default)]
struct EtaTracker {
    samples: std::collections::VecDeque<(f64, f64)>,
    shown: Option<(f64, f64)>,
    next_update: f64,
    fast_adapt_until: f64,
}

impl EtaTracker {
    /// Call when the user changes priority, cores, or background mode mid-job so ETA adapts rapidly.
    fn on_speed_change(&mut self, now: f64) {
        while self.samples.front().is_some_and(|&(t, _)| t < now - 2.0) {
            self.samples.pop_front();
        }
        self.fast_adapt_until = now + 12.0;
        self.next_update = now;
    }

    fn update(&mut self, now: f64, pct: f32, cli_eta: Option<f64>, paused: bool) -> Option<f64> {
        let countdown = self.shown.map(|(v, at)| (v - (now - at)).max(0.0));
        if paused {
            return countdown;
        }
        let pct_f = (pct as f64).clamp(0.0, 100.0);
        if self.samples.back().is_none_or(|&(t, _)| now - t >= 0.5) {
            self.samples.push_back((now, pct_f));
            while self.samples.len() > 2 && self.samples[0].0 < now - 30.0 {
                self.samples.pop_front();
            }
        }
        if now < self.next_update {
            return countdown;
        }
        self.next_update = now + 1.0;

        let cli = cli_eta.filter(|&e| e > 0.0 && e < 100.0 * 86400.0);
        let pct_est = self.samples.front().and_then(|&(t0, p0)| {
            let dt = now - t0;
            let dp = pct_f - p0;
            if dt >= 3.0 && dp > 0.05 && pct_f < 99.95 {
                let est = (100.0 - pct_f) / (dp / dt);
                (est > 0.0 && est < 100.0 * 86400.0).then_some(est)
            } else {
                None
            }
        });

        let target = match (cli, pct_est) {
            (Some(c), Some(p)) => Some(0.75 * c + 0.25 * p),
            (Some(c), None) => Some(c),
            (None, Some(p)) if now >= 3.0 && pct_f >= 1.0 => Some(p),
            _ => None,
        };

        let Some(t) = target else {
            if pct_f >= 99.95 || now < 3.0 {
                self.shown = None;
                return None;
            }
            return countdown;
        };

        let next = match countdown {
            Some(old) => {
                if (t - old).abs() <= 1.5 {
                    old
                } else {
                    let alpha = if now < self.fast_adapt_until {
                        0.45
                    } else if t < old {
                        0.25
                    } else if t > 1.3 * old {
                        0.28
                    } else {
                        0.14
                    };
                    old + (t - old) * alpha
                }
            }
            None => t,
        };
        self.shown = Some((next, now));
        Some(next)
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        for p in &self.temps {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// A job shared between the app and its Working window, which is a deferred viewport: it repaints on its own, so
/// it stays live and clickable while the main window is minimized (an immediate viewport is drawn inside the main
/// window's frame, and a minimized main window gets almost none).
pub type JobRef = Arc<Mutex<Job>>;

/// Every job started, for the tray icon's tooltip (it is updated while the windows are hidden, when the app draws no
/// frames).
static LIVE: Mutex<Vec<std::sync::Weak<Mutex<Job>>>> = Mutex::new(Vec::new());

pub fn track(j: &JobRef) {
    let mut l = lock(&LIVE);
    l.retain(|w| w.strong_count() > 0);
    l.push(Arc::downgrade(j));
}

/// Jobs that may run at once (0 = no limit); the rest wait in the queue. Set from the app's settings.
static AT_ONCE: AtomicU64 = AtomicU64::new(1);

pub fn set_at_once(n: u32) {
    AT_ONCE.store(n as u64, Ordering::Relaxed);
}

fn live_jobs() -> Vec<JobRef> {
    lock(&LIVE).iter().filter_map(|w| w.upgrade()).collect()
}

/// Is a job waiting or running?
pub fn any_active() -> bool {
    live_jobs().iter().any(|j| lock(j).finish().is_none())
}

/// Whether a job added now would wait.
pub fn queue_full() -> bool {
    let n = AT_ONCE.load(Ordering::Relaxed) as usize;
    n > 0 && live_jobs().iter().filter(|j| j.try_lock().map_or(true, |j| j.running())).count() >= n
}

/// Start waiting jobs, oldest first, while fewer than the limit run. Called by the app every frame and by each job
/// as it ends (the app draws no frames while it is in the tray, and the queue must go on).
pub fn pump_queue() {
    // one caller at a time (the window and a finishing job's thread both call it): two could each count the same
    // free place and start a job in it
    static PUMP: Mutex<()> = Mutex::new(());
    let _one = PUMP.lock().unwrap_or_else(|e| e.into_inner());
    let n = AT_ONCE.load(Ordering::Relaxed) as usize;
    let jobs = live_jobs();
    let mut running = jobs.iter().filter(|j| job_lock(j).running()).count();
    for j in &jobs {
        if n > 0 && running >= n {
            break;
        }
        let mut j = job_lock(j);
        if j.waiting() {
            j.launch();
            running += 1;
        }
    }
}

/// sloot writes a big new archive under a temporary name next to it until it is whole
/// (`<name>.<number>.sloot-tmp`, see `temp_for` in sloot's `src/archive/cli.rs`): a stopped job leaves it. (Before,
/// this looked for `<name>.sloot-part`, a name sloot no longer used, and the partial archive stayed.)
fn remove_sloot_temps(path: &Path) {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().map(|n| n.to_string_lossy().into_owned())) else { return };
    let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
    let prefix = format!("{name}.");
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.starts_with(&prefix) && n.ends_with(".sloot-tmp") {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// sloot unpacks a file of 1 MB or more under `.sloot-<pid>-<number>.part` beside its place and renames it when whole
/// (`write_over` in sloot's `src/archive/read.rs`). A stopped run (Cancel ends the process) leaves the one it was
/// writing; this removes the ones of that process (`pid`) under `dir`. Links are not followed.
fn remove_sloot_parts(dir: &Path, pid: u32) {
    let prefix = format!(".sloot-{pid}-");
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let Ok(t) = e.file_type() else { continue };
            if t.is_dir() {
                todo.push(e.path());
            } else if t.is_file() {
                let n = e.file_name().to_string_lossy().into_owned();
                if n.starts_with(&prefix) && n.ends_with(".part") {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
    }
}

/// sloot asks about a file it cannot read (locked by another program, no permission) by writing `<ask>`: four lines,
/// `v1`, the question's number, the file and why (see sloot's `archive/unreadable.rs`). This looks for one twice a
/// second while the job runs and puts it in the job's window. A question already shown is not shown again: the
/// file stays until sloot has read the answer, and a new question has a higher number.
fn watch_questions(shared: &Mutex<Shared>, ctx: &egui::Context, ask: &Path) {
    let mut last = 0u32;
    while lock(shared).done.is_none() {
        if lock(shared).question.is_none()
            && let Ok(text) = std::fs::read_to_string(ask)
        {
            let mut l = text.lines();
            if let (Some("v1"), Some(n), Some(file), Some(why)) = (l.next(), l.next().and_then(|n| n.parse::<u32>().ok()), l.next(), l.next())
                && n > last
            {
                last = n;
                lock(shared).question = Some((n, file.to_string(), why.to_string()));
                ctx.request_repaint();
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// The note under a finished job about files that could not be read and were left out.
fn not_archived(unread: &[String]) -> String {
    let names: Vec<&str> = unread
        .iter()
        .take(3)
        .map(|s| {
            let path = s.split_once(": ").map_or(s.as_str(), |x| x.0);
            path.rsplit(['/', '\\']).next().unwrap_or(path)
        })
        .collect();
    let more = if unread.len() > 3 { format!(" and {} more", unread.len() - 3) } else { String::new() };
    format!(
        "\nNot archived: {} could not be read ({}{more}). Close whatever is using {}, then add {} again.",
        if unread.len() == 1 { "1 file".to_string() } else { format!("{} files", grouped(unread.len() as u64)) },
        names.join(", "),
        if unread.len() == 1 { "it" } else { "them" },
        if unread.len() == 1 { "it" } else { "them" }
    )
}

/// The tray icon's tooltip: one line per running job ("Creating a.sloot  42%  |  about 6 min left").
pub fn tray_tip() -> String {
    let jobs = live_jobs();
    let mut waiting = 0;
    let mut running: Vec<(String, String)> = Vec::new();
    for j in &jobs {
        let Ok(mut j) = j.try_lock() else { continue };
        if j.waiting() {
            waiting += 1;
        } else if j.finish().is_none() {
            let rest = j.brief_rest().1;
            running.push((j.title.clone(), rest));
        }
    }
    if running.is_empty() && waiting == 0 {
        return "sloot-gui (click to show)".to_string();
    }
    fit_tip(&running, waiting, TIP_MAX)
}

/// What a job does while it still reads 0 % (the tray tooltip and the status bar showed "0%" for many minutes of
/// unwrapping a big file): None once it codes. `phase`: sloot's stage, "" while coding; `reported`: sloot has
/// printed a progress line.
fn early_stage(phase: &str, reported: bool) -> Option<&'static str> {
    if phase.starts_with("unwrapping") {
        Some("unwrapping")
    } else if phase.starts_with("listing") {
        Some("listing files")
    } else if phase.starts_with("reading") {
        Some("reading files")
    } else if phase.starts_with("finding duplicates") {
        Some("finding duplicates")
    } else if phase.starts_with("warming up") {
        Some("warming up")
    } else if phase.starts_with("indexing") || (phase.is_empty() && !reported) {
        Some("preparing")
    } else {
        None
    }
}

/// sloot has coded some bytes (the "done" of "1.20 MB/9.80 MB"): the stages before coding are over. The percentage
/// cannot tell, since it also moves while the files are read and unwrapped (exp 247).
fn coded_any(stats: &str) -> bool {
    fields(stats).sizes.as_deref().and_then(|s| s.split_once(" of ")).and_then(|(d, _)| bytes_of(d)).is_some_and(|d| d > 0.0)
}

/// The most a tray tooltip holds (Windows: 128 UTF-16 units with the closing zero).
const TIP_MAX: usize = 127;

/// The tooltip's lines within `max` characters: each running job's progress and time left are kept whole and the
/// titles shortened to fit ("Creating a very lo...  42%  |  about 6 min left"); jobs that still do not fit are
/// counted on the last line with those waiting.
fn fit_tip(running: &[(String, String)], waiting: usize, max: usize) -> String {
    let len = |s: &str| s.encode_utf16().count();
    let cut = |s: &str, n: usize| -> String {
        if len(s) <= n {
            return s.to_string();
        }
        let mut o = String::new();
        for ch in s.chars() {
            if len(&o) + ch.len_utf16() + 3 > n {
                break;
            }
            o.push(ch);
        }
        o + "..."
    };
    // as many jobs as fit with a title of 12 characters or more, the rest counted
    for shown in (0..=running.len()).rev() {
        let (more, wait) = (running.len() - shown, waiting);
        let tail = match (more, wait) {
            (0, 0) => String::new(),
            (0, w) => format!("{w} more waiting"),
            (m, 0) => format!("{m} more running"),
            (m, w) => format!("{m} more running, {w} waiting"),
        };
        let lines = shown + usize::from(!tail.is_empty());
        let fixed: usize = running[..shown].iter().map(|r| len(&r.1)).sum::<usize>() + len(&tail) + lines.saturating_sub(1);
        if fixed > max {
            continue;
        }
        let room = if shown == 0 { 0 } else { (max - fixed) / shown };
        if shown > 0 && room < 12 && running[..shown].iter().any(|r| len(&r.0) > room) {
            continue;
        }
        let mut out: Vec<String> = running[..shown].iter().map(|(t, r)| format!("{}{r}", cut(t, room))).collect();
        if !tail.is_empty() {
            out.push(tail);
        }
        return out.join("\n");
    }
    format!("{} running, {} waiting", running.len(), waiting)
}

pub fn job_lock(j: &JobRef) -> MutexGuard<'_, Job> {
    lock(j)
}

/// What the Working window shows of a progress line.
#[derive(Default, Debug, PartialEq)]
struct Fields {
    sizes: Option<String>,
    speed: Option<String>,
    avg: Option<String>,
    /// output bits per input byte of everything coded so far (8 / the ratio)
    bpb: Option<String>,
    ratio: Option<String>,
    eta: Option<f64>,
}

/// "12.3%  1.20 MB/9.80 MB  45.1 KB/s  ratio 4.240  0:26 elapsed, ETA 3:10" -> its parts.
fn fields(stats: &str) -> Fields {
    let mut f = Fields::default();
    for part in stats.split("  ").map(str::trim).filter(|p| !p.is_empty()) {
        if let Some(r) = part.strip_prefix("ratio ") {
            f.ratio = Some(r.to_string());
        } else if let Some(a) = part.strip_prefix("avg ") {
            f.avg = Some(a.to_string());
        } else if let Some(b) = part.strip_prefix("bpb ") {
            // "bpb 2.91 avg 3.05": bits per input byte over the last seconds, then overall (shown)
            f.bpb = b.split_once(" avg ").map(|(_, all)| all.to_string());
        } else if part.ends_with("/s") {
            f.speed = Some(part.to_string());
        } else if part.contains('/') {
            f.sizes = Some(part.replacen('/', " of ", 1));
        } else if let Some(i) = part.find("ETA ") {
            f.eta = clock_secs(part[i + 4..].trim());
        }
    }
    f
}

/// "3:10" / "1:02:03" -> seconds; "-" or anything else -> None.
fn clock_secs(t: &str) -> Option<f64> {
    let mut v = 0f64;
    let mut n = 0;
    for p in t.split(':') {
        v = v * 60.0 + p.parse::<u64>().ok()? as f64;
        n += 1;
    }
    (n >= 2).then_some(v)
}

/// sloot separates its activity items with a middle dot; show a comma instead.
fn clean_sep(s: &str) -> String {
    s.replace(char::from_u32(0xB7).unwrap(), ",").replace(" ,", ",")
}

/// "| compressing name  phase  12.3%  1.20 MB/9.80 MB  45.1 KB/s  0:26 elapsed, ETA 3:10  | cm 12%, ppm 100%"
/// -> (12.3, "12.3%  1.20 MB/9.80 MB  45.1 KB/s  0:26 elapsed, ETA 3:10", "cm 12%, ppm 100%").
/// With no coder running (the activity after "| " empty) the activity is the phase instead ("unwrapping formats:
/// 1.20 GB of 3.00 GB", "finding duplicates"): on a big job those stages take minutes at 0 % and looked like a hang.
fn parse_progress(line: &str) -> Option<(f32, String, String)> {
    let at = line.find(" elapsed, ETA ")?;
    let head = &line[..at];
    let (mut start, mut pct, mut pos) = (None, 0.0f32, 0usize);
    for tok in head.split(' ') {
        if let Some(n) = tok.strip_suffix('%')
            && let Ok(v) = n.parse::<f32>()
        {
            start = Some(pos);
            pct = v;
        }
        pos += tok.len() + 1;
    }
    let start = start?;
    let rest = &line[at..];
    let (eta, act) = match rest.find("| ") {
        Some(i) => (&rest[..i], rest[i + 2..].trim()),
        None => (rest, ""),
    };
    let act = clean_sep(act);
    // the phase: the item before the percentage, set off by two spaces (phase texts have single spaces only)
    let phase = head[..start].trim_end().rsplit_once("  ").map_or("", |(_, p)| p.trim());
    let act = if act.is_empty() && phase != "coding" { phase.to_string() } else { act };
    Some((pct, format!("{}{}", &head[start..], eta).trim().to_string(), act))
}

/// The stage of a status line: the item before the percentage, set off by two spaces ("" when none).
fn parse_phase(line: &str) -> String {
    let Some(at) = line.find(" elapsed, ETA ") else { return String::new() };
    let head = &line[..at];
    let mut start = None;
    let mut pos = 0usize;
    for tok in head.split(' ') {
        if tok.strip_suffix('%').is_some_and(|n| n.parse::<f32>().is_ok()) {
            start = Some(pos);
        }
        pos += tok.len() + 1;
    }
    let Some(start) = start else { return String::new() };
    let p = head[..start].trim_end().rsplit_once("  ").map_or("", |(_, p)| p.trim());
    if p == "coding" { String::new() } else { clean_sep(p) }
}

/// sloot's warm-up stage, "warming up (1 thread, then 4)": the number of workers that split off afterwards
/// ("1 thread, then N"). None outside the warm-up.
fn warming(phase: &str) -> Option<u32> {
    let r = phase.strip_prefix("warming up (1 thread, then ")?;
    r.split(')').next()?.trim().parse().ok()
}

/// "2.74 GB" / "512.0 KB/s" -> bytes (sloot's units: powers of 1000).
fn bytes_of(s: &str) -> Option<f64> {
    let s = s.trim().trim_end_matches("/s");
    let (v, u) = s.split_once(' ')?;
    let v: f64 = v.parse().ok()?;
    Some(v * match u {
        "B" => 1.0,
        "KB" => 1e3,
        "MB" => 1e6,
        "GB" => 1e9,
        "TB" => 1e12,
        _ => return None,
    })
}

/// Bytes in sloot's units ("3.12 GB").
fn dsize(n: f64) -> String {
    if n >= 1e12 {
        format!("{:.2} TB", n / 1e12)
    } else if n >= 1e9 {
        format!("{:.2} GB", n / 1e9)
    } else if n >= 1e6 {
        format!("{:.1} MB", n / 1e6)
    } else if n >= 1e3 {
        format!("{:.0} KB", n / 1e3)
    } else {
        format!("{n:.0} B")
    }
}

/// "910,123,456"
pub fn grouped(n: u64) -> String {
    let s = n.to_string();
    let mut o = String::new();
    for (k, c) in s.chars().enumerate() {
        if k > 0 && (s.len() - k).is_multiple_of(3) {
            o.push(',');
        }
        o.push(c);
    }
    o
}

/// "1 file", "12 files"
fn many(n: u64, what: &str) -> String {
    format!("{} {what}{}", grouped(n), if n == 1 { "" } else { "s" })
}

/// "1.13 GB -> 220.0 MB (-910.0 MB)"
fn change(from: u64, to: u64) -> String {
    let d = if to <= from { format!("-{}", dsize((from - to) as f64)) } else { format!("+{}", dsize((to - from) as f64)) };
    format!("{} -> {} ({d})", dsize(from as f64), dsize(to as f64))
}

/// "N files, M folders" at the start of `s`: (files, folders, what follows the word "folders").
fn counts(s: &str) -> Option<(u64, u64, &str)> {
    let (files, s) = s.split_once(" files, ")?;
    let (folders, s) = s.split_once(" folders")?;
    Some((files.parse().ok()?, folders.parse().ok()?, s))
}

/// sloot's closing line of `a`: "archived 3 files, 1 folders: 100 -> 20 bytes  ratio 5.000  1 blocks, 0 duplicate
/// bytes skipped, AES-256  0.1 s".
fn created_summary(line: &str) -> Option<String> {
    let (verb, rest) = match line.strip_prefix("archived ") {
        Some(r) => ("Archived", r),
        None => ("Added", line.strip_prefix("added ")?),
    };
    let (files, folders, rest) = counts(rest)?;
    let (raw, rest) = rest.strip_prefix(": ")?.split_once(" -> ")?;
    let (written, rest) = rest.split_once(" bytes")?;
    let (raw, written): (u64, u64) = (raw.parse().ok()?, written.parse().ok()?);
    let mut parts = rest.split("  ").map(str::trim).filter(|p| !p.is_empty()).skip(1);
    let mut extra = parts.next()?.split(", ");
    let blocks: u64 = extra.next()?.strip_suffix(" blocks")?.parse().ok()?;
    let dup: u64 = extra.next()?.strip_suffix(" duplicate bytes skipped")?.parse().ok()?;
    let cipher: Vec<&str> = extra.collect();
    let mut out = format!("{verb} {}, {}\n{}", many(files, "file"), many(folders, "folder"), change(raw, written));
    if raw > 0 && written > 0 {
        out += &format!("\nRatio: {:.3} ({:.1}%)", raw as f64 / written as f64, written as f64 * 100.0 / raw as f64);
    }
    if written < raw {
        out += &format!("\nSaved: {} bytes", grouped(raw - written));
    }
    let mut last = many(blocks, "block");
    if dup > 0 {
        last += &format!(", {} of duplicates skipped", dsize(dup as f64));
    }
    if !cipher.is_empty() {
        last += &format!(", {}", cipher.join(", "));
    }
    Some(out + "\n" + &last)
}

/// The closing lines of `x` and `t`: "unpacked 3 files, 1 folders, 100 bytes to out  0.1 s".
fn read_summary(line: &str) -> Option<String> {
    let (head, test) = match line.strip_prefix("unpacked ") {
        Some(r) => (r, false),
        None => (line.strip_prefix("all OK: ")?, true),
    };
    let head = head.rsplit_once("  ").map_or(head, |x| x.0);
    let (files, folders, rest) = counts(head)?;
    let (bytes, rest) = rest.strip_prefix(", ")?.split_once(" bytes")?;
    let size = dsize(bytes.parse::<u64>().ok()? as f64);
    let what = format!("{}, {} ({size})", many(files, "file"), many(folders, "folder"));
    Some(match rest.strip_prefix(" to ") {
        Some(to) if !test => format!("Unpacked {what}\nto {to}"),
        _ => format!("All OK: {what}"),
    })
}

/// "compacted: 100 -> 90 bytes" and the like (encrypt, decrypt, password change).
fn resize_summary(line: &str) -> Option<String> {
    let (verb, rest) = line.split_once(": ")?;
    if !["compacted", "encrypted", "decrypted", "password changed"].contains(&verb) {
        return None;
    }
    let (from, rest) = rest.split_once(" -> ")?;
    let (to, rest) = rest.split_once(" bytes")?;
    let mut name = verb.to_string();
    name[..1].make_ascii_uppercase();
    let cipher = rest.split("  ").next().unwrap_or("").trim_start_matches(", ");
    let tail = if cipher.is_empty() { String::new() } else { format!("\n{cipher}") };
    Some(format!("{name}\n{}{tail}", change(from.parse().ok()?, to.parse().ok()?)))
}

/// sloot's last line in readable form (byte counts as "1.13 GB"); any other line as it is.
fn summary(line: &str) -> String {
    created_summary(line).or_else(|| read_summary(line)).or_else(|| resize_summary(line)).unwrap_or_else(|| line.to_string())
}

/// What an OK job adds about sloot's warnings: a damaged archive read through its recovery record (the file itself
/// is still damaged), and anything else sloot said it did not do as asked (names changed, links not made, `-e` on an
/// archive that stays as it is). Lines the app says otherwise (`left_out`, progress) are not repeated.
fn notes(tail: &[String]) -> String {
    let rr = |l: &str| l.contains("from the recovery record") || l.contains("before the recovery record;") || l.contains("the recovery record itself is damaged");
    let said = |l: &str| l.starts_with("skipping ") || l.starts_with("left out ") || l.contains(" left out because ") || l.starts_with("another sloot is changing ") || l.contains(" -> ");
    let lines: Vec<&str> = tail.iter().filter_map(|l| l.strip_prefix("sloot: ")).collect();
    let mut m = String::new();
    if lines.iter().any(|l| rr(l)) {
        m += "\nThe archive file is damaged. Its recovery record covered the damage, so nothing was lost: use Repair to fix the file.";
    }
    let other: Vec<&str> = lines.into_iter().filter(|l| !rr(l) && !said(l)).collect();
    for l in other.iter().take(3) {
        m += &format!("\n{}", l.trim_end_matches('.'));
    }
    if other.len() > 3 {
        m += &format!("\nand {} more notes", other.len() - 3);
    }
    m
}

/// The note under a finished job about what was not stored: links (a link to a folder leaves out everything in it)
/// and special files.
fn left_out(skipped: &[String]) -> String {
    let names: Vec<&str> = skipped
        .iter()
        .take(3)
        .map(|s| {
            let s = s.strip_prefix("link ").unwrap_or(s).trim_end_matches(" (not a regular file)");
            s.rsplit(['/', '\\']).next().unwrap_or(s)
        })
        .collect();
    let more = if skipped.len() > 3 { format!(" and {} more", skipped.len() - 3) } else { String::new() };
    format!(
        "\nNot stored: {} ({}{more}). Links and shortcuts to other folders are not followed: copy what they point to if you need it in the archive.",
        if skipped.len() == 1 { "1 link or special file".to_string() } else { format!("{} links or special files", grouped(skipped.len() as u64)) },
        names.join(", ")
    )
}

/// A status line of the live reporter that did not parse: spinner, space, text.
fn looks_like_status(line: &str) -> bool {
    let b = line.as_bytes();
    b.len() > 2 && matches!(b[0], b'|' | b'/' | b'-' | b'\\') && b[1] == b' '
}

fn pump(err: &mut impl Read, shared: &Mutex<Shared>, ctx: &egui::Context) {
    let mut buf = [0u8; 4096];
    let mut line: Vec<u8> = Vec::new();
    loop {
        let n = match err.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        for &b in &buf[..n] {
            if b != b'\r' && b != b'\n' {
                line.push(b);
                continue;
            }
            if line.is_empty() {
                continue;
            }
            let s = String::from_utf8_lossy(&line).replace("\u{1b}[2K", "");
            line.clear();
            let s = s.trim();
            if s.is_empty() {
                continue;
            }
            let mut sh = lock(shared);
            if let Some((pct, stats, act)) = parse_progress(s) {
                sh.pct = pct;
                sh.stats = stats;
                sh.activity = act;
                sh.phase = parse_phase(s);
            } else if !looks_like_status(s) {
                if let Some(what) = s.strip_prefix("sloot: skipping ") {
                    sh.skipped.push(what.to_string());
                } else if let Some(what) = s.strip_prefix("sloot: left out ") {
                    sh.left_out.push(what.to_string());
                }
                sh.tail.push(s.to_string());
                if sh.tail.len() > 40 {
                    sh.tail.remove(0);
                }
            }
        }
        ctx.request_repaint();
    }
}

impl Job {
    /// A job that runs `exe` with `cmd` in a background thread once `pump_queue` starts it. With
    /// `part = Some((partial, final))` the program writes `partial`, which is renamed to `final` on success and
    /// deleted otherwise.
    pub fn new(ctx: &egui::Context, title: String, tag: JobTag, exe: PathBuf, cmd: Cmd, low_priority: bool, part: Option<(PathBuf, PathBuf)>) -> Job {
        let id = NEXT_JOB.fetch_add(1, Ordering::Relaxed);
        let env = |k: &str| cmd.env.iter().find(|(n, _)| *n == k).map(|(_, v)| v.as_str().to_string());
        let prio = match env("SLOOT_PRIORITY").as_deref() {
            Some("idle") => 2,
            Some("low") => 1,
            _ => low_priority as u8,
        };
        let cores = env("SLOOT_CORES").unwrap_or_else(|| "all".into());
        let profile = matches!(tag, JobTag::Create(..))
            .then(|| cmd.args.windows(2).find_map(|w| (w[0] == "-p").then(|| w[1].to_string_lossy().into_owned())))
            .flatten();
        Job {
            id,
            ctx: ctx.clone(),
            exe,
            pending: Some((cmd, part)),
            control: std::env::temp_dir().join(format!("sloot-gui-{}-job{}.txt", std::process::id(), id)),
            ask: std::env::temp_dir().join(format!("sloot-gui-{}-job{}.ask", std::process::id(), id)),
            ask_all: false,
            prio,
            cores,
            profile,
            hidden: false,
            stack: 0,
            title,
            tag,
            handled: false,
            shared: Arc::new(Mutex::new(Shared::default())),
            child: Arc::new(Mutex::new(None)),
            cancelled: Arc::new(AtomicBool::new(false)),
            started: Instant::now(),
            low_priority,
            background: false,
            aside: false,
            password: None,
            paused_at: None,
            paused_for: Duration::ZERO,
            eta: EtaTracker::default(),
            pos: None,
            close_req: false,
            cancel_ask: false,
            temps: Vec::new(),
            keep_written: false,
        }
    }

    /// For a job that deletes the files it archives. sloot writes the partial file whole or not at all, and deletes
    /// files only after it is written; so when the job fails or is cancelled with the partial file there, the files
    /// may already be gone and it is the only copy: it is kept, and the message says where.
    pub fn keep_written(&mut self) {
        self.keep_written = true;
    }

    /// Attach a temporary file to remove when this job ends or is dropped.
    pub fn add_temp(&mut self, p: PathBuf) {
        self.temps.push(p);
    }

    /// Waiting in the queue.
    pub fn waiting(&self) -> bool {
        self.pending.is_some()
    }

    /// Started and not finished.
    pub fn running(&self) -> bool {
        self.pending.is_none() && self.finish().is_none()
    }

    /// Continue this same window with a follow-up command (e.g. testing an archive right after creating it):
    /// resets progress to 0 and launches immediately, so only one window and one completion are shown.
    pub fn chain(&mut self, title: String, tag: JobTag, cmd: Cmd) {
        let mut next = Shared::default();
        {
            let prev = lock(&self.shared);
            next.skipped = prev.skipped.clone();
            next.left_out = prev.left_out.clone();
            if let Some(f) = &prev.done
                && !f.message.is_empty()
            {
                next.tail.push(f.message.clone());
            }
        }
        let step = NEXT_JOB.fetch_add(1, Ordering::Relaxed);
        self.control = std::env::temp_dir().join(format!("sloot-gui-{}-job{}.txt", std::process::id(), step));
        self.ask = std::env::temp_dir().join(format!("sloot-gui-{}-job{}.ask", std::process::id(), step));
        self.title = title;
        self.tag = tag;
        self.profile = None;
        self.handled = false;
        self.close_req = false;
        self.cancel_ask = false;
        self.paused_at = None;
        self.paused_for = Duration::ZERO;
        self.eta = EtaTracker::default();
        self.cancelled.store(false, Ordering::Relaxed);
        self.shared = Arc::new(Mutex::new(next));
        self.pending = Some((cmd, None));
        self.launch();
    }

    /// Start it now (from the queue, or "Start now").
    pub fn launch(&mut self) {
        let Some((cmd, part)) = self.pending.take() else { return };
        self.started = Instant::now();
        self.write_control();
        let (sh, ch, ca, ctx) = (self.shared.clone(), self.child.clone(), self.cancelled.clone(), self.ctx.clone());
        let (exe, low_priority, control, temps, keep_written) = (self.exe.clone(), self.low_priority, self.control.clone(), self.temps.clone(), self.keep_written);
        let no_password = cmd.env.iter().any(|(k, v)| *k == "SLOOT_PASSWORD" && v.as_str() == NO_PASSWORD);
        self.password = cmd.env.iter().find(|(k, v)| *k == "SLOOT_PASSWORD" && v.as_str() != NO_PASSWORD).map(|(_, v)| v.clone());
        let creates = matches!(self.tag, JobTag::Create(..));
        let ask_file = self.ask.clone();
        {
            let (sh, ctx, ask) = (self.shared.clone(), self.ctx.clone(), self.ask.clone());
            std::thread::spawn(move || watch_questions(&sh, &ctx, &ask));
        }
        let unpack_dir = if let JobTag::Extract(d) = &self.tag { Some(d.clone()) } else { None };
        let child_pid = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let pid_seen = child_pid.clone();
        std::thread::spawn(move || {
            let t0 = Instant::now();
            let status = (|| -> Result<std::process::ExitStatus, String> {
                let mut c = command(&exe, &cmd, low_priority, true);
                c.env("SLOOT_CONTROL", &control);
                c.env("SLOOT_ASK", &ask_file);
                let mut c = c
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn()
                    .map_err(|e| format!("cannot run {}: {}", exe.display(), e))?;
                let stderr = c.stderr.take();
                pid_seen.store(c.id(), Ordering::SeqCst);
                *lock(&ch) = Some(c);
                if ca.load(Ordering::SeqCst)
                    && let Some(c) = lock(&ch).as_mut()
                {
                    let _ = c.kill();
                }
                if let Some(mut e) = stderr {
                    pump(&mut e, &sh, &ctx);
                }
                let taken = lock(&ch).take();
                match taken {
                    Some(mut c) => c.wait().map_err(|e| e.to_string()),
                    None => Err("the sloot process was lost".into()),
                }
            })();
            let was_cancelled = ca.load(Ordering::SeqCst);
            let mut ok = matches!(&status, Ok(s) if s.success()) && !was_cancelled;
            let mut rename_err = None;
            // (said after the message: the archive written, kept under its partial name)
            let mut kept = None;
            if let Some((partial, fin)) = &part {
                if ok {
                    if let Err(e) = std::fs::rename(partial, fin) {
                        ok = false;
                        rename_err = Some(format!("{}: {}. The new archive is kept as {}.", fin.display(), e, partial.display()));
                    }
                } else if keep_written && partial.is_file() {
                    kept = Some(format!(" The archive was written and is kept as {}: some of its files may have been deleted already.", partial.display()));
                    remove_sloot_temps(partial);
                } else {
                    let _ = std::fs::remove_file(partial);
                    remove_sloot_temps(partial);
                }
            }
            // an unpacking that did not finish leaves the file it was writing under a hidden name
            if !ok && let Some(d) = &unpack_dir {
                remove_sloot_parts(d, child_pid.load(Ordering::SeqCst));
            }
            let tail = lock(&sh).tail.clone();
            let last = tail.last().cloned();
            let message = if was_cancelled {
                "Cancelled.".to_string()
            } else if let Some(e) = rename_err {
                e
            } else if ok {
                let mut m = last.map_or_else(|| "Done".into(), |l| summary(&l));
                let skipped = lock(&sh).skipped.clone();
                if !skipped.is_empty() {
                    m += &left_out(&skipped);
                }
                let unread = lock(&sh).left_out.clone();
                if !unread.is_empty() {
                    m += &not_archived(&unread);
                }
                m += &notes(&tail);
                m
            } else {
                match &status {
                    Err(e) => e.clone(),
                    // (no password was typed: the archive is encrypted, not the password wrong)
                    Ok(_) if no_password && last.as_deref().is_some_and(|l| l.contains("wrong password")) => {
                        if creates {
                            "This archive is encrypted: type its password in the New archive window to add to it.".to_string()
                        } else {
                            "This archive is encrypted. Open it, type its password, then extract it.".to_string()
                        }
                    }
                    // (the look before the job missed a file that is there: sloot stops rather than overwrite it)
                    Ok(_) if last.as_deref().is_some_and(|l| l.contains("choose what to do with them with --overwrite")) => {
                        let what = last.as_deref().and_then(|l| l.strip_prefix("sloot: ")).and_then(|l| l.split(": choose").next()).unwrap_or("Files are already there");
                        format!("{what}. Nothing was unpacked: extract again to choose what to do with them.")
                    }
                    Ok(s) => last.map(|l| l.strip_prefix("sloot: ").unwrap_or(&l).to_string()).unwrap_or_else(|| format!("sloot stopped with {}", s)),
                }
            };
            let message = message + kept.as_deref().unwrap_or("");
            lock(&sh).done = Some(Finish { ok, cancelled: was_cancelled, message, tail, secs: t0.elapsed().as_secs_f64() });
            let _ = std::fs::remove_file(&control);
            for ext in ["", ".answer", ".tmp"] {
                let mut p = ask_file.as_os_str().to_os_string();
                p.push(ext);
                let _ = std::fs::remove_file(p);
            }
            for p in &temps {
                let _ = std::fs::remove_file(p);
            }
            ctx.request_repaint();
            // the next job in the queue
            pump_queue();
            // (the last job ended: "When done" may count down now, and the window shows it)
            crate::power::jobs_changed(any_active());
            ctx.request_repaint();
        });
    }

    /// Tell sloot what to do about the file it asked about (`retry`, `skip`, `retryall`, `skipall`, `cancel`): the
    /// answer is written whole, by a rename, next to the question.
    fn answer_question(&mut self, what: &str) {
        let name = |ext: &str| {
            let mut p = self.ask.as_os_str().to_os_string();
            p.push(ext);
            PathBuf::from(p)
        };
        let (answer, tmp) = (name(".answer"), name(".answer.tmp"));
        if std::fs::write(&tmp, what).and_then(|_| std::fs::rename(&tmp, &answer)).is_ok() {
            lock(&self.shared).question = None;
        }
        self.ctx.request_repaint();
    }

    /// The Working window while sloot waits to hear what to do about a file it cannot read.
    fn question_ui(&mut self, ui: &mut egui::Ui, file: &str, why: &str) {
        ui.label(egui::RichText::new("A file cannot be read").strong());
        ui.add(egui::Label::new(egui::RichText::new(file).small()).truncate()).on_hover_text(file);
        ui.label(egui::RichText::new(why).small().weak());
        ui.add_space(4.0);
        ui.label("Another program may have it open. Close it and choose Retry, or leave the file out of the archive.");
        ui.add_space(4.0);
        ui.checkbox(&mut self.ask_all, "Do this for all files that cannot be read")
            .on_hover_text("Retry tries each such file a few times before asking again. Skip leaves them all out and lists them at the end.");
        ui.add_space(6.0);
        let all = self.ask_all;
        ui.horizontal(|ui| {
            if ui.button("Retry").clicked() {
                self.answer_question(if all { "retryall" } else { "retry" });
            }
            if ui.button("Skip this file").clicked() {
                self.answer_question(if all { "skipall" } else { "skip" });
            }
            if ui.button("Cancel").on_hover_text("Stop and write no archive").clicked() {
                self.answer_question("cancel");
            }
        });
    }

    /// The priority sloot runs at now.
    fn effective_prio(&self) -> u8 {
        self.prio
    }

    /// Tell sloot the priority, cores, and (for compression jobs) live profile (it reads the file twice a second;
    /// see sloot's cpu.rs). The priority is also set from here, for sloot programs older than the file.
    fn write_control(&self) {
        let p = ["normal", "low", "idle"][self.effective_prio().min(2) as usize];
        let mut text = format!("priority={p}\ncores={}\n", self.cores);
        if let Some(prof) = &self.profile {
            text.push_str(&format!("profile={prof}\n"));
        }
        let _ = std::fs::write(&self.control, text);
        if let Some(c) = lock(&self.child).as_ref() {
            crate::procctl::priority(c, self.effective_prio());
        }
    }

    pub fn set_prio(&mut self, p: u8) {
        let p = p.min(2);
        if self.prio != p {
            self.prio = p;
            self.eta.on_speed_change(self.working());
            self.write_control();
        }
    }

    pub fn set_cores(&mut self, c: &str) {
        if self.cores != c {
            self.cores = c.to_string();
            self.eta.on_speed_change(self.working());
            self.write_control();
        }
    }

    pub fn set_profile(&mut self, p: &str) {
        if self.profile.as_deref() != Some(p) {
            self.profile = Some(p.to_string());
            self.eta.on_speed_change(self.working());
            self.write_control();
        }
    }

    /// Seconds of work so far (pauses left out).
    fn working(&self) -> f64 {
        let now = Instant::now();
        let paused = self.paused_for + self.paused_at.map_or(Duration::ZERO, |p| now - p);
        (now - self.started).saturating_sub(paused).as_secs_f64()
    }

    pub fn paused(&self) -> bool {
        self.paused_at.is_some()
    }

    pub fn toggle_pause(&mut self) {
        let ch = lock(&self.child);
        let Some(c) = ch.as_ref() else { return };
        match self.paused_at {
            None => {
                if crate::procctl::suspend(c) {
                    self.paused_at = Some(Instant::now());
                }
            }
            Some(p) => {
                if crate::procctl::resume(c) {
                    self.paused_for += p.elapsed();
                    self.paused_at = None;
                }
            }
        }
    }

    /// The password the command was given, if any.
    pub fn password(&self) -> Option<&str> {
        self.password.as_ref().map(|p| p.as_str())
    }

    /// Without its window until it ends: in the background, or set aside.
    pub fn behind(&self) -> bool {
        self.background || self.aside
    }

    /// Hide the progress window to the status bar, or bring it back (without overriding the chosen priority).
    pub fn set_background(&mut self, on: bool) {
        self.background = on;
        if !on {
            self.hidden = false;
            self.aside = false;
        }
    }

    /// Progress for the status bar: (percent, short text).
    pub fn brief(&mut self) -> (f32, String) {
        let (pct, rest) = self.brief_rest();
        (pct, format!("{}{rest}", self.title))
    }

    /// What `brief` puts after the title: "  42%  |  about 6 min left".
    fn brief_rest(&mut self) -> (f32, String) {
        let pct = lock(&self.shared).pct;
        if self.waiting() {
            return (0.0, "  |  waiting".to_string());
        }
        let left = self.time_left();
        let stage = {
            let s = lock(&self.shared);
            (!coded_any(&s.stats)).then(|| early_stage(&s.phase, !s.stats.is_empty())).flatten()
        };
        let mut t = match stage {
            // the bar moves in these stages too (exp 247): the stage and how far the whole job is
            Some(w) if pct >= 0.5 => format!("  {w}  {:.0}%", pct),
            Some(w) => format!("  {w}"),
            None => format!("  {:.0}%", pct),
        };
        if self.paused() {
            t += "  |  paused";
        } else if let Some(l) = left {
            t += &format!("  |  {}", style::human_left(l));
        }
        (pct, t)
    }

    /// Adaptive time left: fuses sloot's straggler-aware ETA with the GUI's rolling progress velocity,
    /// adapts quickly after priority/core changes, and applies an anti-jitter deadband so the countdown stays smooth.
    fn time_left(&mut self) -> Option<f64> {
        let (stats, pct) = {
            let s = lock(&self.shared);
            (s.stats.clone(), s.pct)
        };
        let now = self.working();
        let cli_eta = fields(&stats).eta;
        self.eta.update(now, pct, cli_eta, self.paused())
    }


    pub fn finish(&self) -> Option<Finish> {
        lock(&self.shared).done.clone()
    }

    pub fn cancel(&mut self) {
        // not started: it leaves the queue
        if self.pending.take().is_some() {
            lock(&self.shared).done = Some(Finish { ok: false, cancelled: true, message: "Cancelled.".into(), tail: Vec::new(), secs: 0.0 });
            self.ctx.request_repaint();
            // (it may have been the last job: "When done" may count down now. From a thread of its own, as a job's
            // end is: this job is locked here, and `any_active` locks every job)
            let ctx = self.ctx.clone();
            std::thread::spawn(move || {
                crate::power::jobs_changed(any_active());
                ctx.request_repaint();
            });
            return;
        }
        self.cancelled.store(true, Ordering::SeqCst);
        if let Some(c) = lock(&self.child).as_mut() {
            let _ = c.kill();
        }
    }

    /// The Working window: its own window over the main one (not drawn while in the background). Returns true when
    /// the user closes it after the end. When `quiet_done` is true (other jobs are still active or the Jobs window is
    /// open), a backgrounded job that finishes cleanly stays in the Jobs window instead of popping up over other work.
    pub fn window(&mut self, ctx: &egui::Context, me: &JobRef, quiet_done: bool) -> bool {
        // a question (a file that cannot be read) needs an answer: its window comes back, from the queue or the
        // background
        if (self.hidden || self.behind()) && lock(&self.shared).question.is_some() {
            self.hidden = false;
            self.set_background(false);
        }
        // from the queue: no window, the Jobs window and the status bar show it, its end too
        if self.hidden {
            if self.running() {
                ctx.request_repaint_after(Duration::from_millis(500));
            }
            return std::mem::take(&mut self.close_req);
        }
        if self.behind() {
            if let Some(f) = self.finish() {
                let clean = f.ok && !f.cancelled && {
                    let s = lock(&self.shared);
                    s.skipped.is_empty() && s.left_out.is_empty()
                };
                if quiet_done && clean {
                    self.hidden = true;
                    (self.background, self.aside) = (false, false);
                    return false;
                }
                (self.background, self.aside) = (false, false); // the result is shown
            } else {
                ctx.request_repaint_after(Duration::from_millis(500));
                return false;
            }
        }
        let size = egui::vec2(440.0, 248.0);
        if self.pos.is_none() {
            let main = ctx.input(|i| i.viewport().outer_rect);
            let step = egui::vec2(28.0, 28.0) * (self.stack % 8) as f32;
            self.pos = Some(main.map_or(egui::pos2(120.0, 80.0), |r| (r.center() - size / 2.0).max(egui::pos2(0.0, 0.0))) + step);
        }
        let (pct, running) = {
            let s = lock(&self.shared);
            (s.pct, s.done.is_none() && !s.stats.is_empty())
        };
        let title = if running { format!("{:.0}% - {}", pct.floor(), self.title) } else { self.title.clone() };
        let vb = egui::ViewportBuilder::default()
            .with_title(title)
            .with_inner_size(size)
            .with_resizable(false)
            .with_maximize_button(false)
            .with_position(self.pos.unwrap())
            .with_icon(style::icon());
        let me = me.clone();
        ctx.show_viewport_deferred(egui::ViewportId::from_hash_of(("sloot-working", self.id)), vb, move |ui, _class| {
            let mut job = lock(&me);
            #[cfg(windows)]
            crate::winicon::sync_new(ui.visuals().dark_mode);
            crate::style::fit_tooltips(ui.ctx());
            let closing = ui.ctx().input(|i| i.viewport().close_requested());
            let mut close = false;
            egui::CentralPanel::default().show(ui, |ui| {
                close = job.body(ui);
            });
            if closing {
                if job.finish().is_some() {
                    close = true;
                } else {
                    // closing the window while it runs sends the job to the background
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::CancelClose);
                    job.set_background(true);
                }
            }
            if close {
                job.close_req = true;
                // the app removes the job on its next frame
                ui.ctx().request_repaint_of(egui::ViewportId::ROOT);
            }
        });
        std::mem::take(&mut self.close_req)
    }

    /// Asked after Cancel in the Working window, so a stray click does not throw away a long job.
    fn cancel_question(&mut self, ctx: &egui::Context) {
        let mut answer = None;
        egui::Modal::new(egui::Id::unique(("cancel-ask", self.id))).show(ctx, |ui| {
            ui.set_width(320.0);
            ui.heading("Cancel this job?");
            ui.add_space(6.0);
            ui.label("It stops now. To finish it later, it has to start again from the beginning.");
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Cancel job").clicked() {
                    answer = Some(true);
                }
                if ui.button("Keep running").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    answer = Some(false);
                }
            });
        });
        if let Some(stop) = answer {
            self.cancel_ask = false;
            if stop {
                self.cancel();
            }
        }
    }

    /// The arrow by Background: priority and cores of the running job, changed on the fly.
    fn speed_menu(&mut self, ui: &mut egui::Ui) {
        let (p, e, lpe, all) = cpu_kinds(&self.exe);
        let half = (all / 2).max(1);
        let mut opts: Vec<(String, String)> = vec![("all".into(), "All cores".into())];
        if all >= 4 {
            opts.push((format!("all:{half}"), format!("Half ({half})")));
        }
        if all >= 2 {
            opts.push(("all:1".into(), "One".into()));
        }
        let hybrid = [p, e, lpe].iter().filter(|&&n| n > 0).count() >= 2;
        if hybrid {
            for (k, n, c) in [("p", "Performance", p), ("e", "Efficiency", e), ("lpe", "Low power efficiency", lpe)] {
                if c > 0 {
                    opts.push((k.into(), format!("{n} ({c})")));
                }
            }
        }
        let (mut prio, mut cores, mut profile) = (None, None, None);
        let tip = if self.profile.is_some() { "Priority, cores, and profile" } else { "Priority and cores" };
        ui.menu_button("⏷", |ui| {
            // side by side, not one above the other: the progress window is short, and a popup cannot go past it
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.horizontal_top(|ui| {
                ui.vertical(|ui| {
                    ui.label(egui::RichText::new("Priority").weak()).on_hover_text(if cfg!(windows) {
                        "How much sloot yields to other programs"
                    } else {
                        "How much sloot yields to other programs. Raising it again may need administrator rights on Linux"
                    });
                    for (k, n) in ["Normal", "Low", "Lowest"].iter().enumerate() {
                        if ui.radio(self.prio == k as u8, *n).clicked() {
                            prio = Some(k as u8);
                        }
                    }
                });
                ui.separator();
                ui.vertical(|ui| {
                    ui.label(egui::RichText::new("Cores").weak())
                        .on_hover_text("Which processor cores sloot may use. It keeps the number of workers it started with: more cores than at the start do not make it faster");
                    for (k, n) in &opts {
                        if ui.radio(&self.cores == k, n).clicked() {
                            cores = Some(k.clone());
                        }
                    }
                });
                if let Some(cur) = self.profile.as_deref() {
                    ui.separator();
                    ui.vertical(|ui| {
                        ui.label(egui::RichText::new("Profile").weak())
                            .on_hover_text("Compression profile for upcoming blocks (blocks already coding finish as they started)");
                        for &(k, n) in &[
                            ("fastest", "Fastest"),
                            ("fast", "Fast"),
                            ("normal", "Normal"),
                            ("medium", "Medium"),
                            ("high", "High"),
                            ("ultra", "Ultra"),
                        ] {
                            if ui.radio(cur == k, n).clicked() {
                                profile = Some(k.to_string());
                            }
                        }
                    });
                }
            });
        })
        .response
        .on_hover_text(tip);
        if let Some(k) = prio {
            self.set_prio(k);
        }
        if let Some(k) = cores {
            self.set_cores(&k);
        }
        if let Some(k) = profile {
            self.set_profile(&k);
        }
    }

    fn body(&mut self, ui: &mut egui::Ui) -> bool {
        let (pct, stats, activity, done) = {
            let s = lock(&self.shared);
            (s.pct, s.stats.clone(), s.activity.clone(), s.done.clone())
        };
        let mut close = false;
        ui.add_space(2.0);
        // one line, cut with "..." (the window has a fixed size; a wrapped long name pushed the rows off the bottom)
        ui.add(egui::Label::new(egui::RichText::new(&self.title).size(18.0).strong()).truncate()).on_hover_text(&self.title);
        ui.add_space(6.0);
        let question = lock(&self.shared).question.clone();
        if done.is_none()
            && let Some((_, file, why)) = question
        {
            self.question_ui(ui, &file, &why);
            return false;
        }
        match done {
            None => {
                let started = !stats.is_empty();
                let f = fields(&stats);
                let left = self.time_left();
                let paused = self.paused();
                let phase = lock(&self.shared).phase.clone();
                let warm = warming(&phase);
                ui.horizontal(|ui| {
                    let pct_text = egui::RichText::new(if started { format!("{pct:.1}%") } else { String::new() }).size(15.0).strong();
                    let w = ui.available_width() - 58.0;
                    let bar = egui::ProgressBar::new(if started { pct / 100.0 } else { 0.0 }).desired_height(14.0).desired_width(w);
                    ui.add(if started { bar } else { bar.animate(true) });
                    ui.label(pct_text);
                });
                ui.add_space(3.0);
                // two lines, never blank once sloot reports: what runs (blocks by kind, or the stage), then the stage /
                // the file it works on / what was unpacked
                let (l1, l2) = if let Some(n) = warm {
                    ("Warming up: 1 thread is learning the start of the text".to_string(), format!("It speeds up when {n} workers split off"))
                } else if activity.is_empty() {
                    (if started { String::new() } else { "Starting...".to_string() }, String::new())
                } else if activity == phase || phase.is_empty() {
                    match activity.split_once("; ") {
                        Some((a, b)) => (a.to_string(), b.to_string()),
                        None => (activity.clone(), String::new()),
                    }
                } else {
                    (activity.clone(), phase.replace("; ", ", "))
                };
                let tip = format!("{l1}\n{l2}");
                let t1 = egui::RichText::new(if l1.is_empty() { " " } else { &l1 }).small();
                ui.add(egui::Label::new(t1).truncate()).on_hover_text(&tip);
                ui.add(egui::Label::new(egui::RichText::new(if l2.is_empty() { " " } else { &l2 }).small().weak()).truncate()).on_hover_text(&tip);
                ui.add_space(6.0);
                // the numbers, two pairs a row
                let (done_b, tot_b) = f.sizes.as_deref().and_then(|s| s.split_once(" of ")).map_or((None, None), |(a, b)| (bytes_of(a), bytes_of(b)));
                // not shown while it reads 100 % or more (the start of a job can be data that hardly packs; the
                // figure would only alarm)
                let ratio = f.ratio.as_deref().and_then(|r| r.parse::<f64>().ok()).filter(|&r| r > 1.0);
                let out = done_b.zip(ratio).map(|(d, r)| d / r);
                let dash = || "-".to_string();
                // two equal columns of label / value pairs, filling the width
                let left_rows = [
                    ("Processed", match (done_b, tot_b) {
                        (Some(d), Some(t)) if t > 0.0 => format!("{} of {}", dsize(d), dsize(t)),
                        _ => "starting...".into(),
                    }),
                    ("Speed", match (&f.speed, paused, warm) {
                        (_, true, _) => "paused".into(),
                        (Some(v), _, Some(_)) => format!("{v} (warm-up)"),
                        (v, _, _) => v.clone().unwrap_or_else(dash),
                    }),
                    ("Ratio", ratio.map_or_else(dash, |r| format!("{:.1}%", 100.0 / r))),
                    ("Elapsed", style::human(self.working())),
                ];
                let right_rows = [
                    ("Written", out.map_or_else(dash, |o| format!("~{}", dsize(o)))),
                    ("Average", f.avg.clone().unwrap_or_else(dash)),
                    ("Bits/byte", f.bpb.clone().filter(|b| b.parse::<f64>().is_ok_and(|b| b < 8.0)).unwrap_or_else(dash)),
                    // the warm-up's speed says nothing about the rest, so no estimate is shown during it
                    ("Time left", if paused { "paused".into() } else if warm.is_some() { "after warm-up".into() } else { left.map_or("estimating...".into(), style::human_left) }),
                ];
                let id = self.id;
                ui.columns(2, |cols| {
                    for (k, (col, rows)) in cols.iter_mut().zip([&left_rows, &right_rows]).enumerate() {
                        egui::Grid::new(("working-grid", id, k)).num_columns(2).spacing([8.0, 2.0]).min_row_height(14.0).show(col, |ui| {
                            for (name, v) in rows.iter() {
                                ui.label(egui::RichText::new(*name).weak().size(13.0));
                                ui.add(egui::Label::new(egui::RichText::new(v).size(13.0)).truncate());
                                ui.end_row();
                            }
                        });
                    }
                });
                ui.add_space(4.0);
                let stopping = self.cancelled.load(Ordering::SeqCst);
                ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        // Background and its arrow (priority and cores), side by side as one control
                        ui.scope(|ui| {
                            ui.spacing_mut().item_spacing.x = 1.0;
                            if ui.button("Background").on_hover_text("Hide this window; progress stays in the main window's status bar").clicked() {
                                self.set_background(true);
                            }
                            self.speed_menu(ui);
                        });
                        #[cfg(any(windows, target_os = "linux"))]
                        if crate::tray::available() && ui.button("Hide to tray").on_hover_text("Hide sloot-gui in the notification area by the clock; the job keeps running").clicked() && !crate::tray::hide() {
                            // no tray to hide in: out of the way all the same
                            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                        }
                        if ui.button(if paused { "Resume" } else { "Pause" }).clicked() {
                            self.toggle_pause();
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if stopping {
                                ui.label("Stopping...");
                            } else if ui.button("Cancel").clicked() {
                                self.cancel_ask = true;
                            }
                        });
                    });
                });
                if self.cancel_ask && !stopping {
                    self.cancel_question(ui.ctx());
                }
                ui.ctx().request_repaint_after(Duration::from_millis(250));
            }
            Some(f) => {
                if f.cancelled {
                    ui.colored_label(style::ERR, egui::RichText::new("Cancelled").size(15.0));
                } else if f.ok {
                    ui.colored_label(style::ok(ui), egui::RichText::new("✔ Done").size(15.0).strong());
                } else {
                    ui.colored_label(style::ERR, egui::RichText::new("✖ Failed").size(15.0).strong());
                }
                if !f.cancelled {
                    ui.add(egui::Label::new(&f.message).wrap());
                }
                // sloot's last output lines (a panic message is one or two lines; with one line it used to be hidden)
                if !f.ok && !f.tail.is_empty() {
                    egui::ScrollArea::vertical().max_height(64.0).auto_shrink([false, true]).show(ui, |ui| {
                        for l in &f.tail {
                            ui.add(egui::Label::new(egui::RichText::new(l).monospace().small()).wrap());
                        }
                    });
                }
                ui.label(egui::RichText::new(format!("Took {}", style::human(f.secs - self.paused_for.as_secs_f64()))).weak());
                ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        // (also after a failure: sloot writes what it can and names what it could not)
                        if let JobTag::Extract(dir) = &self.tag
                            && (f.ok || (!f.cancelled && dir.is_dir()))
                            && ui.button("Show folder").clicked()
                        {
                            open_folder(dir);
                        }
                        if ui.button("Close").clicked() {
                            close = true;
                        }
                    });
                });
            }
        }
        close
    }
}

#[cfg(test)]
mod tests {
    use super::fit_tip;

    /// A short command line stays as it is; one too long for Windows goes to a file sloot reads (`--args-temp`).
    #[test]
    fn long_command_lines_go_to_a_file() {
        use std::ffi::OsString;
        let short: Vec<OsString> = ["a", "--", "o.sloot", "x"].iter().map(OsString::from).collect();
        let mut c = std::process::Command::new("sloot");
        super::add_args(&mut c, &short);
        assert_eq!(c.get_args().collect::<Vec<_>>(), short.iter().map(|a| a.as_os_str()).collect::<Vec<_>>());
        // 3000 files of 40 characters: 120 000 characters
        let many: Vec<OsString> = ["a", "--", "o.sloot"].iter().map(OsString::from).chain((0..3000).map(|i| OsString::from(format!("C:\\Users\\someone\\Pictures\\p\u{e9}{i:08}.jpg")))).collect();
        let mut c = std::process::Command::new("sloot");
        super::add_args(&mut c, &many);
        let got: Vec<_> = c.get_args().collect();
        let big = many.iter().map(|a| a.len()).sum::<usize>() > super::ARGS_INLINE;
        if big {
            assert_eq!(got.len(), 1);
            let f = got[0].to_str().unwrap().strip_prefix("--args-temp=").unwrap().to_string();
            assert_eq!(std::fs::read(&f).unwrap(), super::args_bytes(&many));
            let _ = std::fs::remove_file(f);
        } else {
            assert_eq!(got.len(), many.len());
        }
        assert!(big || !cfg!(windows));
        // each argument ends with a 0 (the empty one too)
        let b = super::args_bytes(&["ab".into(), "".into()]);
        assert_eq!(b, if cfg!(windows) { vec![b'a', 0, b'b', 0, 0, 0, 0, 0] } else { vec![b'a', b'b', 0, 0] });
    }

    /// A question sloot writes shows in the job once, and a new number shows again; a finished job stops the watcher.
    #[test]
    fn questions_from_sloot_are_shown_once() {
        use std::sync::{Arc, Mutex};
        let dir = std::env::temp_dir().join(format!("sloot-gui-ask-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ask = dir.join("ask");
        let shared = Arc::new(Mutex::new(super::Shared::default()));
        let ctx = egui::Context::default();
        let watcher = {
            let (sh, ctx, ask) = (shared.clone(), ctx.clone(), ask.clone());
            std::thread::spawn(move || super::watch_questions(&sh, &ctx, &ask))
        };
        let wait_for = |want: Option<(u32, &str)>| {
            for _ in 0..200 {
                let got = super::lock(&shared).question.clone();
                if got.as_ref().map(|q| (q.0, q.1.as_str())) == want {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            panic!("never got {want:?}, have {:?}", super::lock(&shared).question);
        };
        std::fs::write(&ask, "v1\n1\nC:\\data\\one.db\nin use\n").unwrap();
        wait_for(Some((1, "C:\\data\\one.db")));
        // answered (the app clears it): the file is still there until sloot reads the answer; it is not shown again
        super::lock(&shared).question = None;
        std::thread::sleep(std::time::Duration::from_millis(600));
        assert!(super::lock(&shared).question.is_none());
        // the next question has the next number
        std::fs::write(&ask, "v1\n2\nC:\\data\\one.db\nin use\n").unwrap();
        wait_for(Some((2, "C:\\data\\one.db")));
        super::lock(&shared).done = Some(super::Finish { ok: true, cancelled: false, message: String::new(), tail: Vec::new(), secs: 0.0 });
        watcher.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The note about files left out because they could not be read names a few of them.
    #[test]
    fn files_left_out_are_named() {
        let one = vec!["C:\\data\\mail.db: The process cannot access the file (os error 32)".to_string()];
        assert_eq!(
            super::not_archived(&one),
            "\nNot archived: 1 file could not be read (mail.db). Close whatever is using it, then add it again."
        );
        let five: Vec<String> = (1..=5).map(|i| format!("/home/u/f{i}.db: Permission denied (os error 13)")).collect();
        let m = super::not_archived(&five);
        assert!(m.contains("5 files could not be read (f1.db, f2.db, f3.db and 2 more)"), "{m}");
        assert!(m.ends_with("Close whatever is using them, then add them again."), "{m}");
    }

    /// A stopped unpacking's part files are removed (its own process's only).
    #[test]
    fn stopped_unpacking_leaves_no_part_files() {
        let dir = std::env::temp_dir().join(format!("sloot-parts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        for n in [".sloot-4242-0.part", "sub/.sloot-4242-7.part", ".sloot-4243-0.part", "keep.part", ".sloot-4242-x.txt"] {
            std::fs::write(dir.join(n), b"x").unwrap();
        }
        super::remove_sloot_parts(&dir, 4242);
        let mut left: Vec<String> = ["keep.part", ".sloot-4243-0.part", ".sloot-4242-x.txt", ".sloot-4242-0.part", "sub/.sloot-4242-7.part"].iter().filter(|n| dir.join(n).exists()).map(|n| n.to_string()).collect();
        left.sort();
        assert_eq!(left, [".sloot-4242-x.txt", ".sloot-4243-0.part", "keep.part"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A stopped job's partial archive is deleted, and nothing else.
    #[test]
    fn stopped_jobs_leave_no_partial_archive() {
        let dir = std::env::temp_dir().join(format!("sloot-gui-tmp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let keep = ["a.sloot", "a.sloot.part.txt", "b.sloot.part.1f.sloot-tmp", "a.sloot.part"];
        for n in keep.iter().chain(&["a.sloot.part.3a9f01.sloot-tmp"]) {
            std::fs::write(dir.join(n), b"x").unwrap();
        }
        std::fs::remove_file(dir.join("a.sloot.part")).unwrap(); // (the app deletes this one itself)
        super::remove_sloot_temps(&dir.join("a.sloot.part"));
        let mut left: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        left.sort();
        assert_eq!(left, ["a.sloot", "a.sloot.part.txt", "b.sloot.part.1f.sloot-tmp"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn early_stages() {
        use super::early_stage;
        assert_eq!(early_stage("", false), Some("preparing"));
        assert_eq!(early_stage("unwrapping formats: 2.14 GB of 3.09 GB, still on a.iso", true), Some("unwrapping"));
        assert_eq!(early_stage("finding duplicates", true), Some("finding duplicates"));
        assert_eq!(early_stage("listing files", true), Some("listing files"));
        assert_eq!(early_stage("", true), None);
        assert_eq!(early_stage("coding 10 blocks", true), None);
        assert!(!super::coded_any("3.1%  0 B/3.80 GB  0 B/s  0:12 elapsed, ETA 14:02"));
        assert!(super::coded_any("3.2%  21.64 MB/3.80 GB  2.22 MB/s  0:17 elapsed, ETA 14:00"));
    }

    /// The tray tooltip stays within its limit and keeps every shown job's progress and time left.
    #[test]
    fn tray_tip_fits() {
        let r = |t: &str| (t.to_string(), "  42%  |  about 6 min left".to_string());
        assert_eq!(fit_tip(&[r("Creating a.sloot")], 0, 127), "Creating a.sloot  42%  |  about 6 min left");
        assert_eq!(fit_tip(&[r("Creating a.sloot")], 2, 127), "Creating a.sloot  42%  |  about 6 min left\n2 more waiting");
        let long = format!("Creating {}.sloot", "x".repeat(150));
        let t = fit_tip(&[r(&long)], 3, 127);
        assert!(t.encode_utf16().count() <= 127, "{t}");
        assert!(t.contains("...  42%  |  about 6 min left\n3 more waiting"), "{t}");
        let many: Vec<_> = (0..8).map(|k| r(&format!("Extracting archive number {k}.sloot"))).collect();
        let t = fit_tip(&many, 5, 127);
        assert!(t.encode_utf16().count() <= 127, "{t}");
        assert!(t.ends_with("waiting") && t.contains("more running"), "{t}");
        assert!(t.lines().filter(|l| l.contains("about 6 min left")).count() >= 1, "{t}");
    }
    /// The profile strings and the runtime knob list are copies of sloot's (knobs.rs); a copy out of step made
    /// fast / normal archives unrecognisable (exp 180). Compared with sloot's source, which ships beside this crate.

    #[test]
    fn warnings_are_said_after_an_ok() {
        let t = |l: &str| vec!["started".to_string(), l.to_string(), "all OK: 4 files".to_string()];
        assert!(notes(&t("sloot: 1 damaged shards rebuilt from the recovery record (in memory; `sloot repair` fixes the file)")).contains("use Repair"));
        assert!(notes(&t("sloot: the recovery record itself is damaged (`sloot repair` rewrites it)")).contains("use Repair"));
        assert!(notes(&t("sloot: 3 extra bytes before the recovery record; the archive was put back in place from it")).contains("use Repair"));
        assert_eq!(notes(&t("recovery record added: 5.0%")), "");
        assert_eq!(notes(&t("sloot: skipping link a/b")), "");
        assert_eq!(notes(&t("sloot: 2 of 5 links were not made")), "\n2 of 5 links were not made");
        let many: Vec<String> = (0..5).map(|i| format!("sloot: note {i}")).collect();
        assert_eq!(notes(&many), "\nnote 0\nnote 1\nnote 2\nand 2 more notes");
    }

    #[test]
    fn left_out_note() {
        let s = vec!["link \\\\?\\C:\\a\\junc".to_string(), "/dev/x/fifo (not a regular file)".to_string()];
        let n = left_out(&s);
        assert!(n.contains("Not stored: 2 links or special files (junc, fifo)"), "{n}");
    }

    #[test]
    fn queue_runs_without_frames() {
        // a program that does not exist: each job fails at once, and the next one starts from the job's own thread
        // (no UI frames, as while the app is in the tray)
        let ctx = egui::Context::default();
        set_at_once(1);
        let exe = PathBuf::from("no-such-sloot-program-for-the-test");
        let mk = || {
            let j: JobRef = Arc::new(Mutex::new(Job::new(&ctx, "t".into(), JobTag::Test, exe.clone(), Cmd { args: vec![], env: vec![] }, false, None)));
            track(&j);
            j
        };
        let (a, b, c, d) = (mk(), mk(), mk(), mk());
        // the third is taken out of the queue before it starts
        job_lock(&c).cancel();
        pump_queue();
        let t0 = Instant::now();
        while [&a, &b, &d].iter().any(|j| job_lock(j).finish().is_none()) {
            assert!(t0.elapsed() < Duration::from_secs(20), "the queue stalled");
            std::thread::sleep(Duration::from_millis(20));
        }
        for j in [&a, &b, &d] {
            let f = job_lock(j).finish().unwrap();
            assert!(!f.ok && !f.cancelled && f.message.contains("cannot run"), "{}", f.message);
        }
        let f = job_lock(&c).finish().unwrap();
        assert!(f.cancelled);
        assert!(!job_lock(&c).running() && !job_lock(&c).waiting());
    }

    /// The test chained after creating an encrypted archive gets the password it was made with (it used to run
    /// without one and always failed); without a password none is passed on. A job set aside counts as behind the
    /// main window until Show brings it back.
    #[test]
    fn chained_test_keeps_the_password_and_aside_comes_back() {
        let ctx = egui::Context::default();
        let exe = PathBuf::from("no-such-sloot-program-for-the-test");
        let has = |c: &Cmd, want: &str| c.env.iter().any(|(k, v)| *k == "SLOOT_PASSWORD" && v.as_str() == want);
        let made_with = |env: Vec<(&'static str, Secret)>| {
            let mut j = Job::new(&ctx, "c".into(), JobTag::Test, exe.clone(), Cmd { args: vec![], env }, false, None);
            j.launch();
            j
        };
        let mut j = made_with(pw_env(Some("pw 1")));
        assert_eq!(j.password(), Some("pw 1"));
        assert!(has(&test_cmd(Path::new("a.sloot"), j.password()), "pw 1"));
        let k = made_with(pw_env(None));
        assert_eq!(k.password(), None);
        assert!(has(&test_cmd(Path::new("a.sloot"), k.password()), NO_PASSWORD));
        assert!(!j.behind());
        j.aside = true;
        assert!(j.behind() && !j.background, "aside hides the window but keeps the priority");
        j.set_background(false);
        assert!(!j.behind(), "Show brings it back");
    }

    /// Left-out paths go before `--`, one `--exclude=` each, and nothing is added without them.
    #[test]
    fn create_command_leaves_out_paths() {
        let a = |c: &Cmd| c.args.iter().map(|s| s.to_string_lossy().into_owned()).collect::<Vec<_>>().join(" ");
        let mut o = NewOpts { profile: "normal".into(), ..NewOpts::default() };
        assert_eq!(a(&create_cmd(Path::new("o.sloot"), &[PathBuf::from("dir")], &o)), "a -p normal -- o.sloot dir");
        o.exclude = vec![PathBuf::from("dir/sub"), PathBuf::from("dir/a b.txt")];
        assert_eq!(a(&create_cmd(Path::new("o.sloot"), &[PathBuf::from("dir")], &o)), "a -p normal --exclude=dir/sub --exclude=dir/a b.txt -- o.sloot dir");
        o.comment = "hello\nworld".into();
        o.comment_file = Some(PathBuf::from("c.txt"));
        assert_eq!(a(&create_cmd(Path::new("o.sloot"), &[PathBuf::from("dir")], &o)), "a -p normal --comment-file=c.txt --exclude=dir/sub --exclude=dir/a b.txt -- o.sloot dir");
    }

    /// The choices of the Files and Archive tabs become sloot options before `--`; update and versions only go with an archive
    /// that is added to, which keeps its own profile, encryption and stored knobs.
    #[test]
    fn create_command_takes_more_options() {
        let a = |c: &Cmd| c.args.iter().map(|s| s.to_string_lossy().into_owned()).collect::<Vec<_>>().join(" ");
        let env = |c: &Cmd, k: &str| c.env.iter().find(|(n, _)| *n == k).map(|(_, v)| v.as_str().to_string());
        let mut o = NewOpts {
            profile: "high".into(),
            exclude_names: vec!["Thumbs.db".into(), "*.tmp".into()],
            include: vec!["*.pdf".into()],
            newer: "7d".into(),
            older: " ".into(),
            links: "skip".into(),
            streams: true,
            atime: true,
            volume: "700M".into(),
            newest_time: true,
            move_files: true,
            update: "sync".into(),
            versions: 3,
            knobs: "tables=512, threads=4,solid=64".into(),
            ..NewOpts::default()
        };
        let c = create_cmd(Path::new("o.sloot"), &[PathBuf::from("d")], &o);
        assert_eq!(
            a(&c),
            "a -p high --exclude-name=Thumbs.db --exclude-name=*.tmp --include=*.pdf --newer=7d --links=skip --volume=700M --streams --atime --archive-time=newest --move -- o.sloot d"
        );
        assert_eq!(env(&c, "SLOOT_KNOBS").as_deref(), Some("tables=512,threads=4,solid=64"));
        assert_eq!(env(&c, "SLOOT_PASSWORD"), None);
        // adding to an archive: no profile, only the knobs of this run; no typed password is said so
        o.add_to_existing = true;
        o.volume.clear();
        o.cipher = "chacha".into();
        let c = create_cmd(Path::new("o.sloot"), &[PathBuf::from("d")], &o);
        assert_eq!(
            a(&c),
            "a --exclude-name=Thumbs.db --exclude-name=*.tmp --include=*.pdf --newer=7d --links=skip --streams --atime --archive-time=newest --move --update=sync --versions=3 -- o.sloot d"
        );
        assert_eq!(env(&c, "SLOOT_KNOBS").as_deref(), Some("threads=4,solid=64"));
        assert_eq!(env(&c, "SLOOT_PASSWORD").as_deref(), Some(NO_PASSWORD));
        // a typed password keeps -e, so sloot refuses an archive that is not encrypted
        o.password = Secret::from("pw".to_string());
        let c = create_cmd(Path::new("o.sloot"), &[PathBuf::from("d")], &o);
        assert!(a(&c).starts_with("a -e=chacha --show-names ") && env(&c, "SLOOT_PASSWORD").as_deref() == Some("pw"));
        o.add_to_existing = false;
        assert!(a(&create_cmd(Path::new("o.sloot"), &[], &o)).starts_with("a -p high -e=chacha --show-names "));
        // update and versions mean nothing for a new archive
        assert!(!a(&create_cmd(Path::new("o.sloot"), &[], &o)).contains("--update"));
        assert_eq!(runtime_knobs("tables=1, solid=4,threads=2,,x"), "solid=4,threads=2");
        assert_eq!(runtime_knobs(""), "");
        let mut c = extract_cmd(Path::new("x.sloot"), Path::new("out"), None);
        c.insert_option("--overwrite=skip");
        assert_eq!(a(&c), "x --overwrite=skip -- x.sloot out");
    }

    #[test]
    fn edit_commands() {
        let a = |c: &Cmd| c.args.iter().map(|s| s.to_string_lossy().into_owned()).collect::<Vec<_>>().join(" ");
        let arc = Path::new("x.sloot");
        assert_eq!(a(&add_cmd(arc, &[PathBuf::from("f"), PathBuf::from("d")], Some("high"), None)), "a -p high -- x.sloot f d");
        assert_eq!(a(&add_cmd(arc, &[PathBuf::from("f")], None, Some("pw"))), "a -- x.sloot f");
        assert_eq!(add_cmd(arc, &[], None, Some("pw")).env[0].1.as_str(), "pw");
        assert_eq!(a(&remove_cmd(arc, &["a/b".into(), "c/".into()], None, false)), "rm -- x.sloot a/b c/");
        assert_eq!(a(&remove_cmd(arc, &["a".into()], None, true)), "rm --purge -- x.sloot a");
        assert_eq!(a(&rr_cmd(arc, 3, None)), "rr x.sloot 3");
        assert_eq!(a(&encrypt_cmd(arc, "aes256", true, "pw")), "encrypt -e=aes256 --show-names x.sloot");
        assert_eq!(a(&encrypt_cmd(arc, "chacha", false, "pw")), "encrypt -e=chacha x.sloot");
        assert_eq!(a(&decrypt_cmd(arc, "pw")), "decrypt x.sloot");
        assert_eq!(decrypt_cmd(arc, "pw").env, vec![("SLOOT_PASSWORD", Secret::from("pw".to_string()))]);
        assert_eq!(profile_name(None), None);
        assert_eq!(profile_name(Some(5)), Some("ultra"));
    }

    use super::*;

    #[test]
    fn progress_fields() {
        let f = fields("59.8%  1.20 MB/2.00 MB  238.6 KB/s  ratio 4.240  0:05 elapsed, ETA 1:02:03");
        assert_eq!(f, Fields { sizes: Some("1.20 MB of 2.00 MB".into()), speed: Some("238.6 KB/s".into()), ratio: Some("4.240".into()), eta: Some(3723.0), ..Default::default() });
        // exp 179: the stage of a line, and sloot's sizes back as bytes
        let l = "| archiving a.sloot  coding block 34 of 292   76.4%  59.07 MB/77.30 MB  1.12 MB/s  0:33 elapsed, ETA 0:09  | 22 blocks: 10 numbers";
        assert_eq!(parse_phase(l), "coding block 34 of 292");
        let l = "| archiving a.sloot  coding   5.0%  1.00 MB/20.00 MB  1.12 MB/s  0:33 elapsed, ETA 0:09  | text 2MB 5%";
        assert_eq!(parse_phase(l), "");
        assert_eq!(bytes_of("2.74 GB"), Some(2.74e9));
        assert_eq!(bytes_of("512.0 KB/s"), Some(512e3));
        assert_eq!(dsize(3.12e9), "3.12 GB");
        // exp 179: average speed and bits per byte
        let f = fields("59.8%  1.20 MB/2.00 MB  238.6 KB/s  avg 180.0 KB/s  bpb 2.91 avg 3.05  ratio 4.240  0:05 elapsed, ETA 1:02:03");
        assert_eq!(f.speed.as_deref(), Some("238.6 KB/s"));
        assert_eq!(f.avg.as_deref(), Some("180.0 KB/s"));
        assert_eq!(f.bpb.as_deref(), Some("3.05"));
        assert_eq!(f.sizes.as_deref(), Some("1.20 MB of 2.00 MB"));
        assert_eq!(fields("0.0%  0 B/100.00 MB  0 B/s  0:01 elapsed, ETA -").eta, None);
        assert_eq!(clock_secs("164577:23:48"), Some(592478628.0));
    }

    #[test]
    fn closing_lines_are_readable() {
        let s = summary("archived 1200 files, 8 folders: 1130000000 -> 220000000 bytes  ratio 5.136  3 blocks, 0 duplicate bytes skipped, AES-256  12.0 s");
        assert_eq!(s, "Archived 1,200 files, 8 folders\n1.13 GB -> 220.0 MB (-910.0 MB)\nRatio: 5.136 (19.5%)\nSaved: 910,000,000 bytes\n3 blocks, AES-256");
        let s = summary("added 1 files, 0 folders: 10 -> 300 bytes  ratio 0.033  1 blocks, 5 duplicate bytes skipped  0.0 s");
        assert_eq!(s, "Added 1 file, 0 folders\n10 B -> 300 B (+290 B)\nRatio: 0.033 (3000.0%)\n1 block, 5 B of duplicates skipped");
        assert_eq!(summary("unpacked 2 files, 1 folders, 5376056 bytes to C:\\out  3.0 s"), "Unpacked 2 files, 1 folder (5.4 MB)\nto C:\\out");
        assert_eq!(summary("all OK: 2 files, 1 folders, 5376056 bytes  3.0 s"), "All OK: 2 files, 1 folder (5.4 MB)");
        assert_eq!(summary("compacted: 2000000 -> 1000000 bytes"), "Compacted\n2.0 MB -> 1.0 MB (-1.0 MB)");
        assert_eq!(summary("removed 3 entries"), "removed 3 entries");
    }

    #[test]
    fn warm_up_stage() {
        let l = "| archiving a.sloot  warming up (1 thread, then 4)    8.2%  8.20 MB/100.00 MB  620.0 KB/s  0:13 elapsed, ETA -  | text 52.39MB warming up 8%";
        assert_eq!(warming(&parse_phase(l)), Some(4));
        assert_eq!(parse_progress(l).unwrap().0, 8.2);
        assert_eq!(warming("coding block 3 of 9"), None);
        assert_eq!(warming(""), None);
    }

    #[test]
    fn parses_real_progress_line() {
        let l = "| archiving plain.sloot  0 embedded streams  100.0%  52.5 KB/52.5 KB  209.7 KB/s  0:00 elapsed, ETA -  | ";
        let (p, s, a) = parse_progress(l).unwrap();
        assert_eq!(p, 100.0);
        assert_eq!(s, "100.0%  52.5 KB/52.5 KB  209.7 KB/s  0:00 elapsed, ETA -");
        assert_eq!(a, "0 embedded streams");
        let l = "/ archiving big.sloot  unwrapping formats: 1.20 GB of 3.00 GB    0.0%  0 B/3.00 GB  0 B/s  2:10 elapsed, ETA -  | ";
        assert_eq!(parse_progress(l).unwrap().2, "unwrapping formats: 1.20 GB of 3.00 GB");
        let l = "- archiving big.sloot  coding    0.0%  0 B/3.00 GB  0 B/s  0:01 elapsed, ETA -  | ";
        assert_eq!(parse_progress(l).unwrap().2, "");
        let dot = char::from_u32(0xB7).unwrap();
        let l = format!("/ compressing a  coding   12.3%  1.20 MB/9.80 MB  45.1 KB/s  0:26 elapsed, ETA 3:10  | cm 12% {dot} ppm 100%");
        let (p, _, a) = parse_progress(&l).unwrap();
        assert_eq!(p, 12.3);
        assert_eq!(a, "cm 12%, ppm 100%");
        // build 60+: recent speed and the live ratio before the times
        let l = "| compressing e8  1 embedded streams   59.8%  1.20 MB/2.00 MB  238.6 KB/s  ratio 4.240  0:05 elapsed, ETA 0:04  | fast 1.87MB 60%";
        let (p, s, a) = parse_progress(l).unwrap();
        assert_eq!(p, 59.8);
        assert_eq!(s, "59.8%  1.20 MB/2.00 MB  238.6 KB/s  ratio 4.240  0:05 elapsed, ETA 0:04");
        assert_eq!(a, "fast 1.87MB 60%");
    }

    #[test]
    fn fraction_of_a_status_line() {
        assert_eq!(status_fraction("unpacking a.sloot  block 2 of 9  12.5%  1.20 MB/9.60 MB  3.0 MB/s"), Some(0.125));
        assert_eq!(status_fraction("unpacking a.sloot  reading index"), None);
        // a percentage in the archive's name or in the activity is not the progress
        assert_eq!(status_fraction("| unpacking Report 50%.sloot  block 1 of 4  2.0%  1.0 MB/50 MB  1.0 MB/s  0:01 elapsed, ETA 0:49  | cm 90%"), Some(0.02));
    }

    #[test]
    fn profiles_and_knobs() {
        assert!(PROFILES.iter().map(|p| p.0).eq(crate::header::PROFILES));
        assert!(valid_knobs("tables=512,threads=2") && !valid_knobs("tables=x") && !valid_knobs("tbmax=22") && valid_knobs(""));
        assert_eq!(known_knobs("tbmax=22,pieces=4"), "pieces=4");
    }

    #[test]
    fn eta_tracker_tracks_steady_slowdown_and_speed_change() {
        let mut tr = EtaTracker::default();
        // Steady 1%/sec -> at t=10s, pct=10%, remaining should be ~90s
        for s in 0..=10 {
            let _ = tr.update(s as f64, s as f32, Some((100 - s) as f64), false);
        }
        let e10 = tr.update(10.0, 10.0, Some(90.0), false).unwrap();
        assert!((e10 - 90.0).abs() < 5.0, "expected ~90s, got {e10}");
        // Paused: returns exact countdown without drifting
        assert_eq!(tr.update(10.0, 10.0, Some(90.0), true), Some(e10));
        // Speed change + 4x slowdown (CLI says 300s): adapts quickly within a few ticks
        tr.on_speed_change(11.0);
        let mut e = e10;
        for s in 11..=16 {
            e = tr.update(s as f64, 10.0 + (s - 10) as f32 * 0.25, Some(300.0), false).unwrap();
        }
        assert!(e > 220.0, "expected rapid adaptation toward 300s, got {e}");
    }
}
