//! "New archive" window, in tabs: General (files and folders, output file, profile, password, CPU and memory),
//! Files and Archive (`new_more`), Advanced (the knobs).

use crate::archive;
use crate::cli::{self, NewOpts, Secret};
use crate::knob_help::{self, Kind};
use crate::new_more::{self, IfExists, More};
use crate::power::WhenDone;
use crate::settings::{Preset, Settings};
use crate::style;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, channel};

const CIPHERS: [(&str, &str); 7] = [
    ("AES-256", "aes256"),
    ("XChaCha20", "chacha"),
    ("Twofish", "twofish"),
    ("Serpent", "serpent"),
    ("Camellia", "camellia"),
    ("Threefish", "threefish"),
    ("AES-256 + XChaCha20", "cascade"),
];
const RECOVERY: [(&str, &str); 5] = [("off", ""), ("1%", "1"), ("3%", "3"), ("5%", "5"), ("10%", "10")];

/// The window's width. Every row of every tab fits in it (`layout_tests`): nothing is cut off.
pub const WINDOW_W: f32 = 760.0;
/// Between the list and the settings, and room for the settings' scroll bar.
const GAP: f32 = 10.0;
const SCROLL_BAR: f32 = 0.0;
/// The list of files is never narrower than this (its row of buttons). The settings beside it are as wide as they
/// need (measured as they are drawn: `settings_w`), the list has the rest.
const MIN_LIST_W: f32 = 340.0;
/// The width of Save and Delete.
const PRESET_BUTTON: f32 = 58.0;
/// Its height. The list of files is as high as the page; the settings beside it scroll if needed.
const WINDOW_H: f32 = 512.0;
/// The list is never lower than this (a window made small scrolls instead).
const MIN_LIST_H: f32 = 200.0;

/// The solid block sizes offered.
const BLOCK_SIZES: [(i64, &str); 8] = [(1, "1 MB"), (4, "4 MB"), (16, "16 MB"), (64, "64 MB"), (256, "256 MB"), (1024, "1 GB"), (4096, "4 GB"), (16384, "16 GB")];


const PRIORITIES: [(&str, &str, &str); 3] = [("Normal", "normal", ""), ("Low", "low", "Keeps the PC responsive"), ("Lowest", "idle", "Runs only in the background")];

/// Width and height of the cells in front of a row of the list.
const CELL: f32 = 16.0;
/// How far a folder's contents are set in.
const INDENT: f32 = 14.0;

/// A triangle button that points right (closed) or down (open).
fn arrow_button(ui: &mut egui::Ui, open: bool) -> egui::Response {
    let (rect, r) = ui.allocate_exact_size(egui::vec2(CELL, CELL), egui::Sense::click());
    let color = if r.hovered() { ui.visuals().strong_text_color() } else { ui.visuals().text_color() };
    let (c, h) = (rect.center(), 4.5);
    let pts = if open {
        vec![c + egui::vec2(-h, -h * 0.6), c + egui::vec2(h, -h * 0.6), c + egui::vec2(0.0, h * 0.8)]
    } else {
        vec![c + egui::vec2(-h * 0.6, -h), c + egui::vec2(-h * 0.6, h), c + egui::vec2(h * 0.8, 0.0)]
    };
    ui.painter().add(egui::Shape::convex_polygon(pts, color, egui::Stroke::NONE));
    r
}

/// A cross button.
fn remove_button(ui: &mut egui::Ui) -> egui::Response {
    let (rect, r) = ui.allocate_exact_size(egui::vec2(CELL, CELL), egui::Sense::click());
    let color = if r.hovered() { ui.visuals().strong_text_color() } else { ui.visuals().weak_text_color() };
    let (c, h) = (rect.center(), 4.0);
    let stroke = egui::Stroke::new(1.6, color);
    ui.painter().line_segment([c + egui::vec2(-h, -h), c + egui::vec2(h, h)], stroke);
    ui.painter().line_segment([c + egui::vec2(-h, h), c + egui::vec2(h, -h)], stroke);
    r
}

/// What a click in the list of inputs asks for (done after the list is drawn).
#[derive(Default)]
struct ListAction {
    remove: Option<usize>,
    toggle: Option<PathBuf>,
    open: Option<PathBuf>,
}

/// The most rows an opened folder shows.
const SHOWN_IN_FOLDER: usize = 300;

/// What a folder holds: (path, is a folder), folders first, then by name. A folder that cannot be read is empty here
/// (sloot reports it when packing).
fn read_folder(p: &Path) -> Vec<(PathBuf, bool)> {
    let mut v: Vec<(PathBuf, bool)> = std::fs::read_dir(p).map(|rd| rd.flatten().map(|e| (e.path(), e.path().is_dir())).collect()).unwrap_or_default();
    let key = |p: &Path| p.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| key(&a.0).cmp(&key(&b.0))));
    v
}

/// What this PC offers, found by running sloot (`sloot cpus`).
#[derive(Default, Clone, Copy)]
struct Info {
    /// performance / efficiency / low power efficiency cores (0 = none of that kind)
    p: u32,
    e: u32,
    lpe: u32,
}

impl Info {
    fn hybrid(&self) -> bool {
        [self.p, self.e, self.lpe].iter().filter(|&&n| n > 0).count() >= 2
    }
}

/// What `sloot mem` says of this run (bytes).
#[derive(Clone, Debug, PartialEq)]
struct MemEstimate {
    /// this run, packing and unpacking
    run: u64,
    run_unpack: u64,
    /// one thread: what unpacking needs on any machine
    least: u64,
    /// the threads it counts
    cores: u64,
}

impl MemEstimate {
    /// From sloot's line for programs: `mem run <b> runun <b> pack <b> unpack <b> cores <n>`.
    fn parse(line: &str) -> Option<MemEstimate> {
        let w: Vec<&str> = line.split_whitespace().collect();
        let num = |k: usize, name: &str| (w.get(k - 1) == Some(&name)).then(|| w.get(k).and_then(|v| v.parse::<u64>().ok())).flatten();
        if w.first() != Some(&"mem") {
            return None;
        }
        Some(MemEstimate { run: num(2, "run")?, run_unpack: num(4, "runun")?, least: num(6, "pack")?.max(num(8, "unpack")?), cores: num(10, "cores")? })
    }
}

/// The files under `inputs` (less `exclude`) and their bytes.
fn count_files(inputs: &[PathBuf], exclude: &[PathBuf]) -> (u64, u64) {
    fn walk(p: &Path, skip: &[PathBuf], n: &mut (u64, u64)) {
        if skip.iter().any(|s| s == p) {
            return;
        }
        let Ok(m) = std::fs::symlink_metadata(p) else { return };
        if m.is_file() {
            n.0 += 1;
            n.1 += m.len();
        } else if m.is_dir() {
            for e in std::fs::read_dir(p).into_iter().flatten().flatten() {
                walk(&e.path(), skip, n);
            }
        }
    }
    let mut n = (0, 0);
    for p in inputs {
        walk(p, exclude, &mut n);
    }
    n
}

/// The most memory this run takes (`sloot mem`): the profile, its knobs (with the thread count) and the kind of core
/// chosen; the files are not looked at.
fn mem_estimate(exe: &Path, profile: &str, knobs: &str, cores: &str) -> Option<MemEstimate> {
    let mut c = std::process::Command::new(exe);
    c.args(["mem", profile]);
    if !knobs.is_empty() {
        c.env("SLOOT_KNOBS", knobs);
    }
    if matches!(cores, "p" | "e" | "lpe") {
        c.env("SLOOT_CORES", cores);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    let o = c.output().ok()?;
    let out = String::from_utf8_lossy(&o.stdout);
    MemEstimate::parse(out.lines().find(|l| l.starts_with("mem run "))?)
}

/// Memory choices (exp 183): the knob `tables` (largest model table, MB) of the context-mixing profiles.
const MEM_CHOICES: &[(&str, i64)] = &[("Default (2 GB)", 0), ("Large (8 GB)", 8192), ("Medium (4 GB)", 4096), ("Small (1 GB)", 1024), ("Tiny (256 MB)", 256)];

/// Largest solid block (MB) that fits inside `limit_mb` for an LZ profile (`0` = no limit).
fn max_lz_block_mb(pname: &str, limit_mb: i64) -> Option<i64> {
    if limit_mb <= 0 || !matches!(pname, "fastest" | "fast" | "normal") {
        return None;
    }
    let avail = (limit_mb - 256).max(limit_mb / 2);
    let long_range = !matches!(pname, "fastest");
    let fits = |mb: i64| -> bool {
        let far = if long_range { (mb.max(1) as u64).next_power_of_two().min(1024) as i64 } else { 0 };
        3 * mb + far + 256 <= avail
    };
    let (mut lo, mut hi, mut best) = (1i64, 16384i64, 1i64);
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        if fits(mid) {
            best = mid;
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    Some(best)
}

/// Largest `BLOCK_SIZES` entry (MB) that fits inside `max_mb`.
fn fit_block_choice(max_mb: i64) -> i64 {
    BLOCK_SIZES.iter().map(|s| s.0).filter(|&mb| mb <= max_mb).max().unwrap_or(1)
}

/// Memory choices of the LZ profiles (fastest, fast, normal), which have no large tables: the knob `memory_limit` (MB),
/// the most this run may use (parallel work is paced and blocks shrink if needed to fit).
const LIMIT_CHOICES: &[(&str, i64)] = &[("No limit", 0), ("16 GB", 16384), ("8 GB", 8192), ("4 GB", 4096), ("2 GB", 2048), ("1 GB", 1024)];

fn gather(exe: &Path) -> Info {
    let mut i = Info::default();
    let mut c = std::process::Command::new(exe);
    c.arg("cpus");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    if let Ok(o) = c.output() {
        // cpus 20 p=16 e=4 lpe=0
        for w in String::from_utf8_lossy(&o.stdout).split_whitespace() {
            let num = |k: &str| w.strip_prefix(k).and_then(|v| v.parse::<u32>().ok());
            if let Some(n) = num("p=") {
                i.p = n;
            } else if let Some(n) = num("e=") {
                i.e = n;
            } else if let Some(n) = num("lpe=") {
                i.lpe = n;
            }
        }
    }
    i
}

pub enum Outcome {
    Open,
    Cancel,
    Start,
}

/// The pages of the window.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Tab {
    General,
    Files,
    Archive,
    Advanced,
}

/// One archive the form makes (one per input with "One archive per file or folder").
#[derive(Clone, Debug, PartialEq)]
pub struct Target {
    pub out: PathBuf,
    pub inputs: Vec<PathBuf>,
    /// what is left out below these inputs
    pub exclude: Vec<PathBuf>,
    /// the archive is there and files are added to it (else a new one is made, replacing one that is there)
    pub add: bool,
}

/// `a` and `b` name the same file (letter case does not count on Windows).
fn same_name(a: &Path, b: &Path) -> bool {
    if cfg!(windows) { a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase() } else { a == b }
}

pub struct NewArchive {
    pub inputs: Vec<PathBuf>,
    /// Files and folders below the inputs that are left out of the archive.
    pub excluded: Vec<PathBuf>,
    /// Folders opened in the list of inputs, and what they hold (read when first opened).
    open: HashSet<PathBuf>,
    kids: HashMap<PathBuf, Vec<(PathBuf, bool)>>,
    pub output: String,
    out_touched: bool,
    profile: usize,
    password: Secret,
    /// The password typed again (the row appears once the password field has text).
    password2: Secret,
    show_password: bool,
    cipher: usize,
    hide_names: bool,
    recovery: usize,
    comment: String,
    comment_open: bool,
    comment_just_opened: bool,
    comment_draft: String,
    knobs: String,
    threads: u32,
    /// Show the knobs of every profile, not only the chosen one's.
    all_knobs: bool,
    error: Option<String>,
    priority: String,
    cores: String,
    preset_name: String,
    info: Option<Info>,
    info_rx: Option<Receiver<Info>>,
    exe: Option<PathBuf>,
    /// The memory estimate shown, what it was made for, and the one being made.
    mem: Option<MemEstimate>,
    mem_key: String,
    /// The files chosen and their bytes (counted on a thread of their own when the list changes, not with the memory).
    count: Option<(u64, u64)>,
    count_key: String,
    count_rx: Option<Receiver<(String, (u64, u64))>>,
    mem_rx: Option<Receiver<(String, Option<MemEstimate>)>>,
    /// Where the window opens: over the main window.
    pos: Option<egui::Pos2>,
    /// This dialog's own window (a new one each time: see `ui`).
    vid: u64,
    /// The Files and Archive tabs' choices, and whether "one archive each" was on in the last frame (the output field then
    /// holds a folder)
    pub more: More,
    each_was: bool,
    tab: Tab,
    /// The height of the page under the tabs (the list of files fills it).
    page_h: f32,
    /// How much wider than its room the list of the General tab was (`layout_tests`).
    used: f32,
    /// The width the settings of the General tab took when last drawn: the list has the rest of the page.
    settings_w: f32,
    /// Content height and available height of the settings scroll area (`layout_tests`).
    settings_h: f32,
    settings_room: f32,
    /// Widths of the choice boxes of the General tab (`layout_tests`).
    combo_w: f32,
    cpu_w: f32,
    cores_w: f32,
    /// A row of its settings: a name and a box. None is wider (`layout_tests`).
    row_w: f32,
    /// The archives to make, worked out when Create was clicked
    pub planned: Vec<Target>,
    /// Test the created archive automatically once compressing finishes.
    pub test_after: bool,
}

impl NewArchive {
    pub fn new(s: &Settings, inputs: Vec<PathBuf>, exe: Option<PathBuf>) -> NewArchive {
        let (tx, rx) = channel();
        let exe_kept = exe.clone();
        let info_rx = exe.map(|exe| {
            std::thread::spawn(move || {
                let _ = tx.send(gather(&exe));
            });
            rx
        });
        let mut n = NewArchive {
            inputs: Vec::new(),
            excluded: Vec::new(),
            open: HashSet::new(),
            kids: HashMap::new(),
            output: String::new(),
            out_touched: false,
            profile: 0,
            password: Secret::default(),
            password2: Secret::default(),
            show_password: false,
            cipher: 0,
            hide_names: true,
            recovery: 0,
            comment: String::new(),
            comment_open: false,
            comment_just_opened: false,
            comment_draft: String::new(),
            knobs: String::new(),
            threads: 0,
            all_knobs: false,
            error: None,
            priority: "low".into(),
            cores: "all".into(),
            preset_name: String::new(),
            info: None,
            info_rx,
            exe: exe_kept,
            mem: None,
            mem_key: String::new(),
            count: None,
            count_key: String::new(),
            count_rx: None,
            mem_rx: None,
            pos: None,
            more: More::default(),
            each_was: false,
            tab: Tab::General,
            test_after: false,
            page_h: WINDOW_H - 104.0,
            used: 0.0,
            settings_w: 280.0,
            settings_h: 0.0,
            settings_room: 0.0,
            combo_w: 200.0,
            cpu_w: 80.0,
            cores_w: 140.0,
            row_w: 0.0,
            planned: Vec::new(),
            vid: {
                static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            },
        };
        n.apply(&s.last());
        n.add(inputs);
        if n.output.is_empty() && !s.last_dir.is_empty() {
            n.output = PathBuf::from(&s.last_dir).join(format!("archive.{}", archive::EXT)).display().to_string();
        }
        n
    }

    /// Add files or folders (from a dialog or a drop). The output name follows the first item until it is edited.
    pub fn add(&mut self, paths: Vec<PathBuf>) {
        for p in paths {
            if !self.inputs.contains(&p) {
                self.inputs.push(p);
            }
        }
        if !self.out_touched
            && let Some(first) = self.inputs.first()
        {
            let stem = first.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "archive".into());
            let dir = first.parent().map(Path::to_path_buf).unwrap_or_default();
            self.output = if self.more.each { dir.display().to_string() } else { dir.join(format!("{}.{}", stem, archive::EXT)).display().to_string() };
        }
    }

    /// "One archive per file or folder" was turned on or off: the output field holds a folder for it, and an
    /// archive's path without it.
    fn each_toggled(&mut self) {
        let cur = PathBuf::from(self.output.trim());
        if self.more.each {
            if archive::is_archive(&cur)
                && let Some(d) = cur.parent().filter(|d| !d.as_os_str().is_empty())
            {
                self.output = d.display().to_string();
            }
        } else if !cur.as_os_str().is_empty() && cur.is_dir() {
            let stem = self.inputs.first().and_then(|f| f.file_stem()).map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "archive".into());
            self.output = cur.join(format!("{stem}.{}", archive::EXT)).display().to_string();
        }
    }

    /// What the computer does when every job is done (chosen on the Archive tab).
    pub fn when_done(&self) -> WhenDone {
        self.more.when_done
    }

    /// The command options for one of the archives planned.
    pub fn opts_for(&self, t: &Target) -> NewOpts {
        let mut o = self.opts();
        self.more.apply(&mut o);
        o.exclude = t.exclude.clone();
        o.add_to_existing = t.add;
        o
    }

    /// The archives to make, named with the local time `now`; an error says what stops it. (Reads the disk: called
    /// when Create is clicked.)
    pub fn plan(&self, now: (u32, u32, u32, u32, u32, u32)) -> Result<Vec<Target>, String> {
        let m = &self.more;
        let mut v: Vec<Target> = Vec::new();
        if m.each {
            let dir = PathBuf::from(self.output.trim());
            for input in &self.inputs {
                let name = new_more::each_name(input, m.keep_ext).ok_or_else(|| format!("{} has no name to give its archive.", input.display()))?;
                let out = new_more::dated(&dir.join(name), m.date, now);
                if let Some(t) = v.iter().find(|t| same_name(&t.out, &out)) {
                    let hint = if m.keep_ext { "Rename one of them." } else { "Tick \"Keep the extension\" on the Archive tab." };
                    return Err(format!("{} and {} would make the same archive, {}. {hint}", t.inputs[0].display(), input.display(), style::file_name(&out)));
                }
                let exclude = self.excluded.iter().filter(|x| x.starts_with(input)).cloned().collect();
                v.push(Target { out, inputs: vec![input.clone()], exclude, add: false });
            }
        } else {
            v.push(Target { out: new_more::dated(&self.output_path(), m.date, now), inputs: self.inputs.clone(), exclude: self.excluded.clone(), add: false });
        }
        let split = !m.volume().is_empty();
        for t in &mut v {
            let name = style::file_name(&t.out);
            if t.inputs.iter().any(|i| same_name(i, &t.out)) {
                return Err("The archive cannot be one of the files to add.".into());
            }
            if t.out.is_dir() {
                return Err(format!("{} is a folder: choose another name for the archive.", t.out.display()));
            }
            if new_more::parts_exist(&t.out) {
                return Err(format!("A split archive named {name} is already there (its parts). Choose another name, or delete its parts first."));
            }
            let exists = t.out.exists();
            if exists && split {
                return Err(format!("{name} is already there. A split archive is always made new: choose another name, or delete it first."));
            }
            t.add = exists && m.if_exists != IfExists::Replace;
            if t.add && !archive::probe(&t.out).folder {
                return Err(format!("{name} is not an archive files can be added to. Choose \"Replace it with a new archive\" on the Archive tab, or another name."));
            }
        }
        Ok(v)
    }

    /// Ask before what cannot be undone: replacing archives that are there, deleting the files once archived.
    fn confirm(&self, plan: &[Target]) -> bool {
        let ask = |text: String| {
            rfd::MessageDialog::new()
                .set_title("New archive")
                .set_description(text)
                .set_level(rfd::MessageLevel::Warning)
                .set_buttons(rfd::MessageButtons::YesNo)
                .show()
                == rfd::MessageDialogResult::Yes
        };
        let replaced: Vec<&Target> = plan.iter().filter(|t| !t.add && t.out.exists()).collect();
        let replace_ok = match replaced.len() {
            0 => true,
            1 => ask(format!("{} already exists. Replace it?", replaced[0].out.display())),
            n => {
                let names: Vec<String> = replaced.iter().take(3).map(|t| style::file_name(&t.out)).collect();
                let more = if n > 3 { format!(" and {} more", n - 3) } else { String::new() };
                ask(format!("{n} of the archives already exist ({}{more}). Replace them?", names.join(", ")))
            }
        };
        // an archive added to keeps the profile and stored settings it was made with: say so when they differ from
        // the ones chosen here, before the files are packed another way than asked
        let differs: Vec<String> = plan.iter().filter(|t| t.add).filter_map(|t| self.kept_settings(&t.out)).collect();
        let add_ok = match differs.len() {
            0 => true,
            _ => ask(format!("{}\n\nFiles added to an archive are packed with its own settings. Add them that way?", differs.join("\n"))),
        };
        replace_ok && add_ok && (!self.more.move_files || ask("When the archive is written and tests OK, the files put in it are deleted from the disk. Go on?".into()))
    }

    /// For an archive files are added to: what it was made with, when that is not what is chosen here (None: the
    /// same, or not known).
    fn kept_settings(&self, archive: &Path) -> Option<String> {
        let h = archive::probe(archive);
        let profile = *crate::header::PROFILES.get(h.profile?)?;
        // the stored knobs only, in a fixed order ("tables=512,jpeg=0")
        let stored = |k: &str| {
            let mut v: Vec<String> = crate::header::parse(k)
                .unwrap_or_default()
                .into_iter()
                .filter(|(n, _)| crate::header::STORED.contains(&n.as_str()))
                .map(|(n, v)| format!("{n}={v}"))
                .collect();
            v.sort();
            v.join(",")
        };
        let (had, want) = (stored(&h.knobs), stored(&self.knobs.replace(' ', "")));
        if profile == self.profile_name() && had == want {
            return None;
        }
        let with = |p: &str, k: &str| if k.is_empty() { p.to_string() } else { format!("{p} ({k})") };
        Some(format!("{} was made with {}, not {}.", style::file_name(archive), with(profile, &had), with(self.profile_name(), &want)))
    }

    /// The archive to write, with the extension added when it is missing.
    pub fn output_path(&self) -> PathBuf {
        let p = PathBuf::from(self.output.trim());
        if archive::is_archive(&p) {
            p
        } else {
            let mut s = p.into_os_string();
            s.push(format!(".{}", archive::EXT));
            PathBuf::from(s)
        }
    }

    pub fn profile_name(&self) -> &'static str {
        cli::PROFILES[self.profile].0
    }

    /// The form's settings as a preset (no name).
    pub fn preset(&self) -> Preset {
        Preset {
            name: String::new(),
            profile: self.profile_name().to_string(),
            knobs: self.knobs.trim().to_string(),
            threads: self.threads,
            cipher: CIPHERS[self.cipher].1.to_string(),
            hide_names: self.hide_names,
            rr: RECOVERY[self.recovery].1.to_string(),
            priority: self.priority.clone(),
            cores: self.cores.clone(),
        }
    }

    /// Run at below-normal priority (the job's process class; sloot also sets its own).
    pub fn low_priority(&self) -> bool {
        self.priority != "normal"
    }

    fn apply(&mut self, p: &Preset) {
        // an unknown name (a hand-edited settings file) means Normal
        self.profile = cli::PROFILES.iter().position(|x| x.0 == p.profile).or_else(|| cli::PROFILES.iter().position(|x| x.0 == "normal")).unwrap_or(0);
        self.knobs = p.knobs.clone();
        self.threads = p.threads;
        self.cipher = CIPHERS.iter().position(|c| c.1 == p.cipher).unwrap_or(0);
        self.hide_names = p.hide_names;
        self.recovery = RECOVERY.iter().position(|r| r.1 == p.rr).unwrap_or(0);
        self.priority = if PRIORITIES.iter().any(|x| x.1 == p.priority) { p.priority.clone() } else { "low".into() };
        self.cores = if ["all", "p", "e", "lpe"].contains(&p.cores.as_str()) { p.cores.clone() } else { "all".into() };
    }

    pub fn opts(&self) -> NewOpts {
        NewOpts {
            profile: self.profile_name().to_string(),
            password: self.password.clone(),
            cipher: CIPHERS[self.cipher].1.to_string(),
            hide_names: self.hide_names,
            rr: RECOVERY[self.recovery].1.to_string(),
            comment: self.comment.clone(),
            comment_file: None,
            knobs: self.knobs.clone(),
            threads: self.threads,
            priority: self.priority.clone(),
            cores: self.cores.clone(),
            exclude: self.excluded.clone(),
            ..NewOpts::default()
        }
    }

    /// Check the form; the message is shown in the window.
    fn check(&self) -> Result<(), String> {
        if self.inputs.is_empty() {
            return Err("Add at least one file or folder.".into());
        }
        if !self.password.is_empty() && self.password != self.password2 {
            return Err("The two passwords are not the same.".into());
        }
        if self.output.trim().is_empty() {
            return Err(if self.more.each { "Choose the folder for the archives." } else { "Choose where to save the archive." }.into());
        }
        if !cli::valid_knobs(&self.knobs) {
            return Err("Advanced knobs must look like name=value,name=value (whole numbers).".into());
        }
        self.more.check()?;
        if self.more.each {
            if !Path::new(self.output.trim()).is_dir() {
                return Err("The folder for the archives does not exist.".into());
            }
            return Ok(());
        }
        let out = self.output_path();
        if self.inputs.contains(&out) {
            return Err("The archive cannot be one of the files to add.".into());
        }
        if out.parent().is_some_and(|d| !d.as_os_str().is_empty() && !d.exists()) {
            return Err("The output folder does not exist.".into());
        }
        Ok(())
    }

    pub fn ui(&mut self, ctx: &egui::Context, settings: &mut Settings) -> Outcome {
        if let Some(rx) = &self.info_rx
            && let Ok(i) = rx.try_recv()
        {
            self.info = Some(i);
            self.info_rx = None;
        }
        if self.info_rx.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
        let size = egui::vec2(WINDOW_W, WINDOW_H);
        if self.pos.is_none() {
            // centred over the main window (its outer rectangle, in screen points)
            let main = ctx.input(|i| i.viewport().outer_rect);
            self.pos = Some(main.map_or(egui::pos2(100.0, 60.0), |r| (r.center() - size / 2.0).max(egui::pos2(0.0, 0.0))));
        }
        let vb = egui::ViewportBuilder::default()
            .with_title("sloot-gui - New archive")
            .with_inner_size(size)
            .with_min_inner_size([WINDOW_W, 340.0])
            .with_maximize_button(false)
            .with_position(self.pos.unwrap())
            .with_icon(style::icon());
        let mut outcome = Outcome::Open;
        ctx.show_viewport_immediate(egui::ViewportId::from_hash_of(("sloot-new-archive", self.vid)), vb, |ui, _class| {
            crate::style::fit_tooltips(ui.ctx());
            let ctx = ui.ctx().clone();
            if ctx.input(|i| i.viewport().close_requested()) {
                outcome = Outcome::Cancel;
            }
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                if self.comment_open {
                    self.comment_open = false;
                } else {
                    outcome = Outcome::Cancel;
                }
            }
            let dropped: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).filter(|p| !p.as_os_str().is_empty() && !crate::drag::is_ours(p)).collect());
            if !dropped.is_empty() {
                self.add(dropped);
            }
            self.refresh_mem(&ctx);
            self.panels(ui, settings, &mut outcome);
            self.comment_window(&ctx);
            // Done with: hide the window now. It is removed only on the main window's next frame, which may not come
            // until sloot's first progress line, many seconds later when it is given a lot of files. (A dialog opened
            // again before then gets a window of its own, `vid`, rather than this hidden one.)
            if !matches!(outcome, Outcome::Open) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            }
        });
        outcome
    }

    /// The window's contents: buttons at the bottom, tabs at the top, the tab's page between.
    fn panels(&mut self, ui: &mut egui::Ui, settings: &mut Settings, outcome: &mut Outcome) {
        egui::Panel::bottom("new-buttons").show(ui, |ui| {
            ui.add_space(2.0);
            if let Some(e) = &self.error {
                ui.colored_label(style::ERR, e);
            }
            ui.add_enabled_ui(!self.comment_open, |ui| {
                ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), ui.spacing().interact_size.y), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Cancel").clicked() {
                        *outcome = Outcome::Cancel;
                    }
                    if ui.button("Create").clicked() {
                        match self.check().and_then(|()| self.plan(crate::localtime::local_now())) {
                            Err(e) => {
                                // (shown on the page with the choice that is wrong)
                                if self.more.check().is_err() {
                                    self.tab = Tab::Files;
                                }
                                self.error = Some(e);
                            }
                            Ok(plan) => {
                                if self.confirm(&plan) {
                                    self.error = None;
                                    self.planned = plan;
                                    *outcome = Outcome::Start;
                                }
                            }
                        }
                    }
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        if self.tab == Tab::General {
                            self.file_buttons(ui);
                        }
                        self.mem_bar_ui(ui);
                    });
                });
            });
            ui.add_space(4.0);
        });
        egui::Panel::top("new-tabs").show(ui, |ui| {
            ui.add_space(4.0);
            ui.add_enabled_ui(!self.comment_open, |ui| self.tabs_ui(ui));
            ui.add_space(2.0);
        });
        egui::CentralPanel::default().show(ui, |ui| {
            // (the list of files is as high as the page)
            self.page_h = ui.available_height();
            ui.add_enabled_ui(!self.comment_open, |ui| {
                // (the General tab scrolls its settings itself, beside a list that stays)
                if self.tab == Tab::General {
                    self.form(ui, settings);
                } else {
                    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| self.form(ui, settings));
                }
            });
        });
    }

    fn form(&mut self, ui: &mut egui::Ui, settings: &mut Settings) {
        match self.tab {
            Tab::General => self.general_tab(ui, settings),
            Tab::Files => self.more.files_ui(ui),
            Tab::Archive => self.more.archive_ui(ui),
            Tab::Advanced => self.advanced_tab(ui),
        }
        if self.more.each != self.each_was {
            self.each_was = self.more.each;
            self.each_toggled();
        }
    }

    /// The tabs, along the top.
    fn tabs_ui(&mut self, ui: &mut egui::Ui) {
        let files = self.more.files_summary();
        let archive = self.more.archive_summary();
        ui.horizontal(|ui| {
            for (t, name, changed) in [(Tab::General, "General", &[][..]), (Tab::Files, "Files", &files[..]), (Tab::Archive, "Archive", &archive[..]), (Tab::Advanced, "Advanced", &[][..])] {
                let r = ui.selectable_value(&mut self.tab, t, new_more::tab_title(name, changed));
                if !changed.is_empty() {
                    r.on_hover_text(format!("Changed: {}", changed.join(", ")));
                }
            }
        });
    }

    /// The General tab: what goes in, where, how it is compressed and locked.
    /// The General tab: archive destination across the top, then file list (left) and settings (right).
    fn general_tab(&mut self, ui: &mut egui::Ui, settings: &mut Settings) {
        let top = ui.vertical(|ui| {
            let btn_label = if self.more.each { "Browse..." } else { "Save as..." };
            let tip = if self.more.each { "Choose the folder for the archives" } else { "Choose where to save the archive" };
            let font = egui::TextStyle::Button.resolve(ui.style());
            let btn_w = (ui.painter().layout_no_wrap(btn_label.to_string(), font, egui::Color32::WHITE).size().x + 2.0 * ui.style().spacing.button_padding.x).ceil();
            ui.horizontal(|ui| {
                ui.label(if self.more.each { "Folder:" } else { "Archive:" });
                let gap = ui.spacing().item_spacing.x;
                let row_h = ui.spacing().interact_size.y;
                let field_w = (ui.available_width() - btn_w - gap).max(120.0);
                let r = ui.add_sized([field_w, row_h], egui::TextEdit::singleline(&mut self.output));
                if r.changed() {
                    self.out_touched = true;
                }
                if ui.add_sized([btn_w, row_h], egui::Button::new(btn_label)).on_hover_text(tip).clicked() {
                    self.browse_output();
                }
            });
            // (the names made, when they are not simply what is typed: a date in it, one archive per item)
            if let Some(saved) = self.names_preview() {
                ui.add(egui::Label::new(style::note(saved)).truncate());
            }
        });
        let h = (self.page_h - top.response.rect.height() - ui.spacing().item_spacing.y).max(MIN_LIST_H);
        self.settings_room = h;
        let list_w = (ui.available_width() - self.settings_w - GAP - SCROLL_BAR).max(MIN_LIST_W);
        ui.horizontal_top(|ui| {
            let r = ui.allocate_ui_with_layout(egui::vec2(list_w, h), egui::Layout::top_down(egui::Align::Min), |ui| {
                ui.set_min_size(egui::vec2(list_w, h));
                self.files_ui(ui);
                ui.min_rect().width()
            });
            self.used = r.inner - list_w;
            ui.add_space(GAP - ui.spacing().item_spacing.x);
            ui.allocate_ui_with_layout(egui::vec2(self.settings_w + SCROLL_BAR, h), egui::Layout::top_down(egui::Align::Min), |ui| {
                // (its scroll bar floats over the row ends, with no strip of its own)
                ui.spacing_mut().scroll = egui::style::ScrollStyle::floating();
                let out = egui::ScrollArea::vertical().id_salt("new-settings").max_height(h).auto_shrink([true, false]).show(ui, |ui| self.settings_grid(ui, settings));
                self.settings_h = out.content_size.y;
                // (the width they took: the next frame gives them that, and the list the rest)
                let w = out.content_size.x.ceil();
                if (w - self.settings_w).abs() > 0.5 {
                    self.settings_w = w;
                    ui.ctx().request_repaint();
                }
            });
        });
    }

    /// Short display label for a profile (`"Ultra (full model, ~30x slower)"` -> `"Ultra"`).
    fn profile_short(label: &str) -> &str {
        label.split(" (").next().unwrap_or(label)
    }

    /// The labels of the solid block choices of this profile.
    fn block_labels(&self) -> Vec<String> {
        let pname = self.profile_name();
        let base = if matches!(pname, "fastest" | "fast" | "normal") { 1024 } else { 4 };
        let limit_mb = knob_help::get(&self.knobs, "memory_limit").unwrap_or(0);
        let def_mb = max_lz_block_mb(pname, limit_mb).map_or(base, |m| base.min(m));
        let name = |mb: i64| BLOCK_SIZES.iter().find(|s| s.0 == mb).map_or(format!("{mb} MB"), |s| s.1.to_string());
        let mut v = vec![format!("Default ({})", name(def_mb)), "Off (no solid)".to_string()];
        v.extend(BLOCK_SIZES.iter().map(|s| s.1.to_string()));
        v
    }

    /// The choices of the Cores box: (knob value, label with the number of such cores, tooltip).
    fn core_choices(&self) -> Vec<(&'static str, String, &'static str)> {
        let count = |k: &str| match (self.info.as_ref(), k) {
            (Some(i), "p") => Some(i.p),
            (Some(i), "e") => Some(i.e),
            (Some(i), "lpe") => Some(i.lpe),
            _ => None,
        };
        let opts: [(&'static str, &str, &'static str); 4] = [
            ("all", "All cores", ""),
            ("p", "Performance", "Only the fast cores"),
            ("e", "Efficiency", "Only the small cores: slower, cooler, leaves the fast ones free"),
            ("lpe", "Low-power", "Only the low-power cores some chips (Intel Core Ultra) have beside the efficiency cores"),
        ];
        opts.iter()
            .map(|&(k, text, tip)| {
                let label = match count(k) {
                    Some(n) if n > 0 => format!("{text} ({n})"),
                    _ => text.to_string(),
                };
                (k, label, tip)
            })
            .collect()
    }

    /// The settings of the General tab: flush-left labels with controls aligned to a shared right edge.
    fn settings_grid(&mut self, ui: &mut egui::Ui, settings: &mut Settings) {
        let gap = ui.spacing().item_spacing.x;
        let btn_font = egui::TextStyle::Button.resolve(ui.style());
        let btn_pad = 2.0 * ui.style().spacing.button_padding.x;
        let font = egui::TextStyle::Body.resolve(ui.style());
        let painter = ui.painter().clone();
        let text_w = |t: &str| painter.layout_no_wrap(t.to_string(), font.clone(), egui::Color32::WHITE).size().x.ceil();

        // width needed by the single-row combo choices
        let mut texts: Vec<String> = cli::PROFILES.iter().map(|p| Self::profile_short(p.1).to_string()).collect();
        texts.extend(CIPHERS.iter().map(|c| c.0.to_string()));
        texts.extend(MEM_CHOICES.iter().map(|m| m.0.to_string()));
        texts.extend(LIMIT_CHOICES.iter().map(|m| m.0.to_string()));
        texts.push("Custom (see knobs)".to_string());
        texts.extend(self.block_labels());
        let min_combo_w = style::choice_width(ui, texts.iter().map(String::as_str));

        // compact widths for the paired CPU + Cores row
        let cpu_w = style::choice_width(ui, PRIORITIES.iter().map(|p| p.0));
        let core_labels: Vec<String> = self.core_choices().into_iter().map(|c| c.1).collect();
        let cores_min_w = style::choice_width(ui, core_labels.iter().map(String::as_str));
        let cpu_prefix_w = text_w("CPU:") + gap + cpu_w + gap + text_w("Cores:") + gap;
        let cpu_row_w = cpu_prefix_w + cores_min_w;

        let rw = style::choice_width(ui, RECOVERY.iter().map(|r| r.0));
        let comment_w = ["Add comment...", "Edit comment..."]
            .into_iter()
            .map(|t| ui.painter().layout_no_wrap(t.to_string(), btn_font.clone(), egui::Color32::WHITE).size().x + btn_pad)
            .fold(0.0, f32::max)
            .ceil();
        let rec_row_w = text_w("Recovery:") + gap + rw + gap + comment_w;

        let max_combo_label = text_w("Compression:").max(text_w("Table memory:")).max(text_w("Memory limit:"));
        let full = (max_combo_label + gap + min_combo_w).max(cpu_row_w).max(rec_row_w);
        self.row_w = full;
        self.combo_w = full - max_combo_label - gap;
        self.cpu_w = cpu_w;
        self.cores_w = full - cpu_prefix_w;
        ui.spacing_mut().item_spacing.y = 3.0;
        let group_gap = 3.0;

        let row = |ui: &mut egui::Ui, name: &str, add: &mut dyn FnMut(&mut egui::Ui, f32)| {
            let lw = text_w(name);
            let rest = full - lw - gap;
            ui.horizontal(|ui| {
                ui.allocate_ui_with_layout(egui::vec2(lw, ui.spacing().interact_size.y), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    ui.label(name);
                });
                add(ui, rest);
            });
        };
        // a note under a box: from under it to the row's end
        let under = |ui: &mut egui::Ui, text: egui::RichText| {
            ui.scope(|ui| {
                ui.set_max_width(full);
                ui.add(egui::Label::new(text).wrap());
            });
        };

        row(ui, "Preset:", &mut |ui, w| self.preset_box(ui, settings, w));
        ui.horizontal(|ui| self.preset_name_row(ui, settings, full));
        ui.add_space(group_gap);

        row(ui, "Compression:", &mut |ui, w| {
            let full_label = cli::PROFILES[self.profile].1;
            let current = Self::profile_short(full_label);
            egui::ComboBox::from_id_salt("new-profile")
                .selected_text(current)
                .width(w)
                .show_ui(ui, |ui| {
                    for (i, p) in cli::PROFILES.iter().enumerate() {
                        if ui.selectable_label(i == self.profile, p.1).clicked() {
                            self.profile = i;
                        }
                    }
                })
                .response
                .on_hover_text(full_label);
        });

        let mut what = "";
        row(ui, "Solid block:", &mut |ui, w| what = self.block_combo(ui, w));
        under(ui, style::note(what));
        ui.add_space(group_gap);

        if self.password.is_empty() {
            self.password2.clear();
        }
        row(ui, "Password:", &mut |ui, w| {
            let half = ((w - gap) / 2.0).floor();
            let size = [half, ui.spacing().interact_size.y];
            ui.add_sized(size, |ui: &mut egui::Ui| crate::style::password_field(ui, &mut self.password, self.show_password, "none", half));
            // (the second says whether the two are the same: green, or red once it no longer can be)
            let same = !self.password2.is_empty() && self.password2 == self.password;
            let wrong = !self.password2.is_empty() && !self.password.starts_with(self.password2.as_str());
            ui.add_enabled_ui(!self.password.is_empty(), |ui| {
                if same {
                    ui.visuals_mut().override_text_color = Some(style::ok(ui));
                } else if wrong {
                    ui.visuals_mut().override_text_color = Some(style::ERR);
                }
                let r = ui.add_sized(size, |ui: &mut egui::Ui| crate::style::password_field(ui, &mut self.password2, self.show_password, "confirm", half));
                if same {
                    r.on_hover_text("The two are the same");
                } else if wrong {
                    r.on_hover_text("The two are not the same");
                }
            });
        });

        let has_pw = !self.password.is_empty();
        row(ui, "Encryption:", &mut |ui, w| {
            ui.add_enabled_ui(has_pw, |ui| {
                egui::ComboBox::from_id_salt("new-cipher").selected_text(CIPHERS[self.cipher].0).width(w).show_ui(ui, |ui| {
                    for (i, c) in CIPHERS.iter().enumerate() {
                        if ui.selectable_label(i == self.cipher, c.0).clicked() {
                            self.cipher = i;
                        }
                    }
                });
            });
        });
        ui.horizontal(|ui| {
            ui.checkbox(&mut self.show_password, "Show password");
            ui.add_space(8.0);
            ui.add_enabled_ui(has_pw, |ui| ui.checkbox(&mut self.hide_names, "Encrypt file names"));
        });

        row(ui, "Recovery:", &mut |ui, w| {
            egui::ComboBox::from_id_salt("new-rr")
                .selected_text(RECOVERY[self.recovery].0)
                .width(rw)
                .show_ui(ui, |ui| {
                    for (i, r) in RECOVERY.iter().enumerate() {
                        if ui.selectable_label(i == self.recovery, r.0).clicked() {
                            self.recovery = i;
                        }
                    }
                })
                .response
                .on_hover_text("Recovery record: extra parity bytes to repair a damaged archive");
            self.comment_button(ui, w - rw - gap);
        });
        ui.add_space(group_gap);

        ui.horizontal(|ui| {
            ui.allocate_ui_with_layout(egui::vec2(text_w("CPU:"), ui.spacing().interact_size.y), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.label("CPU:").on_hover_text("CPU priority for packing");
            });
            let &(shown, _, tip) = PRIORITIES.iter().find(|p| p.1 == self.priority).unwrap_or(&PRIORITIES[0]);
            let resp = egui::ComboBox::from_id_salt("new-priority")
                .selected_text(shown)
                .width(cpu_w)
                .show_ui(ui, |ui| {
                    for &(label, key, ptip) in &PRIORITIES {
                        let r = ui.selectable_label(self.priority == key, label);
                        let clicked = r.clicked();
                        if !ptip.is_empty() {
                            r.on_hover_text(ptip);
                        }
                        if clicked {
                            self.priority = key.to_string();
                        }
                    }
                })
                .response;
            if !tip.is_empty() {
                resp.on_hover_text(tip);
            }
            ui.allocate_ui_with_layout(egui::vec2(text_w("Cores:"), ui.spacing().interact_size.y), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.label("Cores:");
            });
            self.cores_combo(ui, self.cores_w);
        });

        // the table size of the context-mixing profiles, and the limit every profile has
        if self.uses_tables() {
            row(ui, "Table memory:", &mut |ui, w| self.tables_ui(ui, w));
        }
        row(ui, "Memory limit:", &mut |ui, w| self.limit_ui(ui, w));
        // (the CM profiles' extra row takes the place of the note; what it said is in the boxes' tips)
        if !self.uses_tables() {
            under(ui, style::note("The most these settings may use at once."));
        }
        ui.add_space(3.0);
        ui.checkbox(&mut self.test_after, "Test archive when done").on_hover_text("Verify the archive right after compressing finishes");
    }

    /// Browse for the archive (or, one archive per item, the folder for them).
    fn browse_output(&mut self) {
        if self.more.each {
            let mut dlg = rfd::FileDialog::new().set_title("Folder for the archives");
            let cur = PathBuf::from(self.output.trim());
            if cur.is_dir() {
                dlg = dlg.set_directory(&cur);
            }
            if let Some(p) = dlg.pick_folder() {
                self.output = p.display().to_string();
                self.out_touched = true;
            }
        } else {
            let mut dlg = rfd::FileDialog::new().set_title("Save archive as").add_filter("sloot archive", &[archive::EXT]);
            let cur = PathBuf::from(self.output.trim());
            if let Some(d) = cur.parent().filter(|d| d.is_dir()) {
                dlg = dlg.set_directory(d);
            }
            dlg = dlg.set_file_name(cur.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| format!("archive.{}", archive::EXT)));
            if let Some(p) = dlg.save_file() {
                self.output = p.display().to_string();
                self.out_touched = true;
            }
        }
    }

    /// The Advanced tab: the knobs that change how the chosen profile packs.
    fn advanced_tab(&mut self, ui: &mut egui::Ui) {
        self.knob_controls(ui);
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label("Knobs:").on_hover_text("What the boxes above write; other knobs can be typed here. Added to the profile's own settings and wins over them.");
            let threads_w = 160.0;
            let w = (ui.available_width() - threads_w).max(120.0);
            ui.add(egui::TextEdit::singleline(&mut self.knobs).font(egui::TextStyle::Monospace).hint_text("e.g. tables=512,pieces=4").desired_width(w));
            ui.add_space(8.0);
            ui.label("CPU threads:");
            ui.add(egui::DragValue::new(&mut self.threads).range(0..=256)).on_hover_text("0 = all cores");
        });
        if !cli::valid_knobs(&self.knobs) {
            ui.colored_label(style::ERR, "Not a valid knob string (known names, whole numbers).");
        }
    }

    /// Under the output field: the names the archives get, when they are not simply what is typed there (one per
    /// input, or a date in the name).
    fn names_preview(&self) -> Option<String> {
        let now = crate::localtime::local_now();
        if self.more.each {
            // (the first few only: this runs every frame, and a name looks at the disk to see if it is a folder)
            let names: Vec<String> = self.inputs.iter().take(3).filter_map(|i| new_more::each_name(i, self.more.keep_ext)).map(|n| style::file_name(&new_more::dated(Path::new(&n), self.more.date, now))).collect();
            let rest = self.inputs.len().saturating_sub(names.len());
            return match (names.len(), rest) {
                (0, _) => None,
                (_, 0) => Some(format!("Makes {}", names.join(", "))),
                (_, r) => Some(format!("Makes {} and {r} more", names.join(", "))),
            };
        }
        if self.output.trim().is_empty() {
            return None;
        }
        let out = self.output_path();
        let shown = new_more::dated(&out, self.more.date, now);
        (shown != out).then(|| format!("Saved as {}", style::file_name(&shown)))
    }

    /// The preset in use (or "(last used)"); choosing one applies it.
    fn preset_box(&mut self, ui: &mut egui::Ui, settings: &Settings, width: f32) {
        let cur = self.preset();
        let shown = settings.presets.iter().find(|p| Preset { name: String::new(), ..(*p).clone() } == cur).map_or("(last used)".to_string(), |p| p.name.clone());
        let mut pick: Option<usize> = None;
        egui::ComboBox::from_id_salt("new-preset").selected_text(shown).width(width).show_ui(ui, |ui| {
            for (i, p) in settings.presets.iter().enumerate() {
                if ui.selectable_label(false, &p.name).clicked() {
                    pick = Some(i);
                }
            }
            if settings.presets.is_empty() {
                ui.label(egui::RichText::new("No presets yet: type a name and Save.").weak());
            }
        });
        if let Some(i) = pick {
            let p = settings.presets[i].clone();
            self.preset_name = p.name.clone();
            self.apply(&p);
        }
    }

    /// A name to save these settings under (or to delete), with Save and Delete: `full` wide.
    fn preset_name_row(&mut self, ui: &mut egui::Ui, settings: &mut Settings, full: f32) {
        let buttons = 2.0 * PRESET_BUTTON + 2.0 * ui.spacing().item_spacing.x;
        ui.add_sized([full - buttons, ui.spacing().interact_size.y], egui::TextEdit::singleline(&mut self.preset_name).hint_text("preset name"));
        let name = self.preset_name.trim().to_string();
        let size = [PRESET_BUTTON, ui.spacing().interact_size.y];
        if ui.add_enabled_ui(!name.is_empty(), |ui| ui.add_sized(size, egui::Button::new("Save"))).inner.on_hover_text("Keep these compression, encryption type and CPU settings (not the password)").clicked() {
            let p = Preset { name: name.clone(), ..self.preset() };
            match settings.presets.iter_mut().find(|x| x.name == name) {
                Some(x) => *x = p,
                None => settings.presets.push(p),
            }
            settings.save();
        }
        if ui.add_enabled_ui(settings.presets.iter().any(|p| p.name == name), |ui| ui.add_sized(size, egui::Button::new("Delete"))).inner.clicked() {
            settings.presets.retain(|p| p.name != name);
            self.preset_name.clear();
            settings.save();
        }
    }

    fn cores_combo(&mut self, ui: &mut egui::Ui, width: f32) {
        let info = self.info.as_ref();
        let hybrid = info.is_none_or(|i| i.hybrid());
        let choices = self.core_choices();
        let shown = choices.iter().find(|c| c.0 == self.cores).map_or("All cores".to_string(), |c| c.1.clone());
        let n_of = |k: &str| match (info, k) {
            (Some(i), "p") => Some(i.p),
            (Some(i), "e") => Some(i.e),
            (Some(i), "lpe") => Some(i.lpe),
            _ => None,
        };
        egui::ComboBox::from_id_salt("new-cores").selected_text(shown).width(width).show_ui(ui, |ui| {
            for (k, label, tip) in choices {
                let avail = k == "all" || (hybrid && n_of(k).is_none_or(|n| n > 0));
                let r = ui.add_enabled(avail, egui::Button::selectable(self.cores == k, label));
                let r2 = r.clone();
                if !tip.is_empty() {
                    r2.on_hover_text(tip).on_disabled_hover_text("This PC has no such cores");
                }
                if r.clicked() {
                    self.cores = k.to_string();
                    ui.close();
                }
            }
        });
    }

    /// Is `p` left out, itself or through a folder above it?
    fn left_out(&self, p: &Path) -> bool {
        self.excluded.iter().any(|x| p.starts_with(x))
    }

    /// Buttons to add, include, or clear items in the list (shown on the bottom bar of the General tab).
    fn file_buttons(&mut self, ui: &mut egui::Ui) {
        if ui.button("Add files...").clicked()
            && let Some(f) = rfd::FileDialog::new().set_title("Files to add").pick_files()
        {
            self.add(f);
        }
        if ui.button("Add folder...").clicked()
            && let Some(f) = rfd::FileDialog::new().set_title("Folder to add").pick_folders()
        {
            self.add(f);
        }
        if ui.add_enabled(!self.excluded.is_empty(), egui::Button::new("Include all")).on_hover_text("Put back everything that was left out").clicked() {
            self.excluded.clear();
        }
        if ui.add_enabled(!self.inputs.is_empty(), egui::Button::new("Clear")).on_hover_text("Remove every file and folder from the list").clicked() {
            self.inputs.clear();
            self.excluded.clear();
            self.open.clear();
        }
    }

    /// The files and folders to add. A folder opens to show what it holds, with a box to leave each one out.
    fn files_ui(&mut self, ui: &mut egui::Ui) {
        let mut act = ListAction::default();
        ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
            // (a shaded area, no border)
            egui::Frame::new().fill(ui.visuals().extreme_bg_color).corner_radius(3.0).inner_margin(2.0).show(ui, |ui| {
                ui.set_width(ui.available_width());
                // (its scroll bar floats over the rows' ends instead of keeping a strip of its own beside them)
                ui.spacing_mut().scroll = egui::style::ScrollStyle::floating();
                // (as high as what is left of the column: a longer list scrolls inside it)
                let h = (ui.available_height() - 4.0).max(60.0);
                egui::ScrollArea::vertical().id_salt("new-inputs").min_scrolled_height(h).max_height(h).auto_shrink([false, false]).show(ui, |ui| {
                    if self.inputs.is_empty() {
                        ui.label(egui::RichText::new("Drop files and folders here, or use the buttons below. Open a folder (its arrow) to untick what should stay out of the archive.").weak());
                    }
                    ui.spacing_mut().item_spacing.y = 3.0;
                    for (i, p) in self.inputs.clone().iter().enumerate() {
                        self.row(ui, p, 0, Some(i), &mut act);
                    }
                });
            });
        });
        if let Some(i) = act.remove {
            let gone = self.inputs.remove(i);
            self.excluded.retain(|x| !x.starts_with(&gone));
            self.open.retain(|x| !x.starts_with(&gone));
        }
        if let Some(p) = act.toggle {
            if let Some(k) = self.excluded.iter().position(|x| *x == p) {
                self.excluded.remove(k);
            } else {
                // (what was left out inside it is covered now)
                self.excluded.retain(|x| !x.starts_with(&p));
                self.excluded.push(p);
            }
        }
        if let Some(p) = act.open {
            if !self.open.remove(&p) {
                if !self.kids.contains_key(&p) {
                    let list = read_folder(&p);
                    self.kids.insert(p.clone(), list);
                }
                self.open.insert(p);
            }
        }
    }

    /// One row of the list: an input (with a button to remove it) or something inside an opened folder (with a box
    /// to leave it out), then the rows of an opened folder below it.
    fn row(&self, ui: &mut egui::Ui, p: &Path, depth: usize, input: Option<usize>, act: &mut ListAction) {
        let dir = p.is_dir();
        let open = dir && self.open.contains(p);
        let covered = depth > 0 && p.parent().is_some_and(|d| self.left_out(d));
        let out = self.left_out(p);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.add_space(depth as f32 * INDENT);
            // (every row has the same two cells, so the boxes and arrows line up whatever the row holds)
            if dir {
                if arrow_button(ui, open).on_hover_text(if open { "Close" } else { "Open, to untick what should stay out" }).clicked() {
                    act.open = Some(p.to_path_buf());
                }
            } else {
                ui.allocate_space(egui::vec2(CELL, CELL));
            }
            match input {
                Some(i) => {
                    if remove_button(ui).on_hover_text("Remove from the list").clicked() {
                        act.remove = Some(i);
                    }
                }
                None => {
                    let mut keep = !out;
                    let tip = if out { "Left out: tick to include" } else { "Untick to leave out" };
                    ui.allocate_ui_with_layout(egui::vec2(CELL, CELL), egui::Layout::centered_and_justified(egui::Direction::LeftToRight), |ui| {
                        if ui.add_enabled(!covered, egui::Checkbox::without_text(&mut keep)).on_hover_text(tip).changed() {
                            act.toggle = Some(p.to_path_buf());
                        }
                    });
                }
            }
            ui.add(crate::sysicon::icon(ui.ctx(), &p.to_string_lossy(), dir));
            // (an input by its name too, the column is narrow: its full path is on hover)
            let text = p.file_name().map_or_else(|| p.display().to_string(), |n| n.to_string_lossy().into_owned());
            let mut rich = egui::RichText::new(text);
            if out || covered {
                rich = rich.weak().strikethrough();
            }
            let r = ui.add(egui::Label::new(rich).truncate());
            if input.is_some() {
                r.on_hover_text(p.display().to_string());
            }
            if dir && !out {
                let n = self.excluded.iter().filter(|x| x.starts_with(p) && **x != p).count();
                if n > 0 {
                    ui.label(style::note(format!("{n} left out")));
                }
            }
        });
        if open && !out {
            match self.kids.get(p) {
                Some(list) if list.is_empty() => {
                    ui.horizontal(|ui| {
                        ui.add_space((depth + 1) as f32 * INDENT + 2.0 * CELL + 8.0);
                        ui.label(style::note("(empty)"));
                    });
                }
                Some(list) => {
                    for (k, _) in list.iter().take(SHOWN_IN_FOLDER) {
                        self.row(ui, k, depth + 1, None, act);
                    }
                    if list.len() > SHOWN_IN_FOLDER {
                        ui.horizontal(|ui| {
                            ui.add_space((depth + 1) as f32 * INDENT + 2.0 * CELL + 8.0);
                            ui.label(style::note(format!("and {} more (leave out the folder to skip them all)", list.len() - SHOWN_IN_FOLDER)));
                        });
                    }
                }
                None => {}
            }
        }
    }

    /// Solid block size (knob `solid`, MB: files of a kind are packed together until a block holds this much; Fast
    /// and Normal mix every kind, sorted by extension). In the other profiles a big file normally gets a block of its
    /// own: a chosen size also bundles files up to that size, as in a solid 7z / RAR archive. 0 = every file alone.
    /// The Solid block box; its hint.
    fn block_combo(&mut self, ui: &mut egui::Ui, width: f32) -> &'static str {
        const SIZES: [(i64, &str); 8] = BLOCK_SIZES;
        let pname = cli::PROFILES[self.profile].0;
        // LZ finds repeats only inside its block (so big blocks pay); context mixing learns as it goes and keeps it in
        // its tables (so small blocks cost little: exp 070 / 071)
        let lz = !matches!(pname, "medium" | "high" | "ultra");
        let base = if matches!(pname, "fastest" | "fast" | "normal") { 1024 } else { 4 };
        let limit_mb = knob_help::get(&self.knobs, "memory_limit").unwrap_or(0);
        let max_mb = max_lz_block_mb(pname, limit_mb);
        let def_mb = max_mb.map_or(base, |m| base.min(m));
        let name = |mb: i64| SIZES.iter().find(|s| s.0 == mb).map_or(format!("{mb} MB"), |s| s.1.to_string());
        let off = knob_help::get(&self.knobs, "solid") == Some(0);
        let mut user = knob_help::get(&self.knobs, "solid").filter(|&v| v > 0);
        if let (Some(m), Some(mb)) = (max_mb, user)
            && mb > m
        {
            let fitted = fit_block_choice(m);
            self.knobs = knob_help::set(&self.knobs, "solid", Some(fitted));
            user = Some(fitted);
        }
        let shown = if off {
            "Off (no solid)".to_string()
        } else {
            match user {
                Some(mb) => name(mb),
                None => format!("Default ({})", name(def_mb)),
            }
        };
        // None = profile default, Some(0) = off, Some(mb) = that size
        // (LZ: every file shares blocks of this size; the other profiles bundle only small files by default)
        let hint = match (off, lz) {
            (true, true) => "Every file is compressed on its own.",
            (true, false) => "Every file alone: about 3 % larger here.",
            (false, true) => "Bigger packs smaller, opens one file slower.",
            (false, false) => "Small blocks cost this profile little space.",
        };
        let what = if lz {
            "How much data is compressed together (files of every kind, sorted by type).\n\n\
             Size: this profile finds a repeat only inside its block, so big blocks matter. Files that share content \
             (versions, copies, similar documents) pack much smaller in one block.\n\
             Speed: about the same at any size; blocks are packed on several cores.\n\
             Memory: about 3 times the block while packing. The Memory limit caps it.\n\
             Opening one file: everything before it in its block is unpacked first. Unpacking everything is not slower.\n\n\
             Off: every file is compressed on its own."
        } else {
            "How much data is compressed together. Files of one kind (text, code, other binaries) share blocks; a file \
             bigger than the block gets one of its own.\n\n\
             Size: context mixing learns from each byte as it goes and keeps what it learned in its tables, so it needs \
             no long block. Bundling small files saves about 3 %; blocks over 4 MB save well under 0.1 % more. (The LZ \
             profiles are the opposite: they find repeats only within a block, hence their 1 GB blocks.)\n\
             Speed: one block is packed on one core, so smaller blocks keep every core busy. Bigger ones can make \
             packing slower.\n\
             Memory: the same at any size (that is Table memory).\n\
             Opening one file: everything before it in its block is unpacked first, on one core, at this profile's \
             speed (Ultra: well under 100 KB/s). Smaller blocks open single files faster.\n\n\
             Off: every file is compressed on its own."
        };
        let mut pick: Option<Option<i64>> = None;
        egui::ComboBox::from_id_salt("new-block").selected_text(shown).width(width).show_ui(ui, |ui| {
            if ui.selectable_label(!off && user.is_none(), format!("Default ({})", name(def_mb))).clicked() {
                pick = Some(None);
            }
            if ui.selectable_label(off, "Off (no solid)").clicked() {
                pick = Some(Some(0));
            }
            for (mb, label) in SIZES {
                let ok = max_mb.is_none_or(|m| mb <= m);
                let resp = ui.add_enabled(ok, egui::Button::selectable(!off && user == Some(mb), label));
                if ok && resp.clicked() {
                    pick = Some(Some(mb));
                } else if !ok {
                    resp.on_disabled_hover_text(format!("Needs more than the {} Memory limit.", name(limit_mb)));
                }
            }
        })
        .response
        .on_hover_text(what);
        // None = profile default, Some(0) = off, Some(mb) = that size
        if let Some(p) = pick {
            self.knobs = knob_help::set(&self.knobs, "solid", p);
        }
        hint
    }

    /// Add comment or Edit comment (what it says on hover), `width` wide.
    fn comment_button(&mut self, ui: &mut egui::Ui, width: f32) {
        let has = !self.comment.trim().is_empty();
        let r = ui.add_sized([width, ui.spacing().interact_size.y], egui::Button::new(if has { "Edit comment..." } else { "Add comment..." }));
        let r = if has { r.on_hover_text(style::comment_preview(&self.comment)) } else { r.on_hover_text("A note kept in the archive, shown when it is opened") };
        if r.clicked() {
            self.comment_draft = self.comment.clone();
            self.comment_open = true;
            self.comment_just_opened = true;
        }
    }

    fn comment_window(&mut self, ctx: &egui::Context) {
        if !self.comment_open {
            return;
        }
        let mut open = true;
        let max = (ctx.content_rect().size() - egui::vec2(24.0, 24.0)).max(egui::vec2(280.0, 200.0));
        egui::Window::new("Archive comment")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .default_width(440.0)
            .max_size(max)
            .show(ctx, |ui| {
                ui.label(style::note("Stored with the archive. Enter adds a new line."));
                ui.add_space(2.0);
                let font = egui::TextStyle::Monospace.resolve(ui.style());
                egui::ScrollArea::vertical().id_salt("new-comment-scroll").max_height(200.0).auto_shrink([false, false]).show(ui, |ui| {
                    let ed = ui.add_sized([ui.available_width(), 196.0], egui::TextEdit::multiline(&mut self.comment_draft).font(font).hint_text("Type a comment..."));
                    if self.comment_just_opened {
                        ed.request_focus();
                        self.comment_just_opened = false;
                    }
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui.button("OK").clicked() {
                        self.comment = self.comment_draft.trim_end().to_string();
                        self.comment_open = false;
                    }
                    if ui.add_enabled(!self.comment_draft.is_empty(), egui::Button::new("Clear")).clicked() {
                        self.comment_draft.clear();
                    }
                    if ui.button("Cancel").clicked() {
                        self.comment_open = false;
                    }
                });
            });
        if !open {
            self.comment_open = false;
        }
    }

    /// Has this profile model tables to size (the context-mixing ones)?
    fn uses_tables(&self) -> bool {
        matches!(self.profile_name(), "medium" | "high" | "ultra")
    }

    /// The Memory limit box (knob `memory_limit`), in every profile.
    fn limit_ui(&mut self, ui: &mut egui::Ui, width: f32) {
        let cur = knob_help::get(&self.knobs, "memory_limit").unwrap_or(0);
        let label = LIMIT_CHOICES.iter().find(|c| c.1 == cur).map_or("Custom (see knobs)", |c| c.0);
        egui::ComboBox::from_id_salt("new-mem-limit")
            .selected_text(label)
            .width(width)
            .show_ui(ui, |ui| {
                for &(l, v) in LIMIT_CHOICES {
                    if ui.selectable_label(cur == v, l).clicked() {
                        self.knobs = knob_help::set(&self.knobs, "memory_limit", (v > 0).then_some(v));
                        if let Some(max_mb) = max_lz_block_mb(self.profile_name(), v)
                            && let Some(solid) = knob_help::get(&self.knobs, "solid")
                            && solid > max_mb
                        {
                            self.knobs = knob_help::set(&self.knobs, "solid", Some(fit_block_choice(max_mb)));
                        }
                    }
                }
            })
            .response
            .on_hover_text("The most memory this run may use: fewer parts run at once, and solid blocks or working tables shrink if needed to fit inside it. Kept in the archive, so unpacking stays under it too.");
    }

    /// The Table memory box (knob `tables`) of the context-mixing profiles.
    fn tables_ui(&mut self, ui: &mut egui::Ui, width: f32) {
        let cur = knob_help::get(&self.knobs, "tables").unwrap_or(0);
        let label = MEM_CHOICES.iter().find(|c| c.1 == cur).map_or("Custom (see knobs)", |c| c.0);
        egui::ComboBox::from_id_salt("new-mem")
            .selected_text(label)
            .width(width)
            .show_ui(ui, |ui| {
                for &(l, v) in MEM_CHOICES {
                    if ui.selectable_label(cur == v, l).clicked() {
                        self.knobs = knob_help::set(&self.knobs, "tables", (v > 0).then_some(v));
                    }
                }
            })
            .response
            .on_hover_text("The size of the compressor's working tables. It does not change which files are compressed together (that is Solid block). Smaller tables need less memory and compress a little less (on big text, 4 GB tables about 0.6 % larger than 8 GB). Unpacking needs as much memory as packing.");
    }

    /// Refresh the memory (`sloot mem`: the profile and its settings, whatever the files) when they change, and the
    /// count of the files when the list changes.
    fn refresh_mem(&mut self, ctx: &egui::Context) {
        if self.inputs.is_empty() {
            self.count = None;
            self.count_key.clear();
            self.count_rx = None;
        } else {
            if let Some(rx) = &self.count_rx
                && let Ok((key, c)) = rx.try_recv()
            {
                if key == self.count_key {
                    self.count = Some(c);
                }
                self.count_rx = None;
            }
            let key = format!("{:?}|{:?}", self.inputs, self.excluded);
            if key != self.count_key && self.count_rx.is_none() {
                let (tx, rx) = channel();
                let (k2, inp, skip) = (key.clone(), self.inputs.clone(), self.excluded.clone());
                std::thread::spawn(move || {
                    let _ = tx.send((k2, count_files(&inp, &skip)));
                });
                self.count_rx = Some(rx);
                self.count_key = key;
            }
        }
        if let Some(rx) = &self.mem_rx
            && let Ok((key, m)) = rx.try_recv()
        {
            if key == self.mem_key {
                self.mem = m;
            }
            self.mem_rx = None;
        }
        let pname = self.profile_name();
        // (the knobs as the run gets them: with the thread count, `cli::archive_cmd`)
        let mut kn = self.knobs.trim().replace(' ', "");
        if self.threads > 0 {
            if !kn.is_empty() {
                kn.push(',');
            }
            kn += &format!("threads={}", self.threads);
        }
        let key = format!("{pname}|{kn}|{}", self.cores);
        if key != self.mem_key && self.mem_rx.is_none() {
            if let Some(exe) = self.exe.clone() {
                let (tx, rx) = channel();
                let (k2, p, cores) = (key.clone(), pname.to_string(), self.cores.clone());
                std::thread::spawn(move || {
                    let _ = tx.send((k2, mem_estimate(&exe, &p, &kn, &cores)));
                });
                self.mem_rx = Some(rx);
                self.mem_key = key;
            }
        }
        if self.mem_rx.is_some() || self.count_rx.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }
    }

    /// Concise RAM requirement shown on the bottom bar to the right of Create and Cancel.
    fn mem_bar_ui(&self, ui: &mut egui::Ui) {
        if self.inputs.is_empty() {
            return;
        }
        // what is being compressed, then the memory it needs
        let files = match self.count {
            _ if self.count_rx.is_some() => Some("Counting the files...".to_string()),
            Some((n, t)) => Some(format!("{} {}, {}", n, if n == 1 { "file" } else { "files" }, style::size(t))),
            None => None,
        };
        let Some(m) = &self.mem else {
            if let Some(f) = files {
                ui.add(egui::Label::new(egui::RichText::new(f).size(12.0)).truncate());
            }
            return;
        };
        // the least this run needs (its biggest job, alone), packing or unpacking; the most it may take is in the tip
        let ram = format!("RAM needed: {}", style::size(m.least));
        let label = match files {
            Some(f) => format!("{f}   {ram}"),
            None => ram,
        };
        let tip = format!(
            "Packing and unpacking need at least {} free, whatever the files and the machine: sloot runs fewer jobs at once when memory is short.\nWith more free, these settings on {} {} use up to {}.",
            style::size(m.least),
            m.cores,
            if m.cores == 1 { "thread" } else { "threads" },
            style::size(m.run.max(m.run_unpack)),
        );
        ui.add(egui::Label::new(egui::RichText::new(label).size(12.0)).truncate()).on_hover_text(tip);
    }

    /// One row per knob: a box to override the profile, the value, and what it does. Unticked = the profile
    /// decides (its value is shown greyed out).
    fn knob_controls(&mut self, ui: &mut egui::Ui) {
        let (pname, plabel) = cli::PROFILES[self.profile];
        let short = plabel.split(" (").next().unwrap_or(pname);
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(format!("Settings that change how {short} packs")).strong());
            // next to the heading, not right-aligned: a right edge past the window cut it off
            ui.add_space(12.0);
            ui.checkbox(&mut self.all_knobs, "Show all");
        });
        ui.label(style::note("Tick a box to change a setting; unticked, the profile decides (its value is shown greyed out)."));
        ui.add_space(2.0);
        // one row per knob: its name, its value, and what it does beside them (not under them, which doubled the height)
        // (the name and value columns as wide as their widest entry, of every knob so they stay put with Show all)
        let gap = 12.0;
        let all = || knob_help::GROUPS.iter().flat_map(|g| g.1.iter());
        let name_w = style::choice_width(ui, all().map(|d| d.label));
        let unit_w = |u: &str| ui.painter().layout_no_wrap(u.to_string(), egui::FontId::proportional(12.0), egui::Color32::WHITE).size().x;
        let value_w = all()
            .map(|d| match d.kind {
                Kind::Flag => style::choice_width(ui, ["off"]),
                Kind::Num { unit, .. } => 56.0 + if unit.is_empty() { 0.0 } else { ui.spacing().item_spacing.x + unit_w(unit) },
            })
            .fold(0.0, f32::max)
            .ceil();
        let help_w = (ui.available_width() - name_w - value_w - 2.0 * gap).max(120.0);
        egui::Grid::new("new-knobs").num_columns(3).spacing([gap, 5.0]).min_col_width(0.0).show(ui, |ui| {
            for (group, defs) in knob_help::GROUPS {
                let shown: Vec<_> = defs.iter().filter(|d| self.all_knobs || d.profiles.contains(&pname)).collect();
                if shown.is_empty() {
                    continue;
                }
                ui.vertical(|ui| {
                    ui.add_space(4.0);
                    ui.label(egui::RichText::new(*group).strong().size(12.0));
                });
                ui.end_row();
                for d in shown {
                    let user = knob_help::get(&self.knobs, d.name);
                    let base = d.defaults[self.profile];
                    let mut on = user.is_some();
                    let mut val = user.unwrap_or(base);
                    let used = d.profiles.contains(&pname);
                    let tick = ui
                        .allocate_ui_with_layout(egui::vec2(name_w, ui.spacing().interact_size.y), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.set_min_width(name_w);
                            ui.checkbox(&mut on, d.label).on_hover_text(format!("{}\n\nKnob: {}", d.help, d.name)).changed()
                        })
                        .inner;
                    ui.allocate_ui_with_layout(egui::vec2(value_w, ui.spacing().interact_size.y), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.set_min_width(value_w);
                        ui.add_enabled_ui(on, |ui| match d.kind {
                            Kind::Flag => {
                                let mut b = val != 0;
                                let text = if b { "on" } else { "off" };
                                if ui.checkbox(&mut b, text).changed() {
                                    val = b as i64;
                                }
                            }
                            Kind::Num { min, max, unit } => {
                                ui.add_sized([56.0, ui.spacing().interact_size.y], egui::DragValue::new(&mut val).range(min..=max));
                                if !unit.is_empty() {
                                    ui.label(style::note(unit));
                                }
                            }
                        });
                    });
                    ui.vertical(|ui| {
                        ui.set_width(help_w);
                        let mut job = egui::text::LayoutJob::default();
                        let weak = ui.visuals().weak_text_color();
                        let font = egui::FontId::proportional(12.0);
                        if !used {
                            job.append(&format!("Not used by {short}. "), 0.0, egui::TextFormat { font_id: font.clone(), color: weak, italics: true, ..Default::default() });
                        }
                        job.append(d.help, 0.0, egui::TextFormat { font_id: font, color: weak, ..Default::default() });
                        ui.add(egui::Label::new(job).wrap());
                    });
                    ui.end_row();
                    if tick || (on && Some(val) != user) {
                        self.knobs = knob_help::set(&self.knobs, d.name, on.then_some(val));
                    }
                }
            }
        });
    }
}

/// The window laid out at its real width with the app's fonts: nothing may run past its edge or be cut short.
#[cfg(test)]
mod layout_tests {
    use super::*;
    use crate::new_more::{IfExists, When};
    use crate::style::testing;

    /// The width a tab's page gets: the window less the panel's margins and room for a scroll bar.
    const PAGE_W: f32 = WINDOW_W - 16.0 - 14.0;

    /// The size of a tab's page laid out `PAGE_W` wide (and the window's height).
    fn page(ctx: &egui::Context, n: &mut NewArchive, tab: Tab) -> egui::Vec2 {
        let mut settings = Settings::default();
        n.page_h = WINDOW_H - CHROME;
        testing::frames(ctx, WINDOW_W, 4000.0, |ui| {
            n.tab = tab;
            let rect = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(PAGE_W, 4000.0));
            ui.scope_builder(egui::UiBuilder::new().max_rect(rect), |ui| {
                n.form(ui, &mut settings);
                ui.min_rect().size()
            })
            .inner
        })
    }

    fn inputs(tag: &str, n: usize) -> (PathBuf, Vec<PathBuf>) {
        let d = std::env::temp_dir().join(format!("sloot-gui-layout-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("a folder with a longer name")).unwrap();
        let mut v = vec![d.join("a folder with a longer name")];
        for k in 1..n {
            let f = d.join(format!("file number {k} of the list.txt"));
            std::fs::write(&f, b"x").unwrap();
            v.push(f);
        }
        (d, v)
    }

    const TABS: [Tab; 4] = [Tab::General, Tab::Files, Tab::Archive, Tab::Advanced];

    #[test]
    fn every_tab_fits_the_window_width() {
        let ctx = testing::ctx();
        let (dir, list) = inputs("wide", 4);
        let mut n = NewArchive::new(&Settings::default(), list, None);
        // every row that can show: passwords that differ, the memory row, the one-kind-of-core note, a bad date,
        // versions, separate archives, a part size typed, files deleted, the computer shut down, every knob
        n.password = Secret::from("password".to_string());
        n.password2 = Secret::from("x".to_string());
        n.profile = cli::PROFILES.iter().position(|p| p.0 == "ultra").unwrap();
        n.info = Some(Info { p: 8, e: 0, lpe: 0 });
        n.comment = "a comment long enough to be cut short by the row, which is what its preview does".into();
        n.more = More { when: When::Since, when_date: "not a date".into(), if_exists: IfExists::Sync, versions: true, each: true, split: 6, move_files: true, when_done: WhenDone::ShutDown, ..More::default() };
        n.all_knobs = true;
        for tab in TABS {
            let s = page(&ctx, &mut n, tab);
            assert!(s.x <= PAGE_W + 0.5, "the {tab:?} tab is {:.0} wide; the window shows {PAGE_W:.0}", s.x);
        }
        // and with nothing chosen
        let mut n = NewArchive::new(&Settings::default(), Vec::new(), None);
        for tab in TABS {
            let s = page(&ctx, &mut n, tab);
            assert!(s.x <= PAGE_W + 0.5, "the empty {tab:?} tab is {:.0} wide", s.x);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The window less its tab bar, its buttons and the panels' margins (measured on screen: 100).
    const CHROME: f32 = 104.0;

    /// The General tab, for every profile, solid block choice, password or none, kind of CPU, name with the date or
    /// not, with no files and with a folder opened: the list and the settings (which scroll) are as high as the page,
    /// and nothing runs past the edge.
    #[test]
    fn the_general_tab_fits_the_window() {
        use crate::new_more::DateName;
        let ctx = testing::ctx();
        let room = WINDOW_H - CHROME;
        let (dir, list) = inputs("tall", 12);
        for k in 0..30 {
            std::fs::write(list[0].join(format!("inside {k}.txt")), b"x").unwrap();
        }
        for opened in [false, true] {
            let mut n = NewArchive::new(&Settings::default(), if opened { list.clone() } else { Vec::new() }, None);
            if opened {
                n.kids.insert(list[0].clone(), read_folder(&list[0]));
                n.open.insert(list[0].clone());
            }
            for profile in 0..cli::PROFILES.len() {
                for solid in ["", "solid=0", "solid=64"] {
                    for (pw, info) in [("", Some(Info { p: 8, e: 16, lpe: 0 })), ("secret", Some(Info { p: 8, e: 0, lpe: 0 })), ("", None)] {
                        for date in [DateName::None, DateName::DateTime] {
                            let case = format!("{} {solid:?} {pw:?} hybrid {:?} {date:?} opened {opened}", cli::PROFILES[profile].0, info.as_ref().map(|i| i.e > 0));
                            n.profile = profile;
                            n.knobs = solid.to_string();
                            n.password = Secret::from(pw.to_string());
                            n.info = info;
                            n.more.date = date;
                            let s = page(&ctx, &mut n, Tab::General);
                            assert!(s.y <= room + 0.5, "{case}: the page is {:.0} high; the window shows {room:.0}", s.y);
                            assert!(s.x <= PAGE_W + 0.5, "{case}: {:.0} wide", s.x);
                            // (a choice box ends a fraction of a pixel past the width it is given: the room left for the
                            // scroll bar holds that much)
                            assert!(n.used <= 0.5, "{case}: the list is {:.1} too wide", n.used);
                            // (a choice box ends a fraction of a pixel past the width it is given)
                            assert!(n.settings_w <= n.row_w + 1.0, "{case}: the settings are {:.0} wide, a row {:.0}", n.settings_w, n.row_w);
                            // no 2-pixel scrollbar on normal cases
                            assert!(n.settings_h <= n.settings_room + 0.5, "{case}: the settings are {:.0} high; the page holds {:.0}", n.settings_h, n.settings_room);
                        }
                    }
                }
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The Archive tab, with every row it can show, needs no scrolling.
    #[test]
    fn the_archive_tab_fits_the_window() {
        let ctx = testing::ctx();
        let room = WINDOW_H - CHROME;
        let mut n = NewArchive::new(&Settings::default(), Vec::new(), None);
        n.more = More { if_exists: IfExists::Sync, versions: true, each: true, split: 6, move_files: true, when_done: WhenDone::ShutDown, ..More::default() };
        let s = page(&ctx, &mut n, Tab::Archive);
        assert!(s.y <= room + 0.5, "the Archive tab is {:.0} high; the window shows {room:.0}", s.y);
    }

    /// Adding to an archive made another way is said before Create goes on.
    #[test]
    fn adding_names_the_archive_s_own_settings() {
        let dir = std::env::temp_dir().join(format!("sloot-gui-kept-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a.sloot");
        let mut n = NewArchive::new(&Settings::default(), Vec::new(), None);
        let high = cli::PROFILES.iter().position(|p| p.0 == "high").unwrap();
        let ultra = cli::PROFILES.iter().position(|p| p.0 == "ultra").unwrap();
        n.profile = high;
        n.knobs = "tables=512, threads=4".into();
        // the same profile and stored knobs (threads is not stored): nothing to say
        std::fs::write(&a, crate::header::write(high, "tables=512")).unwrap();
        assert_eq!(n.kept_settings(&a), None);
        // another table size, another profile
        std::fs::write(&a, crate::header::write(high, "tables=8192")).unwrap();
        assert_eq!(n.kept_settings(&a).unwrap(), "a.sloot was made with high (tables=8192), not high (tables=512).");
        std::fs::write(&a, crate::header::write(ultra, "")).unwrap();
        assert_eq!(n.kept_settings(&a).unwrap(), "a.sloot was made with ultra, not high (tables=512).");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_memory_line_is_read() {
        let m = MemEstimate::parse("mem run 40 runun 50 pack 10 unpack 20 cores 12").unwrap();
        assert_eq!(m, MemEstimate { run: 40, run_unpack: 50, least: 20, cores: 12 });
        assert_eq!(MemEstimate::parse("mem run 40 runun x pack 10 unpack 20 cores 12"), None);
        // the line of an older sloot
        assert_eq!(MemEstimate::parse("mem pack 10 unpack 20 biggest 30 peak 40 peakun 50"), None);
        assert_eq!(MemEstimate::parse("high: at least 1 GB"), None);
    }

    #[test]
    fn lz_block_limit_matches_memory_limit() {
        assert_eq!(max_lz_block_mb("normal", 1024), Some(128));
        assert_eq!(max_lz_block_mb("fastest", 1024), Some(170));
        assert_eq!(max_lz_block_mb("normal", 2048), Some(341));
        assert_eq!(max_lz_block_mb("normal", 4096), Some(853));
        assert_eq!(max_lz_block_mb("normal", 8192), Some(2218));
        assert_eq!(max_lz_block_mb("normal", 16384), Some(4949));
        assert_eq!(fit_block_choice(128), 64);
        assert_eq!(fit_block_choice(341), 256);
    }

    #[test]
    fn every_choice_fits_its_box() {
        let ctx = testing::ctx();
        let mut n = NewArchive::new(&Settings::default(), Vec::new(), None);
        // (with the number of cores, two digits)
        n.info = Some(Info { p: 16, e: 16, lpe: 16 });
        for profile in 0..cli::PROFILES.len() {
            n.profile = profile;
            page(&ctx, &mut n, Tab::General);
            let w = n.combo_w;
            let cut = testing::frames(&ctx, WINDOW_W, 400.0, |ui| {
                let mut v = testing::cut_off(ui, cli::PROFILES.iter().map(|p| NewArchive::profile_short(p.1)), w);
                v.extend(testing::cut_off(ui, CIPHERS.iter().map(|c| c.0), w));
                v.extend(testing::cut_off(ui, PRIORITIES.iter().map(|p| p.0), n.cpu_w));
                v.extend(testing::cut_off(ui, MEM_CHOICES.iter().chain(LIMIT_CHOICES).map(|m| m.0).chain(["Custom (see knobs)"]), w));
                v.extend(testing::cut_off(ui, n.block_labels().iter().map(String::as_str), w));
                v.extend(testing::cut_off(ui, n.core_choices().iter().map(|c| c.1.as_str()), n.cores_w));
                v.extend(testing::cut_off(ui, RECOVERY.iter().map(|r| r.0), style::choice_width(ui, RECOVERY.iter().map(|r| r.0))));
                v
            });
            assert!(cut.is_empty(), "{}: cut off: {cut:?}", cli::PROFILES[profile].0);
            assert!(w <= 240.0, "the boxes are {w:.0} wide");
        }
    }

    #[test]
    fn bottom_bar_keeps_its_own_height() {
        let ctx = testing::ctx();
        let mut settings = Settings::default();
        let (dir, list) = inputs("bar", 2);
        let mut n = NewArchive::new(&settings, list, None);
        n.mem = Some(MemEstimate { run: 64 << 20, run_unpack: 64 << 20, least: 16 << 20, cores: 8 });
        testing::frames(&ctx, WINDOW_W, WINDOW_H, |ui| {
            let mut outcome = Outcome::Open;
            n.panels(ui, &mut settings, &mut outcome);
        });
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(n.page_h >= WINDOW_H - CHROME - 20.0, "central page got squeezed to {:.0}", n.page_h);
    }
}
