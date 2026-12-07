//! Tools > Benchmark. Two tabs: Encryption (`cryptbench.rs`) and Compression, a quick speed test of every
//! compression profile on data generated here, at run time, in a
//! temporary folder (nothing is shipped or read from the user's files). Each profile compresses and decompresses
//! its sample with the `sloot` program, one at a time; the round trip is checked byte for byte.

use crate::cli;
use crate::style;
use egui::{RichText, Ui};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

const SIZE: egui::Vec2 = egui::vec2(720.0, 440.0);
const MIN_SIZE: egui::Vec2 = egui::vec2(600.0, 340.0);

/// Sample size per profile. The LZ profiles need tens of MB to show their speed (on 4 MB, start-up and the
/// threads' warm-up made Fast look 4x slower than it is); the context-mixing profiles run at the same speed on
/// any size, so they get little. About a minute
/// in all on an i7-12700KF.
fn sample_size(profile: &str) -> usize {
    match profile {
        "fastest" | "fast" | "normal" => 32 << 20,
        "medium" => 4 << 20,
        "high" => 2 << 20,
        _ => 256 << 10,
    }
}

/// Every profile reads a prefix of the same generated data, so the ratios compare like with like.
const SEED: u64 = 0x51007;

// ---------- generated data ----------

/// xorshift64*: small, seeded, repeatable.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed.max(1))
    }
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() >> 11) as usize % n.max(1)
    }
}

const WORDS: &[&str] = &[
    "the", "of", "and", "to", "in", "is", "that", "it", "was", "for", "on", "are", "with", "as", "his", "they", "be", "at", "one", "have", "this", "from",
    "or", "had", "by", "word", "but", "not", "what", "all", "were", "we", "when", "your", "can", "said", "there", "use", "each", "which", "she", "do",
    "how", "their", "if", "will", "up", "other", "about", "out", "many", "then", "them", "these", "so", "some", "her", "would", "make", "like", "him",
    "into", "time", "has", "look", "two", "more", "write", "go", "see", "number", "no", "way", "could", "people", "my", "than", "first", "water", "been",
    "call", "who", "oil", "its", "now", "find", "long", "down", "day", "did", "get", "come", "made", "may", "part", "archive", "compress", "model",
];

fn english(rng: &mut Rng, len: usize, out: &mut Vec<u8>) {
    let end = out.len() + len;
    let mut start = true;
    while out.len() < end {
        let w = WORDS[rng.below(WORDS.len())];
        if start {
            let mut c = w.bytes();
            if let Some(f) = c.next() {
                out.push(f.to_ascii_uppercase());
                out.extend(c);
            }
        } else {
            out.extend_from_slice(w.as_bytes());
        }
        start = false;
        match rng.below(14) {
            0 => {
                out.extend_from_slice(b". ");
                start = true;
            }
            1 => out.extend_from_slice(b", "),
            2 if out.len() % 7 == 0 => out.extend_from_slice(b".\n"),
            _ => out.push(b' '),
        }
        if start && rng.below(8) == 0 {
            out.push(b'\n');
        }
    }
    out.truncate(end);
}

fn structured(rng: &mut Rng, len: usize, json: bool, out: &mut Vec<u8>) {
    let end = out.len() + len;
    let mut id = rng.below(1000);
    while out.len() < end {
        id += 1 + rng.below(3);
        let name = WORDS[rng.below(WORDS.len())];
        let value = rng.below(100_000) as f64 / 100.0;
        let city = ["Berlin", "Paris", "Oslo", "Lima", "Tokyo", "Cairo"][rng.below(6)];
        let line = if json {
            format!("{{\"id\": {id}, \"name\": \"{name}\", \"city\": \"{city}\", \"value\": {value:.2}, \"active\": {}}},\n", rng.below(2) == 0)
        } else {
            format!("{id},{name},{city},{value:.2},2026-{:02}-{:02}\n", 1 + rng.below(12), 1 + rng.below(28))
        };
        out.extend_from_slice(line.as_bytes());
    }
    out.truncate(end);
}

/// `size` bytes of a mix, in 16 KB pieces: random bytes, English-like text, CSV rows, JSON rows.
pub fn generate(size: usize, seed: u64) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    let mut out = Vec::with_capacity(size + 20_000);
    let mut k = 0;
    while out.len() < size {
        let n = (size - out.len()).min(16 << 10);
        match k % 4 {
            0 => {
                for _ in 0..n.div_ceil(8) {
                    out.extend_from_slice(&rng.next().to_le_bytes());
                }
            }
            1 => english(&mut rng, n, &mut out),
            2 => structured(&mut rng, n, false, &mut out),
            _ => structured(&mut rng, n, true, &mut out),
        }
        k += 1;
    }
    out.truncate(size);
    out
}

/// "12.3 MB/s", "850 KB/s".
pub fn speed(bytes: u64, secs: f64) -> String {
    if secs <= 0.0 {
        return "n/a".into();
    }
    let bps = bytes as f64 / secs;
    if bps >= 1024.0 * 1024.0 {
        format!("{:.1} MB/s", bps / 1048576.0)
    } else {
        format!("{:.1} KB/s", bps / 1024.0)
    }
}

// ---------- the run ----------

#[derive(Clone, Default)]
struct Row {
    profile: &'static str,
    size: u64,
    packed: Option<u64>,
    c_secs: Option<f64>,
    d_secs: Option<f64>,
    /// None until checked
    ok: Option<bool>,
    note: String,
}

#[derive(Default)]
struct Shared {
    rows: Vec<Row>,
    /// index of the profile being tested, and what it is doing
    current: usize,
    stage: &'static str,
    stage_start: Option<Instant>,
    done: bool,
    cancelled: bool,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

struct Run {
    shared: Arc<Mutex<Shared>>,
    cancel: Arc<AtomicBool>,
    child: Arc<Mutex<Option<Child>>>,
    dir: PathBuf,
}

impl Run {
    fn start(ctx: &egui::Context, exe: PathBuf, profiles: &[&'static str], size: Option<usize>) -> Run {
        let dir = std::env::temp_dir().join(format!("sloot-gui-bench-{}", std::process::id()));
        let rows = profiles.iter().map(|&p| Row { profile: p, size: size.unwrap_or_else(|| sample_size(p)) as u64, ..Default::default() }).collect();
        let run = Run {
            shared: Arc::new(Mutex::new(Shared { rows, ..Default::default() })),
            cancel: Arc::new(AtomicBool::new(false)),
            child: Arc::new(Mutex::new(None)),
            dir: dir.clone(),
        };
        let (shared, cancel, child, ctx) = (run.shared.clone(), run.cancel.clone(), run.child.clone(), ctx.clone());
        std::thread::spawn(move || {
            work(&exe, &dir, &shared, &cancel, &child, &ctx);
            let _ = std::fs::remove_dir_all(&dir);
            let mut s = lock(&shared);
            s.done = true;
            s.cancelled = cancel.load(Ordering::SeqCst);
            ctx.request_repaint();
        });
        run
    }

    fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
        if let Some(c) = lock(&self.child).as_mut() {
            let _ = c.kill();
        }
    }

    fn running(&self) -> bool {
        !lock(&self.shared).done
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        self.cancel();
        // the worker removes the folder itself; this covers the app closing first. A child that is still
        // dying holds its files open (Windows), so wait for it and try again for a moment.
        for _ in 0..50 {
            std::thread::sleep(Duration::from_millis(50));
            if !self.dir.exists() || std::fs::remove_dir_all(&self.dir).is_ok() {
                break;
            }
        }
    }
}

fn run_sloot(exe: &Path, args: Vec<OsString>, child: &Mutex<Option<Child>>, cancel: &AtomicBool) -> Result<f64, String> {
    let started = Instant::now();
    let mut c = cli::command(exe, &cli::Cmd { args, env: vec![("SLOOT_PRIORITY", "low".to_string().into())] }, false, false);
    c.stdout(Stdio::null()).stderr(Stdio::piped());
    let mut ch = c.spawn().map_err(|e| format!("cannot run sloot: {e}"))?;
    let err = ch.stderr.take();
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        if let Some(mut e) = err {
            let _ = std::io::Read::read_to_string(&mut e, &mut s);
        }
        s
    });
    *lock(child) = Some(ch);
    let status = loop {
        if let Some(ch) = lock(child).as_mut() {
            if cancel.load(Ordering::SeqCst) {
                let _ = ch.kill();
            }
            match ch.try_wait() {
                Ok(Some(st)) => break Ok(st),
                Ok(None) => {}
                Err(e) => break Err(e.to_string()),
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let secs = started.elapsed().as_secs_f64();
    *lock(child) = None;
    let stderr = reader.join().unwrap_or_default();
    if cancel.load(Ordering::SeqCst) {
        return Err("cancelled".into());
    }
    match status {
        Ok(st) if st.success() => Ok(secs),
        Ok(_) => Err(cli::last_error(&stderr)),
        Err(e) => Err(e),
    }
}

fn work(exe: &Path, dir: &Path, shared: &Mutex<Shared>, cancel: &AtomicBool, child: &Mutex<Option<Child>>, ctx: &egui::Context) {
    let _ = std::fs::remove_dir_all(dir);
    if let Err(e) = std::fs::create_dir_all(dir) {
        lock(shared).rows[0].note = format!("no temporary folder: {e}");
        return;
    }
    let n = lock(shared).rows.len();
    let biggest = lock(shared).rows.iter().map(|r| r.size).max().unwrap_or(0);
    let all = generate(biggest as usize, SEED);
    for i in 0..n {
        if cancel.load(Ordering::SeqCst) {
            return;
        }
        let (profile, size) = {
            let mut s = lock(shared);
            s.current = i;
            s.stage = "preparing data";
            s.stage_start = Some(Instant::now());
            (s.rows[i].profile, s.rows[i].size)
        };
        ctx.request_repaint();
        let (input, packed, back) = (dir.join("in.bin"), dir.join("out.sloot"), dir.join("back.bin"));
        let data = &all[..size as usize];
        let result = (|| -> Result<(f64, u64, f64, bool), String> {
            std::fs::write(&input, data).map_err(|e| e.to_string())?;
            {
                let mut s = lock(shared);
                s.stage = "compressing";
                s.stage_start = Some(Instant::now());
            }
            let c = run_sloot(exe, vec!["c".into(), "-p".into(), profile.into(), input.clone().into(), packed.clone().into()], child, cancel)?;
            let psize = std::fs::metadata(&packed).map(|m| m.len()).map_err(|e| e.to_string())?;
            {
                let mut s = lock(shared);
                s.rows[i].packed = Some(psize);
                s.rows[i].c_secs = Some(c);
                s.stage = "decompressing";
                s.stage_start = Some(Instant::now());
            }
            ctx.request_repaint();
            let d = run_sloot(exe, vec!["d".into(), packed.clone().into(), back.clone().into()], child, cancel)?;
            let same = std::fs::read(&back).map(|b| b == data).unwrap_or(false);
            Ok((c, psize, d, same))
        })();
        {
            let mut s = lock(shared);
            match result {
                Ok((_, _, d, same)) => {
                    s.rows[i].d_secs = Some(d);
                    s.rows[i].ok = Some(same);
                }
                Err(e) if e == "cancelled" => return,
                Err(e) => {
                    s.rows[i].ok = Some(false);
                    s.rows[i].note = e;
                }
            }
        }
        for f in [&input, &packed, &back] {
            let _ = std::fs::remove_file(f);
        }
        ctx.request_repaint();
    }
}

// ---------- the window ----------

/// Sample size choices: None is "Auto (per profile)" (see `sample_size`).
const PRESETS: [(&str, usize); 6] = [("256 KB", 256 << 10), ("1 MB", 1 << 20), ("4 MB", 4 << 20), ("16 MB", 16 << 20), ("32 MB", 32 << 20), ("64 MB", 64 << 20)];

/// Rough speed of a profile in MB/s (one direction), used only for the time estimate.
fn approx_speed(profile: &str) -> f64 {
    match profile {
        "fastest" => 60.0,
        "fast" => 20.0,
        "normal" => 15.0,
        "medium" => 1.5,
        "high" => 0.5,
        _ => 0.08,
    }
}

/// Seconds for compress plus decompress of `bytes` (about twice the one-way time).
fn estimate_secs(profile: &str, bytes: usize) -> f64 {
    bytes as f64 / 1048576.0 / approx_speed(profile) * 2.0
}

pub struct Benchmark {
    run: Option<Run>,
    pos: Option<egui::Pos2>,
    /// per profile (same order as `cli::PROFILES`): included in the test
    include: Vec<bool>,
    /// None: Auto (per profile); Some(i): `PRESETS[i]`
    size_choice: Option<usize>,
    /// the Encryption tab is shown
    encryption: bool,
    crypt: crate::cryptbench::CryptBench,
}

impl Default for Benchmark {
    fn default() -> Self {
        Benchmark { run: None, pos: None, include: vec![true; cli::PROFILES.len()], size_choice: None, encryption: false, crypt: Default::default() }
    }
}

impl Benchmark {
    /// Show the window; false once it is closed.
    pub fn show(&mut self, ctx: &egui::Context, exe: Option<&PathBuf>) -> bool {
        if self.pos.is_none() {
            let main = ctx.input(|i| i.viewport().outer_rect);
            self.pos = Some(main.map_or(egui::pos2(120.0, 80.0), |r| (r.center() - SIZE / 2.0).max(egui::pos2(0.0, 0.0))));
        }
        let vb = egui::ViewportBuilder::default()
            .with_title("sloot-gui - Benchmark")
            .with_inner_size(SIZE)
            .with_min_inner_size(MIN_SIZE)
            .with_resizable(true)
            .with_maximize_button(false)
            .with_position(self.pos.unwrap())
            .with_icon(style::icon());
        let mut open = true;
        ctx.show_viewport_immediate(egui::ViewportId::from_hash_of("sloot-benchmark"), vb, |ui, _class| {
            crate::style::fit_tooltips(ui.ctx());
            if ui.ctx().input(|i| i.viewport().close_requested()) {
                open = false;
            }
            egui::CentralPanel::default().show(ui, |ui| self.body(ui, exe));
        });
        if !open {
            self.run = None; // stops a running test and removes the temporary files
            self.crypt = Default::default();
        }
        open
    }

    fn chosen_size(&self, profile: &str) -> usize {
        self.size_choice.map_or_else(|| sample_size(profile), |i| PRESETS[i].1)
    }

    fn body(&mut self, ui: &mut Ui, exe: Option<&PathBuf>) {
        let running = self.run.as_ref().is_some_and(|r| r.running());
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.encryption, false, "Compression");
            ui.selectable_value(&mut self.encryption, true, "Encryption");
        });
        ui.add_space(4.0);
        if self.encryption {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Encryption speed test").size(18.0).strong());
                ui.label(RichText::new("How fast each cipher encrypts and decrypts on this PC.").weak());
            });
            ui.add_space(2.0);
            ui.separator();
            self.crypt.ui(ui, exe);
            // (a compression test started before keeps running behind this tab)
            if running {
                ui.ctx().request_repaint_after(Duration::from_millis(500));
            }
            return;
        }
        ui.horizontal(|ui| {
            ui.label(RichText::new("Compression speed test").size(18.0).strong());
            ui.label(RichText::new("Packs and unpacks generated data with every profile.").weak()).on_hover_text(
                "Every profile packs and unpacks the same data, generated now (random bytes, English-like text, CSV and JSON rows), and deletes it afterwards. \
                 With Auto, the slow profiles get a shorter piece of it. Real files differ: big files run faster on Ultra, which splits them across cores.",
            );
        });
        ui.add_space(2.0);
        ui.separator();

        // controls: sample size, profiles, start / cancel
        ui.add_enabled_ui(!running, |ui| {
            ui.horizontal(|ui| {
                ui.label("Sample size");
                let label = self.size_choice.map_or("Auto (per profile)", |i| PRESETS[i].0);
                egui::ComboBox::from_id_salt("bench-size").selected_text(label).width(150.0).show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.size_choice, None, "Auto (per profile)");
                    for (i, p) in PRESETS.iter().enumerate() {
                        ui.selectable_value(&mut self.size_choice, Some(i), p.0);
                    }
                })
                .response
                .on_hover_text("Auto gives the fast profiles a big sample and the slow ones a small one. A fixed size is the same for every profile.");
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("Profiles");
                for (k, p) in cli::PROFILES.iter().enumerate() {
                    let secs = estimate_secs(p.0, self.chosen_size(p.0));
                    ui.checkbox(&mut self.include[k], p.0).on_hover_text(format!("{}\nAbout {} at this sample size", p.1, style::human(secs)));
                }
                if ui.small_button("All").clicked() {
                    self.include.iter_mut().for_each(|b| *b = true);
                }
                if ui.small_button("None").clicked() {
                    self.include.iter_mut().for_each(|b| *b = false);
                }
            });
        });
        let selected: Vec<&'static str> = cli::PROFILES.iter().zip(&self.include).filter(|(_, on)| **on).map(|(p, _)| p.0).collect();
        let total: f64 = selected.iter().map(|p| estimate_secs(p, self.chosen_size(p))).sum();
        ui.horizontal(|ui| {
            if running {
                if ui.button("Cancel").clicked()
                    && let Some(r) = &self.run
                {
                    r.cancel();
                }
            } else {
                let label = if self.run.is_some() { "Run again" } else { "Start" };
                if ui.add_enabled(exe.is_some() && !selected.is_empty(), egui::Button::new(label).min_size(egui::vec2(90.0, 0.0))).clicked()
                    && let Some(e) = exe
                {
                    drop(self.run.take());
                    self.run = Some(Run::start(ui.ctx(), e.clone(), &selected, self.size_choice.map(|i| PRESETS[i].1)));
                }
            }
            if exe.is_none() {
                ui.colored_label(style::ERR, "sloot was not found (see Tools > Settings).");
            } else if selected.is_empty() {
                ui.label(RichText::new("Pick at least one profile.").weak());
            } else {
                let hint = format!("Estimated time: {}", style::human_left(total));
                ui.label(RichText::new(hint).weak()).on_hover_text("Rough guess from typical speeds on a fast desktop CPU; yours may differ.");
            }
        });
        ui.add_space(2.0);

        // the rows: the live ones, or empty ones before the first run
        let (rows, current, stage, since, done, cancelled) = match &self.run {
            Some(run) => {
                let s = lock(&run.shared);
                (s.rows.clone(), s.current, s.stage, s.stage_start, s.done, s.cancelled)
            }
            None => (selected.iter().map(|p| Row { profile: p, size: self.chosen_size(p) as u64, ..Default::default() }).collect(), 0, "", None, true, false),
        };
        if self.run.is_some() {
            let finished = rows.iter().filter(|r| r.ok.is_some()).count();
            let frac = if done && !cancelled { 1.0 } else { finished as f32 / rows.len().max(1) as f32 };
            let status = if done {
                if cancelled { "Cancelled".to_string() } else { "Done".to_string() }
            } else {
                format!("{}: {} ({:.0} s)", rows.get(current).map_or("", |r| r.profile), stage, since.map_or(0.0, |t| t.elapsed().as_secs_f64()))
            };
            ui.add(egui::ProgressBar::new(frac).text(status).desired_width(ui.available_width()));
        }
        ui.add_space(4.0);
        results_table(ui, &rows, current, done);
        if running {
            ui.ctx().request_repaint_after(Duration::from_millis(500));
        }
    }
}

fn results_table(ui: &mut Ui, rows: &[Row], current: usize, done: bool) {
    use egui_extras::{Column, TableBuilder};
    let right = egui::Layout::right_to_left(egui::Align::Center);
    let track = ui.visuals().extreme_bg_color;
    let fill = style::accent(ui).gamma_multiply(0.55);
    TableBuilder::new(ui)
        .striped(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::exact(90.0))
        .column(Column::exact(72.0))
        .column(Column::exact(90.0))
        .column(Column::exact(90.0))
        .column(Column::exact(110.0))
        .column(Column::remainder().at_least(120.0))
        .header(24.0, |mut h| {
            h.col(|ui| {
                ui.label(RichText::new("Profile").strong());
            });
            for t in ["Sample", "Compress", "Decompress"] {
                h.col(|ui| {
                    ui.with_layout(right, |ui| ui.label(RichText::new(t).strong()));
                });
            }
            h.col(|ui| {
                ui.label(RichText::new("Round trip").strong());
            });
            h.col(|ui| {
                ui.label(RichText::new("Packed size").strong());
            });
        })
        .body(|body| {
            body.rows(26.0, rows.len(), |mut row| {
                let i = row.index();
                let r = &rows[i];
                let active = !done && i == current;
                row.set_selected(active);
                row.col(|ui| {
                    if active {
                        ui.add(egui::Spinner::new().size(14.0));
                    }
                    ui.label(RichText::new(r.profile).strong());
                });
                row.col(|ui| {
                    ui.with_layout(right, |ui| ui.label(style::size(r.size)));
                });
                row.col(|ui| {
                    ui.with_layout(right, |ui| match r.c_secs {
                        Some(s) => ui.label(speed(r.size, s)),
                        None => ui.weak(if active { "running" } else { "-" }),
                    });
                });
                row.col(|ui| {
                    ui.with_layout(right, |ui| match r.d_secs {
                        Some(s) => ui.label(speed(r.size, s)),
                        None => ui.weak(if active && r.c_secs.is_some() { "running" } else { "-" }),
                    });
                });
                row.col(|ui| {
                    match r.ok {
                        Some(true) => ui.colored_label(style::ok(ui), "OK"),
                        Some(false) => ui
                            .colored_label(style::ERR, if r.note.is_empty() { "Mismatch".to_string() } else { format!("Failed: {}", shorten(&r.note, 10)) })
                            .on_hover_text(&r.note),
                        None => ui.weak("-"),
                    };
                });
                row.col(|ui| match r.packed {
                    Some(p) => {
                        let frac = (p as f64 / r.size.max(1) as f64) as f32;
                        let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width().max(60.0), 16.0), egui::Sense::hover());
                        let pr = ui.painter();
                        pr.rect_filled(rect, 3.0, track);
                        let mut bar = rect;
                        bar.set_width((rect.width() * frac.clamp(0.0, 1.0)).max(2.0));
                        pr.rect_filled(bar, 3.0, fill);
                        pr.text(
                            rect.left_center() + egui::vec2(6.0, 0.0),
                            egui::Align2::LEFT_CENTER,
                            format!("{:.1}%", frac * 100.0),
                            egui::FontId::proportional(12.0),
                            ui.visuals().text_color(),
                        );
                        resp.on_hover_text(format!("{} packed to {}", style::size(r.size), style::size(p)));
                    }
                    None => {
                        ui.weak("-");
                    }
                });
            });
        });
}

fn shorten(s: &str, max: usize) -> String {
    if s.chars().count() <= max { s.to_string() } else { format!("{}...", s.chars().take(max - 3).collect::<String>()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_is_repeatable_and_mixed() {
        let a = generate(100_000, 7);
        assert_eq!(a.len(), 100_000);
        assert_eq!(a, generate(100_000, 7));
        assert_ne!(a, generate(100_000, 8));
        // the text part holds words, the structured part holds braces
        assert!(a.windows(5).any(|w| w == b" the " || w == b"{\"id\""));
        assert_eq!(generate(10, 1).len(), 10);
    }

    #[test]
    fn speeds() {
        assert_eq!(speed(2 << 20, 1.0), "2.0 MB/s");
        assert_eq!(speed(2048, 1.0), "2.0 KB/s");
        assert_eq!(speed(1, 0.0), "n/a");
    }
}
