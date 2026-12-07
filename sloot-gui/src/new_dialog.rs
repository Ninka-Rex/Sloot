//! "New archive" window: files and folders, output file, profile, password, advanced knobs.

use crate::archive;
use crate::cli::{self, NewOpts, Secret};
use crate::knob_help::{self, Kind};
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

/// Width of the explanations under a choice in the form.
const HINT_WIDTH: f32 = 430.0;

const PRIORITIES: [(&str, &str); 3] = [("Normal", "normal"), ("Low (keeps the PC responsive)", "low"), ("Lowest (background)", "idle")];

/// Width and height of the cells in front of a row of the list.
const CELL: f32 = 22.0;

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
#[derive(Default)]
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

/// `sloot mem <profile> <inputs>` with the dialog's knobs: (at least to pack, at least to unpack, biggest file, up to
/// about to pack, up to about to unpack).
fn mem_estimate(exe: &Path, profile: &str, knobs: &str, inputs: &[PathBuf], exclude: &[PathBuf]) -> Option<(u64, u64, u64, u64, u64)> {
    let mut c = std::process::Command::new(exe);
    let skip = exclude.iter().map(|p| {
        let mut a = std::ffi::OsString::from("--exclude=");
        a.push(p);
        a
    });
    let args: Vec<std::ffi::OsString> =
        ["mem", profile].iter().map(|a| a.into()).chain(inputs.iter().map(|p| p.clone().into_os_string())).chain(skip).collect();
    crate::cli::add_args(&mut c, &args);
    if !knobs.is_empty() {
        c.env("SLOOT_KNOBS", knobs);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    let o = c.output().ok()?;
    let out = String::from_utf8_lossy(&o.stdout);
    let line = out.lines().find(|l| l.starts_with("mem pack "))?;
    let w: Vec<&str> = line.split_whitespace().collect();
    Some((w.get(2)?.parse().ok()?, w.get(4)?.parse().ok()?, w.get(6)?.parse().ok()?, w.get(8)?.parse().ok()?, w.get(10)?.parse().ok()?))
}

/// Memory choices (exp 183): the knob `tables` (largest model table, MB) of the context-mixing profiles.
const MEM_CHOICES: &[(&str, i64)] = &[("Profile default (2 GB tables)", 0), ("Large (8 GB tables)", 8192), ("Medium (4 GB)", 4096), ("Small (1 GB)", 1024), ("Tiny (256 MB)", 256)];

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
    mem: Option<(u64, u64, u64, u64, u64)>,
    mem_key: String,
    mem_rx: Option<Receiver<(String, Option<(u64, u64, u64, u64, u64)>)>>,
    /// Where the window opens: over the main window.
    pos: Option<egui::Pos2>,
    /// This dialog's own window (a new one each time: see `ui`).
    vid: u64,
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
            mem_rx: None,
            pos: None,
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
            self.output = dir.join(format!("{}.{}", stem, archive::EXT)).display().to_string();
        }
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
            return Err("Choose where to save the archive.".into());
        }
        if !cli::valid_knobs(&self.knobs) {
            return Err("Advanced knobs must look like name=value,name=value (whole numbers).".into());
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
        let size = egui::vec2(590.0, 480.0);
        if self.pos.is_none() {
            // centred over the main window (its outer rectangle, in screen points)
            let main = ctx.input(|i| i.viewport().outer_rect);
            self.pos = Some(main.map_or(egui::pos2(100.0, 60.0), |r| (r.center() - size / 2.0).max(egui::pos2(0.0, 0.0))));
        }
        let vb = egui::ViewportBuilder::default()
            .with_title("sloot-gui - New archive")
            .with_inner_size(size)
            .with_min_inner_size([500.0, 340.0])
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
            egui::Panel::bottom("new-buttons").show(ui, |ui| {
                ui.add_space(6.0);
                if let Some(e) = &self.error {
                    ui.colored_label(style::ERR, e);
                }
                ui.add_enabled_ui(!self.comment_open, |ui| {
                    ui.horizontal(|ui| {
                        if ui.button("Create").clicked() {
                            match self.check() {
                                Err(e) => self.error = Some(e),
                                Ok(()) => {
                                    let out = self.output_path();
                                    let replace = !out.exists()
                                        || rfd::MessageDialog::new()
                                            .set_title("New archive")
                                            .set_description(format!("{} already exists. Replace it?", out.display()))
                                            .set_buttons(rfd::MessageButtons::YesNo)
                                            .show()
                                            == rfd::MessageDialogResult::Yes;
                                    if replace {
                                        self.error = None;
                                        outcome = Outcome::Start;
                                    }
                                }
                            }
                        }
                        if ui.button("Cancel").clicked() {
                            outcome = Outcome::Cancel;
                        }
                        ui.add_space(8.0);
                        self.mem_bar_ui(ui);
                    });
                });
                ui.add_space(6.0);
            });
            egui::CentralPanel::default().show(ui, |ui| {
                ui.add_enabled_ui(!self.comment_open, |ui| {
                    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| self.form(ui, settings));
                });
            });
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

    fn form(&mut self, ui: &mut egui::Ui, settings: &mut Settings) {
        self.files_ui(ui);

        ui.add_space(8.0);
        ui.label(egui::RichText::new("Archive").strong());
        ui.horizontal(|ui| {
            let r = ui.add(egui::TextEdit::singleline(&mut self.output).desired_width(ui.available_width() - 90.0));
            if r.changed() {
                self.out_touched = true;
            }
            if ui.button("Browse...").clicked() {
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
        });

        ui.add_space(8.0);
        egui::Grid::new("new-grid").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
            ui.label("Preset:");
            self.preset_row(ui, settings);
            ui.end_row();

            ui.label("Compression:");
            let current = cli::PROFILES[self.profile].1;
            egui::ComboBox::from_id_salt("new-profile").selected_text(current).width(380.0).show_ui(ui, |ui| {
                for (i, p) in cli::PROFILES.iter().enumerate() {
                    if ui.selectable_label(i == self.profile, p.1).clicked() {
                        self.profile = i;
                    }
                }
            });
            ui.end_row();

            ui.label("Solid block:");
            self.block_combo(ui);
            ui.end_row();

            ui.label("Password:");
            ui.horizontal(|ui| {
                crate::style::password_field(ui, &mut self.password, self.show_password, "none", 200.0);
                ui.checkbox(&mut self.show_password, "Show");
            });
            ui.end_row();

            if !self.password.is_empty() {
                ui.label("Confirm:");
                ui.horizontal(|ui| {
                    crate::style::password_field(ui, &mut self.password2, self.show_password, "type it again", 200.0);
                    if !self.password2.is_empty() {
                        if self.password2 == self.password {
                            ui.colored_label(style::ok(ui), "✔ same");
                        } else if !self.password.starts_with(self.password2.as_str()) {
                            ui.colored_label(style::ERR, "not the same");
                        }
                    }
                });
                ui.end_row();
            } else {
                self.password2.clear();
            }

            let has_pw = !self.password.is_empty();
            ui.label("Encryption:");
            ui.add_enabled_ui(has_pw, |ui| {
                ui.horizontal(|ui| {
                    egui::ComboBox::from_id_salt("new-cipher").selected_text(CIPHERS[self.cipher].0).width(170.0).show_ui(ui, |ui| {
                        for (i, c) in CIPHERS.iter().enumerate() {
                            if ui.selectable_label(i == self.cipher, c.0).clicked() {
                                self.cipher = i;
                            }
                        }
                    });
                    ui.checkbox(&mut self.hide_names, "Encrypt file names");
                });
            });
            ui.end_row();

            ui.label("Recovery record:");
            egui::ComboBox::from_id_salt("new-rr").selected_text(RECOVERY[self.recovery].0).width(100.0).show_ui(ui, |ui| {
                for (i, r) in RECOVERY.iter().enumerate() {
                    if ui.selectable_label(i == self.recovery, r.0).clicked() {
                        self.recovery = i;
                    }
                }
            });
            ui.end_row();

            ui.label("Comment:");
            self.comment_row(ui);
            ui.end_row();

            ui.label("CPU use:");
            egui::ComboBox::from_id_salt("new-priority")
                .selected_text(PRIORITIES.iter().find(|p| p.1 == self.priority).map_or("Normal", |p| p.0))
                .width(250.0)
                .show_ui(ui, |ui| {
                    for p in PRIORITIES {
                        if ui.selectable_label(self.priority == p.1, p.0).clicked() {
                            self.priority = p.1.to_string();
                        }
                    }
                });
            ui.end_row();

            ui.label("Cores:");
            self.cores_combo(ui);
            ui.end_row();

            if matches!(self.profile_name(), "medium" | "high" | "ultra") {
                ui.label("Memory (RAM):");
                self.memory_ui(ui);
                ui.end_row();
            }
        });

        ui.add_space(8.0);
        egui::CollapsingHeader::new("Advanced settings").default_open(false).show(ui, |ui| {
            self.knob_controls(ui);
            ui.add_space(6.0);
            ui.label(style::note("Knob string (what the boxes above write; other knobs can be typed here). Added to the profile's own settings and wins over them."));
            ui.add(
                egui::TextEdit::singleline(&mut self.knobs)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("e.g. tables=512,pieces=4")
                    .desired_width(f32::INFINITY),
            );
            if !cli::valid_knobs(&self.knobs) {
                ui.colored_label(style::ERR, "Not a valid knob string (known names, whole numbers).");
            }
            ui.horizontal(|ui| {
                ui.label("CPU threads:");
                ui.add(egui::DragValue::new(&mut self.threads).range(0..=256));
                ui.label(style::note("0 = all cores"));
            });
        });
        ui.label(style::note("The password is handed to sloot in the SLOOT_PASSWORD environment variable, never on the command line."));
    }

    fn preset_row(&mut self, ui: &mut egui::Ui, settings: &mut Settings) {
        ui.horizontal(|ui| {
            let cur = self.preset();
            let shown = settings.presets.iter().find(|p| Preset { name: String::new(), ..(*p).clone() } == cur).map_or("(last used)".to_string(), |p| p.name.clone());
            let mut pick: Option<usize> = None;
            egui::ComboBox::from_id_salt("new-preset").selected_text(shown).width(160.0).show_ui(ui, |ui| {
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
            // the name box takes what Save and Delete leave of the row, so the row never runs past the window
            let w = (ui.available_width() - 130.0).clamp(70.0, 130.0);
            ui.add(egui::TextEdit::singleline(&mut self.preset_name).hint_text("preset name").desired_width(w));
            let name = self.preset_name.trim().to_string();
            if ui.add_enabled(!name.is_empty(), egui::Button::new("Save")).on_hover_text("Keep these compression, encryption type and CPU settings (not the password)").clicked() {
                let p = Preset { name: name.clone(), ..self.preset() };
                match settings.presets.iter_mut().find(|x| x.name == name) {
                    Some(x) => *x = p,
                    None => settings.presets.push(p),
                }
                settings.save();
            }
            if ui.add_enabled(settings.presets.iter().any(|p| p.name == name), egui::Button::new("Delete")).clicked() {
                settings.presets.retain(|p| p.name != name);
                self.preset_name.clear();
                settings.save();
            }
        });
    }

    fn cores_combo(&mut self, ui: &mut egui::Ui) {
        let info = self.info.as_ref();
        let count = |k: &str| match (info, k) {
            (Some(i), "p") => Some(i.p),
            (Some(i), "e") => Some(i.e),
            (Some(i), "lpe") => Some(i.lpe),
            _ => None,
        };
        let opts: [(&str, &str, &str); 4] = [
            ("all", "All cores", ""),
            ("p", "Performance cores only", "the fast cores"),
            ("e", "Efficiency cores only", "the small cores: slower, cooler, leaves the fast ones free"),
            ("lpe", "Low power efficiency cores only", "the low-power cores some chips (Intel Core Ultra) have beside the efficiency cores"),
        ];
        let label = |k: &str, text: &str| match count(k) {
            Some(n) if n > 0 => format!("{text} ({n})"),
            _ => text.to_string(),
        };
        let hybrid = info.is_none_or(|i| i.hybrid());
        let shown = opts.iter().find(|o| o.0 == self.cores).map_or("All cores".to_string(), |o| label(o.0, o.1));
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("new-cores").selected_text(shown).width(250.0).show_ui(ui, |ui| {
                for (k, text, tip) in opts {
                    let avail = k == "all" || (hybrid && count(k).is_none_or(|n| n > 0));
                    let r = ui.add_enabled(avail, egui::Button::selectable(self.cores == k, label(k, text)));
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
            if let Some(i) = info
                && !i.hybrid()
            {
                ui.label(style::note("this PC has one kind of core"));
            }
        });
    }

    /// Is `p` left out, itself or through a folder above it?
    fn left_out(&self, p: &Path) -> bool {
        self.excluded.iter().any(|x| p.starts_with(x))
    }

    /// The files and folders to add. A folder opens to show what it holds, with a box to leave each one out.
    fn files_ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("Files and folders").strong());
            let n = self.excluded.len();
            let text = if n == 0 { format!("{} item(s)", self.inputs.len()) } else { format!("{} item(s), {n} left out", self.inputs.len()) };
            ui.label(egui::RichText::new(text).weak());
        });
        let mut act = ListAction::default();
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_width(ui.available_width());
            if self.inputs.is_empty() {
                ui.label(egui::RichText::new("Drop files and folders here, or use the buttons below.").weak());
            } else {
                ui.label(style::note("Open a folder (the arrow) to untick what should stay out of the archive."));
            }
            egui::ScrollArea::vertical().id_salt("new-inputs").max_height(190.0).auto_shrink([false, true]).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 3.0;
                for (i, p) in self.inputs.clone().iter().enumerate() {
                    self.row(ui, p, 0, Some(i), &mut act);
                }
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
        ui.horizontal(|ui| {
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
        });
    }

    /// One row of the list: an input (with a button to remove it) or something inside an opened folder (with a box
    /// to leave it out), then the rows of an opened folder below it.
    fn row(&self, ui: &mut egui::Ui, p: &Path, depth: usize, input: Option<usize>, act: &mut ListAction) {
        let dir = p.is_dir();
        let open = dir && self.open.contains(p);
        let covered = depth > 0 && p.parent().is_some_and(|d| self.left_out(d));
        let out = self.left_out(p);
        ui.horizontal(|ui| {
            ui.add_space(depth as f32 * 20.0);
            // (every row has the same two cells, so the boxes and arrows line up whatever the row holds)
            if dir {
                if arrow_button(ui, open).on_hover_text(if open { "Close" } else { "Open" }).clicked() {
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
            let text = match input {
                Some(_) => p.display().to_string(),
                None => p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
            };
            let mut rich = egui::RichText::new(text);
            if out || covered {
                rich = rich.weak().strikethrough();
            }
            ui.add(egui::Label::new(rich).truncate());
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
                        ui.add_space((depth + 1) as f32 * 20.0 + 2.0 * CELL);
                        ui.label(style::note("(empty)"));
                    });
                }
                Some(list) => {
                    for (k, _) in list.iter().take(SHOWN_IN_FOLDER) {
                        self.row(ui, k, depth + 1, None, act);
                    }
                    if list.len() > SHOWN_IN_FOLDER {
                        ui.horizontal(|ui| {
                            ui.add_space((depth + 1) as f32 * 20.0 + 2.0 * CELL);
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
    fn block_combo(&mut self, ui: &mut egui::Ui) {
        const SIZES: [(i64, &str); 8] = [(1, "1 MB"), (4, "4 MB"), (16, "16 MB"), (64, "64 MB"), (256, "256 MB"), (1024, "1 GB"), (4096, "4 GB"), (16384, "16 GB")];
        let pname = cli::PROFILES[self.profile].0;
        // whole files of every kind share blocks
        let lz = matches!(pname, "fast" | "normal");
        let base = if matches!(pname, "fastest" | "fast" | "normal") { 1024 } else { 4 };
        let name = |mb: i64| SIZES.iter().find(|s| s.0 == mb).map_or(format!("{mb} MB"), |s| s.1.to_string());
        let off = knob_help::get(&self.knobs, "solid") == Some(0);
        let user = knob_help::get(&self.knobs, "solid").filter(|&v| v > 0);
        let shown = if off {
            "Off (each file alone)".to_string()
        } else {
            match user {
                Some(mb) => name(mb),
                None => format!("Profile default ({})", name(base)),
            }
        };
        // None = profile default, Some(0) = off, Some(mb) = that size
        let mut pick: Option<Option<i64>> = None;
        ui.vertical(|ui| {
            ui.set_max_width(HINT_WIDTH);
            egui::ComboBox::from_id_salt("new-block").selected_text(shown).width(250.0).show_ui(ui, |ui| {
                if ui.selectable_label(!off && user.is_none(), format!("Profile default ({})", name(base))).clicked() {
                    pick = Some(None);
                }
                if ui.selectable_label(off, "Off (each file alone)").clicked() {
                    pick = Some(Some(0));
                }
                for (mb, label) in SIZES {
                    if ui.selectable_label(!off && user == Some(mb), label).clicked() {
                        pick = Some(Some(mb));
                    }
                }
            });
            // (LZ: every file shares blocks of this size; the other profiles bundle only small files by default)
            let what = if off {
                "Every file is compressed on its own."
            } else if lz {
                "How much data is compressed together. Bigger: repeats across files are found, so the archive is smaller, but opening one file unpacks its whole block."
            } else if user.is_some() {
                "Files up to this size are bundled and compressed together, by kind. Larger files always get a block of their own, which suits them better. Opening one file unpacks its whole block."
            } else {
                "How many small files are bundled and compressed together (a larger file always gets a block of its own). A chosen size also bundles files up to that size."
            };
            ui.add(egui::Label::new(style::note(what)).wrap());
        });
        // None = profile default, Some(0) = off, Some(mb) = that size
        if let Some(p) = pick {
            self.knobs = knob_help::set(&self.knobs, "solid", p);
        }
    }

    fn comment_row(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let has = !self.comment.trim().is_empty();
            if ui.button(if has { "Edit..." } else { "Add..." }).clicked() {
                self.comment_draft = self.comment.clone();
                self.comment_open = true;
                self.comment_just_opened = true;
            }
            if has {
                ui.add(egui::Label::new(style::note(style::comment_preview(&self.comment))).truncate());
            } else {
                ui.label(style::note("none"));
            }
        });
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

    /// Memory table size selector for CM profiles (`medium`, `high`, `ultra`).
    fn memory_ui(&mut self, ui: &mut egui::Ui) {
        let pname = self.profile_name();
        ui.vertical(|ui| {
            ui.set_max_width(HINT_WIDTH);
            let names: &[&str] = if matches!(pname, "medium" | "high" | "ultra") { &["tables"] } else { &[] };
            if !names.is_empty() {
                let cur = knob_help::get(&self.knobs, names[0]).unwrap_or(0);
                let label = MEM_CHOICES.iter().find(|c| c.1 == cur).map_or("Custom (see knobs)", |c| c.0);
                egui::ComboBox::from_id_salt("new-mem").selected_text(label).width(250.0).show_ui(ui, |ui| {
                    for &(l, v) in MEM_CHOICES {
                        if ui.selectable_label(cur == v, l).clicked() {
                            let mut k = self.knobs.clone();
                            for n in names {
                                k = knob_help::set(&k, n, (v > 0).then_some(v));
                            }
                            self.knobs = k;
                        }
                    }
                })
                .response
                .on_hover_text("Smaller tables need less memory and compress a little less (on big text, 4 GB tables about 0.6 % larger than 8 GB). Unpacking needs as much memory as packing.");
                ui.add(egui::Label::new(style::note("Size of the compressor's working tables. It does not change which files are compressed together (that is Solid block).")).wrap());
            }
        });
    }

    /// Refresh background `sloot mem` estimate when inputs, profile or knobs change.
    fn refresh_mem(&mut self, ctx: &egui::Context) {
        if self.inputs.is_empty() {
            self.mem = None;
            self.mem_key.clear();
            self.mem_rx = None;
            return;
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
        let key = format!("{pname}|{}|{:?}|{:?}", self.knobs.trim(), self.inputs, self.excluded);
        if key != self.mem_key && self.mem_rx.is_none() {
            if let Some(exe) = self.exe.clone() {
                let (tx, rx) = channel();
                let (k2, p, kn, inp, skip) = (key.clone(), pname.to_string(), self.knobs.trim().to_string(), self.inputs.clone(), self.excluded.clone());
                std::thread::spawn(move || {
                    let _ = tx.send((k2, mem_estimate(&exe, &p, &kn, &inp, &skip)));
                });
                self.mem_rx = Some(rx);
                self.mem_key = key;
                ctx.request_repaint_after(std::time::Duration::from_millis(200));
            }
        } else if self.mem_rx.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }
    }

    /// Concise RAM requirement shown on the bottom bar to the right of Create and Cancel.
    fn mem_bar_ui(&self, ui: &mut egui::Ui) {
        if self.inputs.is_empty() {
            return;
        }
        if self.mem_rx.is_some() {
            ui.label(style::note("Estimating RAM..."));
            return;
        }
        if let Some((pk, up, big, ppk, pup)) = self.mem {
            let opt = ppk.max(pk);
            let label = format!("Min RAM: {} / Optimal: {}", style::size(pk), style::size(opt));
            let tip = format!(
                "To pack: at least {} (up to about {} with several files at once).\nTo unpack: at least {} (up to about {}).\nBiggest file: {}.",
                style::size(pk),
                style::size(opt),
                style::size(up),
                style::size(pup.max(up)),
                style::size(big),
            );
            ui.add(egui::Label::new(egui::RichText::new(label).size(12.0)).truncate()).on_hover_text(tip);
        }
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
        for (group, defs) in knob_help::GROUPS {
            let shown: Vec<_> = defs.iter().filter(|d| self.all_knobs || d.profiles.contains(&pname)).collect();
            if shown.is_empty() {
                continue;
            }
            ui.add_space(4.0);
            ui.label(egui::RichText::new(*group).strong().size(12.0));
            for d in shown {
                let user = knob_help::get(&self.knobs, d.name);
                let base = d.defaults[self.profile];
                let mut on = user.is_some();
                let mut val = user.unwrap_or(base);
                let used = d.profiles.contains(&pname);
                ui.horizontal(|ui| {
                    let r = ui.checkbox(&mut on, egui::RichText::new(d.label).strong()).on_hover_text(format!("knob {}", d.name));
                    let tick = r.changed();
                    ui.add_enabled_ui(on, |ui| match d.kind {
                        Kind::Flag => {
                            let mut b = val != 0;
                            let text = if b { "on" } else { "off" };
                            if ui.checkbox(&mut b, text).changed() {
                                val = b as i64;
                            }
                        }
                        Kind::Num { min, max, unit } => {
                            ui.add(egui::DragValue::new(&mut val).range(min..=max));
                            if !unit.is_empty() {
                                ui.label(style::note(unit));
                            }
                        }
                    });
                    ui.label(egui::RichText::new(format!("({})", d.name)).monospace().weak().size(12.0));
                    if !used {
                        ui.label(style::note(format!("not used by {short}")).italics());
                    }
                    if tick || (on && Some(val) != user) {
                        self.knobs = knob_help::set(&self.knobs, d.name, on.then_some(val));
                    }
                });
                ui.indent(d.name, |ui| {
                    ui.add(egui::Label::new(style::note(d.help)).wrap());
                });
            }
        }
    }
}
