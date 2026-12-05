//! "New archive" window: files and folders, output file, profile, password, advanced knobs.

use crate::archive;
use crate::cli::{self, NewOpts, Secret};
use crate::knob_help::{self, Kind};
use crate::settings::{Preset, Settings};
use crate::style;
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
const HINT_WIDTH: f32 = 400.0;

const PRIORITIES: [(&str, &str); 3] = [("Normal", "normal"), ("Low (keeps the PC responsive)", "low"), ("Lowest (background)", "idle")];

/// What this PC offers, found by running sloot (`sloot cpus`).
#[derive(Default)]
struct Info {
    /// performance / efficiency / ultra-efficiency cores (0 = none of that kind)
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
fn mem_estimate(exe: &Path, profile: &str, knobs: &str, inputs: &[PathBuf]) -> Option<(u64, u64, u64, u64, u64)> {
    let mut c = std::process::Command::new(exe);
    let args: Vec<std::ffi::OsString> = ["mem", profile].iter().map(|a| a.into()).chain(inputs.iter().map(|p| p.clone().into_os_string())).collect();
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
            knobs: self.knobs.clone(),
            threads: self.threads,
            priority: self.priority.clone(),
            cores: self.cores.clone(),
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
        let size = egui::vec2(560.0, 480.0);
        if self.pos.is_none() {
            // centred over the main window (its outer rectangle, in screen points)
            let main = ctx.input(|i| i.viewport().outer_rect);
            self.pos = Some(main.map_or(egui::pos2(100.0, 60.0), |r| (r.center() - size / 2.0).max(egui::pos2(0.0, 0.0))));
        }
        let vb = egui::ViewportBuilder::default()
            .with_title("sloot-gui - New archive")
            .with_inner_size(size)
            .with_min_inner_size([480.0, 340.0])
            .with_maximize_button(false)
            .with_position(self.pos.unwrap())
            .with_icon(style::icon());
        let mut outcome = Outcome::Open;
        ctx.show_viewport_immediate(egui::ViewportId::from_hash_of(("sloot-new-archive", self.vid)), vb, |ui, _class| {
            let ctx = ui.ctx().clone();
            if ctx.input(|i| i.viewport().close_requested() || i.key_pressed(egui::Key::Escape)) {
                outcome = Outcome::Cancel;
            }
            let dropped: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).filter(|p| !p.as_os_str().is_empty() && !crate::drag::is_ours(p)).collect());
            if !dropped.is_empty() {
                self.add(dropped);
            }
            egui::Panel::bottom("new-buttons").show(ui, |ui| {
                ui.add_space(6.0);
                if let Some(e) = &self.error {
                    ui.colored_label(style::ERR, e);
                }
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
                });
                ui.add_space(6.0);
            });
            egui::CentralPanel::default().show(ui, |ui| {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| self.form(ui, settings));
            });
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
        ui.label(egui::RichText::new("Files and folders").strong());
        let mut remove: Option<usize> = None;
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_width(ui.available_width());
            if self.inputs.is_empty() {
                ui.label(egui::RichText::new("Drop files and folders here, or use the buttons below.").weak());
            }
            egui::ScrollArea::vertical().id_salt("new-inputs").max_height(150.0).auto_shrink([false, true]).show(ui, |ui| {
                for (i, p) in self.inputs.iter().enumerate() {
                    ui.horizontal(|ui| {
                        if ui.small_button("✖").on_hover_text("Remove").clicked() {
                            remove = Some(i);
                        }
                        ui.add(crate::sysicon::icon(ui.ctx(), &p.to_string_lossy(), p.is_dir()));
                        ui.add(egui::Label::new(p.display().to_string()).truncate());
                    });
                }
            });
        });
        if let Some(i) = remove {
            self.inputs.remove(i);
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
            if ui.add_enabled(!self.inputs.is_empty(), egui::Button::new("Clear")).clicked() {
                self.inputs.clear();
            }
            ui.label(egui::RichText::new(format!("{} item(s)", self.inputs.len())).weak());
        });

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
                            ui.colored_label(style::OK, "✔ same");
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
            ui.add(egui::TextEdit::singleline(&mut self.comment).desired_width(340.0));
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

            ui.label("Memory (RAM):");
            self.memory_ui(ui);
            ui.end_row();
        });

        ui.add_space(8.0);
        egui::CollapsingHeader::new("Advanced settings").default_open(false).show(ui, |ui| {
            self.knob_controls(ui);
            ui.add_space(6.0);
            ui.label(egui::RichText::new("Knob string (what the boxes above write; other knobs can be typed here). Added to the profile's own settings and wins over them.").weak().small());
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
                ui.label(egui::RichText::new("0 = all cores").weak().small());
            });
        });
        ui.label(egui::RichText::new("The password is handed to sloot in the SLOOT_PASSWORD environment variable, never on the command line.").weak().small());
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
            ("lpe", "Ultra-efficiency cores only", "the low-power cores some chips (Intel Core Ultra) have beside the efficiency cores"),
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
                ui.label(egui::RichText::new("this PC has one kind of core").weak().small());
            }
        });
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
            } else if lz || user.is_some() {
                "How much data is compressed together. Bigger: repeats across files are found, so the archive is smaller, but opening one file unpacks its whole block."
            } else {
                "How many small files are bundled and compressed together (a larger file always gets a block of its own). A chosen size also bundles files up to that size."
            };
            ui.add(egui::Label::new(egui::RichText::new(what).weak().small()).wrap());
        });
        // None = profile default, Some(0) = off, Some(mb) = that size
        if let Some(p) = pick {
            self.knobs = knob_help::set(&self.knobs, "solid", p);
        }
    }

    /// Memory row (exp 183): the table size for weaker machines (ultra / high) and how much memory packing and
    /// unpacking will need, estimated by `sloot mem` for the biggest file (refreshed when the profile, the knobs or the
    /// files change).
    fn memory_ui(&mut self, ui: &mut egui::Ui) {
        let pname = self.profile_name();
        ui.vertical(|ui| {
            ui.set_max_width(HINT_WIDTH);
            let names: &[&str] = if matches!(pname, "high" | "ultra") { &["tables"] } else { &[] };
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
                ui.add(egui::Label::new(egui::RichText::new("Size of the compressor's working tables. It does not change which files are compressed together (that is Solid block).").weak().small()).wrap());
            }
            // the estimate, refreshed in the background
            if let Some(rx) = &self.mem_rx
                && let Ok((key, m)) = rx.try_recv()
            {
                if key == self.mem_key {
                    self.mem = m;
                }
                self.mem_rx = None;
            }
            let key = format!("{pname}|{}|{:?}", self.knobs.trim(), self.inputs);
            if key != self.mem_key && self.mem_rx.is_none() && !self.inputs.is_empty() {
                if let Some(exe) = self.exe.clone() {
                    let (tx, rx) = channel();
                    let (k2, p, kn, inp) = (key.clone(), pname.to_string(), self.knobs.trim().to_string(), self.inputs.clone());
                    std::thread::spawn(move || {
                        let _ = tx.send((k2, mem_estimate(&exe, &p, &kn, &inp)));
                    });
                    self.mem_rx = Some(rx);
                    self.mem_key = key;
                    ui.ctx().request_repaint_after(std::time::Duration::from_millis(200));
                }
            } else if self.mem_rx.is_some() {
                ui.ctx().request_repaint_after(std::time::Duration::from_millis(200));
            }
            let gb = |b: u64| b as f64 / (1u64 << 30) as f64;
            let text = match (self.mem, self.mem_rx.is_some()) {
                (Some((pk, up, big, ppk, pup)), false) => {
                    let mut t = format!("Needs about {:.1} GB of free RAM to pack and {:.1} GB to unpack (the biggest file is {:.0} MB).", gb(pk), gb(up), big as f64 / 1e6);
                    // the sum over the files that could run side by side, when that is clearly more
                    if ppk > pk + pk / 10 + (1 << 29) {
                        t += &format!(" With more memory free it works on several large files at once and can use up to {:.1} GB to pack and {:.1} GB to unpack; with less it takes them in turn.", gb(ppk), gb(pup));
                    }
                    t
                }
                (_, true) => "Estimating the memory needed...".to_string(),
                (None, false) => String::new(),
            };
            if !text.is_empty() {
                ui.add(egui::Label::new(egui::RichText::new(text).small()).wrap());
            }
        });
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
        ui.label(egui::RichText::new("Tick a box to change a setting; unticked, the profile decides (its value is shown greyed out).").weak().small());
        for (group, defs) in knob_help::GROUPS {
            let shown: Vec<_> = defs.iter().filter(|d| self.all_knobs || d.profiles.contains(&pname)).collect();
            if shown.is_empty() {
                continue;
            }
            ui.add_space(4.0);
            ui.label(egui::RichText::new(*group).strong().small());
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
                                ui.label(egui::RichText::new(unit).weak().small());
                            }
                        }
                    });
                    ui.label(egui::RichText::new(format!("({})", d.name)).monospace().weak().small());
                    if !used {
                        ui.label(egui::RichText::new(format!("not used by {short}")).weak().small().italics());
                    }
                    if tick || (on && Some(val) != user) {
                        self.knobs = knob_help::set(&self.knobs, d.name, on.then_some(val));
                    }
                });
                ui.indent(d.name, |ui| {
                    ui.add(egui::Label::new(egui::RichText::new(d.help).weak().small()).wrap());
                });
            }
        }
    }
}
