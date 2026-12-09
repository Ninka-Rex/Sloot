//! The Files and Archive tabs of the New archive window: which files go in and what is stored with them; what to
//! do with an archive that is there, how the archive file is written, and what happens afterwards. A tab's title
//! counts what was changed on it ("Files (2)"), so nothing changed is out of sight. None of these is remembered for
//! the next archive: each one changes what is archived (and one deletes files).

use crate::cli::NewOpts;
use crate::power::WhenDone;
use crate::style;
use std::path::{Path, PathBuf};

/// Which files go in, by the time they were last changed.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum When {
    #[default]
    Any,
    Day,
    Week,
    Month,
    /// on or after the date typed
    Since,
    /// before the date typed
    Before,
}

impl When {
    pub(crate) const ALL: [When; 6] = [When::Any, When::Day, When::Week, When::Month, When::Since, When::Before];

    pub(crate) fn label(self) -> &'static str {
        match self {
            When::Any => "Any time",
            When::Day => "In the last 24 hours",
            When::Week => "In the last 7 days",
            When::Month => "In the last 30 days",
            When::Since => "On or after a date",
            When::Before => "Before a date",
        }
    }

    fn short(self) -> &'static str {
        match self {
            When::Any => "",
            When::Day => "changed today",
            When::Week => "changed this week",
            When::Month => "changed this month",
            When::Since => "changed since a date",
            When::Before => "changed before a date",
        }
    }

    fn needs_date(self) -> bool {
        matches!(self, When::Since | When::Before)
    }
}

/// What to do when the archive is already there.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum IfExists {
    #[default]
    Replace,
    Add,
    Newer,
    Fresh,
    Sync,
}

impl IfExists {
    const ALL: [IfExists; 5] = [IfExists::Replace, IfExists::Add, IfExists::Newer, IfExists::Fresh, IfExists::Sync];

    fn label(self) -> &'static str {
        match self {
            IfExists::Replace => "Replace it with a new archive",
            IfExists::Add => "Add the files to it",
            IfExists::Newer => "Add new files, replace changed ones",
            IfExists::Fresh => "Only replace files that changed",
            IfExists::Sync => "Make it match: also remove deleted files",
        }
    }

    fn tip(self) -> &'static str {
        match self {
            IfExists::Replace => "The archive is made again from the files chosen; the old one is replaced when the new one is done.",
            IfExists::Add => "Every file chosen is put in the archive; a file it already holds is replaced.",
            IfExists::Newer => "Files the archive does not hold yet are added, and files changed since they were archived replace the stored ones. The rest is not read again.",
            IfExists::Fresh => "Only files the archive already holds are updated, when they changed. Nothing new is added.",
            IfExists::Sync => "As \"Add new files, replace changed ones\", and files that are no longer in the folders chosen are removed from the archive.",
        }
    }

    /// sloot's `--update=` value ("" adds everything; Replace makes a new archive and takes none).
    pub fn update(self) -> &'static str {
        match self {
            IfExists::Replace | IfExists::Add => "",
            IfExists::Newer => "newer",
            IfExists::Fresh => "fresh",
            IfExists::Sync => "sync",
        }
    }
}

/// Symbolic links, junctions and hard links.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Links {
    #[default]
    Store,
    Follow,
    Skip,
}

impl Links {
    const ALL: [Links; 3] = [Links::Store, Links::Follow, Links::Skip];

    fn label(self) -> &'static str {
        match self {
            Links::Store => "Store them as links",
            Links::Follow => "Store what they lead to",
            Links::Skip => "Leave them out",
        }
    }

    fn arg(self) -> &'static str {
        match self {
            Links::Store => "",
            Links::Follow => "follow",
            Links::Skip => "skip",
        }
    }
}

/// The date put in the archive's name.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum DateName {
    #[default]
    None,
    Date,
    DateTime,
}

impl DateName {
    const ALL: [DateName; 3] = [DateName::None, DateName::Date, DateName::DateTime];

    fn label(self) -> &'static str {
        match self {
            DateName::None => "No date",
            DateName::Date => "Date (2026-12-07)",
            DateName::DateTime => "Date and time (2026-12-07_14-05-09)",
        }
    }

    fn placeholder(self) -> &'static str {
        match self {
            DateName::None => "",
            DateName::Date => "{date}",
            DateName::DateTime => "{datetime}",
        }
    }
}

/// Part sizes offered for a split archive, in MB (MiB, as sloot counts them); 0 = one file, `CUSTOM` = typed.
/// (A 4 GB FAT32 drive takes files up to 4 GiB less a byte; a DVD holds 4.7 billion bytes.)
const SPLITS: [(&str, u32); 7] = [
    ("No, one file", 0),
    ("100 MB", 100),
    ("700 MB (CD)", 700),
    ("1 GB", 1024),
    ("4 GB (FAT32 drives)", 4095),
    ("4.7 GB (DVD)", 4482),
    ("Other size", CUSTOM),
];
const CUSTOM: u32 = u32::MAX;

/// Widths of the boxes on the two tabs; `new_dialog::layout_tests` checks every choice's text fits its box and every
/// row fits the window.
pub(crate) const W_TEXT: f32 = 240.0;
pub(crate) const W_WHEN: f32 = 180.0;
pub(crate) const W_CHOICE: f32 = 300.0;
pub(crate) const W_SPLIT: f32 = 180.0;
pub(crate) const W_DONE: f32 = 140.0;
/// Notes under a row wrap at this width.
const W_NOTE: f32 = 330.0;
/// Between the two columns of the Archive tab.
const COLUMN_GAP: f32 = 28.0;

#[derive(Clone, PartialEq, Debug)]
pub struct More {
    /// name masks, as typed (`split_masks`)
    pub include: String,
    pub exclude: String,
    pub when: When,
    /// the date for `When::Since` / `When::Before`, as typed
    pub when_date: String,
    pub if_exists: IfExists,
    /// keep replaced files as earlier versions, at most `versions_max` of each
    pub versions: bool,
    pub versions_max: u32,
    pub links: Links,
    pub streams: bool,
    pub atime: bool,
    /// one archive per file or folder; its name keeps the input's extension (report.pdf.sloot)
    pub each: bool,
    pub keep_ext: bool,
    pub date: DateName,
    /// index into `SPLITS`, and the size typed for "Other size" (MB)
    pub split: usize,
    pub split_mb: u32,
    pub newest_time: bool,
    pub move_files: bool,
    pub when_done: WhenDone,
}

impl Default for More {
    fn default() -> More {
        More {
            include: String::new(),
            exclude: String::new(),
            when: When::Any,
            when_date: String::new(),
            if_exists: IfExists::Replace,
            versions: false,
            versions_max: 3,
            links: Links::Store,
            streams: false,
            atime: false,
            each: false,
            keep_ext: true,
            date: DateName::None,
            split: 0,
            split_mb: 2048,
            newest_time: false,
            move_files: false,
            when_done: WhenDone::Nothing,
        }
    }
}

/// Name masks typed in one box: separated by `;` (or by spaces, when every word has a wildcard: `*.pdf *.docx`).
/// A name with a space in it is typed between semicolons (`My notes.txt; *.tmp`).
pub fn split_masks(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in s.split([';', '\n']).map(str::trim).filter(|p| !p.is_empty()) {
        let words: Vec<&str> = part.split_whitespace().collect();
        if words.len() > 1 && words.iter().all(|w| crate::wild::has_wild(w)) {
            out.extend(words.iter().map(|w| w.to_string()));
        } else {
            out.push(part.to_string());
        }
    }
    out
}

/// A mask sloot takes: something left once the slashes at its ends are taken off.
fn mask_ok(m: &str) -> bool {
    !m.replace('\\', "/").trim_matches('/').is_empty()
}

/// `name` with `{date}`-style placeholders filled in with the local time `now`, and the chosen date put before the
/// extension (`backup.sloot` -> `backup_2026-12-07.sloot`).
pub fn dated(p: &Path, date: DateName, now: (u32, u32, u32, u32, u32, u32)) -> PathBuf {
    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let name = match date {
        DateName::None => name,
        d => match name.rfind('.').filter(|&i| i > 0) {
            Some(i) => format!("{}_{}{}", &name[..i], d.placeholder(), &name[i..]),
            None => format!("{name}_{}", d.placeholder()),
        },
    };
    p.with_file_name(crate::localtime::expand_name(&name, now))
}

/// The archive name for one input when each gets its own: `report.pdf.sloot` (or `report.sloot` without the
/// extension; a folder keeps its whole name). None for an input without a name (a drive).
pub fn each_name(input: &Path, keep_ext: bool) -> Option<String> {
    let name = input.file_name()?.to_string_lossy().into_owned();
    let base = match name.rfind('.') {
        Some(i) if i > 0 && !keep_ext && !input.is_dir() => name[..i].to_string(),
        _ => name,
    };
    Some(format!("{base}.{}", crate::archive::EXT))
}

/// Are there parts of a split archive `out` next to it (`name.part1.sloot`, `name.part01.sloot`, ...)?
pub fn parts_exist(out: &Path) -> bool {
    part_files(out).next().is_some()
}

/// The files next to `out` named as its parts are (`name.partN.ext`, N digits).
fn part_files(out: &Path) -> impl Iterator<Item = (PathBuf, u64)> {
    let name = out.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let (stem, ext) = match name.rfind('.').filter(|&i| i > 0) {
        Some(i) => (name[..i].to_string(), name[i..].to_string()),
        None => (name.clone(), String::new()),
    };
    let fold = |s: &str| if cfg!(windows) { s.to_lowercase() } else { s.to_string() };
    let (head, tail) = (fold(&format!("{stem}.part")), fold(&ext));
    let dir = out.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new(".")).to_path_buf();
    std::fs::read_dir(&dir).into_iter().flatten().flatten().filter_map(move |e| {
        let n = fold(&e.file_name().to_string_lossy());
        let digits = n.strip_prefix(&head)?.strip_suffix(tail.as_str())?;
        let k = (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())).then(|| digits.parse::<u64>().ok())??;
        Some((e.path(), k))
    })
}

/// The first part of the split archive `out` (what is opened to show it), if there is one.
pub fn first_part(out: &Path) -> Option<PathBuf> {
    part_files(out).find(|(_, k)| *k == 1).map(|(p, _)| p)
}

impl More {
    /// The part size for sloot (`700M`), or "" for one file.
    pub fn volume(&self) -> String {
        match SPLITS.get(self.split).map(|s| s.1) {
            None | Some(0) => String::new(),
            Some(CUSTOM) => format!("{}M", self.split_mb.max(1)),
            Some(mb) => format!("{mb}M"),
        }
    }

    pub fn split_label(&self) -> String {
        match SPLITS.get(self.split).map(|s| s.1) {
            Some(CUSTOM) => format!("{} MB", self.split_mb),
            Some(_) => SPLITS[self.split].0.split(" (").next().unwrap_or("").to_string(),
            None => String::new(),
        }
    }

    /// sloot's `--newer` / `--older` values.
    fn times(&self) -> (String, String) {
        let d = self.when_date.trim().to_string();
        match self.when {
            When::Any => (String::new(), String::new()),
            When::Day => ("1d".into(), String::new()),
            When::Week => ("7d".into(), String::new()),
            When::Month => ("30d".into(), String::new()),
            When::Since => (d, String::new()),
            When::Before => (String::new(), d),
        }
    }

    /// Something the form cannot start with, said plainly.
    pub fn check(&self) -> Result<(), String> {
        for (what, text) in [("Only names", &self.include), ("Leave out names", &self.exclude)] {
            if split_masks(text).iter().any(|m| !mask_ok(m)) {
                return Err(format!("{what}: a mask cannot be only slashes."));
            }
        }
        if self.when.needs_date() {
            if self.when_date.trim().is_empty() {
                return Err("Type the date files must be changed on or after (or before), e.g. 2026-12-01.".into());
            }
            if let Err(e) = crate::localtime::parse_when(&self.when_date, std::time::SystemTime::now()) {
                return Err(format!("Modified: {e}."));
            }
        }
        Ok(())
    }

    /// Put these choices into `o` (whether the archive is added to is decided per archive: `Target`).
    pub fn apply(&self, o: &mut NewOpts) {
        o.include = split_masks(&self.include);
        o.exclude_names = split_masks(&self.exclude);
        (o.newer, o.older) = self.times();
        o.links = self.links.arg().to_string();
        o.streams = self.streams && cfg!(windows);
        o.atime = self.atime;
        o.volume = self.volume();
        o.newest_time = self.newest_time;
        o.move_files = self.move_files;
        o.update = self.if_exists.update().to_string();
        o.versions = if self.versions && self.if_exists != IfExists::Replace { self.versions_max.max(1) } else { 0 };
    }

    /// What was changed on the Files tab, in a few words each (shown when the tab's title is pointed at).
    pub fn files_summary(&self) -> Vec<String> {
        let mut v = Vec::new();
        let inc = split_masks(&self.include);
        if !inc.is_empty() {
            v.push(format!("only {}", inc.join(" ")));
        }
        let exc = split_masks(&self.exclude);
        if !exc.is_empty() {
            v.push(format!("not {}", exc.join(" ")));
        }
        if self.when != When::Any {
            v.push(self.when.short().to_string());
        }
        match self.links {
            Links::Store => {}
            Links::Follow => v.push("follows links".into()),
            Links::Skip => v.push("no links".into()),
        }
        if self.streams && cfg!(windows) {
            v.push("file streams".into());
        }
        if self.atime {
            v.push("access times".into());
        }
        v
    }

    /// What was changed on the Archive tab.
    pub fn archive_summary(&self) -> Vec<String> {
        let mut v = Vec::new();
        match self.if_exists {
            IfExists::Replace => {}
            IfExists::Add => v.push("adds to an archive that is there".into()),
            IfExists::Newer => v.push("updates an archive that is there".into()),
            IfExists::Fresh => v.push("freshens an archive that is there".into()),
            IfExists::Sync => v.push("syncs an archive that is there".into()),
        }
        if self.versions && self.if_exists != IfExists::Replace {
            v.push("keeps earlier versions".into());
        }
        if self.each {
            v.push("one archive each".into());
        }
        if self.date != DateName::None {
            v.push("date in the name".into());
        }
        if !self.volume().is_empty() {
            v.push(format!("parts of {}", self.split_label()));
        }
        if self.newest_time {
            v.push("newest file's time".into());
        }
        if self.move_files {
            v.push("deletes the files".into());
        }
        if self.when_done != WhenDone::Nothing {
            v.push(format!("then {}", self.when_done.label().to_lowercase()));
        }
        v
    }

    /// The Files tab: which files go in, and what is stored with them.
    pub fn files_ui(&mut self, ui: &mut egui::Ui) {
        egui::Grid::new("new-files-grid").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
            self.files_rows(ui);
            self.stored_rows(ui);
        });
    }

    /// The Archive tab: an archive that is there and the archive file on the left, what happens when it is done on
    /// the right (one column was taller than the window).
    pub fn archive_ui(&mut self, ui: &mut egui::Ui) {
        ui.with_layout(egui::Layout::left_to_right(egui::Align::Min), |ui| {
            ui.vertical(|ui| {
                egui::Grid::new("new-archive-grid").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                    self.existing_rows(ui);
                    self.output_rows(ui);
                });
            });
            ui.add_space(COLUMN_GAP);
            ui.vertical(|ui| {
                egui::Grid::new("new-after-grid").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                    self.after_rows(ui);
                });
            });
        });
    }

    fn files_rows(&mut self, ui: &mut egui::Ui) {
        heading(ui, "Which files", true);
        ui.label("Only names:");
        ui.add(egui::TextEdit::singleline(&mut self.include).hint_text("all  (or e.g. *.pdf; *.docx)").desired_width(W_TEXT)).on_hover_text(
            "Only files whose name matches go in. * stands for any characters, ? for one. With a / the whole path is matched (photos/*/raw).",
        );
        ui.end_row();
        ui.label("Leave out names:");
        ui.add(egui::TextEdit::singleline(&mut self.exclude).hint_text("e.g. *.tmp; Thumbs.db").desired_width(W_TEXT))
            .on_hover_text("Files and folders with a matching name are left out wherever they are. Separate names with ;");
        ui.end_row();
        ui.label("Modified:");
        ui.horizontal(|ui| {
            combo(ui, "new-when", &mut self.when, &When::ALL, When::label, W_WHEN);
            if self.when.needs_date() {
                let bad = !self.when_date.trim().is_empty() && crate::localtime::parse_when(&self.when_date, std::time::SystemTime::now()).is_err();
                let r = ui.add(egui::TextEdit::singleline(&mut self.when_date).hint_text("2026-12-01").desired_width(110.0));
                r.on_hover_text("A date (2026-12-01) or a date and time (2026-12-01 14:30), local time");
                if bad {
                    ui.colored_label(style::ERR, "not a date");
                }
            }
        });
        ui.end_row();
    }

    fn existing_rows(&mut self, ui: &mut egui::Ui) {
        heading(ui, "If the archive is already there", true);
        ui.label("Then:");
        egui::ComboBox::from_id_salt("new-exists").selected_text(self.if_exists.label()).width(W_CHOICE).show_ui(ui, |ui| {
            for x in IfExists::ALL {
                ui.selectable_value(&mut self.if_exists, x, x.label()).on_hover_text(x.tip());
            }
        });
        ui.end_row();
        ui.label("");
        ui.add_enabled_ui(self.if_exists != IfExists::Replace, |ui| {
            ui.checkbox(&mut self.versions, "Keep replaced files as earlier versions")
                .on_hover_text("A file that is replaced stays in the archive as name;1, name;2, ... The newest ones are kept.")
                .on_disabled_hover_text("Only when files are added to an archive that is there");
        });
        ui.end_row();
        if self.versions && self.if_exists != IfExists::Replace {
            ui.label("");
            ui.horizontal(|ui| {
                ui.label("Keep at most");
                ui.add(egui::DragValue::new(&mut self.versions_max).range(1..=999));
                ui.label("of each");
            });
            ui.end_row();
        }
    }

    fn stored_rows(&mut self, ui: &mut egui::Ui) {
        heading(ui, "What is stored", false);
        ui.label("Links:");
        combo(ui, "new-links", &mut self.links, &Links::ALL, Links::label, W_CHOICE).on_hover_text(
            "Symbolic links, junctions and hard links. Stored as links, they are made again when unpacked (those that lead outside the folder unpacked into only when asked).",
        );
        ui.end_row();
        ui.label("Also store:");
        ui.horizontal(|ui| {
            if cfg!(windows) {
                ui.checkbox(&mut self.streams, "File streams")
                    .on_hover_text("Extra data NTFS keeps with a file, such as the mark Windows puts on downloaded files. Unpacked files get them back.");
            }
            ui.checkbox(&mut self.atime, "Last access times").on_hover_text("When each file was last opened. Unpacked files get these times back.");
        });
        ui.end_row();
    }

    fn output_rows(&mut self, ui: &mut egui::Ui) {
        heading(ui, "Archive file", false);
        ui.label("Separate archives:");
        ui.checkbox(&mut self.each, "One archive per file or folder")
            .on_hover_text("Each item in the list gets an archive of its own, in the folder chosen on the General tab");
        ui.end_row();
        ui.label("");
        ui.add_enabled_ui(self.each, |ui| {
            ui.checkbox(&mut self.keep_ext, "Keep the extension in the name").on_hover_text("report.pdf.sloot (ticked) or report.sloot");
        });
        ui.end_row();
        ui.label("Date in the name:");
        combo(ui, "new-date", &mut self.date, &DateName::ALL, DateName::label, W_CHOICE)
            .on_hover_text("The date (and time) the archive is made, so a backup made every day gets a new name each time. The name is shown under the archive's path.");
        ui.end_row();
        ui.label("Split into parts:");
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("new-split").selected_text(SPLITS[self.split.min(SPLITS.len() - 1)].0).width(W_SPLIT).show_ui(ui, |ui| {
                for (i, (label, _)) in SPLITS.iter().enumerate() {
                    ui.selectable_value(&mut self.split, i, *label);
                }
            });
            if SPLITS.get(self.split).is_some_and(|s| s.1 == CUSTOM) {
                ui.add(egui::DragValue::new(&mut self.split_mb).range(1..=16_000_000).suffix(" MB"));
            }
        });
        ui.end_row();
        if !self.volume().is_empty() {
            ui.label("");
            note(ui, "Parts are named name.part1.sloot, name.part2.sloot, ... Open any part to see or unpack it.");
            ui.end_row();
        }
        ui.label("File time:");
        ui.checkbox(&mut self.newest_time, "Set to the time of the newest file in it");
        ui.end_row();
    }

    fn after_rows(&mut self, ui: &mut egui::Ui) {
        heading(ui, "When it is done", true);
        ui.label("Files:");
        ui.checkbox(&mut self.move_files, "Delete them from the disk").on_hover_text(
            "Once the archive is written and tests OK, the files put in it are deleted. A file that changed meanwhile is kept.",
        );
        ui.end_row();
        if self.move_files {
            ui.label("");
            ui.vertical(|ui| {
                ui.set_max_width(W_NOTE.min(ui.available_width()));
                ui.add(egui::Label::new(egui::RichText::new("The files are deleted after the archive tests OK.").color(style::ERR)).wrap());
            });
            ui.end_row();
        }
        ui.label("Computer:");
        combo(ui, "new-done", &mut self.when_done, &WhenDone::ALL, |w| w.label(), W_DONE);
        ui.end_row();
        if self.when_done != WhenDone::Nothing {
            ui.label("");
            note(ui, "Once every job is done, after a minute to cancel.");
            ui.end_row();
        }
    }
}

/// A tab's title: its name, and how many of its settings were changed ("Files (2)").
pub fn tab_title(name: &str, changed: &[String]) -> String {
    if changed.is_empty() { name.to_string() } else { format!("{name} ({})", changed.len()) }
}

/// A note under a row, wrapped to stay inside the window.
fn note(ui: &mut egui::Ui, text: &str) {
    ui.vertical(|ui| {
        ui.set_max_width(W_NOTE.min(ui.available_width()));
        ui.add(egui::Label::new(style::note(text)).wrap());
    });
}

/// A group's title, across the grid (with room above it, except for the first). It is painted, not laid out, so it
/// runs on past the first column without widening it or wrapping.
fn heading(ui: &mut egui::Ui, text: &str, first: bool) {
    ui.vertical(|ui| {
        if !first {
            ui.add_space(8.0);
        }
        let color = ui.visuals().strong_text_color();
        let galley = ui.painter().layout_no_wrap(text.to_string(), egui::TextStyle::Body.resolve(ui.style()), color);
        let (rect, _) = ui.allocate_exact_size(egui::vec2(0.0, galley.size().y), egui::Sense::hover());
        ui.painter().galley(rect.min, galley, color);
    });
    ui.end_row();
}

fn combo<T: Copy + PartialEq>(ui: &mut egui::Ui, id: &str, v: &mut T, all: &[T], label: fn(T) -> &'static str, width: f32) -> egui::Response {
    egui::ComboBox::from_id_salt(id)
        .selected_text(label(*v))
        .width(width)
        .show_ui(ui, |ui| {
            for &x in all {
                ui.selectable_value(v, x, label(x));
            }
        })
        .response
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: (u32, u32, u32, u32, u32, u32) = (2026, 12, 7, 14, 5, 9);

    #[test]
    fn masks_split_on_semicolons_or_wildcard_words() {
        assert_eq!(split_masks("*.pdf; *.docx"), ["*.pdf", "*.docx"]);
        assert_eq!(split_masks("*.pdf *.docx"), ["*.pdf", "*.docx"]);
        assert_eq!(split_masks("My notes.txt; *.tmp"), ["My notes.txt", "*.tmp"]);
        assert_eq!(split_masks(" ; \n Thumbs.db ;;"), ["Thumbs.db"]);
        assert!(split_masks("   ").is_empty());
        // a name with a space and a wildcard is one mask
        assert_eq!(split_masks("My *.txt"), ["My *.txt"]);
        assert!(mask_ok("a/b") && !mask_ok("/") && !mask_ok("\\\\"));
    }

    #[test]
    fn dates_go_before_the_extension() {
        let p = Path::new("dir").join("backup.sloot");
        assert_eq!(dated(&p, DateName::None, NOW), p);
        assert_eq!(dated(&p, DateName::Date, NOW), Path::new("dir").join("backup_2026-12-07.sloot"));
        assert_eq!(dated(&p, DateName::DateTime, NOW), Path::new("dir").join("backup_2026-12-07_14-05-09.sloot"));
        // placeholders typed in the name are filled in too
        assert_eq!(dated(Path::new("b {date}.sloot"), DateName::None, NOW), Path::new("b 2026-12-07.sloot"));
        assert_eq!(dated(Path::new("noext"), DateName::Date, NOW), Path::new("noext_2026-12-07"));
    }

    #[test]
    fn each_input_names_its_archive() {
        assert_eq!(each_name(Path::new("a/report.pdf"), true).as_deref(), Some("report.pdf.sloot"));
        assert_eq!(each_name(Path::new("a/report.pdf"), false).as_deref(), Some("report.sloot"));
        assert_eq!(each_name(Path::new("a/.profile"), false).as_deref(), Some(".profile.sloot"));
        assert_eq!(each_name(Path::new("a/noext"), false).as_deref(), Some("noext.sloot"));
        // a folder keeps its whole name (dots in folder names are not extensions)
        let d = std::env::temp_dir().join(format!("sloot-gui-each-{}.v2", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(each_name(&d, false), Some(format!("{}.sloot", d.file_name().unwrap().to_string_lossy())));
        std::fs::remove_dir(&d).unwrap();
        if cfg!(windows) {
            assert_eq!(each_name(Path::new("C:\\"), true), None);
        }
    }

    #[test]
    fn choices_become_options() {
        let mut m = More { include: "*.pdf *.doc".into(), exclude: "Thumbs.db".into(), when: When::Week, links: Links::Skip, streams: true, split: 2, ..More::default() };
        let mut o = NewOpts::default();
        m.apply(&mut o);
        assert_eq!(o.include, ["*.pdf", "*.doc"]);
        assert_eq!(o.exclude_names, ["Thumbs.db"]);
        assert_eq!((o.newer.as_str(), o.older.as_str()), ("7d", ""));
        assert_eq!((o.links.as_str(), o.volume.as_str()), ("skip", "700M"));
        assert_eq!(o.streams, cfg!(windows));
        assert_eq!((o.update.as_str(), o.versions), ("", 0));
        // versions only go with an archive that is added to
        m.versions = true;
        m.apply(&mut o);
        assert_eq!(o.versions, 0);
        m.if_exists = IfExists::Sync;
        m.versions_max = 0;
        m.apply(&mut o);
        assert_eq!((o.update.as_str(), o.versions), ("sync", 1));
        m.when = When::Before;
        m.when_date = "2026-01-02".into();
        m.split = SPLITS.len() - 1;
        m.split_mb = 50;
        m.apply(&mut o);
        assert_eq!((o.newer.as_str(), o.older.as_str(), o.volume.as_str()), ("", "2026-01-02", "50M"));
        assert!(m.archive_summary().iter().any(|s| s == "parts of 50 MB"));
        let mut want = vec!["only *.pdf *.doc", "not Thumbs.db", "changed before a date", "no links"];
        if cfg!(windows) {
            want.push("file streams");
        }
        assert_eq!(m.files_summary(), want);
        assert!(More::default().files_summary().is_empty() && More::default().archive_summary().is_empty());
        assert_eq!(tab_title("Files", &[]), "Files");
        assert_eq!(tab_title("Files", &m.files_summary()), format!("Files ({})", m.files_summary().len()));
    }

    #[test]
    fn the_form_says_what_is_wrong() {
        assert!(More::default().check().is_ok());
        let m = More { when: When::Since, ..More::default() };
        assert!(m.check().unwrap_err().contains("date"));
        let m = More { when: When::Since, when_date: "2026-02-30".into(), ..More::default() };
        assert!(m.check().is_err());
        let m = More { when: When::Since, when_date: "2026-02-28 10:00".into(), ..More::default() };
        assert!(m.check().is_ok());
        let m = More { include: "*.pdf; /".into(), ..More::default() };
        assert!(m.check().is_err());
    }

    #[test]
    fn split_sizes_fit_their_media() {
        // (sloot counts M as 2^20 bytes)
        let mb = |label: &str| SPLITS.iter().find(|s| s.0.starts_with(label)).unwrap().1 as u64 * (1 << 20);
        assert!(mb("4 GB") < 1 << 32);
        assert!(mb("4.7 GB") <= 4_700_000_000);
        assert!(mb("700 MB") <= 737_280_000);
        assert_eq!(More::default().volume(), "");
    }

    #[test]
    fn parts_next_to_an_archive_are_found() {
        let d = std::env::temp_dir().join(format!("sloot-gui-parts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let out = d.join("b.sloot");
        assert!(!parts_exist(&out) && first_part(&out).is_none());
        for n in ["b.part01.sloot", "b.part02.sloot", "b.partx.sloot", "bb.part1.sloot"] {
            std::fs::write(d.join(n), b"x").unwrap();
        }
        assert!(parts_exist(&out));
        assert_eq!(first_part(&out), Some(d.join("b.part01.sloot")));
        assert!(!parts_exist(&d.join("c.sloot")));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn every_choice_fits_its_box() {
        use crate::style::testing;
        let ctx = testing::ctx();
        let cut = testing::frames(&ctx, 600.0, 400.0, |ui| {
            let mut v = testing::cut_off(ui, When::ALL.map(When::label), W_WHEN);
            v.extend(testing::cut_off(ui, IfExists::ALL.map(IfExists::label), W_CHOICE));
            v.extend(testing::cut_off(ui, Links::ALL.map(Links::label), W_CHOICE));
            v.extend(testing::cut_off(ui, DateName::ALL.map(DateName::label), W_CHOICE));
            v.extend(testing::cut_off(ui, SPLITS.iter().map(|s| s.0), W_SPLIT));
            v.extend(testing::cut_off(ui, WhenDone::ALL.map(WhenDone::label), W_DONE));
            v
        });
        assert!(cut.is_empty(), "cut off: {cut:?}");
    }
}
