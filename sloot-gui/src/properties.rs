//! The Properties window: its own OS window with three or four tabs (Info, Comment, Streams, Advanced). Info: the
//! ratio in big type over a size bar, then Contents / Archive / Security cards and the changed knobs in small print.

use crate::archive::{Header, Listing, Loaded, Stream};
use crate::cli;
use crate::settings::Settings;
use crate::style;
use egui::{RichText, Sense, Ui, vec2};

pub struct Info<'a> {
    pub name: String,
    pub path: String,
    /// Size of the archive file on disk.
    pub file_size: u64,
    pub header: &'a Header,
    pub loaded: &'a Loaded,
    /// The sloot program and the archive's password, to read how much the transforms changed (`sloot info`).
    pub exe: Option<&'a std::path::Path>,
    pub password: Option<&'a str>,
}

/// Bytes the coders saw (`archive::coded_bytes`), read in the background once per archive version.
enum Coded {
    Pending(std::sync::mpsc::Receiver<Option<u64>>),
    Done(Option<u64>),
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum Tab {
    #[default]
    Info,
    Comment,
    Streams,
    Advanced,
}

/// What the window remembers between frames.
#[derive(Default)]
pub struct State {
    pub tab: Tab,
    /// The comment being edited (None: just showing it).
    pub draft: Option<String>,
    pos: Option<egui::Pos2>,
    /// (archive path, file size, what was read): read again when the archive changes.
    coded: Option<(String, u64, Coded)>,
}

impl State {
    /// With `start`, read the coded size of a folder archive (once per archive version: it costs as much CPU as
    /// opening the archive); take a finished result.
    fn poll_coded(&mut self, ctx: &egui::Context, i: &Info<'_>, start: bool) {
        let (Loaded::Folder(_), Some(exe)) = (i.loaded, i.exe) else { return };
        if start && !self.coded_for(i) {
            let (tx, rx) = std::sync::mpsc::channel();
            let (exe, path, rev, pw, ctx) = (exe.to_path_buf(), std::path::PathBuf::from(&i.path), i.header.rev, i.password.map(str::to_string), ctx.clone());
            std::thread::spawn(move || {
                let _ = tx.send(crate::archive::coded_bytes(&exe, &path, rev, pw.as_deref()));
                ctx.request_repaint();
            });
            self.coded = Some((i.path.clone(), i.file_size, Coded::Pending(rx)));
        }
        if let Some((_, _, c)) = &mut self.coded
            && let Coded::Pending(rx) = c
        {
            match rx.try_recv() {
                Ok(v) => *c = Coded::Done(v),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => *c = Coded::Done(None),
                Err(_) => {}
            }
        }
    }

    /// The coded size of this archive version was asked for.
    fn coded_for(&self, i: &Info<'_>) -> bool {
        self.coded.as_ref().is_some_and(|c| c.0 == i.path && c.1 == i.file_size)
    }

    /// The "After transforms" row: a Measure button until asked, nothing when it could not be read.
    fn coded_row(&self, i: &Info<'_>, stored: u64) -> Option<Row> {
        if !self.coded_for(i) {
            return i.exe.map(|_| Row::Measure("After transforms"));
        }
        let text = match &self.coded.as_ref()?.2 {
            Coded::Pending(_) => "reading...".to_string(),
            Coded::Done(None) => return None,
            Coded::Done(Some(n)) => match stored.cmp(n) {
                std::cmp::Ordering::Greater => format!("{} ({} removed)", style::size(*n), style::size(stored - n)),
                std::cmp::Ordering::Less => format!("{} ({} added by unpacking)", style::size(*n), style::size(n - stored)),
                std::cmp::Ordering::Equal => format!("{} (no change)", style::size(*n)),
            },
        };
        Some(item("After transforms", text))
    }
}

/// What the window asks the app to do.
pub enum Act {
    /// `sloot comment <archive> <text>` ("" clears the comment).
    SaveComment(String),
}

#[derive(Default)]
pub struct Out {
    /// The settings changed (the caller saves them).
    pub settings_changed: bool,
    pub act: Option<Act>,
}

const SIZE: egui::Vec2 = egui::vec2(360.0, 470.0);

/// Show the window while `open` is set.
pub fn show(ctx: &egui::Context, open: &mut bool, st: &mut State, info: Option<Info<'_>>, settings: &mut Settings, busy: bool) -> Out {
    let mut out = Out::default();
    if st.pos.is_none() {
        let main = ctx.input(|i| i.viewport().outer_rect);
        st.pos = Some(main.map_or(egui::pos2(120.0, 80.0), |r| (r.center() - SIZE / 2.0).max(egui::pos2(0.0, 0.0))));
    }
    if let Some(i) = &info {
        st.poll_coded(ctx, i, false);
    }
    let title = match &info {
        Some(i) => format!("Properties - {}", i.name),
        None => "Properties".to_string(),
    };
    let vb = egui::ViewportBuilder::default()
        .with_title(title)
        .with_inner_size(SIZE)
        .with_resizable(false)
        .with_maximize_button(false)
        .with_position(st.pos.unwrap())
        .with_icon(style::icon());
    ctx.show_viewport_immediate(egui::ViewportId::from_hash_of("sloot-properties"), vb, |ui, _class| {
        crate::style::fit_tooltips(ui.ctx());
        if ui.ctx().input(|i| i.viewport().close_requested() || i.key_pressed(egui::Key::Escape)) {
            *open = false;
        }
        let folder = matches!(info.as_ref().map(|i| i.loaded), Some(Loaded::Folder(_)));
        let single = matches!(info.as_ref().map(|i| i.loaded), Some(Loaded::Single { .. }));
        if (st.tab == Tab::Comment && !folder) || (st.tab == Tab::Streams && !single) {
            st.tab = Tab::Info;
        }
        egui::Panel::top("props-tabs").show(ui, |ui| {
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                ui.selectable_value(&mut st.tab, Tab::Info, "Info");
                if folder {
                    ui.selectable_value(&mut st.tab, Tab::Comment, "Comment");
                }
                if single {
                    ui.selectable_value(&mut st.tab, Tab::Streams, "Streams");
                }
                ui.selectable_value(&mut st.tab, Tab::Advanced, "Advanced");
            });
            ui.add_space(1.0);
        });
        egui::Panel::bottom("props-bottom").show(ui, |ui| {
            ui.add_space(2.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add_sized([74.0, 24.0], egui::Button::new("Close")).clicked() {
                    *open = false;
                }
            });
            ui.add_space(2.0);
        });
        egui::CentralPanel::default().show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 3.0;
            match (st.tab, &info) {
                (Tab::Info, Some(i)) => {
                    let coded = match i.loaded {
                        Loaded::Folder(l) => st.coded_row(i, l.stored.unwrap_or(l.raw)),
                        _ => None,
                    };
                    let r = egui::ScrollArea::vertical().id_salt("props-info").auto_shrink([false, false]).show(ui, |ui| info_tab(ui, i, coded, &settings.time_zone));
                    if r.inner {
                        st.poll_coded(ui.ctx(), i, true);
                    }
                }
                (Tab::Info, None) => {
                    ui.label(RichText::new("No archive is open.").weak());
                }
                (Tab::Comment, Some(i)) => {
                    if let Loaded::Folder(l) = i.loaded {
                        out.act = comment_tab(ui, &l.comment, &mut st.draft, busy);
                    }
                }
                (Tab::Streams, Some(i)) => {
                    if let Loaded::Single { streams, .. } = i.loaded {
                        streams_tab(ui, streams);
                    }
                }
                (Tab::Advanced, _) => {
                    let archive_knobs = info.as_ref().map(|i| i.header.knobs.clone()).filter(|k| !k.is_empty());
                    out.settings_changed = advanced(ui, archive_knobs, settings);
                }
                _ => {}
            }
        });
    });
    out
}

/// True when the Measure button was clicked.
fn info_tab(ui: &mut Ui, i: &Info<'_>, coded: Option<Row>, tz: &str) -> bool {
    let mut clicked = false;
    let s = match i.loaded {
        Loaded::Folder(l) => folder_summary(i, l, coded, tz),
        Loaded::Single { streams } => single_summary(i, streams),
    };
    let vis = ui.visuals().clone();
    ui.spacing_mut().item_spacing.y = 2.0;
    ui.add(egui::Label::new(RichText::new(&i.name).size(15.0).strong()).truncate());
    ui.add(
        egui::Label::new(RichText::new(shorten(&i.path, 52)).size(12.0).color(vis.text_color().gamma_multiply(0.75)))
            .truncate(),
    )
    .on_hover_text(&i.path);
    if s.original > 0 {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.label(RichText::new(format!("{} \u{2192} {}", style::size(s.original), style::size(s.packed))).size(12.5));
            if s.original >= s.packed {
                ui.label(RichText::new(format!("({} saved)", style::size(s.original - s.packed))).size(12.5).weak());
            } else {
                ui.label(RichText::new(format!("(+{} overhead)", style::size(s.packed - s.original))).size(12.5).weak());
            }
        });
    }
    ui.add(egui::Separator::default().spacing(6.0));

    let bar_col_w = 54.0;
    let bar_h = (ui.available_height() - 6.0).clamp(220.0, 320.0);
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        // Left: clean vertical ratio bar matching the app's neutral dark/light palette + emerald accent
        vertical_ratio_bar(ui, s.original, s.packed, bar_col_w, bar_h);

        // Right: compact single-column key-value list (all groups fit cleanly without scrolling)
        ui.vertical(|ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 1.5;
            ui.spacing_mut().interact_size.y = 16.0;

            let mut size_rows = s.contents;
            if s.original > 0 {
                size_rows.push(item("Total size", style::size(s.original)));
                size_rows.push(item("Packed size", style::size(s.packed)));
                size_rows.push(item("Saved", style::size(s.original.saturating_sub(s.packed))));
                size_rows.push(item("Ratio", ratio_text(s.original, s.packed)));
            }
            clicked |= kv_section(ui, &size_rows);

            ui.add(egui::Separator::default().spacing(6.0));
            clicked |= kv_section(ui, &s.archive);

            ui.add(egui::Separator::default().spacing(6.0));
            let enc_first = s.security.first().map(String::as_str).unwrap_or("Not encrypted");
            let is_enc = !enc_first.starts_with("Not encrypted");
            kv_row_styled(ui, "Encryption", enc_first, is_enc);
            for extra in s.security.iter().skip(1) {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add(egui::Label::new(RichText::new(extra).weak().size(11.5)).truncate()).on_hover_text(extra);
                });
            }

            if let Some(k) = &s.knobs {
                ui.add(egui::Separator::default().spacing(6.0));
                ui.add(egui::Label::new(RichText::new(k).weak().size(11.5)).wrap().selectable(true));
            }
        });
    });
    clicked
}

/// Vertical ratio bar: neutral recessed track on top (saved space), emerald accent fill from the bottom
/// (packed size), and crisp percentage label beside the fill line.
fn vertical_ratio_bar(ui: &mut Ui, original: u64, packed: u64, col_w: f32, height: f32) {
    let (rect, resp) = ui.allocate_exact_size(vec2(col_w, height), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let vis = ui.visuals();
    let bar_w = 14.0;
    let bar = egui::Rect::from_min_size(rect.min, vec2(bar_w, height));
    let p = ui.painter();
    let rad = egui::CornerRadius::same(4);
    // Clean neutral track matching the app's progress bar & address bar
    p.rect_filled(bar, rad, vis.extreme_bg_color);
    let f = if original > 0 { (packed as f64 / original as f64).clamp(0.0, 1.0) as f32 } else { 0.0 };
    if original > 0 {
        let fh = (height * f).max(3.0);
        let fill_rect = egui::Rect::from_min_max(egui::pos2(bar.left(), bar.bottom() - fh), bar.max);
        p.rect_filled(fill_rect, rad, vis.selection.bg_fill);
        let label_y = (bar.bottom() - fh).clamp(bar.top() + 8.0, bar.bottom() - 8.0);
        p.text(
            egui::pos2(bar.right() + 5.0, label_y),
            egui::Align2::LEFT_CENTER,
            ratio_text(original, packed),
            egui::FontId::proportional(11.5),
            vis.strong_text_color(),
        );
    }
    p.rect_stroke(bar, rad, vis.widgets.noninteractive.bg_stroke, egui::StrokeKind::Inside);
    if original > 0 {
        resp.on_hover_text(format!("{} -> {} ({} saved)", style::size(original), style::size(packed), style::size(original.saturating_sub(packed))));
    }
}

/// One key-value row: muted label on the left, value aligned flush-right.
fn kv_row_styled(ui: &mut Ui, key: &str, val: &str, strong: bool) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(key).weak().size(12.5));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let rt = RichText::new(val).size(12.5);
            let rt = if strong { rt.strong() } else { rt };
            ui.add(egui::Label::new(rt).truncate()).on_hover_text(val);
        });
    });
}

/// Stacked key-value rows; returns true when a Measure button was clicked.
fn kv_section(ui: &mut Ui, rows: &[Row]) -> bool {
    let mut clicked = false;
    for r in rows {
        match r {
            Row::Item(k, v) => kv_row_styled(ui, k, v, false),
            Row::Sub(v) => {
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new(v).weak().size(11.5));
                    });
                });
            }
            Row::Measure(k) => {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(*k).weak().size(12.5));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        clicked |= ui
                            .small_button("Measure")
                            .on_hover_text("How much the coders saw after unwrapping, recomputable fields and text transforms. Reads the archive again: a few seconds of CPU.")
                            .clicked();
                    });
                });
            }
        }
    }
    clicked
}

/// What the Info tab shows of an archive.
struct Summary {
    original: u64,
    packed: u64,
    contents: Vec<Row>,
    archive: Vec<Row>,
    security: Vec<String>,
    /// "Changed knobs: ...", in small print under the cards.
    knobs: Option<String>,
}

enum Row {
    Item(&'static str, String),
    /// Muted right-aligned sub-line directly beneath the preceding row (e.g. relative age).
    Sub(String),
    /// A value read only on request: the name and a Measure button.
    Measure(&'static str),
}

fn item(k: &'static str, v: impl Into<String>) -> Row {
    Row::Item(k, v.into())
}

/// Ratio as WinRAR shows it: packed over original, in percent.
fn ratio_text(original: u64, packed: u64) -> String {
    if original == 0 { "no data".to_string() } else { format!("{:.1}%", packed as f64 * 100.0 / original as f64) }
}

/// "12,345"
fn count(n: usize) -> String {
    let s = n.to_string();
    let mut o = String::new();
    for (k, c) in s.chars().enumerate() {
        if k > 0 && (s.len() - k) % 3 == 0 {
            o.push(',');
        }
        o.push(c);
    }
    o
}

/// The Profile row for the Archive card and the small print (changed knobs).
fn profile_parts(h: &Header) -> (Row, Option<String>) {
    let Some(name) = cli::profile_name(h.profile) else { return (item("Profile", "not recorded"), None) };
    let changed = h.knobs.split(',').filter(|kv| !kv.is_empty()).count();
    let profile = if changed == 0 { name.to_string() } else { format!("{name} ({changed} changed)") };
    (item("Profile", profile), (changed > 0).then(|| format!("Changed knobs: {}", h.knobs.replace(',', "  "))))
}

fn folder_summary(i: &Info<'_>, l: &Listing, coded: Option<Row>, tz: &str) -> Summary {
    let packed = l.packed.max(i.file_size);
    let mut contents = vec![item("Files", count(l.files())), item("Folders", count(l.folders()))];
    let versions = l.versions();
    if versions > 0 {
        contents.push(item("Earlier versions", count(versions)));
    }
    if l.streams > 0 {
        contents.push(item("File streams", count(l.streams)));
    }
    if let Some(s) = l.stored {
        contents.push(item("After dedup", style::size(s)));
    }
    // what the coders saw: derivable fields cut, MediaWiki markup and the word dictionary applied
    if let Some(c) = coded {
        contents.push(match c {
            Row::Item(_, v) => Row::Item("Transforms", v),
            Row::Sub(v) => Row::Sub(v),
            Row::Measure(_) => Row::Measure("Transforms"),
        });
    }
    let (profile, knobs) = profile_parts(i.header);
    let mut archive = vec![item("Format", match i.header.rev {
        Some(r) => format!("folder, build {r}"),
        None => "folder".to_string(),
    })];
    if let Some(n) = l.parts {
        archive.push(item("Parts", count(n as usize)));
    }
    if let Some(b) = l.blocks {
        let val = if b > 0 {
            let basis = l.stored.unwrap_or(l.raw);
            if basis > 0 {
                format!("{} x ~{}", count(b as usize), style::size(basis / b))
            } else {
                count(b as usize)
            }
        } else {
            count(b as usize)
        };
        archive.push(item("Blocks", val));
    }
    if let Some((made, changed)) = &l.made {
        let tzl = crate::localtime::tz_short_label(tz);
        let m_fmt = crate::localtime::format_utc_in_tz(made, tz);
        archive.push(item("Made", format!("{m_fmt} {tzl}")));
        if let Some(age) = crate::localtime::relative_age(made) {
            archive.push(Row::Sub(age));
        }
        if changed != made {
            let c_fmt = crate::localtime::format_utc_in_tz(changed, tz);
            archive.push(item("Changed", format!("{c_fmt} {tzl}")));
            if let Some(age) = crate::localtime::relative_age(changed) {
                archive.push(Row::Sub(age));
            }
        }
    }
    archive.push(profile);
    archive.push(item("Recovery", l.recovery.as_deref().map(|e| e.trim_start_matches("recovery record: ")).unwrap_or("none")));
    archive.push(item("Comment", if l.comment.is_empty() { "none" } else { "yes (Comment tab)" }));
    if let Some((n, bytes)) = l.unused {
        archive.push(item("Unused", format!("{} in {n} blocks (Archive > Compact)", style::size(bytes))));
    }
    let mut security: Vec<String> = match l.encrypted.as_deref().map(|e| e.trim_start_matches("encrypted: ")) {
        // "AES-256-GCM, Argon2id 256 MB x 3, names encrypted": the cipher, then the key and the names
        Some(e) => {
            let parts: Vec<&str> = e.split(", ").collect();
            let mut v = vec![parts[0].to_string()];
            if parts.len() > 1 {
                v.push(format!("Key from the password: {}", parts[1]));
            }
            if parts.len() > 2 {
                v.push(format!("File names {}", parts[2..].join(", ").trim_start_matches("names ")));
            }
            v
        }
        None => vec!["Not encrypted".to_string()],
    };
    if let Some(n) = l.acl_sets {
        security.push(format!("{n} NTFS permission sets stored"));
    }
    Summary { original: l.raw, packed, contents, archive, security, knobs }
}

fn single_summary(i: &Info<'_>, streams: &[Stream]) -> Summary {
    let original: u64 = streams.iter().filter(|s| s.role != "overhead").map(|s| s.raw).sum();
    let (profile, knobs) = profile_parts(i.header);
    let format = match i.header.rev {
        Some(r) => format!("one file, build {r}"),
        None => "one file".to_string(),
    };
    Summary {
        original,
        packed: i.file_size,
        contents: vec![item("Streams", count(streams.len()))],
        archive: vec![item("Format", format), profile],
        security: vec!["Not encrypted (one-file archives cannot be)".to_string()],
        knobs,
    }
}

fn streams_tab(ui: &mut Ui, streams: &[Stream]) {
    egui::ScrollArea::vertical().id_salt("props-streams-scroll").auto_shrink([false, false]).show(ui, |ui| {
        egui::Grid::new("props-streams").num_columns(4).striped(true).spacing([12.0, 2.0]).min_col_width(64.0).show(ui, |ui| {
            for h in ["Role", "Method", "Raw", "Packed"] {
                ui.label(RichText::new(h).strong());
            }
            ui.end_row();
            for s in streams.iter().take(MAX_STREAMS) {
                ui.label(&s.role);
                ui.label(&s.method);
                ui.label(style::size(s.raw));
                ui.label(style::size(s.comp));
                ui.end_row();
            }
        });
        if streams.len() > MAX_STREAMS {
            ui.label(RichText::new(format!("and {} more", streams.len() - MAX_STREAMS)).weak());
        }
    });
}

const MAX_STREAMS: usize = 32;

/// A multiline box, read-only until Edit is pressed; Save runs `sloot comment`.
fn comment_tab(ui: &mut Ui, saved: &str, draft: &mut Option<String>, busy: bool) -> Option<Act> {
    let mut act = None;
    let editing = draft.is_some();
    ui.label(RichText::new(if editing { "Edit the comment, then Save. An empty comment removes it." } else if saved.is_empty() { "This archive has no comment." } else { "Archive comment" }).weak());
    ui.add_space(4.0);
    let font = egui::TextStyle::Monospace.resolve(ui.style());
    let box_h = (ui.available_height() - 34.0).max(120.0);
    egui::ScrollArea::vertical().id_salt("props-comment").max_height(box_h).auto_shrink([false, false]).show(ui, |ui| match draft {
        Some(text) => {
            ui.add_sized([ui.available_width(), box_h - 4.0], egui::TextEdit::multiline(text).font(font).hint_text("Type the comment here"));
        }
        None => {
            let mut shown = saved;
            ui.add_sized([ui.available_width(), box_h - 4.0], egui::TextEdit::multiline(&mut shown).font(font).interactive(true));
        }
    });
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        if editing {
            if ui.add_enabled(!busy, egui::Button::new("Save")).clicked() {
                act = Some(Act::SaveComment(draft.clone().unwrap_or_default().trim_end().to_string()));
            }
            if ui.button("Cancel").clicked() {
                *draft = None;
            }
        } else if ui.add_enabled(!busy, egui::Button::new(if saved.is_empty() { "Add comment" } else { "Edit" })).clicked() {
            *draft = Some(saved.to_string());
        }
        if busy {
            ui.label(RichText::new("Wait for the running job to finish.").weak());
        }
    });
    act
}

/// The knob string used for new archives (saved in the settings, used by "New archive").
fn advanced(ui: &mut Ui, archive_knobs: Option<String>, settings: &mut Settings) -> bool {
    let mut changed = false;
    if let Some(k) = archive_knobs.as_deref().filter(|k| !k.is_empty()) {
        ui.label(RichText::new("Stored in this archive").strong());
        ui.add(egui::Label::new(RichText::new(k).monospace().small()).wrap().selectable(true));
        ui.add_space(8.0);
    }
    ui.label(RichText::new("Advanced settings").strong());
    ui.label(RichText::new("Knob string for new archives: name=value,name=value. It changes the chosen profile.").weak().small());
    ui.add_space(2.0);
    let r = ui.add(egui::TextEdit::singleline(&mut settings.knobs).font(egui::TextStyle::Monospace).hint_text("empty = the profile's own settings").desired_width(f32::INFINITY));
    changed |= r.changed();
    if !cli::valid_knobs(&settings.knobs) {
        ui.colored_label(style::ERR, "Not a valid knob string (known names, whole numbers); New archive will refuse it.");
    }
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        if ui.add_enabled(archive_knobs.is_some(), egui::Button::new("Copy from this archive")).on_hover_text("Use the knobs stored in the open archive").clicked()
            && let Some(k) = archive_knobs
        {
            settings.knobs = k;
            changed = true;
        }
        if ui.add_enabled(!settings.knobs.is_empty(), egui::Button::new("Clear")).clicked() {
            settings.knobs.clear();
            changed = true;
        }
    });
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.label("CPU threads:");
        if ui.add(egui::DragValue::new(&mut settings.threads).range(0..=256)).changed() {
            changed = true;
        }
        ui.label(RichText::new("0 = all").weak().small());
    });
    changed
}

/// Cut a long text to `max` characters with "..." at the end.
fn shorten(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut t: String = s.chars().take(max.saturating_sub(3)).collect();
    t.push_str("...");
    t
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ratio_and_shorten() {
        assert_eq!(ratio_text(0, 5), "no data");
        assert_eq!(ratio_text(200, 50), "25.0%");
        assert_eq!(shorten("abcdef", 10), "abcdef");
        assert_eq!(shorten("abcdefghij", 6), "abc...");
    }
}
