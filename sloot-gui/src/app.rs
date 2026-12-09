//! The window: menu bar, archive file list, status bar, and the dialogs (New archive, Properties, Settings, About,
//! and the progress window of a running job).

use crate::archive::{self, Entry, Header, LoadOutcome, Loaded};
use crate::cli::{self, Job, JobTag, Secret};
use crate::drag;
use crate::new_dialog::{self, NewArchive};
use crate::overwrite::{self, Held, Overwrite};
use crate::power::{self, WhenDone};
use crate::edit_dialog::{self, Dialog, Kind, Reply};
use crate::properties;
use crate::settings::{Settings, Theme};
use crate::style;
use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::mpsc::{Receiver, channel};

const MISSING: &str = "The sloot program was not found. Put sloot (sloot.exe on Windows) next to sloot-gui, \
set its path under Tools > Settings, or add it to PATH.";

fn secret_str(s: &Option<Secret>) -> Option<&str> {
    s.as_ref().map(|s| s.as_str())
}

enum State {
    Loading(Receiver<(Header, LoadOutcome)>),
    Ready(Loaded),
    NeedPassword { wrong: bool },
    Failed(String),
}

struct Open {
    path: PathBuf,
    header: Header,
    state: State,
    /// What the user typed (never stored on disk, only handed to sloot through the environment).
    password: Option<Secret>,
    password_input: Secret,
    file_size: u64,
    /// The last unlock attempt (password for a readable-names archive) was wrong.
    unlock_wrong: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Col {
    Name,
    Size,
    Packed,
    Ratio,
    Method,
    Crc,
    Modified,
    Kind,
}

const ALL_COLS: [Col; 8] = [Col::Name, Col::Size, Col::Packed, Col::Ratio, Col::Method, Col::Crc, Col::Modified, Col::Kind];

impl Col {
    fn label(self) -> &'static str {
        match self {
            Col::Name => "Name",
            Col::Size => "Size",
            Col::Packed => "Packed",
            Col::Ratio => "Ratio",
            Col::Method => "Method",
            Col::Crc => "CRC",
            Col::Modified => "Modified (UTC)",
            Col::Kind => "Type",
        }
    }
    fn key(self) -> &'static str {
        match self {
            Col::Name => "name",
            Col::Size => "size",
            Col::Packed => "packed",
            Col::Ratio => "ratio",
            Col::Method => "method",
            Col::Crc => "crc",
            Col::Modified => "modified",
            Col::Kind => "type",
        }
    }
    fn width(self) -> f32 {
        match self {
            Col::Name => 220.0,
            Col::Size => 80.0,
            Col::Packed => 80.0,
            Col::Ratio => 54.0,
            Col::Method => 140.0,
            Col::Crc => 76.0,
            Col::Modified => 120.0,
            Col::Kind => 90.0,
        }
    }
    /// Columns from the settings string (unknown names dropped; Name is always first).
    fn parse(s: &str) -> Vec<Col> {
        let mut v = vec![Col::Name];
        for k in s.split(',') {
            if let Some(c) = ALL_COLS.iter().find(|c| c.key() == k.trim())
                && !v.contains(c)
            {
                v.push(*c);
            }
        }
        v
    }
    fn join(v: &[Col]) -> String {
        v.iter().map(|c| c.key()).collect::<Vec<_>>().join(",")
    }
}

/// Table state: selection, sort, filter, and the folder being shown ("" = the top of the archive).
struct View {
    selected: BTreeSet<String>,
    sort: Col,
    ascending: bool,
    filter: String,
    cwd: String,
    /// The rows on screen, kept until the folder, search, sort or listing changes: building and sorting them
    /// every frame froze the window on archives with tens of thousands of files.
    rows: Option<(RowsKey, Rc<Vec<Row>>)>,
}

/// What the rows depend on, besides the listing itself: folder, search, sort column, direction.
type RowsKey = (String, String, Col, bool);

/// What the file list asks for.
enum TableAct {
    Drag(Vec<String>),
    Extract(Vec<String>),
}

enum Act {
    None,
    New,
    Open,
    OpenPath(PathBuf),
    Close,
    Extract,
    Test,
    Repair,
    Properties,
    Settings,
    AddFiles,
    AddFolder,
    DeleteSel,
    RecoveryDlg,
    EncryptDlg,
    DecryptDlg,
    Benchmark,
    Jobs,
    About,
    CheckUpdates,
    Theme(Theme),
    Quit,
    /// Rows dragged out of the list (archive paths).
    DragOut(Vec<String>),
    /// Right click > Extract on rows (archive paths): unpack just these into a folder.
    ExtractSel(Vec<String>),
}

pub struct App {
    settings: Settings,
    exe: Option<PathBuf>,
    open: Option<Open>,
    /// Test was asked for on a locked archive: it runs once the password unlocks it.
    pending_test: bool,
    view: View,
    new: Option<NewArchive>,
    /// Running (or finished, window still open) jobs, each with its own Working window. Creating archives can run
    /// side by side; the other jobs act on the open archive, so only one of those at a time (see `busy`).
    jobs: Vec<cli::JobRef>,
    dialog: Option<Dialog>,
    /// Password to reopen the archive with after the edit job (set when an edit changes it).
    edit_pw: Option<Option<Secret>>,
    show_props: bool,
    bench: Option<crate::benchmark::Benchmark>,
    props: properties::State,
    /// temporary file holding the comment being saved (removed when that job ends)
    comment_file: Option<PathBuf>,
    show_settings: bool,
    show_jobs: bool,
    show_about: bool,
    /// Help > Check for updates, while its window is open.
    update: Option<crate::update::UpdateCheck>,
    #[cfg(any(windows, target_os = "linux"))]
    large_pages: crate::largepages::State,
    /// Where the settings window opens: over the main window, fixed when it opens (the user may move it after).
    settings_pos: Option<egui::Pos2>,
    error: Option<String>,
    hovering: bool,
    title: String,
    /// The first frame was drawn (the tray is attached then).
    started: bool,
    /// Closing was asked for while a job runs: the "quit anyway?" question is on screen.
    quit_ask: bool,
    /// The user answered Quit: the next close goes through.
    quit_ok: bool,
    /// Extract jobs waiting for the answer to "files already there".
    overwrite: Option<overwrite::Ask>,
    /// What the last drag out was of, for the KDE file manager's request to unpack it (see `take_drops`).
    drag_plan: Option<DragPlan>,
}

/// The items of a drag out, as `sloot x --only` takes them.
struct DragPlan {
    archive: PathBuf,
    exe: PathBuf,
    password: Option<Secret>,
    paths: Vec<String>,
    /// The archive folder they were dragged from: they land directly in the folder dropped on.
    from: String,
}

/// Folders a KDE file manager has asked to have the dragged items unpacked into (told from another thread).
static DROPS: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, first: Option<PathBuf>) -> App {
        let settings = Settings::load();
        crate::largepages::set_enabled(settings.large_pages);
        style::apply_theme(&cc.egui_ctx, settings.theme);
        style::install_fonts(&cc.egui_ctx);
        let exe = cli::find_exe(&settings.sloot_path);
        let mut app = App {
            settings,
            exe,
            open: None,
            view: View { selected: BTreeSet::new(), sort: Col::Name, ascending: true, filter: String::new(), cwd: String::new(), rows: None },
            new: None,
            jobs: Vec::new(),
            dialog: None,
            edit_pw: None,
            show_props: false,
            pending_test: false,
            bench: None,
            props: Default::default(),
            comment_file: None,
            show_settings: false,
            show_jobs: false,
            show_about: false,
            update: None,
            #[cfg(any(windows, target_os = "linux"))]
            large_pages: Default::default(),
            settings_pos: None,
            error: None,
            hovering: false,
            title: String::new(),
            started: false,
            quit_ask: false,
            quit_ok: false,
            overwrite: None,
            drag_plan: None,
        };
        if let Some(p) = first {
            app.start_open(&cc.egui_ctx, p, None);
        }
        app
    }

    fn set_title(&mut self, ctx: &egui::Context, t: String) {
        if t != self.title {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(t.clone()));
            self.title = t;
        }
    }

    // ---------- opening ----------

    /// Read an archive in a background thread (`sloot l`, or `sloot info` for a one-file archive).
    fn start_open(&mut self, ctx: &egui::Context, path: PathBuf, password: Option<Secret>) {
        let Some(exe) = self.exe.clone() else {
            self.error = Some(MISSING.into());
            return;
        };
        if self.open.as_ref().is_none_or(|o| o.path != path) {
            self.pending_test = false;
        }
        let (tx, rx) = channel();
        let (p, pw, c) = (path.clone(), password.clone(), ctx.clone());
        std::thread::spawn(move || {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| archive::load(&exe, &p, secret_str(&pw))))
                .unwrap_or_else(|_| (Header::default(), LoadOutcome::Err("internal error while reading the archive".into())));
            let _ = tx.send(r);
            c.request_repaint();
        });
        // a comment draft belongs to the archive it was started on
        self.props.draft = None;
        self.view.selected.clear();
        self.view.filter.clear();
        self.view.cwd.clear();
        self.view.rows = None;
        self.error = None;
        self.settings.add_recent(&path);
        self.settings.save();
        let file_size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        self.open = Some(Open { path, header: Header::default(), state: State::Loading(rx), password, password_input: Secret::default(), file_size, unlock_wrong: false });
    }

    fn poll_open(&mut self) {
        let Some(o) = &mut self.open else { return };
        let got = match &o.state {
            State::Loading(rx) => rx.try_recv().ok(),
            _ => None,
        };
        let Some((header, outcome)) = got else { return };
        self.view.rows = None;
        o.header = header;
        o.state = match outcome {
            // a readable-names archive lists even with a wrong password: it stays locked
            LoadOutcome::Ok(Loaded::Folder(l)) if l.locked() && o.password.is_some() => {
                o.password = None;
                o.unlock_wrong = true;
                State::Ready(Loaded::Folder(l))
            }
            LoadOutcome::Ok(l) => State::Ready(l),
            LoadOutcome::NeedPassword { wrong } => State::NeedPassword { wrong },
            LoadOutcome::Err(e) => State::Failed(e),
        };
    }

    fn handle_drops(&mut self, ctx: &egui::Context) {
        self.hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        // (a drag out of this window that ended on it drops our own temporary files: ignored)
        let dropped: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).filter(|p| !p.as_os_str().is_empty() && !drag::is_ours(p)).collect());
        if dropped.is_empty() {
            return;
        }
        // (a job on the open archive only holds back what would change or replace that archive: new archives and
        // extractions of other archives join the queue; before, every drop was ignored while such a job ran)
        let busy = self.busy();
        let archives = dropped.iter().filter(|p| archive::is_archive(p)).count();
        if let Some(n) = &mut self.new {
            n.add(dropped);
        } else if archives > 1 && archives == dropped.len() {
            self.extract_many(ctx, dropped);
        } else if dropped.len() == 1 && archives == 1 {
            if busy {
                self.error = Some("A job is still working on the open archive. Drop this one again when it is done, or drop several archives to extract them.".into());
                return;
            }
            self.start_open(ctx, dropped[0].clone(), None);
        } else if archives == 0 {
            if !busy
                && self.dialog.is_none()
                && let Some((_, _, _, true, needs_pw)) = self.edit_target()
            {
                let name = self.open.as_ref().map(|o| style::file_name(&o.path)).unwrap_or_default();
                self.dialog = Some(Dialog::new(Kind::Dropped(dropped), name, needs_pw));
                return;
            }
            self.new = Some(NewArchive::new(&self.settings, dropped, self.exe.clone()));
        } else {
            self.error = Some(format!("Drop one .{} archive to open it, several to extract them, or files and folders to archive them.", archive::EXT));
        }
    }

    fn pick_archive(&mut self, ctx: &egui::Context) {
        let mut dlg = rfd::FileDialog::new().set_title("Open archive").add_filter("sloot archive", &[archive::EXT]).add_filter("All files", &["*"]);
        if !self.settings.last_dir.is_empty() {
            dlg = dlg.set_directory(&self.settings.last_dir);
        }
        if let Some(f) = dlg.pick_file() {
            self.start_open(ctx, f, None);
        }
    }

    // ---------- jobs ----------

    /// False: refused (`push_job`).
    fn start_job(&mut self, ctx: &egui::Context, title: String, tag: JobTag, exe: PathBuf, cmd: cli::Cmd, part: Option<(PathBuf, PathBuf)>) -> bool {
        let job = Job::new(ctx, title, tag, exe, cmd, self.settings.low_priority, part);
        self.push_job(job)
    }

    /// Into the queue: it starts at once when fewer jobs than `at_once` run; otherwise it waits without a window
    /// (the Jobs window and the status bar show it).
    fn push_job(&mut self, mut job: Job) -> bool {
        // two jobs writing the same archive (making it, changing it, repairing it) would undo each other's work, each
        // reporting success: the second is refused while the first is queued or running
        if let Some(out) = writes(&job.tag) {
            let clash = self.jobs.iter().any(|j| {
                let j = cli::job_lock(j);
                j.finish().is_none() && writes(&j.tag).is_some_and(|p| same_file(p, out))
            });
            if clash {
                self.error = Some(format!("{} is already being written by another job. Try again when it is done.", style::file_name(out)));
                return false;
            }
        }
        cli::set_at_once(self.settings.at_once);
        job.hidden = cli::queue_full();
        job.stack = self.jobs.iter().filter(|j| !cli::job_lock(j).hidden).count();
        let j = std::sync::Arc::new(std::sync::Mutex::new(job));
        cli::track(&j);
        self.jobs.push(j);
        cli::pump_queue();
        // (a job is waiting or running now: a "When done" countdown is called off, and a choice made with no job
        // waits for this one)
        power::jobs_changed(true);
        true
    }

    /// A job that works on the open archive (extract, test, edit ...) is on screen: such actions wait for it.
    /// Creating archives does not count, so a new archive can be started while another is being made.
    fn busy(&self) -> bool {
        // (a finished job listed in the Jobs window holds nothing)
        self.jobs.iter().any(|j| {
            let j = cli::job_lock(j);
            !matches!(j.tag, JobTag::Create(..)) && !(j.hidden && j.finish().is_some())
        })
    }

    /// What the open archive needs to run an action: (path, program, password, is a folder archive).
    fn target(&self) -> Option<(PathBuf, PathBuf, Option<Secret>, bool)> {
        let o = self.open.as_ref()?;
        let exe = cli::exe_for(self.exe.as_ref()?, o.header.rev);
        match &o.state {
            State::Ready(Loaded::Folder(_)) => Some((o.path.clone(), exe, o.password.clone(), true)),
            State::Ready(Loaded::Single { .. }) => Some((o.path.clone(), exe, o.password.clone(), false)),
            _ => None,
        }
    }

    fn extract(&mut self, ctx: &egui::Context) {
        let Some((path, exe, pw, folder)) = self.target() else { return };
        let mut dlg = rfd::FileDialog::new().set_title("Extract to");
        let start = if self.settings.last_dir.is_empty() { path.parent().map(|p| p.display().to_string()).unwrap_or_default() } else { self.settings.last_dir.clone() };
        if !start.is_empty() {
            dlg = dlg.set_directory(&start);
        }
        let Some(dir) = dlg.pick_folder() else { return };
        self.settings.last_dir = dir.display().to_string();
        self.settings.save();
        let title = format!("Extracting {}", style::file_name(&path));
        if !folder {
            // a one-file archive does not name its file for the command line: use the archive's name
            let out = dir.join(path.file_stem().map(|s| s.to_os_string()).unwrap_or_else(|| "output".into()));
            self.start_job(ctx, title, JobTag::Extract(dir), exe, cli::single_extract_cmd(&path, &out), None);
            return;
        }
        // (earlier versions are not unpacked unless picked)
        let found = match (&self.open, self.current_exe(&exe)) {
            (Some(Open { state: State::Ready(Loaded::Folder(l)), .. }), true) => overwrite::already_there(&dir, l.entries.iter().filter(|e| !e.version).map(|e| e.path.as_str()), ""),
            _ => Vec::new(),
        };
        let question = (!found.is_empty()).then(|| overwrite::Ask::sentence(&found, &dir));
        let cmd = cli::extract_cmd(&path, &dir, secret_str(&pw));
        self.extract_or_ask(ctx, vec![Held { title, tag: JobTag::Extract(dir), exe, cmd, takes_answer: true }], question);
    }

    /// Is `exe` the sloot this app runs (not a frozen older build kept for older archives, which knows no
    /// `--overwrite` and overwrites, as it always did)?
    fn current_exe(&self, exe: &Path) -> bool {
        self.exe.as_deref() == Some(exe)
    }

    /// Start extract jobs, or first ask what to do with the files already there (`question` says what is there).
    fn extract_or_ask(&mut self, ctx: &egui::Context, jobs: Vec<Held>, question: Option<String>) {
        if self.overwrite.is_some() {
            self.error = Some("Answer the question about files already there first.".into());
            return;
        }
        match question {
            Some(text) => self.overwrite = Some(overwrite::Ask { jobs, text }),
            None => self.start_held(ctx, jobs, None),
        }
    }

    fn start_held(&mut self, ctx: &egui::Context, jobs: Vec<Held>, answer: Option<Overwrite>) {
        for h in jobs {
            let h = match answer {
                Some(o) => h.answered(o),
                None => h,
            };
            self.start_job(ctx, h.title, h.tag, h.exe, h.cmd, None);
        }
    }

    /// Several archives dropped: one folder is asked for, and each archive is extracted into a folder of its own name
    /// there (a one-file archive gives one file of its name), one job each in the queue. An encrypted archive's job
    /// stops and says so: it is opened to type the password.
    fn extract_many(&mut self, ctx: &egui::Context, archives: Vec<PathBuf>) {
        let Some(exe) = self.exe.clone() else {
            self.error = Some(MISSING.into());
            return;
        };
        let mut dlg = rfd::FileDialog::new().set_title(format!("Extract {} archives to", archives.len()));
        let start = if self.settings.last_dir.is_empty() { archives[0].parent().map(|p| p.display().to_string()).unwrap_or_default() } else { self.settings.last_dir.clone() };
        if !start.is_empty() {
            dlg = dlg.set_directory(&start);
        }
        let Some(dir) = dlg.pick_folder() else { return };
        self.settings.last_dir = dir.display().to_string();
        self.settings.save();
        let mut jobs = Vec::new();
        // the folders named after the archives that are there with files in them (their archives are not read here)
        let mut found = Vec::new();
        for (a, (out, folder)) in archives.iter().zip(many_targets(&archives, &dir, |p| archive::probe(p).folder)) {
            if folder && overwrite::has_files(&out) {
                found.push(style::file_name(&out));
            }
            let cmd = if folder { cli::extract_cmd(a, &out, None) } else { cli::single_extract_cmd(a, &out) };
            let shown = if folder { out.clone() } else { dir.clone() };
            jobs.push(Held { title: format!("Extracting {}", style::file_name(a)), tag: JobTag::Extract(shown), exe: exe.clone(), cmd, takes_answer: folder });
        }
        let question = (!found.is_empty()).then(|| overwrite::Ask::sentence(&found, &dir));
        self.extract_or_ask(ctx, jobs, question);
    }

    /// Right click > Extract: unpack just these entries (and what is below a folder) into a folder to choose.
    fn extract_sel(&mut self, ctx: &egui::Context, paths: Vec<String>) {
        if self.busy() || paths.is_empty() {
            return;
        }
        let Some((path, exe, pw, folder)) = self.target() else { return };
        if !folder {
            self.error = Some("Extracting single entries works on folder archives (sloot a); use Extract for a one-file archive.".into());
            return;
        }
        let mut dlg = rfd::FileDialog::new().set_title("Extract to");
        let start = if self.settings.last_dir.is_empty() { path.parent().map(|p| p.display().to_string()).unwrap_or_default() } else { self.settings.last_dir.clone() };
        if !start.is_empty() {
            dlg = dlg.set_directory(&start);
        }
        let Some(dir) = dlg.pick_folder() else { return };
        self.settings.last_dir = dir.display().to_string();
        self.settings.save();
        let what = if paths.len() == 1 { paths[0].rsplit('/').next().unwrap_or("").to_string() } else { format!("{} items", paths.len()) };
        // entries picked inside a folder land directly in the chosen folder (with the whole archive path they ended
        // up several folders down and looked missing)
        let from = if !self.view.cwd.is_empty() && paths.iter().all(|p| p.starts_with(&format!("{}/", self.view.cwd))) { self.view.cwd.clone() } else { String::new() };
        let found = if self.current_exe(&exe) { overwrite::already_there(&dir, paths.iter().map(String::as_str), &from) } else { Vec::new() };
        let question = (!found.is_empty()).then(|| overwrite::Ask::sentence(&found, &dir));
        let cmd = cli::extract_only_cmd(&path, &dir, secret_str(&pw), &paths, &from);
        self.extract_or_ask(ctx, vec![Held { title: format!("Extracting {what}"), tag: JobTag::Extract(dir), exe, cmd, takes_answer: true }], question);
    }

    /// Rows dragged out of the list: unpack just them into a temporary folder (`sloot x --only=...`); when that is
    /// done the platform drag starts with the unpacked files (see `windows`).
    fn drag_out(&mut self, ctx: &egui::Context, paths: Vec<String>) {
        if self.busy() || paths.is_empty() {
            return;
        }
        let Some((path, exe, pw, folder)) = self.target() else { return };
        if !folder {
            self.error = Some("Dragging out works on folder archives (sloot a); use Extract for a one-file archive.".into());
            return;
        }
        if let Some(p) = drag::name_clash(&paths) {
            self.error = Some(format!("{} has the same name on Windows as another dragged item (they differ only in letter case or in characters Windows does not allow). Use Extract instead.", p.trim_end_matches('/')));
            return;
        }
        let dir = match drag::new_temp() {
            Ok(d) => d,
            Err(e) => {
                self.error = Some(format!("No temporary folder for the drag: {e}"));
                return;
            }
        };
        // (named as `sloot x` writes them: on Windows some names are rewritten, and two that land on one name are not
        // dragged)
        let files: Vec<PathBuf> = paths.iter().map(|p| drag::disk_path(p).split('/').fold(dir.clone(), |d, c| d.join(c))).collect();
        let cmd = cli::extract_only_cmd(&path, &dir, secret_str(&pw), &paths, "");
        let low = self.settings.low_priority;
        // (KDE file managers ask for the unpacking into the folder they drop on, as they do of Ark: it becomes a job
        // with a Working window, see `take_drops`)
        let from = if !self.view.cwd.is_empty() && paths.iter().all(|p| p.starts_with(&format!("{}/", self.view.cwd))) { self.view.cwd.clone() } else { String::new() };
        self.drag_plan = Some(DragPlan { archive: path.clone(), exe: exe.clone(), password: pw.clone(), paths: paths.clone(), from });
        let extract: drag::ExtractTo = {
            let ctx = ctx.clone();
            std::sync::Arc::new(move |dest| {
                if let Ok(mut d) = DROPS.lock() {
                    d.push(dest.to_path_buf());
                }
                ctx.request_repaint();
            })
        };
        // the drag starts now; the files are unpacked when they are dropped (and not at all for a cancelled drag)
        let r = drag::drag_files(&files, &mut |tick| cli::run_waiting(&exe, &cmd, low, tick), extract);
        drag::clean_later(dir);
        if let Err(e) = r {
            self.error = Some(e);
        }
    }

    /// A KDE file manager asked for the dragged items in a folder: a normal Extract job (its Working window shows the
    /// progress), after the question about files already there.
    fn take_drops(&mut self, ctx: &egui::Context) {
        let dests: Vec<PathBuf> = DROPS.lock().map(|mut d| std::mem::take(&mut *d)).unwrap_or_default();
        for dir in dests {
            let Some(p) = &self.drag_plan else { continue };
            let what = if p.paths.len() == 1 { p.paths[0].trim_end_matches('/').rsplit('/').next().unwrap_or("").to_string() } else { format!("{} items", p.paths.len()) };
            let found = if self.current_exe(&p.exe) { overwrite::already_there(&dir, p.paths.iter().map(String::as_str), &p.from) } else { Vec::new() };
            let question = (!found.is_empty()).then(|| overwrite::Ask::sentence(&found, &dir));
            let cmd = cli::extract_only_cmd(&p.archive, &dir, secret_str(&p.password), &p.paths, &p.from);
            let held = Held { title: format!("Extracting {what}"), tag: JobTag::Extract(dir), exe: p.exe.clone(), cmd, takes_answer: true };
            self.extract_or_ask(ctx, vec![held], question);
        }
    }

    fn test(&mut self, ctx: &egui::Context) {
        let Some((path, exe, pw, folder)) = self.target() else { return };
        if !folder {
            self.error = Some("Test works on folder archives (sloot a). A one-file archive is checked when it is extracted.".into());
            return;
        }
        if pw.is_none() && self.locked() {
            // ask first; the test starts once the archive is unlocked
            self.pending_test = true;
            return;
        }
        self.pending_test = false;
        let cmd = cli::test_cmd(&path, secret_str(&pw));
        self.start_job(ctx, format!("Testing {}", style::file_name(&path)), JobTag::Test, exe, cmd, None);
    }

    /// The open archive is encrypted with readable names and not unlocked yet.
    fn locked(&self) -> bool {
        matches!(self.open.as_ref().map(|o| &o.state), Some(State::Ready(Loaded::Folder(l))) if l.locked())
    }

    fn repair(&mut self, ctx: &egui::Context) {
        let Some((path, exe, _, folder)) = self.target() else { return };
        if !folder {
            self.error = Some("Only folder archives (sloot a) carry a recovery record.".into());
            return;
        }
        let cmd = cli::repair_cmd(&path);
        self.start_job(ctx, format!("Repairing {}", style::file_name(&path)), JobTag::Repair(path.clone()), exe, cmd, None);
    }

    /// The open folder archive when it can be edited now: (path, program, password, folder, password still needed).
    fn edit_target(&self) -> Option<(PathBuf, PathBuf, Option<Secret>, bool, bool)> {
        if self.busy() {
            return None;
        }
        // editing commands (rm, compact, comment, rr, encrypt, decrypt) always run with the current program: a
        // frozen older build may lack them
        let (path, _, pw, folder) = self.target()?;
        let exe = self.exe.clone()?;
        let o = self.open.as_ref()?;
        let enc = matches!(&o.state, State::Ready(Loaded::Folder(l)) if l.encrypted.is_some());
        let needs = enc && pw.is_none();
        Some((path, exe, pw, folder, needs))
    }

    /// Start an edit command on the open archive; the list is read again when it succeeds.
    fn run_edit(&mut self, ctx: &egui::Context, title: String, tag: JobTag, cmd: cli::Cmd, exe: PathBuf, new_pw: Option<Option<Secret>>) {
        // (the new password is kept only for a job that was queued)
        if self.start_job(ctx, title, tag, exe, cmd, None) {
            self.edit_pw = new_pw;
        }
    }

    /// The password to use: what was typed in the dialog, else the one the archive was opened with.
    fn pick_pw(&self, typed: &Secret) -> (Option<Secret>, Option<Option<Secret>>) {
        if typed.is_empty() {
            (self.open.as_ref().and_then(|o| o.password.clone()), None)
        } else {
            (Some(typed.clone()), Some(Some(typed.clone())))
        }
    }

    fn add_paths(&mut self, ctx: &egui::Context, paths: Vec<PathBuf>, typed: &Secret) {
        let Some((path, exe, _, true, _)) = self.edit_target() else { return };
        if paths.is_empty() {
            return;
        }
        let (pw, new_pw) = self.pick_pw(typed);
        // `a` encodes new blocks with the archive's stored settings, so it keeps the build that made the archive
        let exe = cli::exe_for(&exe, self.open.as_ref().and_then(|o| o.header.rev));
        let profile = self.open.as_ref().and_then(|o| cli::profile_name(o.header.profile));
        let cmd = cli::add_cmd(&path, &paths, profile, secret_str(&pw));
        let what = edit_dialog::what(paths.len(), &style::file_name(&paths[0]));
        self.run_edit(ctx, format!("Adding {} to {}", what, style::file_name(&path)), JobTag::Edit(path.clone()), cmd, exe, new_pw);
    }

    fn add_request(&mut self, ctx: &egui::Context, paths: Vec<PathBuf>) {
        let Some((path, _, _, true, needs_pw)) = self.edit_target() else { return };
        if paths.is_empty() {
            return;
        }
        if needs_pw {
            self.dialog = Some(Dialog::new(Kind::Add(paths), style::file_name(&path), true));
        } else {
            self.add_paths(ctx, paths, &Secret::default());
        }
    }

    fn open_dialog(&mut self, kind: Kind) {
        let Some((path, _, _, true, needs_pw)) = self.edit_target() else { return };
        self.dialog = Some(Dialog::new(kind, style::file_name(&path), needs_pw));
    }

    fn dialog_reply(&mut self, ctx: &egui::Context, r: Reply) {
        if matches!(r, Reply::Open) {
            return;
        }
        let Some((path, exe, _, true, _)) = self.edit_target() else {
            self.dialog = None;
            return;
        };
        self.dialog = None;
        let name = style::file_name(&path);
        match r {
            Reply::Open | Reply::Cancel => {}
            Reply::Add(paths, pw) => self.add_paths(ctx, paths, &pw),
            Reply::NewArchive(paths) => self.new = Some(NewArchive::new(&self.settings, paths, self.exe.clone())),
            Reply::Delete { paths, permanent, typed } => {
                let (pw, new_pw) = self.pick_pw(&typed);
                let cmd = cli::remove_cmd(&path, &paths, secret_str(&pw), permanent);
                let what = edit_dialog::what(paths.len(), paths[0].trim_end_matches('/').rsplit('/').next().unwrap_or(""));
                self.run_edit(ctx, format!("Deleting {} from {}", what, name), JobTag::Edit(path.clone()), cmd, exe, new_pw);
            }
            Reply::Recovery(percent, typed) => {
                let (pw, new_pw) = self.pick_pw(&typed);
                let cmd = cli::rr_cmd(&path, percent, secret_str(&pw));
                let title = if percent == 0 { format!("Removing recovery record of {name}") } else { format!("Adding {percent}% recovery record to {name}") };
                self.run_edit(ctx, title, JobTag::Edit(path.clone()), cmd, exe, new_pw);
            }
            Reply::Encrypt { password, cipher, show_names } => {
                let cmd = cli::encrypt_cmd(&path, cipher, show_names, &password);
                self.run_edit(ctx, format!("Encrypting {name}"), JobTag::Edit(path.clone()), cmd, exe, Some(Some(password)));
            }
            Reply::Decrypt(typed) => {
                let (pw, _) = self.pick_pw(&typed);
                let cmd = cli::decrypt_cmd(&path, secret_str(&pw).unwrap_or(""));
                self.run_edit(ctx, format!("Decrypting {name}"), JobTag::Edit(path.clone()), cmd, exe, Some(None));
            }
        }
    }

    fn save_comment(&mut self, ctx: &egui::Context, text: String) {
        let Some((path, _, pw, folder)) = self.target() else { return };
        let Some(exe) = self.exe.clone() else { return };
        if !folder || self.busy() {
            return; // the draft stays
        }
        let file = std::env::temp_dir().join(format!("sloot-gui-comment-{}.txt", std::process::id()));
        if let Err(e) = std::fs::write(&file, text.as_bytes()) {
            self.error = Some(format!("Cannot write the comment to a temporary file: {e}"));
            return;
        }
        let cmd = cli::comment_cmd(&path, &file, secret_str(&pw));
        if !self.start_job(ctx, format!("Saving comment of {}", style::file_name(&path)), JobTag::Edit(path.clone()), exe, cmd, None) {
            let _ = std::fs::remove_file(&file);
            return; // the draft stays
        }
        self.comment_file = Some(file);
        self.props.draft = None;
    }

    fn create(&mut self, ctx: &egui::Context, n: NewArchive) {
        let Some(exe) = self.exe.clone() else {
            self.error = Some(MISSING.into());
            return;
        };
        // two jobs writing the same archive would share one temporary file (`push_job` refuses the second; checked
        // here too, for every archive planned, so that none starts when one cannot)
        if let Some(t) = n.planned.iter().find(|t| {
            self.jobs.iter().any(|j| {
                let j = cli::job_lock(j);
                j.finish().is_none() && writes(&j.tag).is_some_and(|p| same_file(p, &t.out))
            })
        }) {
            self.error = Some(format!("{} is already being written by another job. Try again when it is done.", style::file_name(&t.out)));
            return;
        }
        if let Some(d) = n.planned.first().and_then(|t| t.out.parent()).filter(|d| !d.as_os_str().is_empty()) {
            let _ = std::fs::create_dir_all(d);
            self.settings.last_dir = d.display().to_string();
        }
        self.settings.set_last(&n.preset());
        self.settings.save();
        let one = n.planned.len() == 1;
        for t in &n.planned {
            let mut opts = n.opts_for(t);
            // A new archive is written under a temporary name that replaces the real one only when it succeeded
            // (`sloot a` on an archive that is there would add to it). Not when adding to one (sloot changes it
            // whole or not at all), nor for a split archive (sloot names the parts after it; `plan` made sure none
            // is there to replace).
            let direct = t.add || !opts.volume.is_empty();
            let (target, part) = if direct {
                (t.out.clone(), None)
            } else {
                let mut part = t.out.clone().into_os_string();
                part.push(".part");
                let part = PathBuf::from(part);
                let _ = std::fs::remove_file(&part);
                (part.clone(), Some((part, t.out.clone())))
            };
            let mut temp_comment: Option<PathBuf> = None;
            if !opts.comment.trim().is_empty() {
                static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let k = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let file = std::env::temp_dir().join(format!("sloot-gui-new-comment-{}-{k}.txt", std::process::id()));
                if std::fs::write(&file, opts.comment.trim().as_bytes()).is_ok() {
                    opts.comment_file = Some(file.clone());
                    temp_comment = Some(file);
                }
            }
            let cmd = cli::create_cmd(&target, &t.inputs, &opts);
            let verb = match (t.add, opts.update.is_empty()) {
                (false, _) => "Creating",
                (true, true) => "Adding to",
                (true, false) => "Updating",
            };
            let title = format!("{verb} {}", style::file_name(&t.out));
            let mut job = Job::new(ctx, title, JobTag::Create(t.out.clone(), one), exe.clone(), cmd, n.low_priority(), part);
            if opts.move_files {
                job.keep_written();
            }
            if let Some(cf) = temp_comment {
                job.add_temp(cf);
            }
            if !self.push_job(job) {
                break;
            }
        }
        if n.when_done() != WhenDone::Nothing {
            power::choose(n.when_done());
            power::jobs_changed(cli::any_active());
        }
    }

    // ---------- the frame ----------
}

/// The archive a job writes, if it writes one.
fn writes(tag: &JobTag) -> Option<&Path> {
    match tag {
        JobTag::Create(p, _) | JobTag::Edit(p) | JobTag::Repair(p) => Some(p),
        JobTag::Extract(_) | JobTag::Test => None,
    }
}

/// The same file: the same path, ignoring case on Windows, or two paths that lead to the same existing file.
fn same_file(a: &Path, b: &Path) -> bool {
    if a == b || cfg!(windows) && a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase() {
        return true;
    }
    matches!((std::fs::canonicalize(a), std::fs::canonicalize(b)), (Ok(x), Ok(y)) if x == y)
}

impl App {

    fn menu(&mut self, ui: &mut egui::Ui) -> Act {
        let mut act = Act::None;
        let busy = self.busy();
        let ready = matches!(self.open.as_ref().map(|o| &o.state), Some(State::Ready(_)));
        let has_open = self.open.is_some();
        let sel = self.view.selected.clone();
        let theme = self.settings.theme;
        let recent: Vec<PathBuf> = self.settings.recent.iter().map(PathBuf::from).filter(|p| p.exists()).collect();
        egui::Panel::top("menu").show(ui, |ui| {
            egui::MenuBar::new().ui(ui, |ui| {
                ui.menu_button("File", |ui| {
                    if ui.add_enabled(!busy, egui::Button::new("New archive...")).clicked() {
                        act = Act::New;
                        ui.close();
                    }
                    if ui.add_enabled(!busy, egui::Button::new("Open...")).clicked() {
                        act = Act::Open;
                        ui.close();
                    }
                    ui.add_enabled_ui(!busy && !recent.is_empty(), |ui| {
                        ui.menu_button("Open recent", |ui| {
                            for r in &recent {
                                if ui.button(style::file_name(r)).on_hover_text(r.display().to_string()).clicked() {
                                    act = Act::OpenPath(r.clone());
                                    ui.close();
                                }
                            }
                        });
                    });
                    if ui.add_enabled(has_open && !busy, egui::Button::new("Close archive")).clicked() {
                        act = Act::Close;
                        ui.close();
                    }
                    ui.separator();
                    #[cfg(any(windows, target_os = "linux"))]
                    if crate::tray::available() && ui.button("Hide to tray").on_hover_text("sloot-gui keeps running in the notification area by the clock; click its icon there to bring it back").clicked() {
                        if !crate::tray::hide() {
                            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                        }
                        ui.close();
                    }
                    if ui.button("Quit").clicked() {
                        act = Act::Quit;
                        ui.close();
                    }
                });
                ui.menu_button("Archive", |ui| {
                    if ui.add_enabled(ready && !busy, egui::Button::new("Extract all...")).clicked() {
                        act = Act::Extract;
                        ui.close();
                    }
                    if ui.add_enabled(ready && !busy, egui::Button::new("Test")).clicked() {
                        act = Act::Test;
                        ui.close();
                    }
                    let rr = self.open.as_ref().is_some_and(|o| matches!(&o.state, State::Ready(Loaded::Folder(l)) if l.recovery.is_some()));
                    if ui
                        .add_enabled(ready && !busy && rr, egui::Button::new("Repair"))
                        .on_hover_text("Rebuild damaged bytes from the recovery record (the old file is kept as .sloot-bak)")
                        .on_disabled_hover_text("Needs an archive made with a recovery record")
                        .clicked()
                    {
                        act = Act::Repair;
                        ui.close();
                    }
                    ui.separator();
                    let (folder, enc) = match self.open.as_ref().map(|o| &o.state) {
                        Some(State::Ready(Loaded::Folder(l))) => (true, l.encrypted.is_some()),
                        _ => (false, false),
                    };
                    let edit = folder && !busy;
                    let none = "Needs an open folder archive (made with sloot a)";
                    if ui.add_enabled(edit, egui::Button::new("Add files...")).on_disabled_hover_text(none).clicked() {
                        act = Act::AddFiles;
                        ui.close();
                    }
                    if ui.add_enabled(edit, egui::Button::new("Add folder...")).on_disabled_hover_text(none).clicked() {
                        act = Act::AddFolder;
                        ui.close();
                    }
                    if ui.add_enabled(edit && !sel.is_empty(), egui::Button::new("Delete selected...")).on_disabled_hover_text("Select files or folders in the list first").clicked() {
                        act = Act::DeleteSel;
                        ui.close();
                    }
                    ui.separator();
                    if ui.add_enabled(edit, egui::Button::new("Recovery record...")).on_disabled_hover_text(none).clicked() {
                        act = Act::RecoveryDlg;
                        ui.close();
                    }
                    if ui.add_enabled(edit && !enc, egui::Button::new("Encrypt...")).on_disabled_hover_text("Needs an open folder archive that is not encrypted").clicked() {
                        act = Act::EncryptDlg;
                        ui.close();
                    }
                    if ui.add_enabled(edit && enc, egui::Button::new("Decrypt...")).on_disabled_hover_text("Needs an open encrypted archive").clicked() {
                        act = Act::DecryptDlg;
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("Properties...").clicked() {
                        act = Act::Properties;
                        ui.close();
                    }
                });
                ui.menu_button("View", |ui| {
                    ui.label(egui::RichText::new("Theme").weak());
                    for (t, name) in [(Theme::System, "System"), (Theme::Light, "Light"), (Theme::Dark, "Dark")] {
                        if ui.selectable_label(theme == t, name).clicked() {
                            act = Act::Theme(t);
                            ui.close();
                        }
                    }
                });
                ui.menu_button("Tools", |ui| {
                    if ui.button("Jobs...").on_hover_text("Every job: running, waiting in the queue, finished").clicked() {
                        act = Act::Jobs;
                        ui.close();
                    }
                    if ui.button("Benchmark...").on_hover_text("Speed tests: every compression profile on generated data, and every encryption cipher").clicked() {
                        act = Act::Benchmark;
                        ui.close();
                    }
                    if ui.button("Settings...").clicked() {
                        act = Act::Settings;
                        ui.close();
                    }
                });
                ui.menu_button("Help", |ui| {
                    if ui.button("Check for updates...").on_hover_text("Ask GitHub whether a newer version has been released").clicked() {
                        act = Act::CheckUpdates;
                        ui.close();
                    }
                    if ui.button("About sloot-gui").clicked() {
                        act = Act::About;
                        ui.close();
                    }
                });
            });
        });
        act
    }

    fn apply(&mut self, act: Act, ctx: &egui::Context) {
        match act {
            Act::None => {}
            Act::New => self.new = Some(NewArchive::new(&self.settings, Vec::new(), self.exe.clone())),
            Act::Open => self.pick_archive(ctx),
            Act::OpenPath(p) => self.start_open(ctx, p, None),
            Act::Close => {
                self.open = None;
                self.pending_test = false;
                self.view.selected.clear();
            }
            Act::Extract => self.extract(ctx),
            Act::Test => self.test(ctx),
            Act::Repair => self.repair(ctx),
            Act::Properties => self.show_props = true,
            Act::AddFiles => {
                if self.edit_target().is_some_and(|t| t.3)
                    && let Some(f) = rfd::FileDialog::new().set_title("Add files").pick_files()
                {
                    self.add_request(ctx, f);
                }
            }
            Act::AddFolder => {
                if self.edit_target().is_some_and(|t| t.3)
                    && let Some(f) = rfd::FileDialog::new().set_title("Add folder").pick_folder()
                {
                    self.add_request(ctx, vec![f]);
                }
            }
            Act::DeleteSel => {
                let sel: Vec<String> = self.view.selected.iter().cloned().collect();
                if !sel.is_empty() {
                    self.open_dialog(Kind::Delete { paths: sel, permanent: true });
                }
            }
            Act::RecoveryDlg => {
                let has = self.open.as_ref().is_some_and(|o| matches!(&o.state, State::Ready(Loaded::Folder(l)) if l.recovery.is_some()));
                self.open_dialog(Kind::Recovery { percent: 3, has });
            }
            Act::EncryptDlg => self.open_dialog(Kind::Encrypt { pw2: Secret::default(), cipher: 0, show_names: false }),
            Act::DecryptDlg => self.open_dialog(Kind::Decrypt),
            Act::Settings => self.show_settings = true,
            Act::Jobs => self.show_jobs = true,
            Act::Benchmark => {
                if self.bench.is_none() {
                    self.bench = Some(Default::default());
                }
            }
            Act::About => self.show_about = true,
            Act::CheckUpdates => self.update = Some(crate::update::UpdateCheck::start(ctx)),
            Act::Theme(t) => {
                self.settings.theme = t;
                self.settings.save();
                style::apply_theme(ctx, t);
            }
            Act::Quit => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
            Act::DragOut(p) => self.drag_out(ctx, p),
            Act::ExtractSel(p) => self.extract_sel(ctx, p),
        }
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        egui::Panel::bottom("status").show(ui, |ui| {
            // jobs without a window (background, or from the queue): their progress and the way back to their
            // windows; past three, the Jobs window has the rest
            let mut shown = 0;
            let (mut more, mut waiting) = (0, 0);
            for j in &self.jobs {
                let mut j = cli::job_lock(j);
                if j.waiting() {
                    waiting += 1;
                    continue;
                }
                if !(j.background || j.hidden) || j.finish().is_some() {
                    continue;
                }
                if shown == 3 {
                    more += 1;
                    continue;
                }
                shown += 1;
                let (pct, text) = j.brief();
                ui.horizontal(|ui| {
                    if ui.button("Show").clicked() {
                        j.set_background(false);
                    }
                    if ui.button(if j.paused() { "Resume" } else { "Pause" }).clicked() {
                        j.toggle_pause();
                    }
                    ui.add(egui::ProgressBar::new(pct / 100.0).desired_width(120.0).desired_height(12.0));
                    ui.label(text);
                });
            }
            let done = self.jobs.iter().filter(|j| {
                let j = cli::job_lock(j);
                j.hidden && j.finish().is_some()
            }).count();
            if more + waiting + done > 0 {
                ui.horizontal(|ui| {
                    let mut t = Vec::new();
                    if more > 0 {
                        t.push(format!("{more} more running"));
                    }
                    if waiting > 0 {
                        t.push(format!("{waiting} waiting"));
                    }
                    if done > 0 {
                        t.push(format!("{done} finished"));
                    }
                    if ui.button("Jobs...").clicked() {
                        self.show_jobs = true;
                    }
                    ui.label(t.join(", "));
                });
            }
            ui.horizontal(|ui| {
                if self.hovering {
                    ui.label(format!("Drop a .{} archive to open it, or files to archive them.", archive::EXT));
                    return;
                }
                let Some(o) = &self.open else {
                    ui.label(match &self.exe {
                        Some(p) => format!("sloot: {}", p.display()),
                        None => "sloot program not found".to_string(),
                    });
                    return;
                };
                match &o.state {
                    State::Ready(Loaded::Folder(l)) => {
                        // (a split archive is open at one of its parts: sloot counts them all)
                        let size = if l.parts.is_some() { l.packed } else { o.file_size };
                        let mut t = format!(
                            "{} files | {} > {}{} ({:.1}%)",
                            l.files(),
                            style::size(l.raw),
                            style::size(size),
                            l.parts.map(|n| format!(" in {n} parts")).unwrap_or_default(),
                            if l.raw > 0 { size as f64 * 100.0 / l.raw as f64 } else { 0.0 }
                        );
                        if let Some(p) = profile_label(o.header.profile) {
                            t += &format!(" | {}", p);
                        }
                        if let Some(r) = o.header.rev {
                            t += &format!(" | build {}", r);
                        }
                        if l.recovery.is_some() {
                            t += " | recovery record";
                        }
                        ui.label(t);
                        if let Some(e) = &l.encrypted {
                            // `encrypted: AES-256-GCM, Argon2id ...`: the cipher, and whether the password was given
                            let cipher = short_cipher(e.strip_prefix("encrypted: ").and_then(|s| s.split(',').next()).unwrap_or(""));
                            ui.add_space(-ui.spacing().item_spacing.x);
                            ui.label(" | ");
                            ui.add_space(-ui.spacing().item_spacing.x);
                            if o.password.is_some() {
                                ui.label(format!("encrypted ({cipher}), unlocked")).on_hover_text("The password was entered: extract, test and edit work without asking again");
                            } else {
                                ui.label(format!("encrypted ({cipher}), locked")).on_hover_text("Names, sizes, packed sizes and methods are readable; the data needs the password");
                            }
                        }
                    }
                    State::Ready(Loaded::Single { streams, .. }) => {
                        let mut t = format!("one-file archive | {} streams | archive {}", streams.len(), style::size(o.file_size));
                        if let Some(p) = profile_label(o.header.profile) {
                            t += &format!(" | {}", p);
                        }
                        ui.label(t);
                    }
                    State::Loading(_) => {
                        ui.label("Reading...");
                    }
                    _ => {}
                }
                if !self.view.selected.is_empty() {
                    ui.add_space(-ui.spacing().item_spacing.x);
                    ui.label(format!(" | {} selected", self.view.selected.len()));
                }
            });
        });
    }

    fn welcome(&mut self, ui: &mut egui::Ui) -> Act {
        let mut act = Act::None;
        ui.add_space(30.0);
        ui.vertical_centered(|ui| {
            ui.heading("sloot");
            ui.label(format!("Open a .{} archive (or drop one here), or create a new one.", archive::EXT));
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                ui.add_space((ui.available_width() / 2.0 - 90.0).max(0.0));
                if ui.button("New archive...").clicked() {
                    act = Act::New;
                }
                if ui.button("Open...").clicked() {
                    act = Act::Open;
                }
            });
            ui.add_space(16.0);
            let recent: Vec<PathBuf> = self.settings.recent.iter().map(PathBuf::from).filter(|p| p.exists()).collect();
            if !recent.is_empty() {
                ui.label(egui::RichText::new("Recent archives").strong());
                for r in recent {
                    if ui.link(r.display().to_string()).clicked() {
                        act = Act::OpenPath(r);
                    }
                }
                ui.add_space(8.0);
                if ui.small_button("Clear").on_hover_text("Forget the recent archives").clicked() {
                    self.settings.recent.clear();
                    self.settings.save();
                }
            }
        });
        act
    }

    fn central(&mut self, ui: &mut egui::Ui) -> Act {
        let ctx = ui.ctx().clone();
        if self.exe.is_none() {
            ui.colored_label(style::ERR, MISSING);
            if ui.button("Settings...").clicked() {
                self.show_settings = true;
            }
            ui.separator();
        }
        if let Some(e) = self.error.clone() {
            ui.colored_label(style::ERR, &e);
            if ui.small_button("Dismiss").clicked() {
                self.error = None;
            }
            ui.separator();
        }
        let Some(open) = self.open.as_mut() else { return self.welcome(ui) };
        let mut close = false;
        let mut view_comment = false;
        let mut retry: Option<Secret> = None;
        match &mut open.state {
            State::Loading(_) => {
                ui.centered_and_justified(|ui| {
                    ui.spinner();
                });
                ctx.request_repaint_after(std::time::Duration::from_millis(100));
            }
            State::NeedPassword { wrong } => {
                ui.add_space(40.0);
                ui.vertical_centered(|ui| {
                    style::padlock(ui, 28.0);
                    ui.heading("This archive is encrypted");
                    if *wrong {
                        ui.colored_label(style::ERR, "Wrong password (or the archive is damaged).");
                    }
                    let r = style::password_field(ui, &mut open.password_input, false, "password", 240.0);
                    if !r.has_focus() && !r.lost_focus() {
                        r.request_focus();
                    }
                    // Enter anywhere on this screen opens (the field took focus back every frame, so "lost focus
                    // after Enter" never happened and only the button worked)
                    let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if ui.button("Open").clicked() || enter {
                        retry = Some(std::mem::take(&mut open.password_input));
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
            }
            State::Failed(msg) => {
                ui.colored_label(style::ERR, msg.as_str());
                if ui.button("Close").clicked() {
                    close = true;
                }
            }
            State::Ready(Loaded::Folder(l)) => {
                nav_bar(ui, &mut self.view, &style::file_name(&open.path));
                if !l.comment.is_empty() {
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("Comment:").weak());
                        ui.add(egui::Label::new(egui::RichText::new(style::comment_preview(&l.comment)).monospace()).truncate());
                        if ui.small_button("View...").clicked() {
                            view_comment = true;
                        }
                    });
                }
                if l.locked() {
                    ui.horizontal(|ui| {
                        style::padlock(ui, 14.0);
                        ui.label(if self.pending_test { "Enter the password to test this archive:" } else { "Locked: the file data needs the password." });
                        let r = style::password_field(ui, &mut open.password_input, false, "password", 180.0);
                        if self.pending_test {
                            r.request_focus();
                        }
                        let enter = (r.has_focus() || r.lost_focus()) && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if (ui.button("Unlock").clicked() || enter) && !open.password_input.is_empty() {
                            retry = Some(std::mem::take(&mut open.password_input));
                        }
                        if self.pending_test && ui.button("Cancel").clicked() {
                            self.pending_test = false;
                        }
                        if open.unlock_wrong {
                            ui.colored_label(style::ERR, "Wrong password.");
                        }
                    });
                }
                let mut cols = Col::parse(&self.settings.columns);
                let (changed, acted) = table(ui, &mut self.view, &l.entries, &mut cols);
                if changed {
                    self.settings.columns = Col::join(&cols);
                    self.settings.save();
                }
                match acted {
                    Some(TableAct::Drag(p)) => return Act::DragOut(p),
                    Some(TableAct::Extract(p)) => return Act::ExtractSel(p),
                    None => {}
                }
            }
            State::Ready(Loaded::Single { streams }) => {
                ui.label(egui::RichText::new(style::file_name(&open.path)).strong());
                ui.label(egui::RichText::new("One-file archive (sloot c): its contents are a single stream set.").weak());
                if let Some(p) = profile_label(open.header.profile) {
                    ui.label(egui::RichText::new(p).weak().small());
                }
                egui::Grid::new("single-streams").num_columns(4).striped(true).spacing([16.0, 4.0]).show(ui, |ui| {
                    for h in ["Role", "Method", "Raw", "Packed"] {
                        ui.label(egui::RichText::new(h).strong());
                    }
                    ui.end_row();
                    for s in streams.iter() {
                        ui.label(&s.role);
                        ui.label(&s.method);
                        ui.label(style::size(s.raw));
                        ui.label(style::size(s.comp));
                        ui.end_row();
                    }
                });
            }
        }
        if view_comment {
            self.show_props = true;
            self.props.tab = properties::Tab::Comment;
        }
        if close {
            self.open = None;
        }
        if let Some(pw) = retry
            && let Some(o) = &self.open
        {
            let path = o.path.clone();
            self.start_open(&ctx, path, Some(pw));
        }
        Act::None
    }

    // ---------- windows ----------

    fn windows(&mut self, ctx: &egui::Context) {
        // New archive
        let outcome = match &mut self.new {
            Some(n) => n.ui(ctx, &mut self.settings),
            None => new_dialog::Outcome::Open,
        };
        match outcome {
            new_dialog::Outcome::Open => {}
            new_dialog::Outcome::Cancel => self.new = None,
            new_dialog::Outcome::Start => {
                if let Some(n) = self.new.take() {
                    self.create(ctx, n);
                }
                // the dialog is drawn inside the main window's frame: without a fresh frame it stayed on screen
                // until sloot's first progress line made the main window repaint
                ctx.request_repaint_of(egui::ViewportId::ROOT);
                ctx.request_repaint();
            }
        }

        // the running (or just finished) jobs, each in its own window
        // (archive to open, made by a Create job: then it does not take the edit password)
        let mut open_created: Option<(PathBuf, bool)> = None;
        let mut closed: Vec<usize> = Vec::new();
        for i in 0..self.jobs.len() {
            let me = self.jobs[i].clone();
            let mut job = cli::job_lock(&me);
            let close = job.window(ctx, &me);
            if !job.handled
                && let Some(f) = job.finish()
            {
                job.handled = true;
                let tag = job.tag.clone();
                let create = matches!(tag, JobTag::Create(..));
                // the state below belongs to the one job on the open archive; a Create job running beside it
                // must not touch it
                if !create {
                    if let Some(cf) = self.comment_file.take() {
                        let _ = std::fs::remove_file(cf);
                    }
                    if !f.ok {
                        self.edit_pw = None;
                    }
                }
                if f.ok
                    && let JobTag::Create(p, true) | JobTag::Repair(p) | JobTag::Edit(p) = &tag
                {
                    // a split archive is opened at its first part
                    let p = if create && !p.exists() { crate::new_more::first_part(p).unwrap_or_else(|| p.clone()) } else { p.clone() };
                    open_created = Some((p, create));
                }
            }
            if close {
                closed.push(i);
            }
        }
        for i in closed.into_iter().rev() {
            self.jobs.remove(i);
        }
        // a new archive finished while another job works on the open one: leave the open one alone
        if matches!(open_created, Some((_, true))) && self.busy() {
            open_created = None;
        }
        if let Some((p, create)) = open_created {
            // an edited archive is read again with the password it was opened with
            let new_pw = if create { None } else { self.edit_pw.take() };
            let pw = match new_pw {
                Some(new) => new,
                None => self.open.as_ref().filter(|o| o.path == p).and_then(|o| o.password.clone()),
            };
            self.start_open(ctx, p, pw);
        }

        if let Some(d) = &mut self.dialog {
            let r = d.ui(ctx);
            self.dialog_reply(ctx, r);
        }
        if let Some(a) = &mut self.overwrite {
            match a.ui(ctx) {
                overwrite::Answer::Waiting => {}
                overwrite::Answer::Cancel => self.overwrite = None,
                overwrite::Answer::Go(o) => {
                    let jobs = self.overwrite.take().map(|a| a.jobs).unwrap_or_default();
                    self.start_held(ctx, jobs, Some(o));
                }
            }
        }
        self.when_done_ui(ctx);

        // properties
        if self.show_props {
            let info = self.open.as_ref().and_then(|o| match &o.state {
                State::Ready(l) => Some(properties::Info {
                    name: style::file_name(&o.path),
                    path: o.path.display().to_string(),
                    file_size: o.file_size,
                    header: &o.header,
                    loaded: l,
                    exe: self.exe.as_deref(),
                    password: secret_str(&o.password),
                }),
                _ => None,
            });
            let busy = self.busy();
            let out = properties::show(ctx, &mut self.show_props, &mut self.props, info, &mut self.settings, busy);
            if out.settings_changed {
                self.settings.save();
            }
            if let Some(properties::Act::SaveComment(text)) = out.act {
                self.save_comment(ctx, text);
            }
        }

        if let Some(b) = &mut self.bench
            && !b.show(ctx, self.exe.as_ref())
        {
            self.bench = None;
        }
        if self.show_settings {
            self.settings_window(ctx);
        }
        if self.show_jobs {
            self.jobs_window(ctx);
        }
        if self.update.as_ref().is_some_and(|u| !u.window(ctx)) {
            self.update = None;
        }
        if self.show_about {
            self.about_window(ctx);
        }
    }

    /// The "When done" countdown, while it runs (it runs on without the window: see `power`).
    fn when_done_ui(&mut self, ctx: &egui::Context) {
        if let Some(e) = power::take_failure() {
            self.error = Some(e);
        }
        let Some((w, left)) = power::countdown() else { return };
        let (mut now, mut cancel) = (false, false);
        egui::Window::new("When done").collapsible(false).resizable(false).anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
            ui.label(format!("Every job is done. The computer will {} in {left} seconds.", w.verb()));
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui.button(format!("{} now", w.label())).clicked() {
                    now = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        if cancel {
            power::choose(WhenDone::Nothing);
        } else if now {
            power::hurry();
        }
        ctx.request_repaint_after(std::time::Duration::from_millis(250));
    }

    fn settings_window(&mut self, ctx: &egui::Context) {
        let mut open = true;
        let mut changed = false;
        let mut theme_changed = false;
        let size = egui::vec2(760.0, 440.0);
        if self.settings_pos.is_none() {
            // centred over the main window (its outer rectangle, in screen points), not wherever the system puts it
            let main = ctx.input(|i| i.viewport().outer_rect);
            self.settings_pos = Some(main.map_or(egui::pos2(100.0, 100.0), |r| (r.center() - size / 2.0).max(egui::pos2(0.0, 0.0))));
        }
        let vb = egui::ViewportBuilder::default()
            .with_title("sloot-gui - Settings")
            .with_inner_size(size)
            .with_min_inner_size([520.0, 300.0])
            .with_position(self.settings_pos.unwrap())
            .with_icon(style::icon());
        ctx.show_viewport_immediate(egui::ViewportId::from_hash_of("sloot-settings"), vb, |ui, _class| {
            crate::style::fit_tooltips(ui.ctx());
        let ctx = ui.ctx().clone();
        if ctx.input(|i| i.viewport().close_requested() || i.key_pressed(egui::Key::Escape)) {
            open = false;
        }
        egui::CentralPanel::default().show(ui, |ui| {
            ui.label(egui::RichText::new("sloot program").strong());
            ui.label(egui::RichText::new("Looked for next to sloot-gui first, then here, then in PATH.").weak().small());
            ui.horizontal(|ui| {
                if ui.add(egui::TextEdit::singleline(&mut self.settings.sloot_path).hint_text("path of sloot / sloot.exe").desired_width(340.0)).changed() {
                    changed = true;
                }
                if ui.button("Browse...").clicked()
                    && let Some(f) = rfd::FileDialog::new().set_title("sloot program").pick_file()
                {
                    self.settings.sloot_path = f.display().to_string();
                    changed = true;
                }
            });
            let typed = std::path::Path::new(self.settings.sloot_path.trim());
            if !self.settings.sloot_path.trim().is_empty() && cli::is_self(typed) {
                ui.colored_label(style::ERR, "That is sloot-gui itself - pick sloot / sloot.exe (the command-line program).");
            }
            match &self.exe {
                Some(p) => ui.label(format!("In use: {}", p.display())),
                None => ui.colored_label(style::ERR, "Not found."),
            };
            ui.add_space(8.0);
            if ui.checkbox(&mut self.settings.low_priority, "Run extract, test and repair at low priority (new archives choose their own in the New archive window)").changed() {
                changed = true;
            }
            #[cfg(windows)]
            if ui.checkbox(&mut self.settings.tray, "Minimize button sends sloot-gui to the notification area (tray) instead of the taskbar").changed() {
                crate::tray::set_enabled(self.settings.tray);
                changed = true;
            }
            #[cfg(any(windows, target_os = "linux"))]
            {
                ui.add_space(8.0);
                if self.large_pages.ui(ui, &mut self.settings.large_pages) {
                    crate::largepages::set_enabled(self.settings.large_pages);
                    changed = true;
                }
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label("Theme:");
                for (t, name) in [(Theme::System, "System"), (Theme::Light, "Light"), (Theme::Dark, "Dark")] {
                    if ui.selectable_label(self.settings.theme == t, name).clicked() {
                        self.settings.theme = t;
                        theme_changed = true;
                    }
                }
            });
            ui.label(egui::RichText::new("The advanced knob string for new archives is under Archive > Properties.").weak().small());
        });
        });
        if changed || theme_changed {
            self.exe = cli::find_exe(&self.settings.sloot_path);
            self.settings.save();
        }
        if theme_changed {
            style::apply_theme(ctx, self.settings.theme);
        }
        if !open {
            self.show_settings = false;
            self.settings_pos = None;
        }
    }

    fn about_window(&mut self, ctx: &egui::Context) {
        let mut open = true;
        egui::Window::new("About sloot-gui").open(&mut open).collapsible(false).resizable(false).fixed_size([420.0, 200.0]).anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
            ui.label(egui::RichText::new("sloot-gui").size(24.0).strong());
            ui.label(format!("Version {} | {} {}", env!("CARGO_PKG_VERSION"), std::env::consts::OS, std::env::consts::ARCH));
            ui.add_space(6.0);
            ui.label("A small front end for the sloot compressor. It runs the sloot command-line program for every action; nothing is compressed inside this window.");
            ui.add_space(6.0);
            ui.label(egui::RichText::new("Licence: MIT. Built on egui and eframe.").weak().small());
        });
        if !open || ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.show_about = false;
        }
    }
}

// ---------- the file table ----------

/// One row of the list: an entry, a folder made up from the paths below it, or ".." (the folder above).
struct Row {
    name: String,
    path: String,
    dir: bool,
    up: bool,
    size: u64,
    packed: Option<u64>,
    crc: Option<u32>,
    method: String,
    modified: String,
    kind: String,
}

/// Where each of several dropped archives is extracted, and whether it is a folder archive: `dir/<its name without
/// .sloot>`, with ` (2)`, ` (3)` when two have the same name (from different folders).
fn many_targets(archives: &[PathBuf], dir: &Path, is_folder: impl Fn(&Path) -> bool) -> Vec<(PathBuf, bool)> {
    let mut taken = std::collections::HashSet::new();
    archives
        .iter()
        .map(|a| {
            let stem = a.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "output".into());
            let mut name = stem.clone();
            let mut n = 1;
            while !taken.insert(name.to_lowercase()) {
                n += 1;
                name = format!("{stem} ({n})");
            }
            (dir.join(name), is_folder(a))
        })
        .collect()
}

fn parent(p: &str) -> &str {
    p.rsplit_once('/').map(|x| x.0).unwrap_or("")
}

fn file_row(e: &Entry, name: String) -> Row {
    Row { name, path: e.path.clone(), dir: e.is_dir, up: false, size: e.size, packed: e.packed, crc: e.crc, method: e.method.clone(), modified: e.modified.clone(), kind: e.kind() }
}

/// Does the entry at `path` match the search `filter` (lowercase)? With a wildcard it is a mask as `sloot x
/// --only` takes it (`*.pdf`: the name; `docs/*.txt`: the whole path), else a part of the path. Letter case never
/// counts.
fn search_hits(filter: &str, path: &str) -> bool {
    let path = path.to_lowercase();
    if crate::wild::has_wild(filter) { crate::wild::hits(filter, &path) } else { path.contains(filter) }
}

/// The rows of folder `cwd` (or every entry matching `filter`, with full paths, when a search is typed).
fn rows_of(entries: &[Entry], cwd: &str, filter: &str) -> Vec<Row> {
    if !filter.is_empty() {
        return entries.iter().filter(|e| search_hits(filter, &e.path)).map(|e| file_row(e, e.path.clone())).collect();
    }
    let prefix = if cwd.is_empty() { String::new() } else { format!("{cwd}/") };
    let mut rows: Vec<Row> = Vec::new();
    let mut folders: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new(); // name -> row
    for e in entries {
        let Some(rest) = e.path.strip_prefix(&prefix) else { continue };
        if rest.is_empty() {
            continue;
        }
        match rest.split_once('/') {
            None if !e.is_dir => rows.push(file_row(e, rest.to_string())),
            None => {
                // a folder entry of its own (keeps its time)
                let k = *folders.entry(rest.to_string()).or_insert_with(|| {
                    rows.push(Row { name: rest.to_string(), path: e.path.clone(), dir: true, up: false, size: 0, packed: None, crc: None, method: String::new(), modified: String::new(), kind: e.kind() });
                    rows.len() - 1
                });
                rows[k].modified = e.modified.clone();
            }
            Some((first, _)) => {
                // something deeper: count it in its top folder (made up if the archive has no entry for it)
                let k = *folders.entry(first.to_string()).or_insert_with(|| {
                    rows.push(Row { name: first.to_string(), path: format!("{prefix}{first}"), dir: true, up: false, size: 0, packed: None, crc: None, method: String::new(), modified: String::new(), kind: "File folder".into() });
                    rows.len() - 1
                });
                if !e.is_dir {
                    rows[k].size += e.size;
                    if let Some(p) = e.packed {
                        rows[k].packed = Some(rows[k].packed.unwrap_or(0) + p);
                    }
                }
            }
        }
    }
    rows
}

fn compare(c: Col, a: &Row, b: &Row) -> Ordering {
    // (compared letter by letter: a lowercase copy of both names for every comparison was most of a sort's time)
    let name = || a.name.chars().flat_map(char::to_lowercase).cmp(b.name.chars().flat_map(char::to_lowercase));
    let ratio = |r: &Row| r.packed.map(|p| p as f64 / r.size.max(1) as f64).unwrap_or(f64::MAX);
    match c {
        Col::Name => name(),
        Col::Size => a.size.cmp(&b.size),
        Col::Packed => a.packed.cmp(&b.packed),
        Col::Ratio => ratio(a).total_cmp(&ratio(b)),
        Col::Method => a.method.cmp(&b.method),
        Col::Crc => a.crc.cmp(&b.crc),
        Col::Modified => a.modified.cmp(&b.modified),
        Col::Kind => a.kind.cmp(&b.kind),
    }
    .then_with(name)
}

fn right(ui: &mut egui::Ui, t: String) {
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| ui.label(t));
}

/// The bar above the file list: an up button and the path as clickable segments (the archive's name is the root),
/// in one framed field like a file manager's address bar, with the search box on the right.
fn nav_bar(ui: &mut egui::Ui, v: &mut View, archive: &str) {
    ui.horizontal(|ui| {
        let search_w = 200.0;
        let bar_w = (ui.available_width() - search_w - ui.spacing().item_spacing.x).max(120.0);
        let mut go: Option<String> = None;
        let h = 28.0;
        let vis = ui.visuals().clone();
        egui::Frame::new()
            .fill(vis.extreme_bg_color)
            .stroke(vis.widgets.noninteractive.bg_stroke)
            .corner_radius(egui::CornerRadius::same(5))
            .inner_margin(egui::Margin::symmetric(4, 0))
            .show(ui, |ui| {
                ui.set_width(bar_w - 8.0);
                ui.set_height(h);
                ui.horizontal_centered(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    ui.spacing_mut().button_padding = egui::vec2(6.0, 2.0);
                    let parts: Vec<&str> = v.cwd.split('/').filter(|s| !s.is_empty()).collect();
                    let sep = |ui: &mut egui::Ui| {
                        ui.label(egui::RichText::new(" › ").color(vis.weak_text_color()));
                    };
                    // a segment: flat until hovered; the current folder is plain bold text
                    let seg = |ui: &mut egui::Ui, text: String, current: bool| -> bool {
                        if current {
                            ui.add(egui::Label::new(egui::RichText::new(text).strong()).truncate());
                            false
                        } else {
                            ui.add(egui::Button::new(text).frame(false).frame_when_inactive(false)).clicked()
                        }
                    };
                    if seg(ui, archive.to_string(), parts.is_empty()) {
                        go = Some(String::new());
                    }
                    for (i, p) in parts.iter().enumerate() {
                        sep(ui);
                        if seg(ui, p.to_string(), i + 1 == parts.len()) {
                            go = Some(parts[..=i].join("/"));
                        }
                    }
                });
            });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.add(egui::TextEdit::singleline(&mut v.filter).hint_text("🔍 Search in archive (*.pdf)").desired_width(search_w).min_size(egui::vec2(search_w, h)));
        });
        if let Some(p) = go {
            v.cwd = p;
            v.selected.clear();
        }
    });
    ui.add_space(2.0);
}

/// `rows_of`, sorted (folders first, whatever the sort), with the ".." row.
fn sorted_rows(entries: &[Entry], cwd: &str, filter: &str, sort: Col, ascending: bool) -> Vec<Row> {
    let mut rows = rows_of(entries, cwd, filter);
    rows.sort_by(|a, b| {
        b.dir.cmp(&a.dir).then_with(|| {
            let o = compare(sort, a, b);
            if ascending { o } else { o.reverse() }
        })
    });
    if filter.is_empty() && !cwd.is_empty() {
        let up = parent(cwd).to_string();
        rows.insert(0, Row { name: "..".into(), path: up, dir: true, up: true, size: 0, packed: None, crc: None, method: String::new(), modified: String::new(), kind: String::new() });
    }
    rows
}

/// The file list of one folder, with ".." to go up; double click a folder to open it. Right click the header
/// to choose the columns. Dragging a row starts a drag of the selection (or of that row) out of the window.
/// Returns (the column choice changed, a drag out or an Extract from the right-click menu).
fn table(ui: &mut egui::Ui, v: &mut View, entries: &[Entry], cols: &mut Vec<Col>) -> (bool, Option<TableAct>) {
    use egui_extras::{Column as TCol, TableBuilder};
    let ctx = ui.ctx().clone();
    let filter = v.filter.to_lowercase();
    if !filter.is_empty() {
        ui.label(egui::RichText::new("Search results in the whole archive").weak());
    }
    let key: RowsKey = (v.cwd.clone(), filter.clone(), v.sort, v.ascending);
    let rows = match &v.rows {
        Some((k, rows)) if *k == key => rows.clone(),
        _ => {
            let rows = Rc::new(sorted_rows(entries, &v.cwd, &filter, v.sort, v.ascending));
            v.rows = Some((key, rows.clone()));
            rows
        }
    };
    let ctrl = ui.input(|i| i.modifiers.command);
    let typing = ctx.memory(|m| m.focused().is_some());
    // Backspace or the mouse's back button: up one folder
    let back = (!typing && ui.input(|i| i.key_pressed(egui::Key::Backspace))) || ui.input(|i| i.pointer.button_pressed(egui::PointerButton::Extra1));
    if back && filter.is_empty() && !v.cwd.is_empty() {
        v.cwd = parent(&v.cwd).to_string();
        v.selected.clear();
        return (false, None);
    }
    // text in the rows is not selectable: it would take the click from the row
    ui.style_mut().interaction.selectable_labels = false;
    let mut click: Option<String> = None;
    let mut enter: Option<String> = None;
    let mut copy: Option<String> = None;
    let mut drag: Option<String> = None;
    let mut extract: Option<String> = None;
    let mut changed = false;
    let mut table = TableBuilder::new(ui).striped(true).resizable(true).sense(egui::Sense::click_and_drag()).cell_layout(egui::Layout::left_to_right(egui::Align::Center));
    for (k, c) in cols.iter().enumerate() {
        let tc = if k + 1 == cols.len() { TCol::remainder().at_least(c.width().min(60.0)) } else { TCol::initial(c.width()).at_least(36.0) };
        table = table.column(tc.clip(true));
    }
    let shown = cols.clone();
    table
        .header(22.0, |mut h| {
            for c in shown.iter().copied() {
                let (_, r) = h.col(|ui| {
                    let clicked = ui.add(egui::Button::new(egui::RichText::new(c.label()).strong()).frame(false)).clicked();
                    if v.sort == c {
                        // (drawn, not a text character: the fonts of Linux place that glyph higher than Windows does)
                        let (r, _) = ui.allocate_exact_size(egui::vec2(8.0, 5.0), egui::Sense::hover());
                        let (l, m, t, b) = (r.left(), r.center().x, r.top(), r.bottom());
                        let pts = if v.ascending { vec![egui::pos2(l, b), egui::pos2(r.right(), b), egui::pos2(m, t)] } else { vec![egui::pos2(l, t), egui::pos2(r.right(), t), egui::pos2(m, b)] };
                        ui.painter().add(egui::Shape::convex_polygon(pts, ui.visuals().strong_text_color(), egui::Stroke::NONE));
                    }
                    if clicked {
                        if v.sort == c {
                            v.ascending = !v.ascending;
                        } else {
                            v.sort = c;
                            v.ascending = true;
                        }
                    }
                });
                r.context_menu(|ui| {
                    ui.label(egui::RichText::new("Columns").weak());
                    for a in ALL_COLS.iter().copied().filter(|a| *a != Col::Name) {
                        let mut on = cols.contains(&a);
                        if ui.checkbox(&mut on, a.label()).changed() {
                            if on {
                                // keep the standard order
                                cols.push(a);
                                cols.sort_by_key(|x| ALL_COLS.iter().position(|y| y == x));
                            } else {
                                cols.retain(|x| *x != a);
                            }
                            changed = true;
                        }
                    }
                });
            }
        })
        .body(|body| {
            body.rows(22.0, rows.len(), |mut row| {
                let e = &rows[row.index()];
                row.set_selected(!e.up && v.selected.contains(&e.path));
                for c in shown.iter().copied() {
                    row.col(|ui| match c {
                        Col::Name => {
                            if e.up {
                                ui.add(crate::sysicon::icon(ui.ctx(), "", true));
                                ui.label(&e.name);
                            } else {
                                ui.add(crate::sysicon::icon(ui.ctx(), &e.name, e.dir));
                                ui.label(&e.name);
                            }
                        }
                        Col::Size if !e.up && (!e.dir || e.size > 0) => right(ui, style::size(e.size)),
                        Col::Packed if !e.up => {
                            if let Some(p) = e.packed {
                                right(ui, style::size(p));
                            }
                        }
                        Col::Ratio if !e.up && e.size > 0 => {
                            if let Some(p) = e.packed {
                                right(ui, format!("{:.0}%", p as f64 * 100.0 / e.size as f64));
                            }
                        }
                        Col::Method => {
                            ui.label(&e.method);
                        }
                        Col::Crc => {
                            if let Some(c) = e.crc {
                                ui.monospace(format!("{c:08X}"));
                            }
                        }
                        Col::Modified => {
                            ui.label(&e.modified);
                        }
                        Col::Kind => {
                            ui.label(&e.kind);
                        }
                        _ => {}
                    });
                }
                let r = row.response();
                if r.drag_started() && !e.up {
                    drag = Some(e.path.clone());
                }
                if r.double_clicked() && e.dir {
                    enter = Some(e.path.clone());
                } else if r.clicked() && !e.up {
                    click = Some(e.path.clone());
                }
                if !e.up {
                    r.context_menu(|ui| {
                        if ui.button("Extract...").clicked() {
                            extract = Some(e.path.clone());
                            ui.close();
                        }
                        if e.dir && ui.button("Open").clicked() {
                            enter = Some(e.path.clone());
                            ui.close();
                        }
                        if ui.button("Copy path").clicked() {
                            copy = Some(e.path.clone());
                            ui.close();
                        }
                    });
                }
            });
        });
    if let Some(p) = enter {
        v.cwd = p;
        v.filter.clear();
        v.selected.clear();
    } else if let Some(p) = click {
        if ctrl {
            if !v.selected.remove(&p) {
                v.selected.insert(p);
            }
        } else {
            v.selected.clear();
            v.selected.insert(p);
        }
    }
    if let Some(t) = copy {
        ctx.copy_text(t);
    }
    // a selected row drags the whole selection; any other row drags itself (and becomes the selection)
    let mut of_row = |p: String| {
        if !v.selected.contains(&p) {
            v.selected.clear();
            v.selected.insert(p);
        }
        v.selected.iter().cloned().collect::<Vec<_>>()
    };
    let act = drag.map(|p| TableAct::Drag(of_row(p))).or_else(|| extract.map(|p| TableAct::Extract(of_row(p))));
    (changed, act)
}

impl App {
    /// Every job: running, waiting, finished. Start a waiting one now, pause, cancel, show its window, clear the
    /// finished ones, and how many run at once.
    fn jobs_window(&mut self, ctx: &egui::Context) {
        let mut open = true;
        let mut remove: Vec<usize> = Vec::new();
        let mut at_once = self.settings.at_once;
        egui::Window::new("Jobs").open(&mut open).default_width(560.0).resizable(true).show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label("Jobs at once");
                ui.add(egui::DragValue::new(&mut at_once).range(0..=16))
                    .on_hover_text("How many jobs run side by side; the rest wait their turn. 0 = no limit. Each job already uses every core, so 1 is usually fastest overall and needs the least memory");
                if at_once == 0 {
                    ui.label(egui::RichText::new("no limit").weak());
                }
                ui.add_space(12.0);
                ui.label("When all are done");
                let mut w = power::choice();
                egui::ComboBox::from_id_salt("jobs-done").selected_text(w.label()).width(110.0).show_ui(ui, |ui| {
                    for x in WhenDone::ALL {
                        ui.selectable_value(&mut w, x, x.label());
                    }
                });
                if w != power::choice() {
                    power::choose(w);
                    power::jobs_changed(cli::any_active());
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Clear finished").clicked() {
                        for (i, j) in self.jobs.iter().enumerate() {
                            let j = cli::job_lock(j);
                            if j.finish().is_some() && j.handled && (j.hidden || j.background) {
                                remove.push(i);
                            }
                        }
                    }
                });
            });
            ui.separator();
            if self.jobs.is_empty() {
                ui.label(egui::RichText::new("No jobs.").weak());
            }
            egui::ScrollArea::vertical().max_height(360.0).auto_shrink([false, true]).show(ui, |ui| {
                for (i, j) in self.jobs.iter().enumerate() {
                    let mut j = cli::job_lock(j);
                    ui.horizontal(|ui| {
                        let fin = j.finish();
                        match &fin {
                            None if j.waiting() => {
                                ui.add(egui::ProgressBar::new(0.0).desired_width(90.0).desired_height(12.0).text("waiting"));
                            }
                            None => {
                                let (pct, _) = j.brief();
                                ui.add(egui::ProgressBar::new(pct / 100.0).desired_width(90.0).desired_height(12.0).text(format!("{pct:.0}%")));
                            }
                            Some(f) if f.cancelled => {
                                ui.colored_label(style::ERR, "Cancelled");
                            }
                            Some(f) if f.ok => {
                                ui.colored_label(style::ok(ui), "Done");
                            }
                            Some(_) => {
                                ui.colored_label(style::ERR, "Failed");
                            }
                        }
                        let text = match &fin {
                            None => j.brief().1,
                            Some(f) => format!("{}: {}", j.title, f.message),
                        };
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if fin.is_some() {
                                if (j.hidden || j.background) && ui.button("Close").clicked() {
                                    remove.push(i);
                                }
                            } else {
                                if ui.button("Cancel").clicked() {
                                    j.cancel();
                                }
                                if j.waiting() {
                                    if ui.button("Start now").on_hover_text("Start it beside the running jobs").clicked() {
                                        j.launch();
                                    }
                                } else {
                                    if ui.button(if j.paused() { "Resume" } else { "Pause" }).clicked() {
                                        j.toggle_pause();
                                    }
                                    if (j.hidden || j.background) && ui.button("Show").clicked() {
                                        j.set_background(false);
                                    }
                                }
                            }
                            ui.add(egui::Label::new(text).truncate());
                        });
                    });
                }
            });
        });
        if at_once != self.settings.at_once {
            self.settings.at_once = at_once;
            self.settings.save();
            cli::set_at_once(at_once);
            cli::pump_queue();
        }
        remove.sort_unstable();
        remove.dedup();
        for i in remove.into_iter().rev() {
            self.jobs.remove(i);
        }
        self.show_jobs = open;
    }

    /// Closing the main window while a job runs asks first: quitting stops the jobs and removes their partial archives.
    fn quit_check(&mut self, ctx: &egui::Context) {
        let running = self.jobs.iter().filter(|j| cli::job_lock(j).finish().is_none()).count();
        if ctx.input(|i| i.viewport().close_requested()) && !self.quit_ok && running > 0 {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.quit_ask = true;
        }
        if !self.quit_ask {
            return;
        }
        if running == 0 {
            // the job finished while the question was up
            self.quit_ask = false;
            return;
        }
        let mut answer = None;
        egui::Modal::new(egui::Id::unique("quit-ask")).show(ctx, |ui| {
            ui.set_width(380.0);
            ui.heading("Quit sloot-gui?");
            ui.add_space(6.0);
            let what = if running == 1 { "A job is still running.".to_string() } else { format!("{running} jobs are still running.") };
            ui.label(format!("{what} Quitting stops it and deletes the unfinished archive."));
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Quit").clicked() {
                    answer = Some(true);
                }
                #[cfg(any(windows, target_os = "linux"))]
                if crate::tray::available() && ui.button("Hide to tray").on_hover_text("Close the windows but keep the job running; click the icon by the clock to come back").clicked() {
                    answer = Some(false);
                    if !crate::tray::hide() {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                    }
                }
                if ui.button("Keep running").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    answer = Some(false);
                }
            });
        });
        match answer {
            Some(true) => {
                self.quit_ask = false;
                self.quit_ok = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Some(false) => self.quit_ask = false,
            None => {}
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        crate::style::fit_tooltips(&ctx);
        // the main window, as eframe knows it: the active window can be a progress window, which then got the main
        // window's padlock. Does nothing once attached.
        #[cfg(windows)]
        crate::tray::attach(root_window(frame));
        #[cfg(not(windows))]
        let _ = frame;
        if !self.started {
            self.started = true;
            #[cfg(windows)]
            crate::tray::set_enabled(self.settings.tray);
            #[cfg(target_os = "linux")]
            crate::tray::attach(&ctx);
        }
        #[cfg(windows)]
        crate::winicon::sync(ui.visuals().dark_mode);
        self.quit_check(&ctx);
        cli::set_at_once(self.settings.at_once);
        cli::pump_queue();
        self.poll_open();
        if self.pending_test && matches!(self.open.as_ref().map(|o| &o.state), Some(State::Ready(_))) && !self.locked() {
            self.test(&ctx);
        }
        self.handle_drops(&ctx);
        self.take_drops(&ctx);
        let act = self.menu(ui);
        self.apply(act, &ctx);
        self.status_bar(ui);
        let mut act = Act::None;
        egui::CentralPanel::default().show(ui, |ui| act = self.central(ui));
        self.apply(act, &ctx);
        self.windows(&ctx);
        if self.dialog.is_none() && !ctx.egui_wants_keyboard_input() && ctx.input(|i| i.key_pressed(egui::Key::Delete)) && !self.view.selected.is_empty() {
            self.apply(Act::DeleteSel, &ctx);
        }
        let title = match &self.open {
            Some(o) => format!("{} - sloot-gui", style::file_name(&o.path)),
            None => "sloot-gui".to_string(),
        };
        self.set_title(&ctx, title);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        #[cfg(any(windows, target_os = "linux"))]
        crate::tray::remove();
        crate::drag::clean_mine();
        // running jobs are stopped (their partial archives are removed)
        let running: Vec<&cli::JobRef> = self.jobs.iter().filter(|j| cli::job_lock(j).finish().is_none()).collect();
        if !running.is_empty() {
            for j in &running {
                cli::job_lock(j).cancel();
            }
            for _ in 0..50 {
                if running.iter().all(|j| cli::job_lock(j).finish().is_some()) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }
}

/// The main window's Win32 handle (0 if eframe has none).
#[cfg(windows)]
fn root_window(frame: &eframe::Frame) -> isize {
    use raw_window_handle::{HasWindowHandle as _, RawWindowHandle};
    match frame.window_handle().map(|h| h.as_raw()) {
        Ok(RawWindowHandle::Win32(h)) => h.hwnd.get(),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Jobs that write one archive are told apart by path; case does not count on Windows.
    #[test]
    fn one_archive_written_by_one_job() {
        use std::path::Path;
        assert!(super::same_file(Path::new("/x/a.sloot"), Path::new("/x/a.sloot")));
        assert!(!super::same_file(Path::new("/x/a.sloot"), Path::new("/x/b.sloot")));
        assert_eq!(super::same_file(Path::new("/x/A.sloot"), Path::new("/x/a.sloot")), cfg!(windows));
        assert!(super::writes(&crate::cli::JobTag::Edit("/x/a.sloot".into())).is_some());
        assert!(super::writes(&crate::cli::JobTag::Test).is_none());
    }

    fn e(path: &str, dir: bool, size: u64, packed: Option<u64>) -> Entry {
        Entry { path: path.into(), is_dir: dir, size, modified: String::new(), packed, crc: None, method: String::new(), version: false }
    }

    #[test]
    fn one_folder_at_a_time() {
        // "b" has no folder entry of its own (made up from the paths below it)
        let list = vec![e("a", true, 0, None), e("a/x.txt", false, 10, Some(4)), e("a/sub", true, 0, None), e("a/sub/y.txt", false, 20, Some(5)), e("b/z.bin", false, 7, Some(7)), e("top.txt", false, 3, Some(1))];
        let top = rows_of(&list, "", "");
        let names: Vec<&str> = top.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["a", "b", "top.txt"]);
        let a = &top[0];
        assert!(a.dir && a.size == 30 && a.packed == Some(9) && a.path == "a");
        assert!(top[1].dir && top[1].path == "b" && top[1].size == 7);
        let inside: Vec<(String, bool)> = rows_of(&list, "a", "").into_iter().map(|r| (r.name, r.dir)).collect();
        assert_eq!(inside, [("x.txt".to_string(), false), ("sub".to_string(), true)]);
        assert_eq!(rows_of(&list, "a/sub", "").len(), 1);
        assert_eq!(parent("a/sub"), "a");
        assert_eq!(parent("a"), "");
        // a search lists matches from the whole archive with full paths
        let found: Vec<String> = rows_of(&list, "", "y.t").into_iter().map(|r| r.name).collect();
        assert_eq!(found, ["a/sub/y.txt"]);
        // with a wildcard it is a mask: the name, or the whole path when it has a /; case never counts
        let mut list = list;
        list.push(e("a/Report.PDF", false, 1, None));
        let names = |f: &str| rows_of(&list, "", f).into_iter().map(|r| r.name).collect::<Vec<_>>();
        assert_eq!(names("*.txt"), ["a/x.txt", "a/sub/y.txt", "top.txt"]);
        assert_eq!(names("a/*.txt"), ["a/x.txt"]);
        assert_eq!(names("*.pdf"), ["a/Report.PDF"]);
        assert_eq!(names("?.txt"), ["a/x.txt", "a/sub/y.txt"]);
        assert!(names("*.tx").is_empty());
    }

    #[test]
    fn several_archives_get_folders_of_their_own() {
        let a: Vec<PathBuf> = ["a/x.sloot", "b/X.sloot", "c/notes.txt.sloot", "d/x.sloot"].iter().map(PathBuf::from).collect();
        let t = many_targets(&a, Path::new("out"), |p| !p.to_string_lossy().contains("notes"));
        let names: Vec<String> = t.iter().map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(names, ["x", "X (2)", "notes.txt", "x (3)"]);
        assert_eq!(t.iter().map(|x| x.1).collect::<Vec<_>>(), [true, true, false, true]);
        assert!(t.iter().all(|(p, _)| p.parent() == Some(Path::new("out"))));
    }

    #[test]
    fn column_settings() {
        let c = Col::parse("size,bogus,crc,size,name");
        assert!(c == vec![Col::Name, Col::Size, Col::Crc]);
        assert_eq!(Col::join(&c), "name,size,crc");
    }
}

/// "profile ultra" for the profile number an archive stores (the name as `sloot -p` takes it).
fn profile_label(index: Option<usize>) -> Option<String> {
    Some(format!("profile {}", cli::PROFILES.get(index?)?.0))
}

/// sloot's cipher name as the status bar shows it: without the mode ("AES-256-GCM" -> "AES-256", "Twofish-256-GCM"
/// -> "Twofish", the cascade -> "AES-256 + XChaCha20"). An unknown name is shown as it is.
fn short_cipher(name: &str) -> &str {
    match name {
        "AES-256-GCM" => "AES-256",
        "XChaCha20-Poly1305" => "XChaCha20",
        "AES-256-GCM + XChaCha20-Poly1305" => "AES-256 + XChaCha20",
        "Twofish-256-GCM" => "Twofish",
        "Serpent-256-GCM" => "Serpent",
        "Camellia-256-GCM" => "Camellia",
        "Threefish-512-CTR + HMAC-SHA-512" => "Threefish",
        other => other,
    }
}

#[cfg(test)]
mod cipher_name_tests {
    #[test]
    fn short_cipher_names() {
        assert_eq!(super::short_cipher("AES-256-GCM"), "AES-256");
        assert_eq!(super::short_cipher("Threefish-512-CTR + HMAC-SHA-512"), "Threefish");
        assert_eq!(super::short_cipher("AES-256-GCM + XChaCha20-Poly1305"), "AES-256 + XChaCha20");
    }
}
