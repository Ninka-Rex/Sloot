//! Unpacking where files are already there. Before an extract job starts, the app looks for what it would meet
//! (`already_there`) and, when something is there, asks what to do with it (`Ask`); the answer goes to sloot as
//! `--overwrite=`. sloot itself never overwrites without being told: a file the look missed stops the job instead.

use crate::cli::{Cmd, JobTag};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Overwrite {
    Always,
    Skip,
    Older,
    Rename,
}

impl Overwrite {
    pub const ALL: [Overwrite; 4] = [Overwrite::Always, Overwrite::Skip, Overwrite::Older, Overwrite::Rename];

    pub fn label(self) -> &'static str {
        match self {
            Overwrite::Always => "Replace them",
            Overwrite::Skip => "Keep them (skip those files)",
            Overwrite::Older => "Replace only older ones",
            Overwrite::Rename => "Keep both (rename the new ones)",
        }
    }

    fn tip(self) -> &'static str {
        match self {
            Overwrite::Always => "The unpacked files take the place of the ones there",
            Overwrite::Skip => "Files already there stay as they are; the others are unpacked",
            Overwrite::Older => "A file there is replaced when the one in the archive was changed later",
            Overwrite::Rename => "The unpacked file gets a free name beside the one there: name (2).txt",
        }
    }

    /// The option for `sloot x`.
    pub fn arg(self) -> &'static str {
        match self {
            Overwrite::Always => "--overwrite=always",
            Overwrite::Skip => "--overwrite=skip",
            Overwrite::Older => "--overwrite=older",
            Overwrite::Rename => "--overwrite=rename",
        }
    }
}

/// The names at the top of `dest` that unpacking `paths` (archive paths; with `from`, only those below that archive
/// folder, which land directly in `dest`) would meet. Only the top names are looked at, so it is quick for any
/// archive: every file unpacked is below one of them, so when none is there nothing is overwritten. (A folder that
/// is there may hold none of the files: the question then says "may".)
pub fn already_there<'a>(dest: &Path, paths: impl IntoIterator<Item = &'a str>, from: &str) -> Vec<String> {
    let from = from.trim_matches('/');
    let mut tops = std::collections::BTreeSet::new();
    for p in paths {
        let rel = if from.is_empty() {
            Some(p)
        } else {
            p.strip_prefix(from).and_then(|r| r.strip_prefix('/'))
        };
        if let Some(first) = rel.and_then(|r| r.split('/').find(|c| !c.is_empty())) {
            tops.insert(crate::drag::disk_path(first));
        }
    }
    tops.into_iter().filter(|n| std::fs::symlink_metadata(dest.join(n)).is_ok()).collect()
}

/// Is `dir` there with something in it?
pub fn has_files(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|mut d| d.next().is_some())
}

/// An extract job waiting for the answer.
pub struct Held {
    pub title: String,
    pub tag: JobTag,
    pub exe: PathBuf,
    pub cmd: Cmd,
    /// `sloot x` (takes the answer); a one-file archive's `sloot d` does not
    pub takes_answer: bool,
}

impl Held {
    /// The command with the answer in it.
    pub fn answered(mut self, o: Overwrite) -> Held {
        if self.takes_answer {
            self.cmd.insert_option(o.arg());
        }
        self
    }
}

/// Extract jobs held back until the user says what to do with the files already there.
pub struct Ask {
    pub jobs: Vec<Held>,
    /// What is there, said in a sentence.
    pub text: String,
}

pub enum Answer {
    Waiting,
    Cancel,
    Go(Overwrite),
}

impl Ask {
    /// "a.txt, docs and 3 more are already in Downloads."
    pub fn sentence(found: &[String], dest: &Path) -> String {
        let shown: Vec<&str> = found.iter().take(3).map(String::as_str).collect();
        let names = match found.len() {
            0 => String::new(),
            1 => shown[0].to_string(),
            n if n <= 3 => format!("{} and {}", shown[..n - 1].join(", "), shown[n - 1]),
            n => format!("{} and {} more", shown.join(", "), n - 3),
        };
        let verb = if found.len() == 1 { "is" } else { "are" };
        format!("{names} {verb} already in {}.", dest.display())
    }

    pub fn ui(&mut self, ctx: &egui::Context) -> Answer {
        let mut answer = Answer::Waiting;
        let mut open = true;
        egui::Window::new("Files already there")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .default_width(380.0)
            .show(ctx, |ui| {
                ui.add(egui::Label::new(&self.text).wrap());
                ui.label("What should happen to files that are already there?");
                ui.add_space(6.0);
                for o in Overwrite::ALL {
                    if ui.add_sized([260.0, 24.0], egui::Button::new(o.label())).on_hover_text(o.tip()).clicked() {
                        answer = Answer::Go(o);
                    }
                }
                ui.add_space(4.0);
                if ui.button("Cancel").clicked() {
                    answer = Answer::Cancel;
                }
            });
        if !open || ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            answer = Answer::Cancel;
        }
        answer
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_top_names_already_there() {
        let d = std::env::temp_dir().join(format!("sloot-gui-there-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("docs")).unwrap();
        std::fs::write(d.join("a.txt"), b"x").unwrap();
        let paths = ["docs/x.txt", "docs/y/z.txt", "a.txt", "b.txt", "new/c.txt"];
        assert_eq!(already_there(&d, paths, ""), ["a.txt", "docs"]);
        // below an archive folder: the paths land directly in the output folder
        assert_eq!(already_there(&d, ["top/docs/x.txt", "top/q.txt", "other/a.txt"], "top"), ["docs"]);
        assert_eq!(already_there(&d, ["top/docs"], "/top/"), ["docs"]);
        assert!(already_there(&d.join("missing"), paths, "").is_empty());
        assert!(has_files(&d) && !has_files(&d.join("docs")) && !has_files(&d.join("missing")));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_question_names_what_is_there() {
        let d = Path::new("out");
        let s = |v: &[&str]| Ask::sentence(&v.iter().map(|x| x.to_string()).collect::<Vec<_>>(), d);
        assert_eq!(s(&["a.txt"]), format!("a.txt is already in {}.", d.display()));
        assert_eq!(s(&["a", "b"]), format!("a and b are already in {}.", d.display()));
        assert_eq!(s(&["a", "b", "c", "d", "e"]), format!("a, b, c and 2 more are already in {}.", d.display()));
        for o in Overwrite::ALL {
            assert!(o.arg().starts_with("--overwrite=") && !o.label().is_empty());
        }
    }

    #[test]
    fn the_answer_goes_into_unpack_commands_only() {
        let a = |h: &Held| h.cmd.args.iter().map(|s| s.to_string_lossy().into_owned()).collect::<Vec<_>>().join(" ");
        let x = Held { title: String::new(), tag: JobTag::Test, exe: PathBuf::new(), cmd: crate::cli::extract_cmd(Path::new("a.sloot"), Path::new("o"), None), takes_answer: true };
        assert_eq!(a(&x.answered(Overwrite::Older)), "x --overwrite=older -- a.sloot o");
        let d = Held { title: String::new(), tag: JobTag::Test, exe: PathBuf::new(), cmd: crate::cli::single_extract_cmd(Path::new("a.sloot"), Path::new("o")), takes_answer: false };
        assert_eq!(a(&d.answered(Overwrite::Skip)), "d a.sloot o");
    }
}
