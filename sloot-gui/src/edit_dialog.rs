//! Small dialogs for editing the open archive: add (password, or where dropped files go), delete, recovery
//! record, encrypt, decrypt. Each is a plain window; the answer goes back to the app, which runs `sloot`.

use crate::cli::Secret;
use crate::style;
use egui::{Align2, RichText};
use std::path::PathBuf;

pub const CIPHERS: [(&str, &str); 7] = [
    ("AES-256", "aes256"),
    ("XChaCha20", "chacha"),
    ("Twofish", "twofish"),
    ("Serpent", "serpent"),
    ("Camellia", "camellia"),
    ("Threefish", "threefish"),
    ("AES-256 + XChaCha20", "cascade"),
];

pub enum Kind {
    /// Paths chosen to add; only shown to ask for the password of an encrypted archive.
    Add(Vec<PathBuf>),
    /// Files dropped on the open archive: add them, or make a new archive?
    Dropped(Vec<PathBuf>),
    Delete { paths: Vec<String>, permanent: bool },
    Recovery { percent: u32, has: bool },
    Encrypt { pw2: Secret, cipher: usize, show_names: bool },
    Decrypt,
}

pub struct Dialog {
    pub kind: Kind,
    /// Archive file name, for the text.
    pub name: String,
    /// The archive is encrypted and its password is not known yet.
    pub needs_pw: bool,
    pub pw: Secret,
}

pub enum Reply {
    Open,
    Cancel,
    Add(Vec<PathBuf>, Secret),
    NewArchive(Vec<PathBuf>),
    Delete { paths: Vec<String>, permanent: bool, typed: Secret },
    /// 0 removes the record
    Recovery(u32, Secret),
    Encrypt { password: Secret, cipher: &'static str, show_names: bool },
    Decrypt(Secret),
}

/// "3 items" / "a.txt"
pub fn what(n: usize, first: &str) -> String {
    if n == 1 { first.to_string() } else { format!("{n} items") }
}

fn last(p: &str) -> &str {
    p.trim_end_matches('/').rsplit('/').next().unwrap_or(p)
}

impl Dialog {
    pub fn new(kind: Kind, name: String, needs_pw: bool) -> Dialog {
        Dialog { kind, name, needs_pw, pw: Secret::default() }
    }

    fn title(&self) -> &'static str {
        match self.kind {
            Kind::Add(_) => "Add to archive",
            Kind::Dropped(_) => "Files dropped",
            Kind::Delete { .. } => "Delete from archive",
            Kind::Recovery { .. } => "Recovery record",
            Kind::Encrypt { .. } => "Encrypt archive",
            Kind::Decrypt => "Decrypt archive",
        }
    }

    pub fn ui(&mut self, ctx: &egui::Context) -> Reply {
        let mut reply = Reply::Open;
        let mut open = true;
        let name = self.name.clone();
        let needs_pw = self.needs_pw;
        let title = self.title();
        egui::Window::new(title).open(&mut open).collapsible(false).resizable(false).default_width(420.0).anchor(Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
            let pw = &mut self.pw;
            let pw_field = |ui: &mut egui::Ui, pw: &mut Secret, label: &str| {
                ui.horizontal(|ui| {
                    ui.label(label);
                    style::password_field(ui, pw, false, "", 220.0);
                });
            };
            match &mut self.kind {
                Kind::Add(paths) => {
                    ui.label(format!("{} is encrypted. Enter its password to add {}.", name, what(paths.len(), &paths[0].display().to_string())));
                    pw_field(ui, pw, "Password:");
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui.add_enabled(!pw.is_empty(), egui::Button::new("Add")).clicked() {
                            reply = Reply::Add(std::mem::take(paths), pw.clone());
                        }
                        if ui.button("Cancel").clicked() {
                            reply = Reply::Cancel;
                        }
                    });
                }
                Kind::Dropped(paths) => {
                    ui.label(format!("{} dropped.", what(paths.len(), &paths[0].display().to_string())));
                    if needs_pw {
                        pw_field(ui, pw, "Password of the archive:");
                    }
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui.add_enabled(!needs_pw || !pw.is_empty(), egui::Button::new(format!("Add to {}", name))).clicked() {
                            reply = Reply::Add(std::mem::take(paths), pw.clone());
                        }
                        if ui.button("Make a new archive").clicked() {
                            reply = Reply::NewArchive(std::mem::take(paths));
                        }
                        if ui.button("Cancel").clicked() {
                            reply = Reply::Cancel;
                        }
                    });
                }
                Kind::Delete { paths, permanent } => {
                    ui.label(format!("Delete {} from {}?", what(paths.len(), last(&paths[0])), name));
                    for p in paths.iter().take(5) {
                        ui.label(RichText::new(p).weak().small());
                    }
                    if paths.len() > 5 {
                        ui.label(RichText::new(format!("and {} more", paths.len() - 5)).weak().small());
                    }
                    ui.checkbox(permanent, "Delete permanently");
                    ui.label(if *permanent {
                        "The archive is rewritten without their data. This can take a while and cannot be undone."
                    } else {
                        "Quick: they leave the file list, but their data stays inside the archive."
                    });
                    if needs_pw {
                        pw_field(ui, pw, "Password:");
                    }
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui.add_enabled(!needs_pw || !pw.is_empty(), egui::Button::new(RichText::new("Delete").color(style::ERR))).clicked() {
                            reply = Reply::Delete { paths: std::mem::take(paths), permanent: *permanent, typed: pw.clone() };
                        }
                        if ui.button("Cancel").clicked() {
                            reply = Reply::Cancel;
                        }
                    });
                }
                Kind::Recovery { percent, has } => {
                    ui.label("A recovery record lets sloot repair damaged bytes. More percent repairs more damage and makes the archive larger.");
                    ui.horizontal(|ui| {
                        ui.label("Percent:");
                        ui.add(egui::DragValue::new(percent).range(1..=100).suffix("%"));
                        for p in [1, 3, 5, 10] {
                            if ui.small_button(format!("{p}%")).clicked() {
                                *percent = p;
                            }
                        }
                    });
                    if needs_pw {
                        pw_field(ui, pw, "Password:");
                    }
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        let ok = !needs_pw || !pw.is_empty();
                        if ui.add_enabled(ok, egui::Button::new(if *has { "Change" } else { "Add" })).clicked() {
                            reply = Reply::Recovery(*percent, pw.clone());
                        }
                        if *has && ui.add_enabled(ok, egui::Button::new("Remove")).clicked() {
                            reply = Reply::Recovery(0, pw.clone());
                        }
                        if ui.button("Cancel").clicked() {
                            reply = Reply::Cancel;
                        }
                    });
                }
                Kind::Encrypt { pw2, cipher, show_names } => {
                    ui.label(format!("Protect {} with a password. Without it nobody can read the files, and it cannot be recovered.", name));
                    pw_field(ui, pw, "Password:");
                    pw_field(ui, pw2, "Repeat:");
                    egui::ComboBox::from_label("Cipher").selected_text(CIPHERS[*cipher].0).show_ui(ui, |ui| {
                        for (i, (label, _)) in CIPHERS.iter().enumerate() {
                            ui.selectable_value(cipher, i, *label);
                        }
                    });
                    ui.checkbox(show_names, "Keep file names readable without the password");
                    let mismatch = !pw2.is_empty() && !pw.as_str().starts_with(pw2.as_str());
                    if mismatch {
                        ui.colored_label(style::ERR, "The two passwords differ.");
                    }
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui.add_enabled(!pw.is_empty() && pw == pw2, egui::Button::new("Encrypt")).clicked() {
                            reply = Reply::Encrypt { password: pw.clone(), cipher: CIPHERS[*cipher].1, show_names: *show_names };
                        }
                        if ui.button("Cancel").clicked() {
                            reply = Reply::Cancel;
                        }
                    });
                }
                Kind::Decrypt => {
                    ui.label(format!("Remove the password from {}? Its files are then readable by anyone.", name));
                    if needs_pw {
                        pw_field(ui, pw, "Password:");
                    }
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui.add_enabled(!needs_pw || !pw.is_empty(), egui::Button::new("Decrypt")).clicked() {
                            reply = Reply::Decrypt(pw.clone());
                        }
                        if ui.button("Cancel").clicked() {
                            reply = Reply::Cancel;
                        }
                    });
                }
            }
        });
        if !open {
            reply = Reply::Cancel;
        }
        reply
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wording() {
        assert_eq!(what(1, "a.txt"), "a.txt");
        assert_eq!(what(3, "a.txt"), "3 items");
        assert_eq!(last("dir/sub/"), "sub");
        assert_eq!(last("a.txt"), "a.txt");
    }
}
