//! The Encryption tab of Tools > Benchmark: how fast each of the archive ciphers encrypts and decrypts on this
//! machine. `sloot cryptbench` measures (one core, in memory); this shows its lines as they arrive, fastest first.

use crate::cli;
use crate::style;
use egui::{RichText, Ui};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// Buffer sizes offered, in MB: the size of one sealed record.
const SIZES: [usize; 4] = [1, 16, 64, 256];
/// The ciphers sloot has, for the progress bar.
const CIPHERS: usize = 7;

#[derive(Clone, Debug, PartialEq)]
struct Row {
    id: String,
    name: String,
    /// bytes per second
    enc: f64,
    dec: f64,
}

impl Row {
    fn mean(&self) -> f64 {
        (self.enc + self.dec) / 2.0
    }
}

/// "id<TAB>name<TAB>encrypt B/s<TAB>decrypt B/s"
fn parse(line: &str) -> Option<Row> {
    let mut f = line.trim_end().split('\t');
    let row = Row { id: f.next()?.into(), name: f.next()?.into(), enc: f.next()?.parse().ok()?, dec: f.next()?.parse().ok()? };
    f.next().is_none().then_some(row)
}

/// "1.14 GB/s", "113.0 MB/s"
fn rate(bytes_per_sec: f64) -> String {
    if bytes_per_sec >= 1e9 { format!("{:.2} GB/s", bytes_per_sec / 1e9) } else { format!("{:.1} MB/s", bytes_per_sec / 1e6) }
}

#[derive(Default)]
struct Shared {
    rows: Vec<Row>,
    done: bool,
    error: Option<String>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

struct Run {
    shared: Arc<Mutex<Shared>>,
    child: Arc<Mutex<Option<Child>>>,
    cancelled: Arc<AtomicBool>,
}

impl Run {
    fn start(ctx: &egui::Context, exe: PathBuf, mb: usize) -> Run {
        let run = Run { shared: Default::default(), child: Default::default(), cancelled: Default::default() };
        let (shared, child, cancelled, ctx) = (run.shared.clone(), run.child.clone(), run.cancelled.clone(), ctx.clone());
        std::thread::spawn(move || {
            let result = measure(&exe, mb, &shared, &child, &cancelled, &ctx);
            let mut s = lock(&shared);
            if let Err(e) = result
                && !cancelled.load(Ordering::SeqCst)
            {
                s.error = Some(e);
            }
            s.done = true;
            ctx.request_repaint();
        });
        run
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Some(c) = lock(&self.child).as_mut() {
            let _ = c.kill();
        }
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        self.cancel();
    }
}

fn measure(exe: &Path, mb: usize, shared: &Mutex<Shared>, child: &Mutex<Option<Child>>, cancelled: &AtomicBool, ctx: &egui::Context) -> Result<(), String> {
    let cmd = cli::Cmd { args: vec!["cryptbench".into(), mb.to_string().into()], env: Vec::new() };
    let mut c = cli::command(exe, &cmd, false, false);
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut ch = c.spawn().map_err(|e| format!("cannot run sloot: {e}"))?;
    let (out, err) = (ch.stdout.take(), ch.stderr.take());
    *lock(child) = Some(ch);
    if cancelled.load(Ordering::SeqCst)
        && let Some(c) = lock(child).as_mut()
    {
        let _ = c.kill();
    }
    if let Some(out) = out {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            if let Some(row) = parse(&line) {
                lock(shared).rows.push(row);
                ctx.request_repaint();
            }
        }
    }
    let mut errors = String::new();
    if let Some(mut e) = err {
        let _ = e.read_to_string(&mut errors);
    }
    let Some(mut ch) = lock(child).take() else { return Ok(()) };
    let status = ch.wait().map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(cli::last_error(&errors));
    }
    Ok(())
}

#[derive(Default)]
pub struct CryptBench {
    run: Option<Run>,
    /// index into `SIZES`; None: the default
    size: Option<usize>,
}

impl CryptBench {
    pub fn ui(&mut self, ui: &mut Ui, exe: Option<&PathBuf>) {
        let (rows, done, error) = match &self.run {
            Some(r) => {
                let s = lock(&r.shared);
                (s.rows.clone(), s.done, s.error.clone())
            }
            None => (Vec::new(), true, None),
        };
        let size = self.size.unwrap_or(1);
        ui.add_enabled_ui(done, |ui| {
            ui.horizontal(|ui| {
                ui.label("Buffer size");
                egui::ComboBox::from_id_salt("crypt-size").selected_text(format!("{} MB", SIZES[size])).width(100.0).show_ui(ui, |ui| {
                    for (i, mb) in SIZES.iter().enumerate() {
                        if ui.selectable_label(i == size, format!("{mb} MB")).clicked() {
                            self.size = Some(i);
                        }
                    }
                });
            });
        });
        ui.horizontal(|ui| {
            if !done {
                if ui.button("Cancel").clicked()
                    && let Some(r) = &self.run
                {
                    r.cancel();
                }
            } else {
                let label = if self.run.is_some() { "Run again" } else { "Start" };
                if ui.add_enabled(exe.is_some(), egui::Button::new(label).min_size(egui::vec2(90.0, 0.0))).clicked()
                    && let Some(e) = exe
                {
                    self.run = Some(Run::start(ui.ctx(), e.clone(), SIZES[size]));
                }
            }
            if exe.is_none() {
                ui.colored_label(style::ERR, "sloot was not found (see Tools > Settings).");
            } else {
                ui.label(RichText::new("Takes about 10 seconds, longer with a big buffer.").weak());
            }
        });
        if !done {
            ui.add(egui::ProgressBar::new(rows.len() as f32 / CIPHERS as f32).desired_width(ui.available_width()));
            ui.ctx().request_repaint_after(Duration::from_millis(250));
        }
        if let Some(e) = error {
            ui.colored_label(style::ERR, format!("The test failed: {e}"));
        }
        ui.add_space(4.0);
        table(ui, rows);
        ui.add_space(6.0);
        ui.label(RichText::new("Measured in memory on one CPU core; no disk is used. Opening an encrypted archive also takes a moment to turn the password into a key, which is not counted here.").weak().small());
    }
}

fn table(ui: &mut Ui, mut rows: Vec<Row>) {
    if rows.is_empty() {
        return;
    }
    // fastest first
    rows.sort_by(|a, b| b.mean().total_cmp(&a.mean()));
    // (not a Grid: a right-aligned cell stretched its last column to the window's edge, past the row stripes)
    use egui_extras::{Column, TableBuilder};
    let right = egui::Layout::right_to_left(egui::Align::Center);
    TableBuilder::new(ui)
        .striped(true)
        .vscroll(false)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::remainder().at_least(220.0).clip(true))
        .columns(Column::exact(100.0), 3)
        .header(22.0, |mut h| {
            h.col(|ui| {
                ui.label(RichText::new("Algorithm").strong());
            });
            for t in ["Encrypt", "Decrypt", "Mean"] {
                h.col(|ui| {
                    ui.with_layout(right, |ui| ui.label(RichText::new(t).strong()));
                });
            }
        })
        .body(|body| {
            body.rows(24.0, rows.len(), |mut row| {
                let r = &rows[row.index()];
                row.col(|ui| {
                    let default = if r.id == "aes256" { " (default)" } else { "" };
                    ui.label(format!("{}{default}", r.name));
                });
                for v in [r.enc, r.dec, r.mean()] {
                    row.col(|ui| {
                        ui.with_layout(right, |ui| ui.label(rate(v)));
                    });
                }
            });
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_and_rates() {
        let r = parse("aes256\tAES-256-GCM\t1223390916\t1576050577").unwrap();
        assert_eq!(r, Row { id: "aes256".into(), name: "AES-256-GCM".into(), enc: 1223390916.0, dec: 1576050577.0 });
        assert_eq!(rate(r.enc), "1.22 GB/s");
        assert_eq!(rate(95_033_995.0), "95.0 MB/s");
        assert_eq!(parse("sloot: unknown command"), None);
        assert_eq!(parse("a\tb\tc\td"), None);
    }
}
