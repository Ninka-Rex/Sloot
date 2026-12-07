//! Help > Check for updates: asks GitHub for the latest release, only when the user chooses it. The system's `curl`
//! (or `wget`) makes the request, so the app carries no web code. Nothing about the PC or its files is sent.

use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

const API: &str = "https://api.github.com/repos/Ninka-Rex/Sloot/releases/latest";
const PAGE: &str = "https://github.com/Ninka-Rex/Sloot/releases/latest";
const HERE: &str = env!("CARGO_PKG_VERSION");

/// A check in progress or finished: the latest released version, or why it is not known.
pub struct UpdateCheck {
    result: Arc<Mutex<Option<Result<String, String>>>>,
}

impl UpdateCheck {
    pub fn start(ctx: &egui::Context) -> Self {
        let result = Arc::new(Mutex::new(None));
        let (out, ctx) = (result.clone(), ctx.clone());
        std::thread::spawn(move || {
            let r = fetch().and_then(|t| latest_version(&t));
            *out.lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
            ctx.request_repaint();
        });
        UpdateCheck { result }
    }

    /// The window with the answer. False when the user closes it.
    pub fn window(&self, ctx: &egui::Context) -> bool {
        let result = self.result.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let mut open = true;
        let mut close = false;
        egui::Window::new("Check for updates").open(&mut open).collapsible(false).resizable(false).anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
            ui.set_width(320.0);
            let download = match &result {
                None => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Asking GitHub for the latest release...");
                    });
                    None
                }
                Some(Ok(v)) if newer(v, HERE) => {
                    ui.label(format!("Version {v} is available. You have {HERE}."));
                    Some("Open download page")
                }
                Some(Ok(_)) => {
                    ui.label(format!("You have the newest version ({HERE})."));
                    None
                }
                Some(Err(e)) => {
                    ui.label(format!("Could not check for updates: {e}."));
                    Some("Open releases page")
                }
            };
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if let Some(text) = download
                    && ui.button(text).clicked()
                {
                    // the file manager's "open" hands a web address to the browser
                    crate::cli::open_folder(std::path::Path::new(PAGE));
                    close = true;
                }
                if ui.button("Close").clicked() {
                    close = true;
                }
            });
        });
        open && !close && !ctx.input(|i| i.key_pressed(egui::Key::Escape))
    }
}

/// The release's description as GitHub sends it.
fn fetch() -> Result<String, String> {
    let curl = {
        // (Windows 10 and later ship curl; by its full path, so another curl.exe on the search path is not run)
        #[cfg(windows)]
        let prog = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into())).join("System32\\curl.exe");
        #[cfg(not(windows))]
        let prog = "curl";
        let mut c = Command::new(prog);
        c.args(["-fsSL", "--max-time", "15", "-A", "sloot-gui", API]);
        c
    };
    // some Linux desktops come with wget only
    #[cfg(not(windows))]
    let tools = {
        let mut w = Command::new("wget");
        w.args(["-q", "-O", "-", "--timeout=15", "--tries=1", "-U", "sloot-gui", API]);
        [curl, w]
    };
    #[cfg(windows)]
    let tools = [curl];
    for mut c in tools {
        c.stdin(Stdio::null()).stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        // not installed: try the next one
        let Ok(out) = c.output() else { continue };
        if !out.status.success() {
            return Err("GitHub did not answer".into());
        }
        return String::from_utf8(out.stdout).map_err(|_| "the answer was not text".into());
    }
    Err("neither curl nor wget is installed".into())
}

/// "0.1.3" from the release's `tag_name` ("v0.1.3").
fn latest_version(reply: &str) -> Result<String, String> {
    crate::json::parse(reply.trim())
        .and_then(|v| v.get("tag_name").and_then(|t| t.str()).map(|t| t.trim_start_matches('v').to_string()))
        .filter(|v| numbers(v).is_some())
        .ok_or_else(|| "the answer from GitHub was not understood".to_string())
}

/// (major, minor, patch, is a full release): "0.2.0-beta.1" comes before "0.2.0".
fn numbers(v: &str) -> Option<(u64, u64, u64, bool)> {
    let (main, pre) = v.split_once('-').map_or((v, false), |(m, _)| (m, true));
    let mut it = main.split('.').map(|p| p.parse::<u64>().ok());
    let n = (it.next()??, it.next()??, it.next()??, !pre);
    it.next().is_none().then_some(n)
}

fn newer(latest: &str, here: &str) -> bool {
    matches!((numbers(latest), numbers(here)), (Some(l), Some(h)) if l > h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_compares_versions() {
        let reply = "{\"url\":\"x\",\"tag_name\":\"v0.1.4\",\"draft\":false,\"assets\":[{\"size\":5}],\"body\":\"a\\r\\nb \\u0041\"}\n";
        assert_eq!(latest_version(reply).unwrap(), "0.1.4");
        assert!(latest_version("{\"message\":\"Not Found\"}").is_err());
        assert!(latest_version("<html>").is_err());
        assert!(newer("0.1.4", "0.1.3"));
        assert!(newer("0.1.10", "0.1.9"));
        assert!(newer("0.2.0", "0.2.0-beta.1"));
        assert!(!newer("0.1.3", "0.1.3"));
        assert!(!newer("0.1.2", "0.1.3"));
    }
}
