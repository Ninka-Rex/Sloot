//! Large memory pages for sloot's big model tables (sloot exp 187): faster High / Ultra (enwik8: High -13 %, Ultra
//! -8 %), identical archives. Windows only lets a program use them when the account holds the right "Lock pages in
//! memory" (SeLockMemoryPrivilege) in the token it signed in with.
//!
//! This module has the on / off switch the job launcher reads (`cli::command` sets `SLOOT_NOLARGE=1` when it is
//! off), and on Windows the status of the right and the one-time setup. The setup starts an ordinary hidden
//! PowerShell that asks for elevation, so the consent prompt names "Windows PowerShell" (signed by Microsoft) and
//! not this program, which has no publisher. The elevated PowerShell grants the right to the account that asked and
//! reports by exit code; the right shows up after the next sign-in.

use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

static OFF: AtomicBool = AtomicBool::new(false);

/// The user's choice (Settings > General): `false` makes every sloot job start with `SLOOT_NOLARGE=1`.
pub fn set_enabled(on: bool) {
    OFF.store(!on, Relaxed);
}

pub fn disabled() -> bool {
    OFF.load(Relaxed)
}

#[cfg(windows)]
pub use win::State;

#[cfg(target_os = "linux")]
pub use lin::State;

/// The Linux transparent huge page mode, from the text of `/sys/kernel/mm/transparent_hugepage/enabled`
/// ("always [madvise] never": the bracketed word is the active one).
#[cfg(any(test, target_os = "linux"))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Thp {
    Always,
    Madvise,
    Never,
    /// No such setting (a kernel without huge pages) or it could not be read.
    Missing,
}

#[cfg(any(test, target_os = "linux"))]
fn parse_thp(text: &str) -> Thp {
    let Some(a) = text.find('[') else { return Thp::Missing };
    let Some(n) = text[a..].find(']') else { return Thp::Missing };
    match &text[a + 1..a + n] {
        "always" => Thp::Always,
        "madvise" => Thp::Madvise,
        "never" => Thp::Never,
        _ => Thp::Missing,
    }
}

#[cfg(target_os = "linux")]
mod lin {
    use super::{Thp, parse_thp};

    const CMD: &str = "echo madvise | sudo tee /sys/kernel/mm/transparent_hugepage/enabled";

    fn read_mode() -> Thp {
        std::fs::read_to_string("/sys/kernel/mm/transparent_hugepage/enabled").map_or(Thp::Missing, |t| parse_thp(&t))
    }

    /// The state of the Settings section.
    #[derive(Default)]
    pub struct State {
        mode: Option<Thp>,
    }

    impl State {
        /// Draw the section; returns true when the on / off choice changed.
        pub fn ui(&mut self, ui: &mut egui::Ui, enabled: &mut bool) -> bool {
            let mut changed = false;
            let mode = *self.mode.get_or_insert_with(read_mode);
            ui.label(egui::RichText::new("Large memory pages").strong());
            if ui.checkbox(enabled, "Use transparent huge pages when the system allows it (faster on big jobs; the memory is not locked)").changed() {
                changed = true;
            }
            match mode {
                Thp::Always | Thp::Madvise => {
                    ui.colored_label(crate::style::ok(ui), "Available: sloot uses them for big jobs.");
                }
                Thp::Never => {
                    ui.label("Off on this system. An administrator can turn them on with this command:");
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new(CMD).monospace());
                        if ui.button("Copy").clicked() {
                            ui.ctx().copy_text(CMD.to_string());
                        }
                    });
                    ui.label(egui::RichText::new("The setting lasts until the next restart. To keep it, add transparent_hugepage=madvise to the kernel command line.").weak().small());
                }
                Thp::Missing => {
                    ui.label("This kernel has no transparent huge page setting, so sloot uses ordinary pages.");
                }
            }
            if mode != Thp::Always && mode != Thp::Madvise && ui.button("Check again").clicked() {
                self.mode = None;
            }
            changed
        }
    }
}

#[cfg(windows)]
mod win {
    use std::sync::mpsc::{Receiver, channel};

    /// Run in the elevated PowerShell (`__SID__` is the asking user's SID). Exit code: 0 granted, 10 already granted,
    /// 1 failed.
    const INNER: &str = r#"
$ErrorActionPreference = 'Stop'
try {
    $Sid = '__SID__'
    $dir = Join-Path $env:TEMP ('sloot-lp-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force $dir | Out-Null
    $cur = Join-Path $dir 'cur.inf'
    $new = Join-Path $dir 'new.inf'
    $db = Join-Path $dir 'secedit.sdb'
    secedit /export /cfg $cur /areas USER_RIGHTS | Out-Null
    $line = Get-Content $cur | Where-Object { $_ -match '^SeLockMemoryPrivilege\s*=' }
    if ($line -and $line -match [regex]::Escape("*$Sid")) {
        $code = 10
    } else {
        $entry = if ($line) { "$line,*$Sid" } else { "SeLockMemoryPrivilege = *$Sid" }
        @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', '[Privilege Rights]', $entry) | Set-Content -Encoding Unicode $new
        secedit /configure /db $db /cfg $new /areas USER_RIGHTS | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'secedit failed' }
        $code = 0
    }
    Remove-Item -Recurse -Force $dir
    exit $code
} catch {
    exit 1
}
"#;

    /// Run hidden and not elevated: finds the asking user's SID, then starts the elevated copy of PowerShell with
    /// `INNER`. Exit code of the elevated run, or 3 when the prompt was declined / could not be shown.
    const OUTER_HEAD: &str = r#"
$ErrorActionPreference = 'Stop'
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$inner = @'
"#;
    const OUTER_TAIL: &str = r#"
'@
$code = $inner.Replace('__SID__', $sid)
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
try {
    $p = Start-Process -FilePath powershell.exe -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $enc
    exit $p.ExitCode
} catch {
    exit 3
}
"#;

    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    pub(super) fn base64(b: &[u8]) -> String {
        let mut o = String::with_capacity(b.len().div_ceil(3) * 4);
        for c in b.chunks(3) {
            let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
            o.push(B64[(n >> 18) as usize & 63] as char);
            o.push(B64[(n >> 12) as usize & 63] as char);
            o.push(if c.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
            o.push(if c.len() > 2 { B64[n as usize & 63] as char } else { '=' });
        }
        o
    }

    /// PowerShell's `-EncodedCommand`: base64 of the script as UTF-16 little endian.
    pub(super) fn encoded(script: &str) -> String {
        let u: Vec<u8> = script.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        base64(&u)
    }

    pub(super) fn outer_script() -> String {
        format!("{OUTER_HEAD}{}{OUTER_TAIL}", INNER.trim_matches('\n'))
    }

    fn hidden(c: &mut std::process::Command) -> &mut std::process::Command {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000) // CREATE_NO_WINDOW
    }

    /// Does this program's token list the right? (`whoami /priv`: the name is the same in every language; a
    /// freshly granted right appears only after the next sign-in.)
    pub fn right_in_token() -> bool {
        let mut c = std::process::Command::new("whoami");
        c.arg("/priv");
        match hidden(&mut c).output() {
            Ok(o) => String::from_utf8_lossy(&o.stdout).contains("SeLockMemoryPrivilege"),
            Err(_) => false,
        }
    }

    /// Start the setup on its own thread; the exit code arrives on the channel.
    fn start_setup() -> Receiver<i32> {
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let mut c = std::process::Command::new("powershell.exe");
            c.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-EncodedCommand", &encoded(&outer_script())]);
            let code = match hidden(&mut c).status() {
                Ok(s) => s.code().unwrap_or(1),
                Err(_) => 1,
            };
            let _ = tx.send(code);
        });
        rx
    }

    /// What the setup's exit code means, for the user.
    pub(super) fn explain(code: i32) -> String {
        match code {
            0 => "Done. Sign out of Windows and sign in again; large pages then turn on by themselves.".into(),
            10 => "Windows already lists this right for your account. If it still shows as not available, sign out and sign in again.".into(),
            3 => "The administrator prompt was declined or could not be shown. Nothing was changed.".into(),
            c => format!("The setup did not finish (code {c}). Nothing was changed that you need to undo."),
        }
    }

    /// The state of the Settings section.
    #[derive(Default)]
    pub struct State {
        present: Option<bool>,
        running: Option<Receiver<i32>>,
        note: Option<String>,
    }

    impl State {
        /// Draw the section; returns true when the on / off choice changed.
        pub fn ui(&mut self, ui: &mut egui::Ui, enabled: &mut bool) -> bool {
            let mut changed = false;
            if let Some(rx) = &self.running {
                match rx.try_recv() {
                    Ok(code) => {
                        self.running = None;
                        self.note = Some(explain(code));
                        self.present = None;
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => ui.ctx().request_repaint_after(std::time::Duration::from_millis(250)),
                    Err(_) => {
                        self.running = None;
                        self.note = Some(explain(1));
                    }
                }
            }
            let present = *self.present.get_or_insert_with(right_in_token);
            ui.label(egui::RichText::new("Large memory pages").strong());
            if ui.checkbox(enabled, "Use large memory pages when Windows allows it (about 10% faster, but the model tables stay in locked RAM)").changed() {
                changed = true;
            }
            if present {
                ui.colored_label(crate::style::ok(ui), "Available: sloot uses them for big jobs.");
            } else {
                ui.label("Not available yet: this account does not hold the Windows right \"Lock pages in memory\" in its current sign-in.");
                ui.horizontal(|ui| {
                    let busy = self.running.is_some();
                    if ui.add_enabled(!busy, egui::Button::new("Set up large pages...")).clicked() {
                        self.note = None;
                        self.running = Some(start_setup());
                    }
                    if busy {
                        ui.spinner();
                        ui.label("Waiting for the administrator prompt...");
                    } else if ui.button("Check again").clicked() {
                        self.present = None;
                    }
                });
                ui.label(egui::RichText::new("One administrator prompt (it names Windows PowerShell), then sign out of Windows and in again. To undo: secpol.msc > Local Policies > User Rights Assignment > Lock pages in memory.").weak().small());
            }
            if let Some(n) = &self.note {
                ui.label(n.as_str());
            }
            changed
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn base64_known_values() {
            assert_eq!(base64(b""), "");
            assert_eq!(base64(b"f"), "Zg==");
            assert_eq!(base64(b"fo"), "Zm8=");
            assert_eq!(base64(b"foo"), "Zm9v");
            assert_eq!(base64(b"foob"), "Zm9vYg==");
            assert_eq!(base64(b"Man is distinguished"), "TWFuIGlzIGRpc3Rpbmd1aXNoZWQ=");
        }

        #[test]
        fn encoded_command_is_utf16_base64() {
            // PowerShell's own example: "dir" is "ZABpAHIA"
            assert_eq!(encoded("dir"), "ZABpAHIA");
        }

        /// Parse (never run) a script in a real PowerShell: a syntax error would only show when the button is used.
        fn parses(script: &str) -> Option<bool> {
            let probe = format!("$null = [scriptblock]::Create([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{}')))", encoded(script));
            let mut c = std::process::Command::new("powershell.exe");
            c.args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded(&probe)]);
            hidden(&mut c).output().ok().map(|o| o.status.success())
        }

        #[test]
        fn scripts_parse_in_powershell() {
            // (skipped where there is no powershell.exe)
            let Some(ok_outer) = parses(&outer_script()) else { return };
            assert!(ok_outer, "outer script");
            assert_eq!(parses(&INNER.replace("__SID__", "S-1-5-21-1-2-3-1001")), Some(true), "inner script");
            // the check itself catches a broken script
            assert_eq!(parses("if ("), Some(false));
        }

        #[test]
        fn scripts_hold_together() {
            let o = outer_script();
            // the inner script sits whole inside the outer one's here-string, which must not end early
            assert!(o.contains("__SID__"));
            assert_eq!(o.matches("\n'@").count(), 1);
            assert!(!INNER.contains("\n'@"));
            assert!(o.contains("-Verb RunAs"));
            // the command line stays far below the 32 K limit
            assert!(encoded(&o).len() < 8000);
            for code in [0, 10, 3, 1] {
                assert!(!explain(code).contains('\u{2014}') && !explain(code).contains('\u{b7}'));
            }
        }
    }
}

#[cfg(test)]
mod thp_tests {
    use super::*;

    #[test]
    fn thp_setting_text() {
        assert_eq!(parse_thp("always [madvise] never\n"), Thp::Madvise);
        assert_eq!(parse_thp("[always] madvise never\n"), Thp::Always);
        assert_eq!(parse_thp("always madvise [never]\n"), Thp::Never);
        assert_eq!(parse_thp(""), Thp::Missing);
        assert_eq!(parse_thp("garbage"), Thp::Missing);
        assert_eq!(parse_thp("[something]"), Thp::Missing);
    }
}
