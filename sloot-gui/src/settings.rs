//! Settings file `settings.json`: `%APPDATA%\sloot-gui\` on Windows, `$XDG_CONFIG_HOME/sloot-gui/` (or `~/.config/...`)
//! elsewhere. It holds the last compression settings, named presets (compression, encryption type, CPU use)
//! and the window preferences. It never holds a password. An older `settings.txt` is read once when there is no
//! settings.json yet.

use crate::json::{self, Value};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Theme {
    System,
    Light,
    Dark,
}

impl Theme {
    fn key(self) -> &'static str {
        match self {
            Theme::System => "system",
            Theme::Light => "light",
            Theme::Dark => "dark",
        }
    }
    fn from_key(s: &str) -> Theme {
        match s {
            "light" => Theme::Light,
            "dark" => Theme::Dark,
            _ => Theme::System,
        }
    }
}

/// Everything the "New archive" form remembers except the files, the output name, the password and the comment.
#[derive(Clone, PartialEq, Debug)]
pub struct Preset {
    pub name: String,
    /// One of `cli::PROFILES`.
    pub profile: String,
    /// Advanced knob string.
    pub knobs: String,
    /// CPU threads (0 = all the cores allowed).
    pub threads: u32,
    /// aes256 / chacha / twofish / serpent / camellia / threefish / cascade
    pub cipher: String,
    pub hide_names: bool,
    /// Recovery record percent ("" = none).
    pub rr: String,
    /// normal / low / idle
    pub priority: String,
    /// all / p / e / lpe
    pub cores: String,
}

impl Default for Preset {
    fn default() -> Preset {
        Preset {
            name: String::new(),
            profile: "normal".into(),
            knobs: String::new(),
            threads: 0,
            cipher: "aes256".into(),
            hide_names: true,
            rr: String::new(),
            priority: "low".into(),
            cores: "all".into(),
        }
    }
}

impl Preset {
    fn to_json(&self, with_name: bool) -> Value {
        let mut o = Vec::new();
        if with_name {
            o.push(("name".to_string(), Value::s(&self.name)));
        }
        o.push(("compression".into(), Value::s(&self.profile)));
        o.push(("knobs".into(), Value::s(&self.knobs)));
        o.push(("threads".into(), Value::Num(self.threads as f64)));
        o.push(("cipher".into(), Value::s(&self.cipher)));
        o.push(("encrypt_names".into(), Value::Bool(self.hide_names)));
        o.push(("recovery".into(), Value::s(&self.rr)));
        o.push(("priority".into(), Value::s(&self.priority)));
        o.push(("cores".into(), Value::s(&self.cores)));
        Value::Obj(o)
    }

    fn from_json(v: &Value, base: &Preset) -> Preset {
        let s = |k: &str, d: &str| v.get(k).and_then(Value::str).unwrap_or(d).to_string();
        Preset {
            name: s("name", ""),
            profile: s("compression", &base.profile),
            knobs: crate::cli::known_knobs(&s("knobs", &base.knobs)),
            threads: v.get("threads").and_then(Value::num).map_or(base.threads, |n| n.clamp(0.0, 256.0) as u32),
            cipher: s("cipher", &base.cipher),
            hide_names: v.get("encrypt_names").and_then(Value::bool).unwrap_or(base.hide_names),
            rr: s("recovery", &base.rr),
            priority: s("priority", &base.priority),
            cores: s("cores", &base.cores),
        }
    }
}

pub struct Settings {
    /// Path of the sloot program chosen by the user (empty: look next to the GUI, then in PATH).
    pub sloot_path: String,
    pub theme: Theme,
    /// The compression settings of the last archive made (no name): the New archive form starts from them, and
    /// Properties > Advanced edits its knobs and threads.
    pub last: Preset,
    /// Priority of jobs that are not new archives (a new archive has its own, in its form).
    pub low_priority: bool,
    /// Jobs that run at once (0 = no limit); the others wait in the queue (key `jobs_at_once`).
    pub at_once: u32,
    /// Windows: the minimize button hides the windows to the notification area (tray) instead of the taskbar. Off
    /// unless chosen (key `tray_min`; the old `tray` key was on by default without the user picking it, so it is ignored).
    pub tray: bool,
    /// Windows: show the "sloot-gui is still running" notification the first time minimized to the tray (key `tray_notify`, on by default).
    pub tray_notify: bool,
    /// Use large memory pages when Windows allows it (key `large_pages`, on by default). Off: every sloot job starts
    /// with `SLOOT_NOLARGE=1`.
    pub large_pages: bool,
    /// Named presets for the New archive form.
    pub presets: Vec<Preset>,
    /// Last folder used for output / extraction.
    pub last_dir: String,
    pub recent: Vec<String>,
    /// Columns shown in the file list, in order (names from `app::Col::key`).
    pub columns: String,
    /// Time zone for Modified timestamps & Properties: `"local"` (default), `"utc"`, or `±HH:MM`.
    pub time_zone: String,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            sloot_path: String::new(),
            theme: Theme::System,
            last: Preset::default(),
            low_priority: true,
            at_once: 1,
            tray: false,
            tray_notify: true,
            large_pages: true,
            presets: Vec::new(),
            last_dir: String::new(),
            recent: Vec::new(),
            columns: "name,size,packed,method,crc,modified".into(),
            time_zone: "local".into(),
        }
    }
}

fn dir() -> Option<PathBuf> {
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
    }?;
    Some(base.join("sloot-gui"))
}

impl Settings {
    pub fn load() -> Settings {
        let mut s = Settings::default();
        let Some(d) = dir() else { return s };
        if let Some(v) = std::fs::read_to_string(d.join("settings.json")).ok().and_then(|t| json::parse(&t)) {
            s.apply_json(&v);
        } else if let Ok(t) = std::fs::read_to_string(d.join("settings.txt")) {
            s.apply_txt(&t);
        }
        s
    }

    fn apply_json(&mut self, v: &Value) {
        for (key, field) in [("sloot_path", &mut self.sloot_path), ("last_dir", &mut self.last_dir), ("columns", &mut self.columns), ("time_zone", &mut self.time_zone)] {
            if let Some(x) = v.get(key).and_then(Value::str) {
                *field = x.to_string();
            }
        }
        if let Some(x) = v.get("theme").and_then(Value::str) {
            self.theme = Theme::from_key(x);
        }
        for (key, field) in [("low_priority", &mut self.low_priority), ("tray_min", &mut self.tray), ("tray_notify", &mut self.tray_notify), ("large_pages", &mut self.large_pages)] {
            if let Some(b) = v.get(key).and_then(Value::bool) {
                *field = b;
            }
        }
        if let Some(n) = v.get("jobs_at_once").and_then(Value::num) {
            self.at_once = n.clamp(0.0, 64.0) as u32;
        }
        self.recent = v.get("recent").map(|r| r.arr().iter().filter_map(|x| x.str().map(String::from)).collect()).unwrap_or_default();
        if let Some(l) = v.get("last") {
            let p = Preset::from_json(l, &Preset { priority: if self.low_priority { "low".into() } else { "normal".into() }, ..Preset::default() });
            self.last = Preset { name: String::new(), ..p };
        }
        self.presets = v.get("presets").map(|r| r.arr().iter().map(|x| Preset::from_json(x, &Preset::default())).filter(|p| !p.name.is_empty()).collect()).unwrap_or_default();
    }

    /// The old `key=value` file.
    fn apply_txt(&mut self, text: &str) {
        for line in text.lines() {
            let Some((k, v)) = line.split_once('=') else { continue };
            match k {
                "sloot_path" => self.sloot_path = v.into(),
                "theme" => self.theme = Theme::from_key(v),
                "profile" => self.last.profile = v.into(),
                "knobs" => self.last.knobs = crate::cli::known_knobs(v),
                "threads" => self.last.threads = v.parse().unwrap_or(0),
                "low_priority" => {
                    self.low_priority = v != "0";
                    self.last.priority = if self.low_priority { "low".into() } else { "normal".into() };
                }
                "last_dir" => self.last_dir = v.into(),
                "recent" => self.recent.push(v.into()),
                "columns" => self.columns = v.into(),
                _ => {}
            }
        }
    }

    pub fn save(&self) {
        let Some(d) = dir() else { return };
        let _ = std::fs::create_dir_all(&d);
        let v = Value::Obj(vec![
            ("sloot_path".into(), Value::s(&self.sloot_path)),
            ("theme".into(), Value::s(self.theme.key())),
            ("low_priority".into(), Value::Bool(self.low_priority)),
            ("jobs_at_once".into(), Value::Num(self.at_once as f64)),
            ("tray_min".into(), Value::Bool(self.tray)),
            ("tray_notify".into(), Value::Bool(self.tray_notify)),
            ("large_pages".into(), Value::Bool(self.large_pages)),
            ("last_dir".into(), Value::s(&self.last_dir)),
            ("columns".into(), Value::s(&self.columns)),
            ("time_zone".into(), Value::s(&self.time_zone)),
            ("recent".into(), Value::Arr(self.recent.iter().map(|r| Value::s(r)).collect())),
            ("last".into(), self.last.to_json(false)),
            ("presets".into(), Value::Arr(self.presets.iter().map(|p| p.to_json(true)).collect())),
        ]);
        // write beside, then replace: a crash cannot leave half a file
        let f = d.join("settings.json");
        let tmp = d.join("settings.json.tmp");
        if std::fs::write(&tmp, json::write(&v)).is_ok() && std::fs::rename(&tmp, &f).is_err() {
            let _ = std::fs::write(&f, json::write(&v));
        }
    }

    pub fn add_recent(&mut self, p: &Path) {
        let s = p.display().to_string();
        self.recent.retain(|r| r != &s);
        self.recent.insert(0, s);
        self.recent.truncate(8);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_round_trip() {
        let mut s = Settings::default();
        s.last.profile = "high".into();
        s.last.knobs = "tables=512".into();
        s.last.cores = "e".into();
        s.presets.push(Preset { name: "slow \"night\"".into(), profile: "ultra".into(), threads: 4, rr: "3".into(), ..Preset::default() });
        let v = json::parse(&json::write(&Value::Obj(vec![("last".into(), s.last.to_json(false)), ("presets".into(), Value::Arr(s.presets.iter().map(|p| p.to_json(true)).collect()))]))).unwrap();
        let mut t = Settings::default();
        t.apply_json(&v);
        assert_eq!(t.last, s.last);
        assert_eq!(t.presets, s.presets);
    }
}
