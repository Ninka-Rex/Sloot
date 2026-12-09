//! The knobs, with plain-language help: shown as check boxes and number fields in the New archive window. The knob
//! string (name=value,...) stays the one source of truth: these controls read it and rewrite it.
//!
//! Names must be those of `header.rs`, and the defaults those of `Settings::profile` in the sloot crate.

pub enum Kind {
    /// A switch: 1 when on, 0 when off.
    Flag,
    /// A whole number in a range.
    Num { min: i64, max: i64, unit: &'static str },
}

pub struct KnobDef {
    pub name: &'static str,
    pub label: &'static str,
    pub help: &'static str,
    pub kind: Kind,
    /// What each profile uses, in the order of `header::PROFILES`.
    pub defaults: [i64; 6],
    /// Profiles the knob does something in.
    pub profiles: &'static [&'static str],
}

const CM: &[&str] = &["ultra"];
const TABLES: &[&str] = &["medium", "high", "ultra"];
const FORMATS: &[&str] = &["normal", "medium", "high", "ultra", "fast"];
const UNPACKING: &[&str] = &["fastest", "fast", "normal", "medium", "high", "ultra"];

pub const GROUPS: &[(&str, &[KnobDef])] = &[
    (
        "Memory and speed",
        &[
            KnobDef {
                name: "tables",
                label: "Model table size",
                help: "Memory for what the model has learned. Bigger helps a little on big files. Rounded down to a power of two.",
                kind: Kind::Num { min: 1, max: 8192, unit: "MB" },
                defaults: [2048; 6],
                profiles: TABLES,
            },
            KnobDef {
                name: "memory_limit",
                label: "Memory limit",
                help: "The most memory this run may use. 0 = no limit beyond what the PC has. Fewer parts run at once, and solid blocks or working tables shrink if needed to fit inside it. Kept in the archive, so unpacking stays under it too.",
                kind: Kind::Num { min: 0, max: 1 << 20, unit: "MB" },
                defaults: [0; 6],
                profiles: UNPACKING,
            },
        ],
    ),
    (
        "File formats",
        &[
            KnobDef {
                name: "unpack",
                label: "Look inside files",
                help: "Unpack zip, Office, PNG, PDF, gzip and similar files and compress what is inside (rebuilt bit for bit when extracted). Off: such files are stored as they are, which is faster and larger.",
                kind: Kind::Flag,
                defaults: [1, 1, 1, 1, 1, 1],
                profiles: UNPACKING,
            },
            KnobDef {
                name: "jpeg",
                label: "Recompress JPEG photos",
                help: "JPEG photos become about 20% smaller (exactly the same file comes back), which is slow.",
                kind: Kind::Flag,
                defaults: [0, 0, 1, 1, 1, 1],
                profiles: FORMATS,
            },
            KnobDef {
                name: "mp3",
                label: "Recompress MP3 audio",
                help: "MP3 files become smaller (exactly the same file comes back), which is slow.",
                kind: Kind::Flag,
                defaults: [0, 0, 1, 1, 1, 1],
                profiles: FORMATS,
            },
            KnobDef {
                name: "dictionary",
                label: "Word dictionary",
                help: "Big text files are first turned into word codes, which usually packs smaller.",
                kind: Kind::Flag,
                defaults: [1, 1, 1, 1, 1, 1],
                profiles: UNPACKING,
            },
        ],
    ),
    (
        "Model (Ultra)",
        &[
            KnobDef {
                name: "split",
                label: "Split big files across cores",
                help: "A long file is coded by several workers at once. Off: each file is packed on one core, slightly smaller and many times slower.",
                kind: Kind::Flag,
                defaults: [0, 0, 0, 0, 0, 1],
                profiles: CM,
            },
            KnobDef {
                name: "pieces",
                label: "Workers per big text",
                help: "How many workers share one big text. Fewer is a little smaller and slower.",
                kind: Kind::Num { min: 1, max: 64, unit: "" },
                defaults: [6; 6],
                profiles: CM,
            },
            KnobDef {
                name: "mixer_layer",
                label: "Extra mixer layer",
                help: "One more layer when the predictions are combined: about 0.7% smaller, about 15% slower.",
                kind: Kind::Flag,
                defaults: [0; 6],
                profiles: CM,
            },
            KnobDef {
                name: "ppm_mixer",
                label: "Extra text predictor",
                help: "A second kind of text prediction (PPM) is added to the model: about 0.2% smaller, about 8% slower.",
                kind: Kind::Flag,
                defaults: [0; 6],
                profiles: CM,
            },
        ],
    ),
];

/// name=value pairs of a knob string, in order (unparseable parts dropped; `cli::valid_knobs` reports them).
pub fn parse(s: &str) -> Vec<(String, i64)> {
    s.split(',')
        .filter_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            Some((k.trim().to_string(), v.trim().parse().ok()?))
        })
        .collect()
}

pub fn get(s: &str, name: &str) -> Option<i64> {
    parse(s).into_iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

/// The string with `name` set to `value` (None removes it). Other parts are kept as written.
pub fn set(s: &str, name: &str, value: Option<i64>) -> String {
    let mut parts: Vec<String> = s.split(',').map(str::trim).filter(|p| !p.is_empty()).map(str::to_string).collect();
    let pos = parts.iter().position(|p| p.split_once('=').map(|(k, _)| k.trim()) == Some(name));
    match (pos, value) {
        (Some(i), Some(v)) => parts[i] = format!("{name}={v}"),
        (Some(i), None) => {
            parts.remove(i);
        }
        (None, Some(v)) => parts.push(format!("{name}={v}")),
        (None, None) => {}
    }
    parts.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_keeps_the_rest() {
        assert_eq!(set("a=1,b=2", "b", Some(5)), "a=1,b=5");
        assert_eq!(set("a=1,b=2", "a", None), "b=2");
        assert_eq!(set("", "tables", Some(512)), "tables=512");
        assert_eq!(set("x=1, weird ,y=2", "z", Some(0)), "x=1,weird,y=2,z=0");
        assert_eq!(get("a=1,tables=64", "tables"), Some(64));
        assert_eq!(get("a=1", "tables"), None);
    }

    #[test]
    fn names_unique_and_profiles_known() {
        let mut seen = std::collections::HashSet::new();
        for (_, ks) in GROUPS {
            for k in *ks {
                assert!(seen.insert(k.name), "{} twice", k.name);
                assert!(crate::header::STORED.contains(&k.name) || crate::header::RUNTIME.contains(&k.name), "{}", k.name);
                for p in k.profiles {
                    assert!(crate::cli::PROFILES.iter().any(|q| q.0 == *p), "{}: unknown profile {p}", k.name);
                }
            }
        }
        // every knob has a box, except those set elsewhere in the window (block size, threads) or by hand (memory)
        for name in crate::header::STORED.iter().chain(&crate::header::RUNTIME) {
            assert!(seen.contains(name) || ["solid", "threads", "memory"].contains(name), "{name}");
        }
    }
}
