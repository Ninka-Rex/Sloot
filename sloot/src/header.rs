//! What stands in front of every archive, and the names that go with it. Shared by sloot and sloot-gui
//! (`#[path]`), so it has no dependencies.
//!
//! Header: `SLR`, the format number, the profile (an index into `PROFILES`), the length of the knob string in one
//! byte, and the knob string (`name=value,...`: the knobs the user set, usually none).

/// Format number of this build. Bump it whenever the way an archive is decoded changes.
pub const BUILD_REV: u8 = 108;

/// The oldest archives this build reads.
pub const OLDEST_REV: u8 = 89;

/// The profiles (`-p`), fastest first. An archive stores the index: only add at the end.
pub const PROFILES: [&str; 6] = ["fastest", "fast", "normal", "medium", "high", "ultra"];

/// Knobs that are kept in the archive, because files added later must be packed the same way.
pub const STORED: [&str; 10] =
    ["tables", "split", "pieces", "mixer_layer", "ppm_mixer", "jpeg", "mp3", "dictionary", "unpack", "memory_limit"];

/// Knobs that only affect this run (how files are grouped, how much of the PC is used).
pub const RUNTIME: [&str; 3] = ["solid", "threads", "memory"];

/// (name, value) pairs of a knob string; an error names the first part that is not a known knob with a number.
pub fn parse(s: &str) -> Result<Vec<(String, i64)>, String> {
    s.split(',')
        .map(str::trim)
        .filter(|kv| !kv.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').ok_or_else(|| format!("knob without a value: {kv}"))?;
            let k = k.trim();
            if !STORED.contains(&k) && !RUNTIME.contains(&k) {
                return Err(format!("unknown knob: {k} (have: {}, {})", STORED.join(", "), RUNTIME.join(", ")));
            }
            let v = v.trim().parse().map_err(|_| format!("knob {k} needs a whole number"))?;
            Ok((k.to_string(), v))
        })
        .collect()
}

/// The header for `profile` and the stored knobs `knobs` (at most 255 bytes).
pub fn write(profile: usize, knobs: &str) -> Vec<u8> {
    let n = knobs.len().min(255);
    let mut o = vec![b'S', b'L', b'R', BUILD_REV, profile as u8, n as u8];
    o.extend_from_slice(&knobs.as_bytes()[..n]);
    o
}

/// Profile index and stored knob string.
pub type Settings<'a> = (usize, &'a str);

/// Split the header off an archive: (what it says, the archive proper). Data without a header comes back whole.
pub fn read(b: &[u8]) -> Result<(Option<Settings<'_>>, &[u8]), String> {
    let [b'S', b'L', b'R', rev, rest @ ..] = b else { return Ok((None, b)) };
    let rev = *rev;
    if rev > BUILD_REV {
        return Err(format!("this archive was made by a newer sloot (build {rev}; this is build {BUILD_REV})"));
    }
    if rev < OLDEST_REV {
        return Err(format!("this archive was made by an older sloot (build {rev}); this build ({BUILD_REV}) cannot read it. Unpack it with sloot-rev{rev}, the sloot of that build"));
    }
    let bad = || "bad settings header".to_string();
    let [profile, n, rest @ ..] = rest else { return Err(bad()) };
    let (knobs, rest) = rest.split_at_checked(*n as usize).ok_or_else(bad)?;
    let knobs = std::str::from_utf8(knobs).map_err(|_| bad())?;
    if *profile as usize >= PROFILES.len() {
        return Err(bad());
    }
    Ok((Some((*profile as usize, knobs)), rest))
}
