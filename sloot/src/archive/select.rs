//! Choosing files: name masks with wildcards (`*.tmp`, `docs/*.pdf`), dates (`2026-12-01`, `7d`), and the paths
//! `--only` picks from an archive.

use std::time::SystemTime;

pub use crate::wild::{glob, has_wild};

/// A name mask: without `/` it is matched against each name (`*.tmp` leaves out every .tmp file at any depth); with
/// `/` against the whole archive path (`photos/*/raw`).
#[derive(Clone, Debug)]
pub struct Mask(String);

impl Mask {
    pub fn new(s: &str) -> Result<Mask, String> {
        let s = s.replace('\\', "/");
        let mut s = s.trim_matches('/');
        // (`./photos/*/raw` is `photos/*/raw`, as for an archive path)
        while let Some(r) = s.strip_prefix("./") {
            s = r.trim_start_matches('/');
        }
        if s.is_empty() || s == "." {
            return Err("an empty name mask".into());
        }
        Ok(Mask(s.to_string()))
    }

    /// Does the entry at archive path `rel` match?
    pub fn hits(&self, rel: &str) -> bool {
        crate::wild::hits(&self.0, rel)
    }
}

pub use crate::localtime::parse_when;

/// What `a` takes of the files it finds (`--include`, `--exclude` with a wildcard, `--newer`, `--older`).
#[derive(Clone, Debug, Default)]
pub struct Filter {
    /// only files whose name matches one of these (folders are still searched)
    pub include: Vec<Mask>,
    /// files and folders left out
    pub exclude: Vec<Mask>,
    /// only files modified at or after / before these times
    pub newer: Option<SystemTime>,
    pub older: Option<SystemTime>,
}

impl Filter {
    /// Is a file or folder at `rel` left out whatever it holds?
    pub fn excluded(&self, rel: &str) -> bool {
        self.exclude.iter().any(|m| m.hits(rel))
    }

    /// Is the file at `rel`, modified at `mtime`, taken? (Not for folders: a folder is kept when something in it is.)
    pub fn takes_file(&self, rel: &str, mtime: Option<SystemTime>) -> bool {
        if !self.include.is_empty() && !self.include.iter().any(|m| m.hits(rel)) {
            return false;
        }
        match (self.newer, self.older, mtime) {
            (None, None, _) => true,
            (_, _, None) => false,
            (n, o, Some(t)) => n.is_none_or(|n| t >= n) && o.is_none_or(|o| t < o),
        }
    }

    /// Does this filter leave out files by name or date (so folders with nothing taken in them are left out too)?
    pub fn picks_files(&self) -> bool {
        !self.include.is_empty() || self.newer.is_some() || self.older.is_some()
    }
}

/// An `--only` choice for unpacking: an archive path (a folder takes everything in it), or a mask with wildcards
/// (without `/`: matched against each name; with `/`: against the whole path; a folder that matches takes
/// everything in it).
pub struct Pick {
    pat: String,
    wild: bool,
}

/// A path given on the command line as an archive path: `/` between names (`\` too on Windows; on Unix a
/// backslash is part of a name), no `/` at either end, no `./` in front (`./a/b` is `a/b`, as a shell's completion
/// writes it). `.` alone is "" (no path).
pub fn arc_path(s: &str) -> String {
    let p = if cfg!(windows) { s.replace('\\', "/") } else { s.to_string() };
    let mut p = p.trim_matches('/');
    while let Some(r) = p.strip_prefix("./") {
        p = r.trim_start_matches('/');
    }
    if p == "." { String::new() } else { p.to_string() }
}

impl Pick {
    pub fn new(s: &str) -> Pick {
        let p = arc_path(s);
        Pick { wild: has_wild(&p), pat: p }
    }

    pub fn shown(&self) -> &str {
        &self.pat
    }

    /// The pick as a plain path when an entry has exactly that path (Linux allows `*` and `?` in names: a front end
    /// that asks for `what?.txt` means that file, not `whatx.txt` too), as `--exclude` takes a path that is there.
    pub fn literal_if(mut self, is_entry: impl Fn(&str) -> bool) -> Pick {
        if self.wild && is_entry(&self.pat) {
            self.wild = false;
        }
        self
    }

    pub fn is_empty(&self) -> bool {
        self.pat.is_empty()
    }

    /// Is the pick exactly this entry (no wildcard, no folder above it)?
    pub fn is_exactly(&self, shown: &str) -> bool {
        !self.wild && super::name_key(shown) == super::name_key(&self.pat)
    }

    /// Does the pick take the entry shown as `path` (a folder that matches takes what is below it)?
    pub fn takes(&self, path: &str) -> bool {
        let mut at = Some(path.len());
        while let Some(end) = at {
            let p = &path[..end];
            let hit = if !self.wild {
                super::name_key(p) == super::name_key(&self.pat)
            } else if self.pat.contains('/') {
                glob(&self.pat, p)
            } else {
                glob(&self.pat, p.rsplit('/').next().unwrap_or(p))
            };
            if hit {
                return true;
            }
            at = p.rfind('/');
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn masks_match_names_or_paths() {
        let m = Mask::new("*.tmp").unwrap();
        assert!(m.hits("x.tmp") && m.hits("a/b/x.tmp") && !m.hits("a.tmp/x"));
        let m = Mask::new("photos/*/raw").unwrap();
        assert!(m.hits("photos/2026/raw") && !m.hits("photos/raw") && !m.hits("x/photos/2026/raw"));
        assert!(Mask::new("/").is_err());
    }

    #[test]
    fn picks_take_folders_and_masks() {
        let p = Pick::new("docs");
        assert!(p.takes("docs") && p.takes("docs/a.txt") && !p.takes("docs2/a.txt"));
        // `./` in front is the top of the archive; `.` alone is everything (no pick)
        assert!(Pick::new("./docs/a.txt").takes("docs/a.txt") && Pick::new(".//./docs").takes("docs/a.txt"));
        assert!(Pick::new(".").is_empty() && Pick::new("./").is_empty());
        assert!(Mask::new("./in/*.txt").unwrap().hits("in/a.txt") && Mask::new("./").is_err() && Mask::new(".").is_err());
        // a name with a wildcard in it, which is an entry: that entry only
        let p = Pick::new("a/what?.txt").literal_if(|s| s == "a/what?.txt");
        assert!(p.takes("a/what?.txt") && !p.takes("a/whatx.txt"));
        assert!(Pick::new("a/what?.txt").literal_if(|_| false).takes("a/whatx.txt"));
        let p = Pick::new("*.pdf");
        assert!(p.takes("a/b.pdf") && !p.takes("a/b.pdfx"));
        let p = Pick::new("a/*");
        assert!(p.takes("a/b") && p.takes("a/b/c") && !p.takes("a"));
        let p = Pick::new("f.txt:Zone.Identifier");
        assert!(p.takes("f.txt:Zone.Identifier") && !p.takes("f.txt"));
        assert_eq!(Pick::new("DOCS/A.txt").takes("docs/a.txt"), cfg!(windows));
    }

    #[test]
    fn filters_take_files_by_name_and_date() {
        let t = UNIX_EPOCH + Duration::from_secs(1000);
        let f = Filter { include: vec![Mask::new("*.pdf").unwrap()], newer: Some(t), ..Default::default() };
        assert!(f.takes_file("a/x.pdf", Some(t)));
        assert!(!f.takes_file("a/x.pdf", Some(t - Duration::from_secs(1))));
        assert!(!f.takes_file("a/x.doc", Some(t)));
        assert!(!f.takes_file("a/x.pdf", None));
        assert!(f.picks_files() && !Filter::default().picks_files());
        let f = Filter { older: Some(t), ..Default::default() };
        assert!(f.takes_file("x", Some(t - Duration::from_secs(1))) && !f.takes_file("x", Some(t)));
    }
}
