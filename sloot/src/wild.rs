//! Wildcard matching (`*.pdf`, `docs/*/x.txt`). Shared by sloot and sloot-gui (`#[path]`), so it has no
//! dependencies.

/// Does `s` match `pat`? `*` is any run of characters (none too), `?` one character; both stay within one name
/// (`/` is only matched by `/`). Case is ignored on Windows.
pub fn glob(pat: &str, s: &str) -> bool {
    let fold = |x: &str| -> Vec<char> { if cfg!(windows) { x.chars().flat_map(char::to_lowercase).collect() } else { x.chars().collect() } };
    let (p, s) = (fold(pat), fold(s));
    // iterative match with one backtrack point (the last `*`): linear in practice, never exponential
    let (mut i, mut j) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while j < s.len() {
        if i < p.len() && (p[i] == s[j] && p[i] != '*' || p[i] == '?' && s[j] != '/') {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == '*' {
            star = Some((i, j));
            i += 1;
        } else if let Some((si, sj)) = star.filter(|&(_, sj)| s[sj] != '/') {
            // let the `*` take one more character (never a `/`)
            star = Some((si, sj + 1));
            i = si + 1;
            j = sj + 1;
        } else {
            return false;
        }
    }
    p[i..].iter().all(|&c| c == '*')
}

/// Has `s` a wildcard in it?
pub fn has_wild(s: &str) -> bool {
    s.contains(['*', '?'])
}

/// Does the entry at archive path `path` match `mask`? Without `/` the mask is matched against the last name
/// (`*.tmp` at any depth); with `/` against the whole path (`photos/*/raw`).
pub fn hits(mask: &str, path: &str) -> bool {
    if mask.contains('/') {
        glob(mask, path)
    } else {
        glob(mask, path.rsplit('/').next().unwrap_or(path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards_match_within_a_name() {
        assert!(glob("*.txt", "a.txt") && glob("*.txt", ".txt") && !glob("*.txt", "a.txt.bak"));
        assert!(glob("a?c", "abc") && !glob("a?c", "ac") && !glob("a?c", "a/c"));
        assert!(glob("*", "anything") && !glob("*", "a/b"));
        assert!(glob("docs/*/x.pdf", "docs/2026/x.pdf") && !glob("docs/*/x.pdf", "docs/a/b/x.pdf"));
        assert!(glob("*a*b*c*", "xxaxxbxxcxx") && !glob("*a*b*c*", "xxaxxcxxbxx"));
        assert!(glob("", "") && !glob("", "a") && glob("**", ""));
        assert_eq!(glob("*.TXT", "a.txt"), cfg!(windows));
        // no blow-up on a mask made to backtrack
        assert!(!glob(&"*a".repeat(30), &"b".repeat(5000)));
        assert!(glob("*a*/x", "aba/x") && !glob("*/*x", "a/bx/cx") && glob("*/*/*x", "a/bx/cx"));
    }

    #[test]
    fn masks_match_the_name_or_the_whole_path() {
        assert!(hits("*.pdf", "a/b/c.pdf") && !hits("*.pdf", "a.pdf/c"));
        assert!(hits("a/*.pdf", "a/c.pdf") && !hits("a/*.pdf", "x/a/c.pdf"));
    }
}
