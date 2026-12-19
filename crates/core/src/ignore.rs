//! Exclude/include rules (Phase 9): glob patterns, `.tbignore` files
//! and per-profile presets.
//!
//! Pattern syntax (a gitignore-like subset, documented in
//! docs/EXCLUDES.md):
//!
//! - Blank lines and `#` comments are ignored (`\#` / `\!` escape a
//!   literal leading `#` / `!`).
//! - `!pattern` re-includes (negates) a previously excluded path.
//! - A trailing `/` matches directories only (`node_modules/`).
//! - A pattern containing a `/` (other than trailing) or starting
//!   with `/` is anchored to the rule's base directory; otherwise it
//!   matches the file/dir name at any depth (`*.tmp`, `.git`).
//! - Globs: `*` (any run except `/`), `?` (one char except `/`),
//!   `**` (any run including `/`; `**/`, `/**` and `/**/` also match
//!   zero directories), `[...]` character classes with ranges and
//!   `!`/`^` negation, `\` escapes the next character.
//!
//! Rules are evaluated in order; the **last** matching rule wins.
//! Precedence when scanning (lowest first): profile presets, config
//! `exclude`, config `include`, `.tbignore` files from the source
//! root down to the file's directory, then CLI `--exclude` /
//! `--include`. A directory excluded by the final decision is not
//! descended into — unless some negation rule exists that might
//! re-include something beneath it, in which case the scan still
//! descends (correctness over speed) and decides per file.

use crate::Profile;
use std::path::{Path, PathBuf};

/// One parsed exclude/include pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoreRule {
    /// Pattern text without the leading `!` / trailing `/` markers.
    pub pattern: String,
    /// `!pattern`: re-include instead of exclude.
    pub negated: bool,
    /// Trailing `/`: directories only.
    pub dir_only: bool,
    /// Anchored to `base` (pattern contains a non-trailing `/`).
    pub anchored: bool,
    /// Directory the pattern is relative to, relative to the source
    /// root (empty = source root). `.tbignore` files in subdirs set
    /// this to their own directory.
    pub base: PathBuf,
    /// Where the rule came from, for diagnostics (`config`,
    /// `.tbignore`, `preset:personal`, `cli`, ...).
    pub origin: String,
}

impl IgnoreRule {
    /// Parse one pattern line. Returns `None` for blank/comment lines.
    pub fn parse(line: &str, base: &Path, origin: &str) -> Option<IgnoreRule> {
        let mut text = line.trim_end();
        // Trailing spaces are ignored unless escaped (gitignore rule).
        while text.ends_with(' ') && !text.ends_with("\\ ") {
            text = &text[..text.len() - 1];
        }
        let text = text.trim_start();
        if text.is_empty() || text.starts_with('#') {
            return None;
        }
        let (negated, rest) = if let Some(r) = text.strip_prefix("\\!").or_else(|| text.strip_prefix("\\#")) {
            (false, format!("{}{r}", &text[1..2]))
        } else if let Some(r) = text.strip_prefix('!') {
            (true, r.to_string())
        } else {
            (false, text.to_string())
        };
        let (dir_only, rest) = match rest.strip_suffix('/') {
            Some(r) if !r.is_empty() => (true, r.to_string()),
            _ => (false, rest),
        };
        if rest.is_empty() {
            return None;
        }
        let anchored = rest.contains('/');
        let pattern = rest.strip_prefix('/').unwrap_or(&rest).to_string();
        if pattern.is_empty() {
            return None;
        }
        Some(IgnoreRule {
            pattern,
            negated,
            dir_only,
            anchored,
            base: base.to_path_buf(),
            origin: origin.to_string(),
        })
    }

    /// Does this rule match `rel_path` (relative to the source root,
    /// `/`-separated components via `Path`)? `is_dir` is the kind of
    /// the path itself.
    pub fn matches(&self, rel_path: &Path, is_dir: bool) -> bool {
        // Path relative to this rule's base; outside the base = no match.
        let rel = if self.base.as_os_str().is_empty() {
            rel_path.to_path_buf()
        } else {
            match rel_path.strip_prefix(&self.base) {
                Ok(r) if !r.as_os_str().is_empty() => r.to_path_buf(),
                _ => return false,
            }
        };
        let rel_str = path_to_slash(&rel);
        // The path itself, plus every ancestor directory: excluding
        // a directory excludes everything beneath it, even when a
        // contained file is checked directly (and a dir-only rule
        // like `build/` matches files under `build/` this way).
        if self.matches_one(&rel_str, is_dir) {
            return true;
        }
        let mut rest = rel_str.as_str();
        while let Some(i) = rest.rfind('/') {
            rest = &rest[..i];
            if self.matches_one(rest, true) {
                return true;
            }
        }
        false
    }

    fn matches_one(&self, rel_str: &str, is_dir: bool) -> bool {
        if self.dir_only && !is_dir {
            return false;
        }
        if self.anchored {
            glob_match(&self.pattern, rel_str)
                // `build/**` should also match `build` itself so the
                // directory can be pruned.
                || self
                    .pattern
                    .strip_suffix("/**")
                    .map(|p| glob_match(p, rel_str))
                    .unwrap_or(false)
        } else {
            // Match the name at any depth.
            rel_str
                .split('/')
                .any(|component| glob_match(&self.pattern, component))
        }
    }
}

pub fn path_to_slash(path: &Path) -> String {
    path.components()
        .map(|c| c.as_os_str().to_string_lossy().to_string())
        .collect::<Vec<_>>()
        .join("/")
}

/// An ordered set of rules; last match wins.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleSet {
    pub rules: Vec<IgnoreRule>,
}

impl RuleSet {
    pub fn new() -> Self {
        RuleSet { rules: Vec::new() }
    }

    pub fn extend_patterns(&mut self, patterns: &[String], base: &Path, origin: &str) {
        for pattern in patterns {
            if let Some(rule) = IgnoreRule::parse(pattern, base, origin) {
                self.rules.push(rule);
            }
        }
    }

    pub fn extend_text(&mut self, text: &str, base: &Path, origin: &str) {
        for line in text.lines() {
            if let Some(rule) = IgnoreRule::parse(line, base, origin) {
                self.rules.push(rule);
            }
        }
    }

    /// `Some(true)` = excluded, `Some(false)` = explicitly
    /// re-included, `None` = no rule matched (included by default).
    pub fn decision(&self, rel_path: &Path, is_dir: bool) -> Option<bool> {
        let mut decision = None;
        for rule in &self.rules {
            if rule.matches(rel_path, is_dir) {
                decision = Some(!rule.negated);
            }
        }
        decision
    }

    pub fn is_excluded(&self, rel_path: &Path, is_dir: bool) -> bool {
        self.decision(rel_path, is_dir) == Some(true)
    }

    /// Any negation rule at all? The scan uses this to decide
    /// whether an excluded directory might still contain
    /// re-included files and must be descended into.
    pub fn has_negations(&self) -> bool {
        self.rules.iter().any(|r| r.negated)
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

/// Per-profile preset patterns (opt-in via `exclude_presets = true`
/// or `backup --presets`; never applied silently, so a backup never
/// drops files the user did not ask to drop).
pub fn preset_patterns(profile: Profile) -> &'static [&'static str] {
    match profile {
        Profile::Personal => &[
            ".DS_Store",
            "Thumbs.db",
            "desktop.ini",
            "*.tmp",
            "*.temp",
            "~$*",
            ".cache/",
            "node_modules/",
            ".git/",
            "__pycache__/",
            "*.pyc",
        ],
        Profile::Server => &[
            "*.pid",
            "*.swp",
            "*.swo",
            "*~",
            "core",
            "core.*",
            ".cache/",
            "node_modules/",
            ".git/",
            "__pycache__/",
            "*.pyc",
            "*.tmp",
        ],
    }
}

/// Glob match with `*`, `?`, `**` and `[...]` classes. `*` and `?`
/// never cross `/`; `**` does. Matching is over Unicode scalar
/// values so multi-byte names behave.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_here(&p, &t)
}

fn glob_here(p: &[char], t: &[char]) -> bool {
    if p.is_empty() {
        return t.is_empty();
    }
    // `**` handling, including the zero-directory forms.
    if p.len() >= 2 && p[0] == '*' && p[1] == '*' {
        // `**/` prefix: matches zero or more leading directories.
        if p.len() >= 3 && p[2] == '/' {
            if glob_here(&p[3..], t) {
                return true;
            }
            // Consume up to and including each `/` and retry.
            for i in 0..t.len() {
                if t[i] == '/' && glob_here(&p[3..], &t[i + 1..]) {
                    return true;
                }
            }
            return false;
        }
        // `/**` suffix or bare `**`: matches everything remaining,
        // including nothing (the caller strips the slash case too).
        if p.len() == 2 {
            return true;
        }
        // `**rest`: try every split point.
        for i in 0..=t.len() {
            if glob_here(&p[2..], &t[i..]) {
                return true;
            }
        }
        return false;
    }
    if p[0] == '/' && p.len() >= 4 && p[1] == '*' && p[2] == '*' && p[3] == '/' {
        // `/**/` middle: matches `/`, or `/anything/`.
        if glob_here(&p[4..], t) {
            return true;
        }
        if !t.is_empty() && t[0] == '/' && glob_here(&p[4..], &t[1..]) {
            return true;
        }
        if !t.is_empty() && t[0] == '/' {
            for i in 1..t.len() {
                if t[i] == '/' && glob_here(&p[4..], &t[i + 1..]) {
                    return true;
                }
            }
        }
        return false;
    }
    if t.is_empty() {
        // Only a trailing `/**` can still match empty text.
        return p == ['/', '*', '*'];
    }
    match p[0] {
        '*' => {
            // Single star: any run not containing `/`.
            for i in 0..=t.len() {
                if glob_here(&p[1..], &t[i..]) {
                    return true;
                }
                if i < t.len() && t[i] == '/' {
                    break;
                }
            }
            false
        }
        '?' => t[0] != '/' && glob_here(&p[1..], &t[1..]),
        '[' => match parse_class(p) {
            Some((matched, consumed)) => {
                t[0] != '/' && matched(t[0]) && glob_here(&p[consumed..], &t[1..])
            }
            // Unterminated class: literal `[`.
            None => t[0] == '[' && glob_here(&p[1..], &t[1..]),
        },
        '\\' if p.len() >= 2 => t[0] == p[1] && glob_here(&p[2..], &t[1..]),
        c => t[0] == c && glob_here(&p[1..], &t[1..]),
    }
}

/// Parse a `[...]` class at the start of `p`. Returns a predicate and
/// the number of pattern chars consumed, or `None` if unterminated.
fn parse_class(p: &[char]) -> Option<(impl Fn(char) -> bool, usize)> {
    let mut i = 1;
    let negated = i < p.len() && (p[i] == '!' || p[i] == '^');
    if negated {
        i += 1;
    }
    let mut ranges: Vec<(char, char)> = Vec::new();
    // A `]` as the first class char is a literal.
    if i < p.len() && p[i] == ']' {
        ranges.push((']', ']'));
        i += 1;
    }
    while i < p.len() && p[i] != ']' {
        let lo = if p[i] == '\\' && i + 1 < p.len() {
            i += 1;
            p[i]
        } else {
            p[i]
        };
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            ranges.push((lo, p[i + 2]));
            i += 3;
        } else {
            ranges.push((lo, lo));
            i += 1;
        }
    }
    if i >= p.len() || ranges.is_empty() {
        return None;
    }
    Some((
        move |c: char| {
            let inside = ranges.iter().any(|(lo, hi)| *lo <= c && c <= *hi);
            inside != negated
        },
        i + 1,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(patterns: &[&str]) -> RuleSet {
        let mut set = RuleSet::new();
        set.extend_patterns(
            &patterns.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            Path::new(""),
            "test",
        );
        set
    }

    #[test]
    fn glob_basics() {
        assert!(glob_match("*.tmp", "a.tmp"));
        assert!(!glob_match("*.tmp", "a/b.tmp"));
        assert!(glob_match("**/*.tmp", "a/b.tmp"));
        assert!(glob_match("**/*.tmp", "b.tmp"));
        assert!(glob_match("a/**/b", "a/b"));
        assert!(glob_match("a/**/b", "a/x/y/b"));
        assert!(glob_match("a/**", "a/x/y"));
        assert!(glob_match("file?.txt", "file1.txt"));
        assert!(!glob_match("file?.txt", "file/.txt"));
        assert!(glob_match("[a-c]x", "bx"));
        assert!(!glob_match("[!a-c]x", "bx"));
        assert!(glob_match("[!a-c]x", "zx"));
        assert!(glob_match(r"literal\*", "literal*"));
        assert!(!glob_match("*.tmp", "a.tmp.bak"));
    }

    #[test]
    fn unanchored_matches_any_depth_and_ancestors() {
        let set = rules(&["node_modules", "*.log"]);
        assert!(set.is_excluded(Path::new("node_modules"), true));
        assert!(set.is_excluded(Path::new("web/node_modules/pkg/index.js"), false));
        assert!(set.is_excluded(Path::new("var/log/app.log"), false));
        assert!(!set.is_excluded(Path::new("web/app.js"), false));
    }

    #[test]
    fn anchored_and_dir_only() {
        let set = rules(&["/build", "docs/generated/", "src/*.o"]);
        assert!(set.is_excluded(Path::new("build"), true));
        assert!(set.is_excluded(Path::new("build/out.bin"), false));
        assert!(!set.is_excluded(Path::new("sub/build"), true));
        assert!(set.is_excluded(Path::new("docs/generated"), true));
        assert!(!set.is_excluded(Path::new("docs/generated"), false));
        assert!(set.is_excluded(Path::new("src/main.o"), false));
        assert!(!set.is_excluded(Path::new("src/sub/main.o"), false));
    }

    #[test]
    fn negation_last_match_wins() {
        let set = rules(&["*.log", "!keep.log", "build/", "!build/keep.txt"]);
        assert!(set.is_excluded(Path::new("a.log"), false));
        assert!(!set.is_excluded(Path::new("keep.log"), false));
        assert!(!set.is_excluded(Path::new("x/keep.log"), false));
        assert!(set.is_excluded(Path::new("build/other.txt"), false));
        assert!(!set.is_excluded(Path::new("build/keep.txt"), false));
        assert!(set.has_negations());
    }

    #[test]
    fn comments_escapes_and_base() {
        let mut set = RuleSet::new();
        set.extend_text("# comment\n\n\\#hash.txt\n*.bak \n", Path::new("sub"), "tbignore");
        assert!(set.is_excluded(Path::new("sub/#hash.txt"), false));
        assert!(set.is_excluded(Path::new("sub/deep/x.bak"), false));
        assert!(!set.is_excluded(Path::new("other/x.bak"), false));
        assert!(!set.is_excluded(Path::new("sub"), true));
    }

    #[test]
    fn presets_cover_junk_not_documents() {
        for profile in [Profile::Personal, Profile::Server] {
            let mut set = RuleSet::new();
            set.extend_patterns(
                &preset_patterns(profile).iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                Path::new(""),
                "preset",
            );
            assert!(set.is_excluded(Path::new("app/node_modules/x.js"), false));
            assert!(set.is_excluded(Path::new(".git/config"), false));
            assert!(!set.is_excluded(Path::new("Documents/report.docx"), false));
            assert!(!set.is_excluded(Path::new("photos/cat.jpg"), false));
        }
    }
}
