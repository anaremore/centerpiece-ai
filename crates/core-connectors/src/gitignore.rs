//! A bounded `.gitignore` matcher for the read-only local repository connector (Issue #76).
//!
//! Follows gitignore(5): blank lines and `#` comments are skipped, `\#` and `\!` escape, trailing
//! unescaped spaces are dropped, `!` re-includes, a trailing `/` matches directories only, a
//! pattern with a `/` before its end is anchored to the directory of its `.gitignore`, and one
//! without matches a name at any depth below it. `*` and `?` never match `/`; `[...]` is a class
//! (`!`/`^` negate, `a-z` ranges); `**` as a whole segment matches across directories. The last
//! matching rule wins, and rules of deeper `.gitignore` files are added later, so they win.
//!
//! What a directory excludes stays excluded: the walker never descends into an ignored
//! directory, which is also git's rule (a file cannot be re-included below an excluded parent).
//!
//! A `.gitignore` in a watched folder is untrusted input, so it is bounded: rules per file and in
//! total, pattern length, and a step budget per match (a pattern that would backtrack forever is a
//! non-match, never a hang).

#![forbid(unsafe_code)]

/// Most rules kept from one `.gitignore`.
pub const MAX_RULES_PER_FILE: usize = 1_000;
/// Most rules kept in total.
pub const MAX_RULES_TOTAL: usize = 10_000;
/// Longest pattern kept, in characters.
pub const MAX_PATTERN_CHARS: usize = 512;
/// Steps one glob match may take before it counts as a non-match.
const MATCH_STEP_BUDGET: usize = 20_000;

#[derive(Debug, Clone)]
struct Rule {
    /// The directory of the `.gitignore` the rule came from, relative to the root (`""` at it).
    base: String,
    pattern: Vec<char>,
    negated: bool,
    dir_only: bool,
    anchored: bool,
}

/// Accumulated `.gitignore` rules of one tree.
#[derive(Debug, Clone, Default)]
pub struct Gitignore {
    rules: Vec<Rule>,
}

impl Gitignore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of rules kept.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Adds the rules of a `.gitignore` found in `base_dir` (`/`-separated, relative to the root,
    /// `""` for the root itself).
    pub fn add(&mut self, base_dir: &str, text: &str) {
        let base = base_dir.trim_matches('/').to_owned();
        let mut added = 0usize;
        for line in text.lines() {
            if added >= MAX_RULES_PER_FILE || self.rules.len() >= MAX_RULES_TOTAL {
                break;
            }
            if let Some(rule) = parse_line(&base, line) {
                self.rules.push(rule);
                added += 1;
            }
        }
    }

    /// Whether `rel_path` (`/`-separated, relative to the root) is ignored. Only the path itself is
    /// checked: callers do not descend into ignored directories.
    #[must_use]
    pub fn is_ignored(&self, rel_path: &str, is_dir: bool) -> bool {
        let path = rel_path.trim_matches('/');
        let mut ignored = false;
        for rule in &self.rules {
            if rule.dir_only && !is_dir {
                continue;
            }
            let Some(below) = strip_base(path, &rule.base) else {
                continue;
            };
            if below.is_empty() {
                continue;
            }
            let target: Vec<char> = if rule.anchored {
                below.chars().collect()
            } else {
                below.rsplit('/').next().unwrap_or(below).chars().collect()
            };
            let mut budget = MATCH_STEP_BUDGET;
            if glob_match(&rule.pattern, &target, true, &mut budget) {
                ignored = !rule.negated;
            }
        }
        ignored
    }
}

fn strip_base<'a>(path: &'a str, base: &str) -> Option<&'a str> {
    if base.is_empty() {
        return Some(path);
    }
    path.strip_prefix(base)?.strip_prefix('/')
}

fn parse_line(base: &str, line: &str) -> Option<Rule> {
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    // Trailing spaces are dropped unless escaped with a backslash.
    let mut end = line.len();
    while end > 0 && line.as_bytes()[end - 1] == b' ' {
        if end >= 2 && line.as_bytes()[end - 2] == b'\\' {
            break;
        }
        end -= 1;
    }
    let mut pattern = &line[..end];
    let mut negated = false;
    if let Some(rest) = pattern.strip_prefix('!') {
        negated = true;
        pattern = rest;
    } else if pattern.starts_with("\\!") || pattern.starts_with("\\#") {
        pattern = &pattern[1..];
    }
    let mut dir_only = false;
    if let Some(rest) = pattern.strip_suffix('/') {
        dir_only = true;
        pattern = rest;
    }
    let anchored = pattern.contains('/');
    let pattern = pattern.strip_prefix('/').unwrap_or(pattern);
    if pattern.is_empty() || pattern.chars().count() > MAX_PATTERN_CHARS {
        return None;
    }
    Some(Rule {
        base: base.to_owned(),
        pattern: pattern.chars().collect(),
        negated,
        dir_only,
        anchored,
    })
}

/// Glob match with gitignore semantics (see the module docs). `at_segment_start` is whether
/// `pattern` starts a path segment (only there is `**` special). `budget` bounds the work; the
/// recursion depth is bounded by the pattern length ([`MAX_PATTERN_CHARS`]), since every call
/// consumes at least one pattern character.
fn glob_match(pattern: &[char], text: &[char], at_segment_start: bool, budget: &mut usize) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget -= 1;
    let Some(&first) = pattern.first() else {
        return text.is_empty();
    };
    if first == '*' && pattern.get(1) == Some(&'*') {
        let rest = &pattern[2..];
        if at_segment_start && rest.is_empty() {
            // A trailing `/**`: everything inside.
            return true;
        }
        if at_segment_start && rest[0] == '/' {
            // `**/rest`: rest matches here, or after any `/` further on.
            let after_slash = &rest[1..];
            if glob_match(after_slash, text, true, budget) {
                return true;
            }
            for (i, &c) in text.iter().enumerate() {
                if *budget == 0 {
                    return false;
                }
                if c == '/' && glob_match(after_slash, &text[i + 1..], true, budget) {
                    return true;
                }
            }
            return false;
        }
        // Elsewhere `**` is an ordinary `*`.
        return glob_match(&pattern[1..], text, false, budget);
    }
    match first {
        '*' => {
            let rest = &pattern[1..];
            for i in 0..=text.len() {
                if *budget == 0 {
                    return false;
                }
                if glob_match(rest, &text[i..], false, budget) {
                    return true;
                }
                if i < text.len() && text[i] == '/' {
                    return false;
                }
            }
            false
        }
        '?' => match text.first() {
            Some(&c) if c != '/' => glob_match(&pattern[1..], &text[1..], false, budget),
            _ => false,
        },
        '[' => match (text.first(), class_end(pattern)) {
            (Some(&c), Some(end)) if c != '/' => {
                class_matches(&pattern[1..end], c)
                    && glob_match(&pattern[end + 1..], &text[1..], false, budget)
            }
            // An unclosed `[` is a literal.
            (Some(&c), None) => c == '[' && glob_match(&pattern[1..], &text[1..], false, budget),
            _ => false,
        },
        '\\' if pattern.len() > 1 => match text.first() {
            Some(&c) if c == pattern[1] => glob_match(&pattern[2..], &text[1..], false, budget),
            _ => false,
        },
        literal => match text.first() {
            Some(&c) if c == literal => glob_match(&pattern[1..], &text[1..], literal == '/', budget),
            _ => false,
        },
    }
}

/// The index of the `]` closing the class that starts at `pattern[0] == '['`.
fn class_end(pattern: &[char]) -> Option<usize> {
    let mut i = 1;
    if matches!(pattern.get(i), Some('!' | '^')) {
        i += 1;
    }
    // A `]` right after `[` or `[!` is a member, not the end.
    if pattern.get(i) == Some(&']') {
        i += 1;
    }
    while i < pattern.len() {
        if pattern[i] == ']' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn class_matches(class: &[char], c: char) -> bool {
    let (negated, members) = match class.first() {
        Some('!' | '^') => (true, &class[1..]),
        _ => (false, class),
    };
    let mut found = false;
    let mut i = 0;
    while i < members.len() {
        if i + 2 < members.len() && members[i + 1] == '-' {
            if members[i] <= c && c <= members[i + 2] {
                found = true;
            }
            i += 3;
        } else {
            if members[i] == c {
                found = true;
            }
            i += 1;
        }
    }
    found != negated
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ignore(text: &str) -> Gitignore {
        let mut g = Gitignore::new();
        g.add("", text);
        g
    }

    #[test]
    fn basename_anchored_dir_only_and_negation() {
        let g = ignore("# comment\n\n*.log\n!keep.log\n/build\nout/\ndocs/*.tmp\n\\#literal\n");
        assert!(g.is_ignored("a.log", false));
        assert!(g.is_ignored("deep/nested/b.log", false));
        assert!(!g.is_ignored("keep.log", false));
        assert!(!g.is_ignored("deep/keep.log", false));
        assert!(g.is_ignored("build", true));
        assert!(!g.is_ignored("src/build", true), "anchored to the root");
        assert!(g.is_ignored("out", true));
        assert!(g.is_ignored("src/out", true));
        assert!(!g.is_ignored("out", false), "dir-only");
        assert!(g.is_ignored("docs/x.tmp", false));
        assert!(!g.is_ignored("docs/sub/x.tmp", false), "`*` never crosses `/`");
        assert!(g.is_ignored("#literal", false));
        assert!(!g.is_ignored("comment", false));
    }

    #[test]
    fn double_star_classes_and_question_mark() {
        let g = ignore("**/cache\na/**/z.txt\nlogs/**\nfile[0-9].txt\nx?.md\n[!a]b\n");
        assert!(g.is_ignored("cache", true));
        assert!(g.is_ignored("p/q/cache", false));
        assert!(g.is_ignored("a/z.txt", false));
        assert!(g.is_ignored("a/b/c/z.txt", false));
        assert!(g.is_ignored("logs/one/two", false));
        assert!(!g.is_ignored("logs", true), "`logs/**` matches what is inside");
        assert!(g.is_ignored("file7.txt", false));
        assert!(!g.is_ignored("fileA.txt", false));
        assert!(g.is_ignored("x1.md", false));
        assert!(!g.is_ignored("x12.md", false));
        assert!(g.is_ignored("cb", false));
        assert!(!g.is_ignored("ab", false));
    }

    #[test]
    fn nested_gitignore_applies_below_its_directory_and_wins() {
        let mut g = ignore("*.txt\n");
        g.add("sub", "!important.txt\nlocal-only\n");
        assert!(g.is_ignored("important.txt", false), "the nested rule does not reach the root");
        assert!(!g.is_ignored("sub/important.txt", false));
        assert!(g.is_ignored("sub/deeper/local-only", false));
        assert!(!g.is_ignored("local-only", false));
    }

    #[test]
    fn hostile_patterns_are_bounded() {
        let g = ignore(&format!("{}x\n", "*".repeat(400)));
        let long = "a".repeat(4000);
        // Must return (either way) without hanging.
        let _ = g.is_ignored(&long, false);
        let many: String = (0..5000).map(|i| format!("p{i}\n")).collect();
        let g = ignore(&many);
        assert_eq!(g.len(), MAX_RULES_PER_FILE);
    }
}
