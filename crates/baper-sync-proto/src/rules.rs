//! Baper Layout v2 sync inclusion/exclusion rules and `.baperignore` matcher.

use crate::paths::normalize_vault_path;
use serde::{Deserialize, Serialize};

/// Always-excluded top-level or nested directories.
pub const IGNORED_DIRS: &[&str] = &[".git", ".svn", ".hg", "node_modules", "target"];

/// Always-excluded OS junk filenames (compared case-insensitively).
pub const IGNORED_FILES: &[&str] = &[".ds_store", "thumbs.db", "desktop.ini"];

/// File-name prefixes of atomic-write temp files that never sync.
pub const TEMP_PREFIXES: &[&str] = &[".tmp", ".baper-rename-"];

/// Second-level entries of `.baper/` that never sync (`*` is a trailing wildcard). A bare
/// `.baper` file is excluded too.
pub const BAPER_EXCLUDED: &[&str] = &["cache", "legacy-*"];

/// Version of the [`SyncRulesDocument`] format served by `GET /v1/sync-rules`.
pub const SYNC_RULES_VERSION: u32 = 1;

/// `GET /v1/sync-rules`: the hard-excluded path set ([`is_always_excluded`]) as data, so
/// clients can check that their own filter matches the server's.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncRulesDocument {
    pub version: u32,
    pub ignored_dirs: Vec<String>,
    pub ignored_files: Vec<String>,
    pub temp_prefixes: Vec<String>,
    pub baper_excluded: Vec<String>,
}

impl SyncRulesDocument {
    pub fn current() -> Self {
        let owned = |list: &[&str]| list.iter().map(|s| s.to_string()).collect();
        Self {
            version: SYNC_RULES_VERSION,
            ignored_dirs: owned(IGNORED_DIRS),
            ignored_files: owned(IGNORED_FILES),
            temp_prefixes: owned(TEMP_PREFIXES),
            baper_excluded: owned(BAPER_EXCLUDED),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SyncRules {
    /// Sync `.baper/ai/` (skills, prompts, chats, landings). Opt-in because chats can be large.
    pub include_ai: bool,
    /// Optional per-file byte limit (files larger than this are skipped).
    pub max_file_bytes: Option<u64>,
    /// Parsed `.baperignore` rules.
    ignore_rules: Vec<IgnoreRule>,
}

impl Default for SyncRules {
    fn default() -> Self {
        Self { include_ai: false, max_file_bytes: Some(100 * 1024 * 1024), ignore_rules: Vec::new() }
    }
}

#[derive(Debug, Clone)]
struct IgnoreRule {
    pattern: String,
    dir_only: bool,
    negated: bool,
    anchored: bool,
}

impl SyncRules {
    pub fn with_baperignore(mut self, content: &str) -> Self {
        self.ignore_rules = parse_baperignore(content);
        self
    }

    /// Return whether normalized relative `path` (and optional `size_bytes`) should be synced.
    pub fn should_sync(&self, raw_path: &str, size_bytes: Option<u64>) -> bool {
        let Ok(path) = normalize_vault_path(raw_path) else {
            return false;
        };
        if let (Some(limit), Some(sz)) = (self.max_file_bytes, size_bytes) {
            if sz > limit {
                return false;
            }
        }

        let segs: Vec<&str> = path.split('/').collect();
        if is_always_excluded_segs(&segs) {
            return false;
        }

        // Baper `.baper/` Layout v2 opt-in rules (mirrors `baper-core/src/layout.rs`).
        if segs.first() == Some(&".baper") {
            match segs.get(1).copied() {
                Some("ai") if !self.include_ai => return false,
                Some("chats" | "prompts.jsonl" | "landings.jsonl" | "ai-templates.json") if !self.include_ai => {
                    return false;
                }
                _ => {}
            }
        }

        // User `.baperignore` rules (last match wins, gitignore semantics).
        let mut ignored = false;
        for rule in &self.ignore_rules {
            if rule.matches(&path, &segs) {
                ignored = !rule.negated;
            }
        }
        !ignored
    }
}

/// Whether normalized vault path `path` is in the hard-excluded set that no Baper client
/// ever syncs, whatever its settings (`include_ai`, size cap, `.baperignore`): VCS/build
/// directories, OS junk files, atomic-write temp files, a bare `.baper` file, and the
/// per-machine `.baper/cache/` and `.baper/legacy-*/` folders. Mirrors
/// `baper-core::sync::SyncFilter::should_sync`. The server rejects writes to these paths
/// on non-E2EE vaults (E2EE paths are cipher text and cannot be checked).
pub fn is_always_excluded(path: &str) -> bool {
    let segs: Vec<&str> = path.split('/').collect();
    is_always_excluded_segs(&segs)
}

fn is_always_excluded_segs(segs: &[&str]) -> bool {
    let file_name = *segs.last().unwrap_or(&"");
    // Atomic write temp files & OS junk never sync.
    if TEMP_PREFIXES.iter().any(|p| file_name.starts_with(p)) {
        return true;
    }
    if IGNORED_FILES.contains(&file_name.to_ascii_lowercase().as_str()) {
        return true;
    }
    // Any VCS or build directory is excluded.
    if segs.iter().any(|s| IGNORED_DIRS.contains(s)) {
        return true;
    }
    if segs.first() == Some(&".baper") {
        match segs.get(1).copied() {
            None => return true,
            Some(sub) if BAPER_EXCLUDED.iter().any(|p| baper_entry_matches(p, sub)) => return true,
            _ => {}
        }
    }
    false
}

/// `pattern` from [`BAPER_EXCLUDED`]: exact name, or a prefix when it ends with `*`.
fn baper_entry_matches(pattern: &str, entry: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => entry.starts_with(prefix),
        None => entry == pattern,
    }
}

fn parse_baperignore(content: &str) -> Vec<IgnoreRule> {
    let mut rules = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (negated, rest) = match line.strip_prefix('!') {
            Some(r) => (true, r.trim()),
            None => (false, line),
        };
        let (anchored, rest) = match rest.strip_prefix('/') {
            Some(r) => (true, r),
            None => (rest.contains('/'), rest),
        };
        let (dir_only, rest) = match rest.strip_suffix('/') {
            Some(r) => (true, r),
            None => (false, rest),
        };
        if !rest.is_empty() {
            rules.push(IgnoreRule { pattern: rest.to_string(), dir_only, negated, anchored });
        }
    }
    rules
}

impl IgnoreRule {
    fn matches(&self, full_path: &str, segs: &[&str]) -> bool {
        if self.dir_only {
            // Matches if any parent directory (or anchored prefix) matches the pattern.
            if self.anchored {
                return full_path.starts_with(&format!("{}/", self.pattern));
            }
            return segs[..segs.len().saturating_sub(1)].iter().any(|s| glob_match(&self.pattern, s));
        }
        if self.anchored {
            glob_match(&self.pattern, full_path)
        } else {
            let name = segs.last().copied().unwrap_or("");
            glob_match(&self.pattern, name) || glob_match(&self.pattern, full_path)
        }
    }
}

/// Simple glob matcher supporting `*`, `**`, and `?`.
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            while pi < p.len() && p[pi] == '*' {
                pi += 1;
            }
            star_p = Some(pi);
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_baper_layout_v2_rules() {
        let rules = SyncRules::default();
        assert!(rules.should_sync("notes/chapter-1.md", Some(1200)));
        assert!(rules.should_sync(".baper/project.toml", Some(400)));
        assert!(rules.should_sync(".baper/layout.toml", Some(40)));
        assert!(rules.should_sync(".baper/state/flashcards.json", Some(500)));
        assert!(rules.should_sync(".baper/state/pdf-highlights.json", Some(500)));
        assert!(rules.should_sync(".baper/templates/daily.md", Some(200)));
        assert!(rules.should_sync(".baper/packs/paper-kit/manifest.json", Some(200)));

        // Excluded by default
        assert!(!rules.should_sync(".baper/cache/index.bin", Some(100)));
        assert!(!rules.should_sync(".baper/cache/sync.json", Some(100)));
        assert!(!rules.should_sync(".baper/legacy-2026-12-01/learn.json", Some(100)));
        assert!(!rules.should_sync(".baper/ai/chats/c1.json", Some(100)));
        assert!(!rules.should_sync(".git/config", Some(100)));
        assert!(!rules.should_sync("node_modules/pkg/index.js", Some(100)));
        assert!(!rules.should_sync("notes/.tmp1234", Some(100)));
        assert!(!rules.should_sync(".DS_Store", Some(100)));

        // Opt-in AI sync enables .baper/ai/
        let with_ai = SyncRules { include_ai: true, ..Default::default() };
        assert!(with_ai.should_sync(".baper/ai/chats/c1.json", Some(100)));
        assert!(!with_ai.should_sync(".baper/cache/vectors.bin", Some(100)));
    }

    #[test]
    fn always_excluded_set_ignores_opt_in_settings() {
        for p in [
            ".git/config",
            "sub/.git/HEAD",
            ".baper/cache/x.bin",
            ".baper/legacy-2026-01-01/a.json",
            ".baper",
            "node_modules/a/index.js",
            "target/debug/app",
            "notes/.tmp123",
            "notes/.baper-rename-1",
            "Thumbs.db",
            ".DS_Store",
        ] {
            assert!(is_always_excluded(p), "{p} should be excluded");
        }
        for p in [
            "notes/a.md",
            ".baper/ai/chats/c1.json",
            ".baper/chats/c.json",
            ".baper/prompts.jsonl",
            ".baper/state/bookmarks.json",
            ".baper/project.toml",
            ".gitignore",
            "my.git/x.md",
        ] {
            assert!(!is_always_excluded(p), "{p} should not be hard-excluded");
        }
    }

    #[test]
    fn sync_rules_document_lists_the_hard_excluded_set() {
        let doc = SyncRulesDocument::current();
        let json = serde_json::to_value(&doc).unwrap();
        assert_eq!(json["version"], 1);
        assert_eq!(json["temp_prefixes"], serde_json::json!([".tmp", ".baper-rename-"]));
        assert_eq!(json["baper_excluded"], serde_json::json!(["cache", "legacy-*"]));
        assert!(doc.ignored_dirs.iter().any(|d| d == ".git"));
        assert!(doc.ignored_files.iter().any(|f| f == "thumbs.db"));
        assert!(baper_entry_matches("legacy-*", "legacy-2026"));
        assert!(!baper_entry_matches("cache", "cached"));
    }

    #[test]
    fn supports_baperignore_patterns_and_negation() {
        let rules = SyncRules::default().with_baperignore(
            "# skip large media\n\
             *.mp4\n\
             scratch/\n\
             !scratch/keep.md\n",
        );
        assert!(!rules.should_sync("videos/demo.mp4", Some(500)));
        assert!(!rules.should_sync("scratch/temp.md", Some(50)));
        assert!(rules.should_sync("scratch/keep.md", Some(50)));
        assert!(rules.should_sync("notes/demo.md", Some(50)));
    }
}
