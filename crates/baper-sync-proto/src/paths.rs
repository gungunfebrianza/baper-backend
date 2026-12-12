//! Cross-OS path canonicalization and validation (macOS NFD -> NFC, `/` separators,
//! Windows reserved names & forbidden characters, path traversal prevention).

use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

pub const MAX_PATH_BYTES: usize = 1024;
pub const MAX_SEGMENT_BYTES: usize = 255;
/// E2EE vaults store encrypted (base64url) path segments, which are much longer than
/// their plaintext names, so the server accepts longer paths there.
pub const E2EE_MAX_PATH_BYTES: usize = 4096;
pub const E2EE_MAX_SEGMENT_BYTES: usize = 1024;

const WINDOWS_RESERVED: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9", "lpt1", "lpt2",
    "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PathError {
    #[error("path cannot be empty")]
    Empty,
    #[error("path must be relative, not absolute")]
    Absolute,
    #[error("path exceeds maximum length ({0} bytes)")]
    TooLong(usize),
    #[error("path segment '{0}' is invalid or traverses outside the vault")]
    Traversal(String),
    #[error("path segment '{0}' contains characters disallowed on Windows/macOS/Linux")]
    InvalidChars(String),
    #[error("path segment '{0}' uses a reserved Windows device name")]
    WindowsReserved(String),
    #[error("path segment '{0}' cannot end with a space or dot on Windows")]
    TrailingDotOrSpace(String),
    #[error("path segment exceeds {0} bytes")]
    SegmentTooLong(usize),
}

/// Canonicalize a relative vault path across macOS, Windows, and Linux:
/// - converts `\` to `/`
/// - applies Unicode NFC normalization (so macOS NFD `Cafe\u{0301}.md` matches Linux/Windows NFC `Café.md`)
/// - rejects absolute paths, `..`, `.`, control characters, and Windows-unsafe names.
pub fn normalize_vault_path(raw: &str) -> Result<String, PathError> {
    normalize_vault_path_with_limits(raw, MAX_PATH_BYTES, MAX_SEGMENT_BYTES)
}

/// [`normalize_vault_path`] with the limits for an E2EE vault (longer cipher-text paths).
pub fn normalize_e2ee_vault_path(raw: &str) -> Result<String, PathError> {
    normalize_vault_path_with_limits(raw, E2EE_MAX_PATH_BYTES, E2EE_MAX_SEGMENT_BYTES)
}

/// [`normalize_vault_path`] with explicit total-path and per-segment byte limits.
pub fn normalize_vault_path_with_limits(
    raw: &str,
    max_path_bytes: usize,
    max_segment_bytes: usize,
) -> Result<String, PathError> {
    let nfc: String = raw.replace('\\', "/").nfc().collect();
    if nfc.is_empty() {
        return Err(PathError::Empty);
    }
    if nfc.starts_with('/') || (nfc.len() >= 2 && nfc.as_bytes()[1] == b':') {
        return Err(PathError::Absolute);
    }
    if nfc.ends_with('/') {
        return Err(PathError::Traversal(nfc));
    }
    if nfc.len() > max_path_bytes {
        return Err(PathError::TooLong(max_path_bytes));
    }

    let mut clean = Vec::new();
    for seg in nfc.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(PathError::Traversal(seg.to_string()));
        }
        if seg.len() > max_segment_bytes {
            return Err(PathError::SegmentTooLong(max_segment_bytes));
        }
        if seg.chars().any(|c| c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*')) {
            return Err(PathError::InvalidChars(seg.to_string()));
        }
        if seg.ends_with(' ') || seg.ends_with('.') {
            return Err(PathError::TrailingDotOrSpace(seg.to_string()));
        }
        let stem = seg.split('.').next().unwrap_or(seg).to_ascii_lowercase();
        if WINDOWS_RESERVED.contains(&stem.as_str()) {
            return Err(PathError::WindowsReserved(seg.to_string()));
        }
        clean.push(seg);
    }

    Ok(clean.join("/"))
}

/// Case-folded key used to detect case collisions (e.g. `Note.md` vs `note.md`)
/// across case-sensitive Linux and case-insensitive Windows/macOS filesystems.
pub fn case_fold_key(normalized: &str) -> String {
    normalized.to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_separators_and_macos_nfd_to_nfc() {
        let nfd = "folder\\Cafe\u{0301}.md";
        let got = normalize_vault_path(nfd).unwrap();
        assert_eq!(got, "folder/Caf\u{00e9}.md");
        assert_eq!(case_fold_key(&got), "folder/caf\u{00e9}.md");
    }

    #[test]
    fn rejects_traversal_and_windows_unsafe_names() {
        assert!(matches!(normalize_vault_path("../secret.md"), Err(PathError::Traversal(_))));
        assert!(matches!(normalize_vault_path("a/../b.md"), Err(PathError::Traversal(_))));
        assert!(matches!(normalize_vault_path("/etc/passwd"), Err(PathError::Absolute)));
        assert!(matches!(normalize_vault_path("C:\\notes\\a.md"), Err(PathError::Absolute)));
        assert!(matches!(normalize_vault_path("dir/CON.md"), Err(PathError::WindowsReserved(_))));
        assert!(matches!(normalize_vault_path("dir/bad:name.md"), Err(PathError::InvalidChars(_))));
        assert!(matches!(normalize_vault_path("dir/trailing."), Err(PathError::TrailingDotOrSpace(_))));
    }

    #[test]
    fn e2ee_paths_allow_longer_segments_and_paths() {
        let seg = "a".repeat(1000);
        assert_eq!(normalize_vault_path(&seg), Err(PathError::SegmentTooLong(MAX_SEGMENT_BYTES)));
        assert_eq!(normalize_e2ee_vault_path(&seg).unwrap(), seg);
        assert_eq!(
            normalize_e2ee_vault_path(&"b".repeat(1025)),
            Err(PathError::SegmentTooLong(E2EE_MAX_SEGMENT_BYTES))
        );

        let long = vec!["c".repeat(1000); 4].join("/");
        assert!(long.len() > MAX_PATH_BYTES && long.len() <= E2EE_MAX_PATH_BYTES);
        assert_eq!(normalize_vault_path(&long), Err(PathError::TooLong(MAX_PATH_BYTES)));
        assert_eq!(normalize_e2ee_vault_path(&long).unwrap(), long);
        let too_long = vec!["d".repeat(1000); 5].join("/");
        assert_eq!(normalize_e2ee_vault_path(&too_long), Err(PathError::TooLong(E2EE_MAX_PATH_BYTES)));
    }
}
