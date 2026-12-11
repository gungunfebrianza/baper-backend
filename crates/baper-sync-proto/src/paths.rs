//! Cross-OS path canonicalization and validation (macOS NFD -> NFC, `/` separators,
//! Windows reserved names & forbidden characters, path traversal prevention).

use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

pub const MAX_PATH_BYTES: usize = 1024;
pub const MAX_SEGMENT_BYTES: usize = 255;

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
    #[error("path exceeds maximum length ({MAX_PATH_BYTES} bytes)")]
    TooLong,
    #[error("path segment '{0}' is invalid or traverses outside the vault")]
    Traversal(String),
    #[error("path segment '{0}' contains characters disallowed on Windows/macOS/Linux")]
    InvalidChars(String),
    #[error("path segment '{0}' uses a reserved Windows device name")]
    WindowsReserved(String),
    #[error("path segment '{0}' cannot end with a space or dot on Windows")]
    TrailingDotOrSpace(String),
    #[error("path segment exceeds {MAX_SEGMENT_BYTES} bytes")]
    SegmentTooLong,
}

/// Canonicalize a relative vault path across macOS, Windows, and Linux:
/// - converts `\` to `/`
/// - applies Unicode NFC normalization (so macOS NFD `Cafe\u{0301}.md` matches Linux/Windows NFC `Café.md`)
/// - rejects absolute paths, `..`, `.`, control characters, and Windows-unsafe names.
pub fn normalize_vault_path(raw: &str) -> Result<String, PathError> {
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
    if nfc.len() > MAX_PATH_BYTES {
        return Err(PathError::TooLong);
    }

    let mut clean = Vec::new();
    for seg in nfc.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(PathError::Traversal(seg.to_string()));
        }
        if seg.len() > MAX_SEGMENT_BYTES {
            return Err(PathError::SegmentTooLong);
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
}
