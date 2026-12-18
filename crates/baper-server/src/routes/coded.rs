//! Protocol-2 errors that carry extra body fields (`path_excluded`, `offset_mismatch`).
//! They are ordinary [`AppError`]s; these helpers only fix their code, message and fields.

use crate::error::{AppError, ErrorCode};

/// 400 `path_excluded`: the path is in the set no client ever syncs.
pub fn path_excluded(path: &str) -> AppError {
    AppError::new(ErrorCode::PathExcluded, format!("'{path}' is in a folder or file type that is never synced"))
        .with("path", path)
}

/// 409 `offset_mismatch` carrying the server's current upload offset.
pub fn offset_mismatch(current: i64) -> AppError {
    AppError::new(ErrorCode::OffsetMismatch, format!("upload offset mismatch; the server has {current} bytes"))
        .with("offset", current)
}
