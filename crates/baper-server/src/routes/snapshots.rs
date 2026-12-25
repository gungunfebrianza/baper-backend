use crate::auth::{verify_vault_role, ScopedAuth};
use crate::db::now_ms;
use crate::error::{AppError, AppResult, ErrorCode, ResultExt};
use crate::routes::blobs::blob_available;
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::Json;
use baper_sync_proto::{is_valid_sha256, PutSnapshotRequest, SnapshotInfo, VaultRole};
use rusqlite::{params, OptionalExtension};

fn validate_kind(kind: &str) -> AppResult<&'static str> {
    match kind {
        "index" => Ok("index"),
        "semantic" => Ok("semantic"),
        _ => Err(AppError::bad_request("snapshot kind must be 'index' or 'semantic'")),
    }
}

/// `GET /v1/vaults/{id}/snapshots/{kind}` — fetch latest pre-built index or semantic embedding snapshot metadata.
pub async fn get_snapshot(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path((vault_id, kind)): Path<(String, String)>,
) -> AppResult<Json<Option<SnapshotInfo>>> {
    auth.check_scope(&vault_id, VaultRole::Viewer, None)?;
    if auth.path_prefix_restriction().is_some() {
        return Err(AppError::forbidden("path-scoped API token cannot access vault-wide snapshots"));
    }
    let kind = validate_kind(&kind)?;
    let got = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            let row = conn
                .query_row(
                    "SELECT seq, model_id, blob_hash, size, updated_at, encrypted
                     FROM vault_snapshots
                     WHERE vault_id = ?1 AND kind = ?2",
                    params![&vault_id, kind],
                    |r| {
                        Ok(SnapshotInfo {
                            vault_id: vault_id.clone(),
                            kind: kind.to_string(),
                            seq: r.get(0)?,
                            model_id: r.get(1)?,
                            blob_hash: r.get(2)?,
                            size: r.get(3)?,
                            updated_at: r.get(4)?,
                            encrypted: r.get::<_, i64>(5)? != 0,
                        })
                    },
                )
                .optional()?;
            Ok(row)
        })
        .await
        .context("get_snapshot: load snapshot")?;
    Ok(Json(got))
}

/// `PUT /v1/vaults/{id}/snapshots/{kind}` — publish an index or semantic cache snapshot blob.
/// E2EE vaults accept client-encrypted snapshots (`encrypted: true`) and reject plaintext ones.
pub async fn put_snapshot(
    State(state): State<AppState>,
    ScopedAuth(auth): ScopedAuth,
    Path((vault_id, kind)): Path<(String, String)>,
    Json(req): Json<PutSnapshotRequest>,
) -> AppResult<Json<SnapshotInfo>> {
    auth.check_scope(&vault_id, VaultRole::Editor, None)?;
    if auth.path_prefix_restriction().is_some() {
        return Err(AppError::forbidden("path-scoped API token cannot publish vault-wide snapshots"));
    }
    let kind = validate_kind(&kind)?;
    let blob_hash = req.blob_hash.trim().to_lowercase();
    if !is_valid_sha256(&blob_hash) {
        return Err(AppError::bad_request("invalid snapshot blob_hash"));
    }
    let now = now_ms();
    let blobs_store = state.blobs.clone();

    let saved = state
        .db
        .run(move |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            verify_vault_role(&tx, &vault_id, &auth.user_id, VaultRole::Editor)?;
            let e2ee: bool = tx.query_row("SELECT e2ee != 0 FROM vaults WHERE id = ?1", [&vault_id], |r| r.get(0))?;
            if e2ee && !req.encrypted {
                return Err(AppError::bad_request(
                    "plaintext index/semantic snapshots are disabled on zero-knowledge E2EE vaults (set encrypted: true for client-encrypted snapshots)",
                ));
            }
            if !blob_available(&tx, &blobs_store, &vault_id, &blob_hash)? {
                return Err(AppError::new(
                    ErrorCode::BlobNotUploaded,
                    "snapshot blob must be uploaded before registering snapshot",
                ));
            }
            // Authoritative blob size verification.
            let actual_size: i64 =
                tx.query_row("SELECT raw_size FROM blobs WHERE hash = ?1", [&blob_hash], |r| r.get(0))?;
            if req.size != actual_size {
                return Err(AppError::bad_request(format!(
                    "snapshot size {} does not match stored blob size {actual_size}",
                    req.size
                )));
            }
            // Reject regressive seq overwrites from stale devices.
            let prev_seq: Option<i64> = tx
                .query_row(
                    "SELECT seq FROM vault_snapshots WHERE vault_id = ?1 AND kind = ?2",
                    params![&vault_id, kind],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(prev) = prev_seq {
                if req.seq < prev {
                    return Err(AppError::conflict(format!(
                        "snapshot seq {} is older than current seq {prev}",
                        req.seq
                    )));
                }
            }
            tx.execute(
                "INSERT INTO vault_snapshots (vault_id, kind, seq, model_id, blob_hash, size, updated_by, updated_at, encrypted)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(vault_id, kind) DO UPDATE SET
                    seq = excluded.seq,
                    model_id = excluded.model_id,
                    blob_hash = excluded.blob_hash,
                    size = excluded.size,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at,
                    encrypted = excluded.encrypted",
                params![
                    &vault_id,
                    kind,
                    req.seq,
                    req.model_id.trim(),
                    &blob_hash,
                    actual_size,
                    &auth.device_id,
                    now,
                    i64::from(req.encrypted),
                ],
            )?;
            tx.execute(
                "UPDATE vault_blobs SET committed = 1 WHERE vault_id = ?1 AND hash = ?2 AND committed = 0",
                params![&vault_id, &blob_hash],
            )?;
            tx.commit()?;
            Ok(SnapshotInfo {
                vault_id,
                kind: kind.to_string(),
                seq: req.seq,
                model_id: req.model_id.trim().to_string(),
                blob_hash,
                size: actual_size,
                updated_at: now,
                encrypted: req.encrypted,
            })
        })
        .await
        .context("put_snapshot: save snapshot")?;

    Ok(Json(saved))
}
