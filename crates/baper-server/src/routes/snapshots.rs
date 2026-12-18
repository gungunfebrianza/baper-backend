use crate::auth::{verify_vault_role, AuthContext};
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
    auth: AuthContext,
    Path((vault_id, kind)): Path<(String, String)>,
) -> AppResult<Json<Option<SnapshotInfo>>> {
    let kind = validate_kind(&kind)?;
    let got = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            let row = conn
                .query_row(
                    "SELECT seq, model_id, blob_hash, size, updated_at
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

/// `PUT /v1/vaults/{id}/snapshots/{kind}` — publish an index or semantic cache snapshot blob (non-E2EE vaults).
pub async fn put_snapshot(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((vault_id, kind)): Path<(String, String)>,
    Json(req): Json<PutSnapshotRequest>,
) -> AppResult<Json<SnapshotInfo>> {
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
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Editor)?;
            let e2ee: bool = conn.query_row("SELECT e2ee != 0 FROM vaults WHERE id = ?1", [&vault_id], |r| r.get(0))?;
            if e2ee {
                return Err(AppError::bad_request(
                    "plaintext index/semantic snapshots are disabled on zero-knowledge E2EE vaults",
                ));
            }
            // The snapshot blob must be visible to this vault (uploaded to it), not merely stored.
            if !blob_available(conn, &blobs_store, &vault_id, &blob_hash)? {
                return Err(AppError::new(
                    ErrorCode::BlobNotUploaded,
                    "snapshot blob must be uploaded before registering snapshot",
                ));
            }
            conn.execute(
                "INSERT INTO vault_snapshots (vault_id, kind, seq, model_id, blob_hash, size, updated_by, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(vault_id, kind) DO UPDATE SET
                    seq = excluded.seq,
                    model_id = excluded.model_id,
                    blob_hash = excluded.blob_hash,
                    size = excluded.size,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at",
                params![
                    &vault_id,
                    kind,
                    req.seq,
                    req.model_id.trim(),
                    &blob_hash,
                    req.size.max(0),
                    &auth.device_id,
                    now
                ],
            )?;
            conn.execute(
                "UPDATE vault_blobs SET committed = 1 WHERE vault_id = ?1 AND hash = ?2 AND committed = 0",
                params![&vault_id, &blob_hash],
            )?;
            Ok(SnapshotInfo {
                vault_id,
                kind: kind.to_string(),
                seq: req.seq,
                model_id: req.model_id.trim().to_string(),
                blob_hash,
                size: req.size.max(0),
                updated_at: now,
            })
        })
        .await
        .context("put_snapshot: save snapshot")?;

    Ok(Json(saved))
}
