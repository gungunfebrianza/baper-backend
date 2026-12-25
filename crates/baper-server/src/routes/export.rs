//! Streaming portable vault export (`GET /v1/vaults/{id}/export?format=zip|tar.zst[&at=<ms>][&prefix=...]`).
//!
//! Streams live (or historical point-in-time) vault files directly out of CAS into either a
//! standards-compliant PKZip archive (CRC-32, Method 0 STORED, zero temp-disk bloat) or a
//! zstd-compressed POSIX ustar `.tar.zst` archive.

use crate::auth::{verify_vault_role, AuthContext};
use crate::db::now_ms;
use crate::error::{AppError, AppResult};
use crate::routes::sync::manifest_at;
use crate::state::AppState;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::HeaderValue;
use axum::response::Response;
use baper_sync_proto::VaultRole;
use serde::Deserialize;
use std::io::Write;

#[derive(Debug, Deserialize)]
pub struct ExportQuery {
    #[serde(default = "default_format")]
    pub format: String,
    pub at: Option<i64>,
    pub prefix: Option<String>,
}

fn default_format() -> String {
    "zip".into()
}

/// `GET /v1/vaults/{id}/export?format=zip|tar.zst[&at=<ms>][&prefix=...]`
pub async fn export_vault(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vault_id): Path<String>,
    Query(q): Query<ExportQuery>,
) -> AppResult<Response> {
    auth.check_scope(&vault_id, VaultRole::Viewer, q.prefix.as_deref())?;
    let format = q.format.trim().to_ascii_lowercase();
    if !matches!(format.as_str(), "zip" | "tar.zst") {
        return Err(AppError::bad_request("format must be 'zip' or 'tar.zst'"));
    }
    let retention_days = state.config.retention_days;
    if let Some(at) = q.at {
        let oldest = now_ms() - (retention_days as i64) * 24 * 3600 * 1000;
        if at < oldest {
            return Err(AppError::bad_request(format!(
                "`at` is older than the {retention_days}-day history retention"
            )));
        }
    }
    let prefix = q.prefix.map(|p| p.trim().trim_start_matches('/').to_string()).filter(|p| !p.is_empty());

    let (vault_name, entries): (String, Vec<(String, String, i64)>) = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            let name: String = conn.query_row("SELECT name FROM vaults WHERE id = ?1", [&vault_id], |r| r.get(0))?;
            let list = if let Some(at) = q.at {
                let snap = manifest_at(conn, vault_id, at, false, "", None, prefix.as_deref())?;
                snap.files.into_iter().map(|f| (f.path, f.hash, f.mtime_ms)).collect()
            } else {
                let mut stmt = conn.prepare_cached(
                    "SELECT path, hash, mtime_ms FROM files WHERE vault_id = ?1 AND deleted = 0 ORDER BY path ASC",
                )?;
                let rows = stmt
                    .query_map([&vault_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                rows.into_iter()
                    .filter(|(p, _, _)| prefix.as_deref().is_none_or(|pref| p.starts_with(pref)))
                    .collect()
            };
            Ok((name, list))
        })
        .await?;

    let safe_name: String = vault_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .take(64)
        .collect();
    let filename = format!("{}.{}", if safe_name.is_empty() { "vault" } else { &safe_name }, format);

    let blobs = state.blobs.clone();
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(8);
    let is_zip = format == "zip";

    tokio::spawn(async move {
        let res = if is_zip {
            stream_zip(blobs, entries, tx.clone()).await
        } else {
            stream_tar_zst(blobs, entries, tx.clone()).await
        };
        if let Err(e) = res {
            let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
        }
    });

    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    let mut resp = Response::new(Body::from_stream(stream));
    let ct = if is_zip { "application/zip" } else { "application/zstd" };
    resp.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static(ct));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        resp.headers_mut().insert(CONTENT_DISPOSITION, v);
    }
    Ok(resp)
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// Stream a valid PKZip 2.0 archive (Method 0 STORED + CRC-32) file-by-file.
async fn stream_zip(
    blobs: crate::blobs::BlobStore,
    entries: Vec<(String, String, i64)>,
    tx: tokio::sync::mpsc::Sender<Result<bytes::Bytes, std::io::Error>>,
) -> AppResult<()> {
    struct CdEntry {
        name: Vec<u8>,
        crc: u32,
        size: u32,
        offset: u32,
    }
    let mut cd = Vec::with_capacity(entries.len());
    let mut offset: u64 = 0;

    for (path, hash, _mtime_ms) in entries {
        let Ok(data) = blobs.get_bytes(&hash).await else { continue };
        let name = path.as_bytes().to_vec();
        if name.len() > u16::MAX as usize || data.len() > u32::MAX as usize || offset > u32::MAX as u64 {
            continue;
        }
        let crc = crc32(&data);
        let sz = data.len() as u32;
        let local_offset = offset as u32;

        let mut hdr = Vec::with_capacity(30 + name.len());
        hdr.extend_from_slice(&0x0403_4b50u32.to_le_bytes()); // Local file header signature
        hdr.extend_from_slice(&20u16.to_le_bytes()); // Version needed (2.0)
        hdr.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        hdr.extend_from_slice(&0u16.to_le_bytes()); // Method 0 = STORED
        hdr.extend_from_slice(&0u16.to_le_bytes()); // Mod time
        hdr.extend_from_slice(&0u16.to_le_bytes()); // Mod date
        hdr.extend_from_slice(&crc.to_le_bytes());
        hdr.extend_from_slice(&sz.to_le_bytes());
        hdr.extend_from_slice(&sz.to_le_bytes());
        hdr.extend_from_slice(&(name.len() as u16).to_le_bytes());
        hdr.extend_from_slice(&0u16.to_le_bytes()); // Extra len
        hdr.extend_from_slice(&name);

        offset += hdr.len() as u64 + data.len() as u64;
        if tx.send(Ok(bytes::Bytes::from(hdr))).await.is_err() {
            return Ok(());
        }
        if !data.is_empty() && tx.send(Ok(bytes::Bytes::from(data))).await.is_err() {
            return Ok(());
        }
        cd.push(CdEntry { name, crc, size: sz, offset: local_offset });
    }

    let cd_start = offset as u32;
    let mut cd_buf = Vec::new();
    for e in &cd {
        cd_buf.extend_from_slice(&0x0201_4b50u32.to_le_bytes()); // Central dir header
        cd_buf.extend_from_slice(&20u16.to_le_bytes()); // Version made by
        cd_buf.extend_from_slice(&20u16.to_le_bytes()); // Version needed
        cd_buf.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8
        cd_buf.extend_from_slice(&0u16.to_le_bytes()); // STORED
        cd_buf.extend_from_slice(&0u16.to_le_bytes());
        cd_buf.extend_from_slice(&0u16.to_le_bytes());
        cd_buf.extend_from_slice(&e.crc.to_le_bytes());
        cd_buf.extend_from_slice(&e.size.to_le_bytes());
        cd_buf.extend_from_slice(&e.size.to_le_bytes());
        cd_buf.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        cd_buf.extend_from_slice(&0u16.to_le_bytes());
        cd_buf.extend_from_slice(&0u16.to_le_bytes());
        cd_buf.extend_from_slice(&0u16.to_le_bytes());
        cd_buf.extend_from_slice(&0u16.to_le_bytes());
        cd_buf.extend_from_slice(&0u32.to_le_bytes());
        cd_buf.extend_from_slice(&e.offset.to_le_bytes());
        cd_buf.extend_from_slice(&e.name);
    }
    let cd_size = cd_buf.len() as u32;
    let count = cd.len().min(u16::MAX as usize) as u16;
    cd_buf.extend_from_slice(&0x0605_4b50u32.to_le_bytes()); // End of central directory
    cd_buf.extend_from_slice(&0u16.to_le_bytes());
    cd_buf.extend_from_slice(&0u16.to_le_bytes());
    cd_buf.extend_from_slice(&count.to_le_bytes());
    cd_buf.extend_from_slice(&count.to_le_bytes());
    cd_buf.extend_from_slice(&cd_size.to_le_bytes());
    cd_buf.extend_from_slice(&cd_start.to_le_bytes());
    cd_buf.extend_from_slice(&0u16.to_le_bytes());
    let _ = tx.send(Ok(bytes::Bytes::from(cd_buf))).await;
    Ok(())
}

/// Stream a POSIX ustar tar archive compressed with zstd.
async fn stream_tar_zst(
    blobs: crate::blobs::BlobStore,
    entries: Vec<(String, String, i64)>,
    tx: tokio::sync::mpsc::Sender<Result<bytes::Bytes, std::io::Error>>,
) -> AppResult<()> {
    let mut tar_bytes = Vec::new();
    for (path, hash, mtime_ms) in entries {
        let Ok(data) = blobs.get_bytes(&hash).await else { continue };
        let mut hdr = [0u8; 512];
        let name_bytes = path.as_bytes();
        let copy_len = name_bytes.len().min(100);
        hdr[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let sz_oct = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(&sz_oct.as_bytes()[..12]);
        let mt_oct = format!("{:011o}\0", (mtime_ms / 1000).max(0));
        hdr[136..148].copy_from_slice(&mt_oct.as_bytes()[..12]);
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let ck_oct = format!("{cksum:06o}\0 ");
        hdr[148..156].copy_from_slice(&ck_oct.as_bytes()[..8]);

        tar_bytes.extend_from_slice(&hdr);
        tar_bytes.extend_from_slice(&data);
        let pad = (512 - (data.len() % 512)) % 512;
        if pad > 0 {
            tar_bytes.resize(tar_bytes.len() + pad, 0);
        }
    }
    tar_bytes.resize(tar_bytes.len() + 1024, 0); // Two 512-byte EOF blocks
    let compressed = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<u8>> {
        let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 3)?;
        enc.write_all(&tar_bytes)?;
        enc.finish()
    })
    .await??;
    let _ = tx.send(Ok(bytes::Bytes::from(compressed))).await;
    Ok(())
}
