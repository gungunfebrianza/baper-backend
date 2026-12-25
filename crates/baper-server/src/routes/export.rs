//! True O(1)-RAM streaming portable vault export (`GET /v1/vaults/{id}/export?format=zip|tar.zst`).
//!
//! - `format=zip`: streams files chunk-by-chunk using PKZip Data Descriptors (`flag 0x0808`),
//!   incremental CRC-32, and ZIP64 extra fields for archives/files exceeding 4 GiB.
//! - `format=tar.zst`: pipes POSIX ustar + PAX (`'x'`) extended headers (supporting arbitrary
//!   path lengths > 100 bytes) directly through a streaming `zstd::stream::write::Encoder`
//!   into a bounded channel—never buffers the vault in RAM.

use crate::auth::{path_matches_prefix, verify_vault_role, ScopedAuth};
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
use chrono::{Datelike, Timelike};
use futures_util::StreamExt;
use rusqlite::OptionalExtension;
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
    ScopedAuth(auth): ScopedAuth,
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
    let scope_prefix = auth.path_prefix_restriction().map(str::to_string);

    let (vault_name, entries): (String, Vec<(String, String, i64, i64)>) = state
        .db
        .run_read(move |conn| {
            verify_vault_role(conn, &vault_id, &auth.user_id, VaultRole::Viewer)?;
            let name: String = conn.query_row("SELECT name FROM vaults WHERE id = ?1", [&vault_id], |r| r.get(0))?;
            let mut list: Vec<(String, String, i64, i64)> = if let Some(at) = q.at {
                let snap = manifest_at(conn, vault_id, at, false, "", None, prefix.as_deref())?;
                snap.files.into_iter().map(|f| (f.path, f.hash, f.size, f.mtime_ms)).collect()
            } else {
                let mut stmt = conn.prepare_cached(
                    "SELECT path, hash, size, mtime_ms FROM files WHERE vault_id = ?1 AND deleted = 0 ORDER BY path ASC",
                )?;
                let rows = stmt
                    .query_map([&vault_id], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                rows.into_iter()
                    .filter(|(p, _, _, _)| prefix.as_deref().is_none_or(|pref| p.starts_with(pref)))
                    .collect()
            };
            if let Some(ref sp) = scope_prefix {
                list.retain(|(p, _, _, _)| path_matches_prefix(p, sp));
            }
            Ok((name, list))
        })
        .await?;

    let safe_name: String = vault_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .take(64)
        .collect();
    let filename = format!("{}.{}", if safe_name.is_empty() { "vault" } else { &safe_name }, format);

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(8);
    let is_zip = format == "zip";

    if is_zip {
        tokio::spawn(async move {
            if let Err(e) = stream_zip(state, entries, tx.clone()).await {
                let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
            }
        });
    } else {
        // Streaming tar.zst runs chunk-by-chunk on a blocking thread with O(1) memory!
        tokio::task::spawn_blocking(move || {
            if let Err(e) = stream_tar_zst_blocking(state, entries, &tx) {
                let _ = tx.blocking_send(Err(std::io::Error::other(e.to_string())));
            }
        });
    }

    let stream = futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) });
    let mut resp = Response::new(Body::from_stream(stream));
    let ct = if is_zip { "application/zip" } else { "application/zstd" };
    resp.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static(ct));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"; filename*=UTF-8''{filename}")) {
        resp.headers_mut().insert(CONTENT_DISPOSITION, v);
    }
    Ok(resp)
}

fn ms_to_dos_time_date(mtime_ms: i64) -> (u16, u16) {
    let dt = chrono::DateTime::from_timestamp_millis(mtime_ms)
        .unwrap_or_else(|| chrono::DateTime::from_timestamp(315_532_800, 0).unwrap());
    let year = (dt.year().clamp(1980, 2107) - 1980) as u16;
    let month = dt.month().clamp(1, 12) as u16;
    let day = dt.day().clamp(1, 31) as u16;
    let hour = dt.hour().clamp(0, 23) as u16;
    let min = dt.minute().clamp(0, 59) as u16;
    let sec = (dt.second().clamp(0, 59) / 2) as u16;
    let dos_time = (hour << 11) | (min << 5) | sec;
    let dos_date = (year << 9) | (month << 5) | day;
    (dos_time, dos_date)
}

fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    crc
}

/// True O(1)-RAM streaming PKZip writer using Data Descriptors (`flag 0x0808`) and ZIP64
/// extra fields whenever sizes or offsets reach `u32::MAX`.
async fn stream_zip(
    state: AppState,
    entries: Vec<(String, String, i64, i64)>,
    tx: tokio::sync::mpsc::Sender<Result<bytes::Bytes, std::io::Error>>,
) -> AppResult<()> {
    struct CdEntry {
        name: Vec<u8>,
        crc: u32,
        size: u64,
        offset: u64,
        dos_time: u16,
        dos_date: u16,
    }
    let mut cd = Vec::with_capacity(entries.len());
    let mut offset: u64 = 0;

    for (path, hash, declared_size, mtime_ms) in entries {
        let name = path.as_bytes().to_vec();
        if name.len() > u16::MAX as usize {
            continue;
        }
        // Check inline micro-blob and S3 sync status first; hydrate from S3 if evicted locally.
        let h_c = hash.clone();
        let (inline, s3_synced): (Option<Vec<u8>>, bool) = state
            .db
            .run_read(move |c| {
                let s3: bool = c
                    .query_row("SELECT s3_synced != 0 FROM blobs WHERE hash = ?1", [&h_c], |r| r.get(0))
                    .optional()?
                    .unwrap_or(false);
                let inline = c
                    .query_row("SELECT data FROM blob_inline WHERE hash = ?1", [&h_c], |r| r.get(0))
                    .optional()?;
                Ok((inline, s3))
            })
            .await
            .unwrap_or((None, false));

        if inline.is_none() && !state.blobs.exists(&hash) && s3_synced {
            if let Some(ref s3) = state.s3 {
                let _ = s3.hydrate_to_store(&hash, &state.blobs).await;
            }
        }

        let (dos_time, dos_date) = ms_to_dos_time_date(mtime_ms);
        let use_zip64_entry = (declared_size.max(0) as u64) >= u64::from(u32::MAX);
        // PKWARE APPNOTE §4.3.9.2: include ZIP64 extra field in Local File Header whenever the
        // following Data Descriptor uses 64-bit sizes so unzippers parse the descriptor cleanly.
        let lfh_extra: &[u8] = if use_zip64_entry {
            &[0x01, 0x00, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        } else {
            &[]
        };

        let local_offset = offset;
        // Local File Header with bit 3 (0x0008 = data descriptor follows) + bit 11 (0x0800 = UTF-8).
        let mut hdr = Vec::with_capacity(30 + name.len() + lfh_extra.len());
        hdr.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        hdr.extend_from_slice(&(if use_zip64_entry { 45u16 } else { 20u16 }).to_le_bytes());
        hdr.extend_from_slice(&0x0808u16.to_le_bytes()); // UTF-8 + Data Descriptor
        hdr.extend_from_slice(&0u16.to_le_bytes()); // Method 0 = STORED
        hdr.extend_from_slice(&dos_time.to_le_bytes());
        hdr.extend_from_slice(&dos_date.to_le_bytes());
        hdr.extend_from_slice(&0u32.to_le_bytes()); // CRC in descriptor
        hdr.extend_from_slice(&0u32.to_le_bytes()); // Size in descriptor
        hdr.extend_from_slice(&0u32.to_le_bytes()); // Uncompressed size in descriptor
        hdr.extend_from_slice(&(name.len() as u16).to_le_bytes());
        hdr.extend_from_slice(&(lfh_extra.len() as u16).to_le_bytes());
        hdr.extend_from_slice(&name);
        hdr.extend_from_slice(lfh_extra);

        let mut crc = 0xFFFF_FFFFu32;
        let mut actual_size = 0u64;

        if let Some(data) = inline {
            offset += hdr.len() as u64;
            if tx.send(Ok(bytes::Bytes::from(hdr))).await.is_err() {
                return Ok(());
            }
            crc = crc32_update(crc, &data);
            actual_size = data.len() as u64;
            offset += actual_size;
            if !data.is_empty() && tx.send(Ok(bytes::Bytes::from(data))).await.is_err() {
                return Ok(());
            }
        } else {
            let stream = state.blobs.open_decompressed_stream(&hash).await?;
            tokio::pin!(stream);
            offset += hdr.len() as u64;
            if tx.send(Ok(bytes::Bytes::from(hdr))).await.is_err() {
                return Ok(());
            }
            while let Some(chunk) = stream.next().await {
                let bytes = chunk?;
                crc = crc32_update(crc, &bytes);
                actual_size += bytes.len() as u64;
                offset += bytes.len() as u64;
                if tx.send(Ok(bytes)).await.is_err() {
                    return Ok(());
                }
            }
        }
        crc = !crc;

        // Data Descriptor matches LFH ZIP64 mode (24-byte 64-bit if LFH had ZIP64 extra, else 16-byte).
        let mut dd = Vec::with_capacity(24);
        dd.extend_from_slice(&0x0807_4b50u32.to_le_bytes());
        dd.extend_from_slice(&crc.to_le_bytes());
        if use_zip64_entry {
            dd.extend_from_slice(&actual_size.to_le_bytes());
            dd.extend_from_slice(&actual_size.to_le_bytes());
        } else {
            dd.extend_from_slice(&(actual_size as u32).to_le_bytes());
            dd.extend_from_slice(&(actual_size as u32).to_le_bytes());
        }
        offset += dd.len() as u64;
        if tx.send(Ok(bytes::Bytes::from(dd))).await.is_err() {
            return Ok(());
        }
        cd.push(CdEntry { name, crc, size: actual_size, offset: local_offset, dos_time, dos_date });
    }

    let cd_start = offset;
    let mut cd_buf = Vec::new();
    let mut need_zip64 = cd.len() >= usize::from(u16::MAX) || cd_start >= u64::from(u32::MAX);
    for e in &cd {
        let mut extra = Vec::new();
        let size32 = if e.size >= u64::from(u32::MAX) {
            need_zip64 = true;
            u32::MAX
        } else {
            e.size as u32
        };
        let off32 = if e.offset >= u64::from(u32::MAX) {
            need_zip64 = true;
            u32::MAX
        } else {
            e.offset as u32
        };
        if size32 == u32::MAX || off32 == u32::MAX {
            let mut body = Vec::new();
            if size32 == u32::MAX {
                body.extend_from_slice(&e.size.to_le_bytes());
                body.extend_from_slice(&e.size.to_le_bytes());
            }
            if off32 == u32::MAX {
                body.extend_from_slice(&e.offset.to_le_bytes());
            }
            extra.extend_from_slice(&0x0001u16.to_le_bytes()); // ZIP64 extra field tag
            extra.extend_from_slice(&(body.len() as u16).to_le_bytes());
            extra.extend_from_slice(&body);
        }

        cd_buf.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd_buf.extend_from_slice(&45u16.to_le_bytes());
        cd_buf.extend_from_slice(&45u16.to_le_bytes());
        cd_buf.extend_from_slice(&0x0808u16.to_le_bytes());
        cd_buf.extend_from_slice(&0u16.to_le_bytes());
        cd_buf.extend_from_slice(&e.dos_time.to_le_bytes());
        cd_buf.extend_from_slice(&e.dos_date.to_le_bytes());
        cd_buf.extend_from_slice(&e.crc.to_le_bytes());
        cd_buf.extend_from_slice(&size32.to_le_bytes());
        cd_buf.extend_from_slice(&size32.to_le_bytes());
        cd_buf.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        cd_buf.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        cd_buf.extend_from_slice(&0u16.to_le_bytes());
        cd_buf.extend_from_slice(&0u16.to_le_bytes());
        cd_buf.extend_from_slice(&0u16.to_le_bytes());
        cd_buf.extend_from_slice(&0u32.to_le_bytes());
        cd_buf.extend_from_slice(&off32.to_le_bytes());
        cd_buf.extend_from_slice(&e.name);
        cd_buf.extend_from_slice(&extra);
    }
    let cd_size = cd_buf.len() as u64;
    if cd_size >= u64::from(u32::MAX) {
        need_zip64 = true;
    }
    if need_zip64 {
        let zip64_eocd_off = cd_start + cd_size;
        let total = cd.len() as u64;
        cd_buf.extend_from_slice(&0x0606_4b50u32.to_le_bytes()); // ZIP64 EOCD
        cd_buf.extend_from_slice(&44u64.to_le_bytes());
        cd_buf.extend_from_slice(&45u16.to_le_bytes());
        cd_buf.extend_from_slice(&45u16.to_le_bytes());
        cd_buf.extend_from_slice(&0u32.to_le_bytes());
        cd_buf.extend_from_slice(&0u32.to_le_bytes());
        cd_buf.extend_from_slice(&total.to_le_bytes());
        cd_buf.extend_from_slice(&total.to_le_bytes());
        cd_buf.extend_from_slice(&cd_size.to_le_bytes());
        cd_buf.extend_from_slice(&cd_start.to_le_bytes());
        // ZIP64 EOCD locator
        cd_buf.extend_from_slice(&0x0706_4b50u32.to_le_bytes());
        cd_buf.extend_from_slice(&0u32.to_le_bytes());
        cd_buf.extend_from_slice(&zip64_eocd_off.to_le_bytes());
        cd_buf.extend_from_slice(&1u32.to_le_bytes());
    }
    let count16 = cd.len().min(usize::from(u16::MAX)) as u16;
    cd_buf.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    cd_buf.extend_from_slice(&0u16.to_le_bytes());
    cd_buf.extend_from_slice(&0u16.to_le_bytes());
    cd_buf.extend_from_slice(&count16.to_le_bytes());
    cd_buf.extend_from_slice(&count16.to_le_bytes());
    cd_buf.extend_from_slice(&(cd_size.min(u64::from(u32::MAX)) as u32).to_le_bytes());
    cd_buf.extend_from_slice(&(cd_start.min(u64::from(u32::MAX)) as u32).to_le_bytes());
    cd_buf.extend_from_slice(&0u16.to_le_bytes());
    let _ = tx.send(Ok(bytes::Bytes::from(cd_buf))).await;
    Ok(())
}

/// Sink writing compressed zstd chunks directly into a bounded async channel (O(1) RAM).
struct ChannelWriter<'a> {
    tx: &'a tokio::sync::mpsc::Sender<Result<bytes::Bytes, std::io::Error>>,
    buf: Vec<u8>,
}

impl<'a> ChannelWriter<'a> {
    fn new(tx: &'a tokio::sync::mpsc::Sender<Result<bytes::Bytes, std::io::Error>>) -> Self {
        Self { tx, buf: Vec::with_capacity(64 * 1024) }
    }

    fn flush_chunk(&mut self) -> std::io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = std::mem::replace(&mut self.buf, Vec::with_capacity(64 * 1024));
        self.tx
            .blocking_send(Ok(bytes::Bytes::from(chunk)))
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "export client disconnected"))
    }
}

impl Write for ChannelWriter<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.buf.len() >= 64 * 1024 {
            self.flush_chunk()?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.flush_chunk()
    }
}

fn build_ustar_header(name: &str, size: u64, mtime_secs: i64, typeflag: u8) -> [u8; 512] {
    let mut hdr = [0u8; 512];
    let nb = name.as_bytes();
    let copy_len = nb.len().min(100);
    hdr[..copy_len].copy_from_slice(&nb[..copy_len]);
    hdr[100..108].copy_from_slice(b"0000644\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    let sz_oct = format!("{:011o}\0", size.min(0o77777777777));
    hdr[124..136].copy_from_slice(&sz_oct.as_bytes()[..12]);
    let mt_oct = format!("{:011o}\0", mtime_secs.max(0));
    hdr[136..148].copy_from_slice(&mt_oct.as_bytes()[..12]);
    hdr[148..156].copy_from_slice(b"        ");
    hdr[156] = typeflag;
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let ck_oct = format!("{cksum:06o}\0 ");
    hdr[148..156].copy_from_slice(&ck_oct.as_bytes()[..8]);
    hdr
}

fn format_pax_record(key: &str, value: &str) -> Vec<u8> {
    let body = format!(" {key}={value}\n");
    let mut len = body.len() + 1;
    loop {
        let candidate = format!("{len}{body}");
        if candidate.len() == len {
            return candidate.into_bytes();
        }
        len = candidate.len();
    }
}

/// True O(1)-RAM streaming POSIX ustar + PAX `.tar.zst` encoder.
fn stream_tar_zst_blocking(
    state: AppState,
    entries: Vec<(String, String, i64, i64)>,
    tx: &tokio::sync::mpsc::Sender<Result<bytes::Bytes, std::io::Error>>,
) -> AppResult<()> {
    let mut enc = zstd::stream::write::Encoder::new(ChannelWriter::new(tx), 3)?;
    let zeros = [0u8; 512];
    let mut buf = vec![0u8; 64 * 1024];

    for (path, hash, declared_size, mtime_ms) in entries {
        let (inline, s3_synced): (Option<Vec<u8>>, bool) = state
            .db
            .with_read_conn(|c| {
                let s3: bool = c
                    .query_row("SELECT s3_synced != 0 FROM blobs WHERE hash = ?1", [&hash], |r| r.get(0))
                    .optional()?
                    .unwrap_or(false);
                let inline = c
                    .query_row("SELECT data FROM blob_inline WHERE hash = ?1", [&hash], |r| r.get(0))
                    .optional()?;
                Ok((inline, s3))
            })
            .unwrap_or((None, false));

        if inline.is_none() && !state.blobs.exists(&hash) && s3_synced {
            if let Some(ref s3) = state.s3 {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let _ = handle.block_on(s3.hydrate_to_store(&hash, &state.blobs));
                }
            }
        }

        let size = if let Some(ref raw) = inline {
            raw.len() as u64
        } else {
            if !state.blobs.exists(&hash) {
                return Err(AppError::not_found(format!("export missing blob {hash} for {path}")));
            }
            declared_size.max(0) as u64
        };

        // Emit POSIX PAX extended header ('x') whenever path > 100 bytes or size exceeds octal ustar limit.
        if path.len() > 100 || size > 0o77777777777 {
            let mut pax = Vec::new();
            if path.len() > 100 {
                pax.extend_from_slice(&format_pax_record("path", &path));
            }
            if size > 0o77777777777 {
                pax.extend_from_slice(&format_pax_record("size", &size.to_string()));
            }
            let pax_hdr = build_ustar_header("PaxHeader", pax.len() as u64, mtime_ms / 1000, b'x');
            enc.write_all(&pax_hdr)?;
            enc.write_all(&pax)?;
            let pad = (512 - (pax.len() % 512)) % 512;
            if pad > 0 {
                enc.write_all(&zeros[..pad])?;
            }
        }

        let hdr = build_ustar_header(&path, size, mtime_ms / 1000, b'0');
        enc.write_all(&hdr)?;

        let mut written = 0u64;
        if let Some(raw) = inline {
            enc.write_all(&raw)?;
            written = raw.len() as u64;
        } else {
            let blob_path = state.blobs.blob_path(&hash)?;
            let mut reader = open_for_export(&state, &blob_path)?;
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                written += n as u64;
                if written > size {
                    return Err(AppError::internal(format!(
                        "tar export blob {hash} exceeded declared size {size}"
                    )));
                }
                enc.write_all(&buf[..n])?;
            }
        }
        if written != size {
            return Err(AppError::internal(format!(
                "tar export blob {hash} size mismatch: read {written} bytes, expected {size}"
            )));
        }
        let pad = (512 - ((written as usize) % 512)) % 512;
        if pad > 0 {
            enc.write_all(&zeros[..pad])?;
        }
    }
    enc.write_all(&zeros)?;
    enc.write_all(&zeros)?;
    let mut cw = enc.finish()?;
    cw.flush()?;
    Ok(())
}

fn open_for_export(state: &AppState, path: &std::path::Path) -> std::io::Result<Box<dyn std::io::Read>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path)?;
    let mut magic = [0u8; 4];
    let n = f.read(&mut magic)?;
    if n == 4 && &magic == crate::blobs::RAW_MAGIC {
        return Ok(Box::new(std::io::BufReader::with_capacity(64 * 1024, f)));
    }
    if n == 4 && &magic == crate::blobs::VIRTUAL_MAGIC {
        let mut raw = Vec::new();
        f.read_to_end(&mut raw)?;
        let chunks: Vec<baper_sync_proto::ChunkRef> =
            serde_json::from_slice(&raw).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        return Ok(Box::new(ChunkConcatReader { state: state.clone(), chunks, idx: 0, cur: None }));
    }
    f.seek(SeekFrom::Start(0))?;
    Ok(Box::new(zstd::stream::read::Decoder::new(f)?))
}

struct ChunkConcatReader {
    state: AppState,
    chunks: Vec<baper_sync_proto::ChunkRef>,
    idx: usize,
    cur: Option<Box<dyn std::io::Read>>,
}

impl std::io::Read for ChunkConcatReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.cur.is_none() {
                let Some(c) = self.chunks.get(self.idx) else { return Ok(0) };
                let p = self.state.blobs.root().join(&c.hash[..2]).join(format!("{}.zst", c.hash));
                if !p.is_file() {
                    if let Some(ref s3) = self.state.s3 {
                        if let Ok(handle) = tokio::runtime::Handle::try_current() {
                            let _ = handle.block_on(s3.hydrate_to_store(&c.hash, &self.state.blobs));
                        }
                    }
                }
                self.cur = Some(open_for_export(&self.state, &p)?);
            }
            let n = self.cur.as_mut().unwrap().read(buf)?;
            if n == 0 {
                self.cur = None;
                self.idx += 1;
                continue;
            }
            return Ok(n);
        }
    }
}
