# Baper Backend — Self-Hosted Cloud Sync for Baper

A fast, single-binary Rust sync server designed to run on a small Linux VPS so Baper on **macOS, Windows, and Linux** stays synchronized automatically while remaining 100% local-first.

## Highlights
- **Single binary**: Axum + Tokio HTTP/WebSocket API + SQLite (WAL mode) + zstd Content-Addressed Storage (CAS).
- **Cursor-based delta sync**: Devices fetch only changes since their last `seq` (`GET /v1/vaults/{id}/changes?since=N`).
- **Deduplicated streaming blobs**: SHA-256 verification, immutable ETags, and zero re-uploads on renames/moves.
- **Optimistic concurrency**: Atomic batch commits check `base_rev` and return `409 Conflict` instead of silently overwriting.
- **Real-time WebSocket push (`/v1/ws`)**: Instant sync across your Mac, PC, and Linux machines.
- **Baper Layout v2 aware**: Syncs notes, assets, PDFs, `.baper/state/*`, `.baper/templates/`, `.baper/packs/`, opt-in `.baper/ai/`, and excludes `.baper/cache/`, `.git/`, and build directories.
- **Optional Zero-Knowledge E2EE**: Client-side Argon2id + XChaCha20-Poly1305 encryption of filenames and file contents.
- **Server-side revision history & 30-day trash**: Restore deleted or overwritten files from any machine.

---

## Quick Start (Docker Compose + Auto-HTTPS on a VPS)

1. Point a domain (e.g., `sync.yourdomain.com`) to your VPS IP.
2. Edit `deploy/Caddyfile` with your domain name.
3. Start the stack:
   ```bash
   cd deploy
   docker compose up -d --build
   ```
4. Create your first user via CLI:
   ```bash
   docker compose exec baper-backend baper-backend user add you@example.com --password "a-strong-passphrase"
   ```
5. In **Baper** (macOS, Windows, or Linux), open **Settings → Cloud Sync**, enter `https://sync.yourdomain.com`, sign in, and link your project folder to a cloud vault.

---

## Bare-Metal Linux VPS (`systemd`)

```bash
cargo build --release --bin baper-backend
sudo install -m 755 target/release/baper-backend /usr/local/bin/baper-backend
sudo useradd --system --create-home --home-dir /var/lib/baper-backend --shell /usr/sbin/nologin baper
sudo mkdir -p /etc/baper-backend
sudo cp config.example.toml /etc/baper-backend/config.toml
sudo cp deploy/baper-backend.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now baper-backend
```

## Admin CLI Commands

```bash
# Users & devices
baper-backend --config /etc/baper-backend/config.toml user add you@example.com --password "secretpass"
baper-backend --config /etc/baper-backend/config.toml user passwd you@example.com --password "newpass"
baper-backend --config /etc/baper-backend/config.toml user revoke you@example.com
baper-backend --config /etc/baper-backend/config.toml user list
# Delete an account (dry run without --yes). Refuses if the user is the sole owner of a vault
# unless --purge-vaults; co-owned vaults are transferred to the other owner.
baper-backend --config /etc/baper-backend/config.toml user delete you@example.com --yes [--purge-vaults]

# Maintenance (safe to run via cron while server is live)
baper-backend --config /etc/baper-backend/config.toml gc --dry-run
baper-backend --config /etc/baper-backend/config.toml gc
baper-backend --config /etc/baper-backend/config.toml backup --out /var/backups/baper [--keep 7]
```

## Environment Variables

Every setting can be given in the TOML file (see `config.example.toml`); these env vars override it.

| Variable | Default | Purpose |
|---|---|---|
| `BAPER_CONFIG` | – | Path to the TOML config file |
| `BAPER_BIND` | `127.0.0.1:8787` | Listen address |
| `BAPER_DATA_DIR` | `./data` | SQLite DB + blob store |
| `BAPER_MAX_BLOB_BYTES` | `104857600` | Max single file size |
| `BAPER_RETENTION_DAYS` | `30` | History / trash retention before GC |
| `BAPER_AUTO_GC_HOURS` | `24` | Background GC interval (0 = off) |
| `BAPER_AUTO_BACKUP_HOURS` | `0` | Background online backup interval (0 = off) |
| `BAPER_BACKUP_DIR` | `<data_dir>/backups` | Backup output dir; use a different disk/volume |
| `BAPER_BACKUP_KEEP` | `7` | Keep only the newest N automatic backups (0 = all) |
| `BAPER_BACKUP_COMMAND` | – | Shell command run after each automatic backup (e.g. offsite upload); gets the `.db` and manifest paths as `$1`/`$2` (appended if not referenced) and in `BAPER_BACKUP_FILE`/`BAPER_BACKUP_MANIFEST`. Failures are logged, never fatal; 6 h timeout |
| `BAPER_METRICS_TOKEN` | – | Enables `GET /metrics` (Prometheus text) for `Authorization: Bearer <token>`; 404 when unset |
| `BAPER_MAX_BLOCKING_THREADS` | `16` | Tokio blocking-pool cap (SQLite, Argon2, zstd) |
| `BAPER_CORS_ORIGINS` | `*` | Allowed CORS origins |
| `BAPER_LOG_JSON` | `false` | JSON logs |
| `MALLOC_ARENA_MAX` | – | Set to `2` in Docker; only matters if built without the default `mimalloc` feature |

## Rate Limiting & Sign-in Protection

- All requests: token bucket per client IP (`rate_limit_per_sec` / `rate_limit_burst`). The key is the
  first `X-Forwarded-For` entry (the reverse proxy must overwrite it, e.g. nginx
  `proxy_set_header X-Forwarded-For $remote_addr;`), falling back to the TCP peer address.
- Every `429` carries `Retry-After: <seconds>` and `{"code":"rate_limited"}`.
- `/v1/auth/login`, `/v1/auth/register` (invite) and `/v1/auth/password` (current-password check)
  count failures in memory: 5 per (email, IP) within 15 min lock that pair, 20 per IP lock the IP,
  50 per email from all IPs lock the email everywhere except for (email, IP) pairs that signed in
  successfully before. Lockouts start at 5 min and double up to 1 h; a success resets the pair.
  All thresholds are `login_*` settings in the TOML config.

## Metrics

With `BAPER_METRICS_TOKEN` set, `GET /metrics` exposes `baper_http_requests_total{method,status}`
(status class), `baper_http_rate_limited_total`, `baper_http_request_bytes_total`,
`baper_http_response_bytes_total`, `baper_login_failures_total`, `baper_login_lockouts_total`,
`baper_login_blocked_total`, `baper_ws_connections`, `baper_uptime_seconds`, `baper_build_info` and
(Linux) `process_resident_memory_bytes`.

```bash
curl -H "Authorization: Bearer $BAPER_METRICS_TOKEN" https://sync.yourdomain.com/metrics
```
