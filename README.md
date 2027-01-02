<p align="center">
  <img src="docs/assets/readme-banner.svg" alt="baper-backend: your notes stay on your computers, and your own server keeps them in step" width="100%">
</p>

<p align="center">
  <a href="https://github.com/gungunfebrianza/baper-backend/actions/workflows/release.yml"><img src="https://github.com/gungunfebrianza/baper-backend/actions/workflows/release.yml/badge.svg?branch=main" alt="Build status"></a>
  <img src="https://img.shields.io/badge/Rust-single_binary-ee7b5c" alt="Rust, single binary">
  <img src="https://img.shields.io/badge/SQLite-no_separate_database-3b7c6b" alt="SQLite, no separate database">
  <img src="https://img.shields.io/badge/E2EE-optional-f4b73f" alt="Optional end-to-end encryption">
</p>

<p align="center">
  <a href="#quick-start"><b>Quick start</b></a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#encryption">Encryption</a> ·
  <a href="#environment-variables">Settings</a> ·
  <a href="deploy/RUNBOOK.md">Runbook</a> ·
  <a href="docs/blog/README.md">Blog</a>
</p>

# Baper Backend: self-hosted cloud sync for Baper

A single Rust binary that keeps Baper in sync across **macOS, Windows, and Linux**. It runs on a
small Linux VPS that you control. Your files stay on your computers, so you can keep working offline.

## Why you might like it

| | |
|---|---|
| **One program to run** | HTTP API, WebSocket, SQLite database, and file store in one binary. Nothing else to install except an HTTPS proxy. |
| **Small syncs** | Devices ask for changes since their last sequence number. Renaming or moving a file uploads nothing again in a standard vault. |
| **No silent overwrites** | A commit made from an outdated revision gets `409 Conflict`, and the app merges instead of replacing. |
| **Live updates** | Other devices hear about a change over WebSocket (`/v1/ws`). |
| **Undo built in** | 30 days of history and trash by default, and a view of the vault at an earlier time. |
| **Checks its own files** | Every upload is verified by SHA-256. A background scrubber re-checks stored files and quarantines damaged ones. |
| **Private if you want it** | Optional end-to-end encryption hides file contents and names from the server. |
| **Yours to take away** | Export as ZIP64 or `.tar.zst`, scheduled backups, and a restore drill that proves they work. |

## How it works

```mermaid
flowchart LR
    A["Baper on Mac"] <--> P
    B["Baper on Windows"] <--> P
    C["Baper on Linux"] <--> P
    P["HTTPS proxy"] <--> S["baper-backend"]
    S --> DB[("SQLite<br/>accounts, history, revisions")]
    S --> BL[("Blob store<br/>file contents, by SHA-256")]
    BL -. optional .-> S3[("S3 / R2 / B2")]
```

1. **Ask:** a device requests the changes since the last sequence number it saw.
2. **Upload:** it sends only the file contents the vault does not have.
3. **Commit:** a batch of changes is applied completely or not at all.
4. **Notify:** the other devices are told, and fetch the change.

Git data, caches, and build folders are never synced. AI chats are synced only if you opt in.

---

## Quick Start

**Docker Compose with automatic HTTPS, on a VPS**

1. Point a domain (e.g., `sync.yourdomain.com`) to your VPS IP.
2. Edit `deploy/Caddyfile` with your domain name.
3. Start the stack:
   ```bash
   cd deploy
   docker compose up -d --build
   ```
4. Create your first user:
   ```bash
   # Type the password, then Enter (it is shown while you type).
   docker compose exec baper-backend baper-backend user add you@example.com
   ```
5. In **Baper**, open **Settings → Cloud Sync**, enter `https://sync.yourdomain.com`, sign in, and link your project folder to a vault.

> [!IMPORTANT]
> Want end-to-end encryption? Choose it **when you create the vault**. An existing vault cannot be converted.

## Encryption

| | Standard vault | End-to-end encrypted vault |
|---|---|---|
| Connection | HTTPS | HTTPS |
| Can the server read file contents and names? | Yes | **No** |
| Still visible to the server | Everything in the vault | Vault name, approximate sizes, times, devices |
| If you forget the passphrase | There is none | Only the Recovery Key can help |

Files are encrypted on your computer with XChaCha20-Poly1305, using a key made from your passphrase with Argon2id.
The server never receives the passphrase or the key. Full explanation, including the limits:
[How Baper vaults and encryption work](docs/blog/2027-01-02-1113-blog-how-baper-vaults-and-encryption-work-from-client-to-backend.md).

## Documentation

| Read this | To |
|---|---|
| [Deployment guide](deploy/README.md) | Choose a compose file and configure it |
| [Runbook](deploy/RUNBOOK.md) | Deploy, roll back, back up, restore, and monitor |
| [Engineering blog](docs/blog/README.md) | Learn how sync, storage, and security work |
| [Architecture](ARCHITECTURE.md) | Find your way around the code |
| [Features](FEATURES.md) | See what exists and how it was verified |
| [Known issues](EXTERNALITIES.md) | See open risks and technical debt |

The rest of this page is reference. Open the section you need.

---

## Bare-Metal Linux VPS (`systemd`)

<details>
<summary><b>Install without Docker</b></summary>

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

</details>

## Admin CLI Commands

<details>
<summary><b>Show all commands</b></summary>

```bash
# Users & devices
baper-backend --config /etc/baper-backend/config.toml user add you@example.com
baper-backend --config /etc/baper-backend/config.toml user passwd you@example.com
# Both read the password from the first line of standard input. In scripts: `... < password-file`.
# `--password <text>` still works, but other users of the machine can see it in the process list.
baper-backend --config /etc/baper-backend/config.toml user revoke you@example.com
baper-backend --config /etc/baper-backend/config.toml user list
# Delete an account (dry run without --yes). Refuses if the user is the sole owner of a vault
# unless --purge-vaults; co-owned vaults are transferred to the other owner.
baper-backend --config /etc/baper-backend/config.toml user delete you@example.com --yes [--purge-vaults]
# Forgotten password without email: print a one-time reset token (30 min) the user enters
# in the app ("Forgot password"); confirming it signs out all of the user's devices.
baper-backend --config /etc/baper-backend/config.toml user reset-password you@example.com
# Lost authenticator and recovery codes: turn two-factor authentication off.
baper-backend --config /etc/baper-backend/config.toml user disable2fa you@example.com

# Diagnostics, secret rotation & maintenance (safe to run via cron while server is live)
baper-backend --config /etc/baper-backend/config.toml doctor [--json]
baper-backend --config /etc/baper-backend/config.toml status [--json]
baper-backend --config /etc/baper-backend/config.toml rekey-secrets [--dry-run] [--json]
baper-backend --config /etc/baper-backend/config.toml gc [--dry-run]
baper-backend --config /etc/baper-backend/config.toml backup --out /var/backups/baper [--keep 7] [--dry-run] [--no-blobs] [--hook]
# Prove a backup restores: integrity_check, foreign keys, every referenced blob present (and intact)
baper-backend restore-drill --from /var/backups/baper --verify-blobs [--into /new/data-dir]
# Before rolling back across major versions: materialize BVIR/inline blobs or rewrite BRAW as zstd
baper-backend --config /etc/baper-backend/config.toml blobs materialize-virtual --dry-run|--apply [--json]
baper-backend --config /etc/baper-backend/config.toml blobs downgrade-raw --dry-run|--apply
# Re-hash every blob against its SHA-256; corrupt ones move to blobs/.quarantine/ (clients re-upload)
baper-backend --config /etc/baper-backend/config.toml blobs scrub [--dry-run] [--limit N]
# Tombstone .git/, node_modules/, .baper/cache/, temp/junk files old clients uploaded (non-E2EE vaults)
baper-backend --config /etc/baper-backend/config.toml purge-excluded [--vault <id>] [--dry-run]
# Accounts & invites
baper-backend --config /etc/baper-backend/config.toml user quota you@example.com --quota-mb 2048
baper-backend --config /etc/baper-backend/config.toml user suspend|unsuspend you@example.com
baper-backend --config /etc/baper-backend/config.toml invite create [--email you@example.com] [--quota-mb 2048]
```

Operations (deploying prebuilt images, rollback, offsite backups, restore drills, monitoring,
SSH hardening): [`deploy/RUNBOOK.md`](deploy/RUNBOOK.md).

</details>

## Environment Variables

<details>
<summary><b>Show all settings</b></summary>

Every setting can be given in the TOML file (see `config.example.toml`); these env vars override it.
The variable is always `BAPER_` plus the TOML name in capitals. A value that cannot be read (for example
`BAPER_RETENTION_DAYS=30d`) stops the command with exit code 2 and names the variable. Blank means "not set",
except for the comma-separated lists (`BAPER_CORS_ORIGINS`, `BAPER_METRICS_ALLOW`, `BAPER_TRUSTED_PROXIES`,
`BAPER_PREVIOUS_SECRET_KEYS`, `BAPER_ADMIN_ALLOW`), where it means an empty list.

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
| `BAPER_BACKUP_BLOBS` | `true` | Copy new blob files into `<backup dir>/blobs/` with each backup (incremental, content-addressed) |
| `BAPER_ALERT_WEBHOOK` | – | URL that gets a JSON POST (`event`, `message`, `text`) when a backup, its integrity check or a restore drill fails, or the scrubber finds a corrupt blob (`blob_corrupt`) |
| `BAPER_SCRUB_BLOBS_PER_HOUR` | `360` | Blobs the background scrubber re-hashes per hour (0 = off); corrupt ones are quarantined |
| `BAPER_BACKUP_COMMAND` | – | Shell command run after each automatic backup (e.g. offsite upload); gets the `.db` and manifest paths as `$1`/`$2` (appended if not referenced) and in `BAPER_BACKUP_FILE`/`BAPER_BACKUP_MANIFEST`. Failures are logged, never fatal; 6 h timeout |
| `BAPER_METRICS_TOKEN` | – | `GET /metrics` (Prometheus text) for `Authorization: Bearer <token>` from anywhere |
| `BAPER_METRICS_ALLOW` | – | Comma-separated CIDRs/IPs whose direct (non-proxied) requests may read `/metrics` without the token; loopback is always allowed. See [Metrics](#metrics) |
| `BAPER_MAX_BLOCKING_THREADS` | `16` | Tokio blocking-pool cap (SQLite, Argon2, zstd) |
| `BAPER_CORS_ORIGINS` | – (none) | Comma-separated browser origins allowed by CORS (`*` = any). The desktop app needs none |
| `BAPER_MAIL_COMMAND` | – | Command (`/bin/sh -c`) that delivers one email; the RFC 5322 message is on stdin, the recipient also in `$BAPER_MAIL_TO`. E.g. `sendmail -t` or `msmtp -t`. Enables password-reset emails and new-device notifications |
| `BAPER_MAIL_FROM` | `Baper <baper@localhost>` | `From:` header of those emails |
| `BAPER_RP_ID` | `localhost` | WebAuthn Relying Party ID for Passkeys (set to your public HTTPS domain) |
| `BAPER_SECRET_KEY` | – | 32-byte hex master key to envelope-encrypt TOTP and vault webhook secrets at rest (`enc2:<kid>:...`) |
| `BAPER_PREVIOUS_SECRET_KEYS` | – | Comma-separated previous `BAPER_SECRET_KEY` values for zero-downtime key rotation via `rekey-secrets` |
| `BAPER_VIRTUAL_COMPOSE` | `true` | Store chunk-composed blobs as tiny `BVIR` virtual recipes (zero 2× duplication + `O(log K)` range seeks) |
| `BAPER_INLINE_BLOB_MAX_BYTES` | `0` | Optional ceiling (bytes) for storing tiny micro-blobs inline in SQLite (`0` = disabled) |
| `BAPER_ADMIN_TOKEN` / `BAPER_ADMIN_ALLOW` | – | Optional bearer token & CIDR allowlist enabling `/v1/admin/*` |
| `BAPER_S3_ENDPOINT` / `BAPER_S3_BUCKET` / `BAPER_S3_REGION` / `BAPER_S3_ACCESS_KEY` / `BAPER_S3_SECRET_KEY` | – | Optional S3/R2/B2 cold-tier blob replication & SigV4 presigned URLs |
| `BAPER_S3_COLD_THRESHOLD_BYTES` | `1048576` | Blobs larger than this are copied to S3 when it is configured |
| `BAPER_TRUSTED_PROXIES` | loopback and private ranges | CIDRs of proxies whose `X-Forwarded-For` is believed; blank = none |
| `BAPER_DEFAULT_VAULT_QUOTA_BYTES` | – (unlimited) | Storage limit per vault |
| `BAPER_MAX_PENDING_BLOB_BYTES` | `536870912` | Uncommitted upload bytes per vault before uploads get 507 (0 = unlimited) |
| `BAPER_ACCESS_TTL_SECS` / `BAPER_REFRESH_TTL_SECS` | `604800` / `7776000` | Access and refresh token lifetimes |
| `BAPER_RATE_LIMIT_PER_SEC` / `BAPER_RATE_LIMIT_BURST` | `30` / `120` | Request rate limit per client |
| `BAPER_LOGIN_MAX_FAILURES` / `BAPER_LOGIN_IP_MAX_FAILURES` / `BAPER_LOGIN_EMAIL_MAX_FAILURES` | `5` / `20` / `50` | Failed sign-ins before a lockout: per email and IP, per IP, per email |
| `BAPER_LOGIN_WINDOW_SECS` | `900` | Window for counting failed sign-ins |
| `BAPER_LOGIN_LOCKOUT_SECS` / `BAPER_LOGIN_MAX_LOCKOUT_SECS` | `300` / `3600` | First and longest lockout |
| `BAPER_REQUEST_TIMEOUT_SECS` | `30` | Timeout of JSON API requests (0 = off) |
| `BAPER_MAX_CONCURRENT_REQUESTS` | `256` | Requests in flight before new ones get 503 (0 = unlimited) |
| `BAPER_MAX_WS_PER_USER` / `BAPER_MAX_WS_TOTAL` | `32` / `2048` | WebSocket connections per user and in total (0 = unlimited) |
| `BAPER_MAX_ARGON2_CONCURRENT` | `4` | Password hash jobs at the same time |
| `BAPER_DB_READ_CONNS` | `4` | SQLite reader connections |
| `BAPER_ZSTD_LEVEL` | `3` | Compression level of stored blobs (1 to 19) |
| `BAPER_LOG_JSON` | `false` | JSON logs |
| `MALLOC_ARENA_MAX` | – | Set to `2` in Docker; only matters if built without the default `mimalloc` feature |

</details>

## Rate Limiting & Sign-in Protection

<details>
<summary><b>Show limits and lockouts</b></summary>

- All requests: token bucket per client IP (`rate_limit_per_sec` / `rate_limit_burst`). The key is the
  first `X-Forwarded-For` entry (the reverse proxy must overwrite it, e.g. nginx
  `proxy_set_header X-Forwarded-For $remote_addr;`), falling back to the TCP peer address.
- Every `429` carries `Retry-After: <seconds>` and `{"code":"rate_limited"}`.
- `/v1/auth/login`, `/v1/auth/register` (invite) and `/v1/auth/password` (current-password check)
  count failures in memory: 5 per (email, IP) within 15 min lock that pair, 20 per IP lock the IP,
  50 per email from all IPs lock the email everywhere except for (email, IP) pairs that signed in
  successfully before. Lockouts start at 5 min and double up to 1 h; a success resets the pair.
  All thresholds are `login_*` settings in the TOML config.
- A locked sign-in answers `429 {"error": "...", "code": "login_locked", "retry_after": <secs>}`
  plus `Retry-After`. Wrong two-factor codes count as failures; `totp_required` (correct password,
  no code sent) does not. `POST /v1/auth/password-reset/confirm` counts wrong tokens the same way.
- `POST /v1/auth/password-reset/request` allows 3 requests per (email, IP), 10 per IP and 5 per
  email within 15 min (`429 rate_limited` beyond that), whether or not the account exists.

</details>

## Account Security

<details>
<summary><b>Show account security endpoints</b></summary>

- **Two-factor authentication (TOTP, RFC 6238)**: `POST /v1/auth/2fa/setup` returns a secret and an
  `otpauth://` URL for authenticator apps; `POST /v1/auth/2fa/enable {"code"}` confirms it and
  returns 10 single-use recovery codes (stored hashed); `POST /v1/auth/2fa/disable
  {"password","code"}` turns it off. Sign-in then needs `"totp"` (a code or a recovery code) in the
  login body, else `401 {"code":"totp_required"}`; a wrong one gives `{"code":"totp_invalid"}`.
  When `BAPER_SECRET_KEY` is configured, TOTP secrets and vault webhook secrets are envelope-encrypted
  at rest (`enc2:<kid>:<XChaCha20-Poly1305>`), with zero-downtime key rotation via `BAPER_PREVIOUS_SECRET_KEYS`
  and `baper-backend rekey-secrets` (back up `BAPER_SECRET_KEY` off-server alongside DB backups).
- **Password reset**: `POST /v1/auth/password-reset/request {"email"}` always answers `202`. With
  `BAPER_MAIL_COMMAND` set it emails a one-time code (30 min); without it nothing is sent and the
  admin uses `user reset-password`. `POST /v1/auth/password-reset/confirm
  {"email","token","new_password"}` sets the password, revokes every session, API token and
  share link of the account, and removes all passkeys. 2FA stays on. `user passwd` on the server does the same.
- **Password change**: `POST /v1/auth/password {"current_password","new_password"}` signs out every
  other device (WebSocket close `4001`); the current one stays signed in. API tokens, passkeys
  and share links stay.
- **Passkeys**: `POST /v1/auth/passkeys/register/start {"current_password"}` requires the account
  password; wrong ones count toward the sign-in lockout.
- **Security log**: `GET /v1/auth/security-events?limit=50` lists sign-ins (`login`,
  `login_new_device`), `password_changed`, `password_reset`, `totp_enabled`, `totp_disabled`,
  `device_revoked`, `login_locked`, `token_theft_suspected`, `passkey_added`, `passkey_removed` and
  `api_token_created` with device name, IP and time (newest 500 kept per user).
  Each event is also pushed to the user's devices over WebSocket as
  `{"type":"security_event","kind",...}`; a sign-in from a new device name is emailed when mail
  is configured.
- **Devices**: `PATCH /v1/auth/devices/{id} {"name"}` renames one of your devices (1–64 chars).
  `GET /v1/auth/me` returns the account, current device and `totp_enabled`.
- **Client metadata**: commit `put` / `rename` ops accept `"meta"` (opaque string, max 512 bytes),
  stored per revision and returned on manifest, changes and history entries (healthz feature
  `client_meta`).

</details>

## Sync API Extras

<details>
<summary><b>Show API details</b></summary>

- **Ranged downloads** (`blob_ranges`): `GET /v1/vaults/{id}/blobs/{hash}` sends `Content-Length`
  and `Accept-Ranges: bytes`; a single `Range: bytes=a-b` / `a-` / `-n` gets `206` with
  `Content-Range` (`416` beyond the end), `If-Range` with another validator sends the whole blob.
- **Commit preflight** (`commit_preflight`): `POST /v1/vaults/{id}/commit?dry_run=true` runs the
  commit and rolls it back, answering `{ok, latest_seq, would_commit, conflicts, missing_blobs,
  quota, delta_bytes}`. Check before uploading gigabytes.
- **Quota details** (`quota_details`): `507 quota_exceeded` carries `scope` (`vault`/`account`),
  `quota_bytes`, `used_bytes`, `needed_bytes` and `available_bytes`.
- **Time machine** (`manifest_at`): `GET /v1/vaults/{id}/manifest?at=<unix ms>` returns the vault
  as it was then (each path's newest revision at that time, plus `seq`), within `retention_days`;
  bring files back with `POST /v1/vaults/{id}/restore`.
- **Revision continuity**: after GC purges an old tombstone, recreating the path continues its
  revision numbers (and accepts the tombstone's rev as `base_rev`) instead of restarting at 1.
- **WebSocket** (`ws_hello`, `ws_resync`, `ws_heartbeat`): the first message is
  `{"type":"hello","vaults":[{"vault_id","seq"}],"server_time"}`; a client that fell behind gets
  `{"type":"resync","reason","vaults"}`. The server pings every 30 s and drops connections silent
  for 75 s or not draining within 10 s. Revoking a device, signing out or a password reset closes
  its sockets at once with code `4001`; an expired access token closes with `4002` (refresh, then
  reconnect). Revocations by the CLI are noticed within 30 s.

Mail through an SMTP relay, e.g. with `msmtp` installed in the image or on the host:

```bash
BAPER_MAIL_COMMAND='msmtp -t --host=smtp.example.com --port=465 --tls=on --tls-starttls=off --auth=on --user=baper@example.com --passwordeval="cat /run/secrets/smtp"'
BAPER_MAIL_FROM='Baper <baper@example.com>'
```

</details>

## Chunked Uploads (healthz feature `chunked_blobs`)

<details>
<summary><b>Show the chunked upload protocol</b></summary>

Clients may upload only the changed parts of a large file. The client splits the file into
chunks (the server never chunks), uploads the chunks the vault lacks as ordinary blobs
(`POST /v1/vaults/{id}/blobs/missing`, `PUT /v1/vaults/{id}/blobs/{hash}`), then asks the
server to compose them. Commits keep referencing the whole-file SHA-256, so history, restore,
trash, quota, GC and `GET /v1/vaults/{id}/blobs/{hash}` work as for any other blob.

- `POST /v1/vaults/{id}/blobs/compose` `{"hash", "size", "chunks": [{"hash", "size"}, ...]}`
  (editor role) streams the chunks, in order, into the blob store, checks that the chunk sizes
  add up to `size` and that the SHA-256 of the result is `hash`, and makes `hash` visible to
  the vault. Answers like a blob upload: `{"hash", "raw_size", "stored_size", "deduplicated"}`;
  `deduplicated: true` when `hash` was already visible (the chunks are then not needed).
  - `409 {"error", "code": "missing_chunks", "missing": [hash, ...]}`: these chunks (distinct,
    in request order) are not visible to the vault; upload them and retry.
  - `400 bad_request`: invalid hash, empty chunk list, more than 4096 chunks, a chunk over
    8 MiB, sizes that do not add up (or a chunk whose stored length differs from its declared
    size), or a SHA-256 mismatch. `413 payload_too_large`: `size` over `BAPER_MAX_BLOB_BYTES`.
- `GET /v1/vaults/{id}/blobs/{hash}/chunks` (viewer role) returns `{"hash", "size", "chunks":
  [{"hash", "size"}, ...]}`, the chunks this vault composed `hash` from, so a client can fetch
  only the chunks it lacks (by hash, with the normal blob GET). `404 not_found` when the blob
  is not visible to the vault or was not composed in it.

Storage: with `BAPER_VIRTUAL_COMPOSE=true` (default), composed files are stored as tiny `BVIR`
JSON recipes pointing to their chunks—eliminating 2× disk duplication while still serving `O(log K)`
HTTP `Range` seeks. (With `BAPER_VIRTUAL_COMPOSE=false`, the composed file is materialized whole on
disk.) Recipes are tracked in `blob_chunks` and `virtual_blob_chunks`; GC keeps constituent chunks
pinned while any live file, revision, or snapshot references the composed blob. Run
`baper-backend blobs materialize-virtual --apply` before rolling back to older binaries. Quota
counts committed file sizes only: a composed file counts once when committed, and chunk blobs
(never committed) do not count.

</details>

## Metrics

<details>
<summary><b>Show metrics and access rules</b></summary>

`GET /metrics` is served to requests with `Authorization: Bearer $BAPER_METRICS_TOKEN`, and to
direct requests from loopback or from a `BAPER_METRICS_ALLOW` CIDR (e.g. `172.16.0.0/12` for a
Prometheus container on the Docker network). Requests relayed by a reverse proxy carry
`X-Forwarded-For` and always need the token, so a proxy on the same host does not expose metrics.
Everything else gets `404` (no token configured) or `401`.

It exposes `baper_http_requests_total{method,status}` (status class), `baper_http_rate_limited_total`,
`baper_http_request_bytes_total`, `baper_http_response_bytes_total`,
`baper_login_failures_total{reason}` (`password`, `totp`, `invite`, `reset_token`, `other`),
`baper_login_lockouts_total`, `baper_login_blocked_total` / `baper_login_locked_total` (attempts
answered with `login_locked`), `baper_login_email_global_limited_total` (attempts refused by the
all-IP email lock), `baper_backup_last_status` (1/0, after the first backup) and
`baper_backup_last_success_timestamp`, `baper_blob_scrub_checked_total`, `baper_blob_scrub_bytes_total`,
`baper_blob_corrupt_total`, `baper_blob_missing_total`, `baper_ws_connections`, `baper_uptime_seconds`,
`baper_build_info` and (Linux) `process_resident_memory_bytes`.

```bash
curl -H "Authorization: Bearer $BAPER_METRICS_TOKEN" https://sync.yourdomain.com/metrics
```

</details>
