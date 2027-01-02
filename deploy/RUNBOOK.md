# baper-backend operations runbook

For the production layout used so far: a VPS with Docker Compose v2 in `/opt/baper`, the host's
nginx terminating TLS and proxying to `127.0.0.1:4100` (WebSocket `/v1/ws` included), data in the
Docker volume `baper_baper_data` (`/var/lib/baper-backend` in the container: `baper.db` +
`blobs/`), backups in `/opt/baper/backups` (`/backups` in the container, uid 999).

Everything below runs on the VPS as a user allowed to use Docker. Scripts print what they do;
the ones that change things take `--dry-run`.

| File | Purpose |
|---|---|
| `deploy/vps-nginx.compose.yml` | Production compose file (install as `/opt/baper/docker-compose.yml`) |
| `deploy/staging.compose.yml` | Staging on `127.0.0.1:4101` with its own volume and backups |
| `deploy/nginx/baper-backend.conf.example` | Host nginx site (TLS, WebSocket, upload size, X-Forwarded-For) |
| `deploy/deploy.sh` / `deploy/rollback.sh` | Deploy an image (pull or build) with backup, health check, automatic rollback |
| `deploy/offsite-backup.sh` | Incremental offsite copy of the backup folder (rclone or restic) |
| `deploy/restore-drill.sh` | Scheduled restore drill of the newest backup |
| `deploy/monitor.sh` | Cron monitor: health, certificate, disk, memory, backup age |
| `deploy/harden-ssh.sh` | SSH / fail2ban / unattended-upgrades audit and hardening |

## 1. Deploying

Releases are built by GitHub Actions (`.github/workflows/release.yml`) and pushed to
`ghcr.io/<owner>/baper-backend` as `sha-<commit>` (plus `main`, `latest`, version tags). The VPS
pulls the image instead of compiling for ~15 minutes on one vCPU.

One-time switch from the manual build flow:

```bash
cd /opt/baper
# 1. the source (deploy scripts and the build fallback) as before: git archive -> /opt/baper/src
# 2. compare and adopt the compose file (keeps service, port, volume and backup mount)
diff docker-compose.yml src/deploy/vps-nginx.compose.yml
cp docker-compose.yml docker-compose.yml.manual-$(date +%F)
cp src/deploy/vps-nginx.compose.yml docker-compose.yml
#    The template takes the host name and mail settings from .env. Before replacing the file, put
#    BAPER_RP_ID, BAPER_MAIL_FROM, BAPER_MAIL_COMMAND and MAIL_NETWORK there (examples at its top).
# 3. a private GHCR package needs a login (token with read:packages only)
docker login ghcr.io -u <github-user>
```

Every deployment:

```bash
/opt/baper/src/deploy/deploy.sh --image ghcr.io/<owner>/baper-backend:sha-<commit> --dry-run
/opt/baper/src/deploy/deploy.sh --image ghcr.io/<owner>/baper-backend:sha-<commit> --sync-scripts
# without a registry (slow): upload the source to /opt/baper/src, then
/opt/baper/src/deploy/deploy.sh --build
```

Passing `--sync-scripts` copies the image's bundled `/usr/local/share/baper/deploy/*` files into
`/opt/baper/src/deploy/` after a healthy swap so VPS ops scripts stay current with GHCR releases.

`deploy.sh` (1) tags the running image `baper-backend:rollback-<stamp>`, (2) runs
`baper-backend backup` in the running container and stops if it fails, (3) pulls or builds,
(4) writes `BAPER_IMAGE=<image>` to `/opt/baper/.env` and recreates the container,
(5) waits up to 120 s for `/healthz` to say `"status":"ok"`, and (6) on failure prints the last
log lines and switches back to the previous image (health-checked again). The result is
recorded in `/opt/baper/.deploy-state-docker-compose`. Exit status is non-zero whenever the
new image is not the one running.

Staging uses the same script with its own files:

```bash
mkdir -p /opt/baper/staging-backups && chown 999 /opt/baper/staging-backups
cp /opt/baper/src/deploy/staging.compose.yml /opt/baper/
/opt/baper/src/deploy/deploy.sh --compose-file staging.compose.yml --env-file .env.staging \
  --health-url http://127.0.0.1:4101/healthz --image ghcr.io/<owner>/baper-backend:sha-<commit>
```

## 2. Rollback

```bash
/opt/baper/src/deploy/rollback.sh --dry-run
/opt/baper/src/deploy/rollback.sh                 # to the image that ran before the last deploy
/opt/baper/src/deploy/rollback.sh --to <image>    # any image
```

What survives a rollback:

* **Database**: migrations only add tables and indexes; an older binary opens a newer
  database and ignores what it does not know. No action needed.
* **Blobs**:
  * **Virtual (`BVIR`) & inline micro-blobs**: binaries predating `BAPER_VIRTUAL_COMPOSE` or
    `BAPER_INLINE_BLOB_MAX_BYTES` cannot read `BVIR` recipe files or `blob_inline` rows. Before
    rolling back to such a binary, materialize them into standard zstd files on disk:

    ```bash
    cd /opt/baper
    docker compose exec baper-backend baper-backend blobs materialize-virtual --dry-run
    docker compose exec baper-backend baper-backend blobs materialize-virtual --apply
    ```

  * **Raw (`BRAW`) blobs**: since sync protocol 2 the server stores files that do not compress as `BRAW`
    (4-byte header + raw bytes) instead of zstd. **Binaries before protocol 2 cannot read them**
    (downloads of those files fail). Before rolling back to such a binary, while the current
    one still runs:

  ```bash
  cd /opt/baper
  docker compose exec baper-backend baper-backend blobs downgrade-raw --dry-run   # count
  docker compose exec baper-backend baper-backend blobs downgrade-raw --apply     # rewrite
  ```

  `--apply` rewrites every `BRAW` blob as a plain zstd stream (content verified against its
  SHA-256, file replaced atomically, `blobs.stored_size` updated). It is safe while the server
  runs (it reads both formats) and costs CPU for a while plus a little disk (zstd of
  incompressible data is ~0.01 % larger). Uploads that arrive after it and before the rollback
  can be stored raw again: stop writes first (maintenance window) or run it twice.
  Blobs that fail to read are listed and the command exits non-zero; fix them from a backup.
* **Clients**: clients read the server's protocol and features from `/healthz`; check one
  client against the rolled-back server (Settings -> Cloud Sync -> Test Connection) before
  calling it done.

`rollback.sh` records the broken image as the "previous" one; do not run it twice in a row.

## 3. Backups

### Secret key backup and zero-downtime rotation (`BAPER_SECRET_KEY`)

When `BAPER_SECRET_KEY` is set in `/opt/baper/.env`, TOTP secrets and vault webhook signing secrets
are envelope-encrypted at rest (`enc2:<kid>:<ciphertext>`). **Database backups cannot decrypt those
columns without `BAPER_SECRET_KEY`**, so store a copy of `/opt/baper/.env`'s `BAPER_SECRET_KEY` in
an offline password manager or secret vault whenever you provision or rotate it.

To rotate `BAPER_SECRET_KEY` without downtime:

```bash
# 1. Generate a new 32-byte key on the VPS and move the old one into BAPER_PREVIOUS_SECRET_KEYS:
#    BAPER_SECRET_KEY=<new-64-hex-key>
#    BAPER_PREVIOUS_SECRET_KEYS=<old-64-hex-key>
#    (Back up <new-64-hex-key> off-server before continuing!)
cd /opt/baper
docker compose up -d --no-deps --no-build baper-backend

# 2. Preview and re-encrypt all TOTP + webhook rows under the new key:
docker compose exec baper-backend baper-backend rekey-secrets --dry-run
docker compose exec baper-backend baper-backend rekey-secrets

# 3. Once rekey reports 0 remaining rows (or already_current only), remove BAPER_PREVIOUS_SECRET_KEYS
#    from /opt/baper/.env and recreate the container:
docker compose up -d --no-deps --no-build baper-backend
```

### What a backup is

`baper-backend backup --out /backups` (and the scheduled backup, `BAPER_AUTO_BACKUP_HOURS`):

1. copies the live database with SQLite's online backup API to `.baper-<stamp>.db.partial`;
2. runs `PRAGMA integrity_check` on the copy. On failure the copy is kept as
   `baper-<stamp>.db.corrupt` (never counted as a backup, never pruned), the command exits
   non-zero / the scheduler logs an error, `baper_backup_last_status` becomes 2 and
   `BAPER_ALERT_WEBHOOK` (if set) gets a JSON POST;
3. renames it to `baper-<stamp>.db`;
4. copies blob files into `/backups/blobs/<aa>/<hash>.zst`, **only those not already there
   with the same size** (blobs are content-addressed and immutable, so after the first run a
   backup copies only the day's new blobs);
5. writes `manifest-<stamp>.json` (blob list, integrity result, `format: 2`);
6. with `--keep N` / `BAPER_BACKUP_KEEP`: deletes older DB/manifest pairs, then blob copies
   that no remaining manifest lists (only when every manifest parses, never files younger than
   a day).

GC and backups in the same process never overlap (a GC between the DB copy and the blob copy
could otherwise delete a blob the copied DB still references). `--dry-run` prints what would be
copied; `--no-blobs` (or `BAPER_BACKUP_BLOBS=false`) keeps the old DB+manifest-only behaviour.

Disk: the backup folder holds about one copy of the blob store plus `KEEP` database copies.
Put it on another disk if the VPS has one; it is on the same disk by default, which protects
against mistakes and corruption, not against losing the disk. That is what the offsite copy is
for.

### Offsite copy (set up once)

The image ships no rclone/restic, so run the upload **on the host** from cron, after the daily
backup. `deploy/offsite-backup.sh` uploads `blobs/` first and then the databases, so an
offsite database never references a blob that is not offsite yet.

With rclone (any S3/B2/SFTP remote):

```bash
sudo apt-get install -y rclone          # or the static binary from rclone.org
rclone config                           # create remote "offsite" (credentials stay in ~/.config/rclone)
cat > /opt/baper/offsite.env <<'EOF'
BAPER_OFFSITE_TOOL=rclone
BAPER_OFFSITE_TARGET=offsite:baper-backups
BAPER_BACKUP_DIR=/opt/baper/backups
BAPER_OFFSITE_KEEP_DAYS=30
BAPER_ALERT_WEBHOOK=https://hooks.example.com/...
EOF
chmod 600 /opt/baper/offsite.env
/opt/baper/src/deploy/offsite-backup.sh --env-file /opt/baper/offsite.env --dry-run
/opt/baper/src/deploy/offsite-backup.sh --env-file /opt/baper/offsite.env
# crontab -e (the scheduled backup runs 24 h after the newest backup, restarts included; check its time in the logs)
30 4 * * * /opt/baper/src/deploy/offsite-backup.sh --env-file /opt/baper/offsite.env >>/var/log/baper-offsite.log 2>&1
```

Google Drive works as the rclone remote. Three points from <https://rclone.org/drive/>: create your own
Google client ID (the shared one is being retired), publish that Google app (in "Testing" status the
sign-in expires after a week), and choose the scope `drive.file` (rclone then sees only files it
created). Put an rclone `crypt` remote on top and use it as the target (`offsite-crypt:`), because
backups contain password hashes and the files of vaults without end-to-end encryption. **Keep the crypt
passwords somewhere other than this VPS**; without them the copy cannot be read.

With restic (deduplicated, encrypted, snapshots): set `BAPER_OFFSITE_TOOL=restic`,
`BAPER_OFFSITE_TARGET=<repository>` (or `RESTIC_REPOSITORY`), `RESTIC_PASSWORD_FILE=...` plus the
provider's credentials in the env file, `restic init` once, then the same cron line.
`BAPER_OFFSITE_KEEP_DAYS>0` runs `forget --prune` (7 daily, 4 weekly, 6 monthly).
**Keep the restic password somewhere other than this VPS.**

The server's own hook (`BAPER_BACKUP_COMMAND`) still works and now also receives
`BAPER_BACKUP_BLOBS_DIR`; it needs the tool mounted into the container, so the host cron is
simpler.

## 4. Restore drill and restoring

The drill restores the newest backup into a scratch folder, opens it like the server does
(migrations included), runs `integrity_check` and `foreign_key_check`, and checks that every
blob the database references (files, history, snapshots) is in the backup; `--verify-blobs`
also decompresses each one and compares its SHA-256. It exits non-zero and alerts on any
problem.

```bash
/opt/baper/src/deploy/restore-drill.sh --dry-run
/opt/baper/src/deploy/restore-drill.sh            # full check (reads every blob)
# weekly, crontab -e:
15 5 * * 0 /opt/baper/src/deploy/restore-drill.sh >>/var/log/baper-restore-drill.log 2>&1
```

Quarterly, drill the **offsite** copy too: `rclone copy offsite:baper-backups/db /var/tmp/x`
and `rclone copy offsite:baper-backups/blobs /var/tmp/x/blobs` (or `restic restore latest
--target /var/tmp/x`), then `restore-drill.sh --from /var/tmp/x[/opt/baper/backups]`. With an rclone `crypt`
remote, copy from `offsite-crypt:db` and `offsite-crypt:blobs` instead, and delete the decrypted copy afterwards.

Restoring for real (server stopped, data volume replaced):

```bash
cd /opt/baper
docker compose stop baper-backend
# restore into a new folder on the host, checked on the way
mkdir -p /var/tmp/restore && chown 999 /var/tmp/restore
docker run --rm --user 999 -v /opt/baper/backups:/b:ro -v /var/tmp/restore:/r "$(sed -n 's/^BAPER_IMAGE=//p' .env)" \
  restore-drill --from /b --verify-blobs --into /r/data
# swap it into the volume (keep the old content until clients are fine)
docker run --rm -v baper_baper_data:/v -v /var/tmp/restore/data:/new alpine \
  sh -c 'mkdir -p /v/.before-restore && mv /v/baper.db* /v/blobs /v/.before-restore/ 2>/dev/null; cp -a /new/. /v/ && chown -R 999:999 /v'
docker compose up -d baper-backend
```

The server is now at the backup's state: changes committed after the backup are gone from it,
while the computers that made them still have the files. Check a client's sync log after the
restore and keep `/var/tmp/restore` and `.before-restore` until you are sure.

## 5. Monitoring and alerts

* The server POSTs to `BAPER_ALERT_WEBHOOK` when a backup or its integrity check fails, and
  exposes `baper_backup_last_success_timestamp` / `baper_backup_last_status` on `/metrics`.
* `deploy/monitor.sh` from cron covers what the server cannot see:

```bash
cat > /opt/baper/monitor.env <<'EOF'
BAPER_MONITOR_DOMAIN=sync.example.com
BAPER_ALERT_WEBHOOK=https://hooks.example.com/...
EOF
/opt/baper/src/deploy/monitor.sh --env-file /opt/baper/monitor.env --dry-run
*/10 * * * * /opt/baper/src/deploy/monitor.sh --env-file /opt/baper/monitor.env --quiet >>/var/log/baper-monitor.log 2>&1
```

It alerts when `/healthz` is not ok, the certificate expires within 21 days, a disk is over
85 %, the container is unhealthy or above 90 % of its memory limit, the newest backup is older
than 26 h, or a `*.db.corrupt` appeared; the same problem is repeated every 6 h, and a
"recovered" message follows.

## 6. SSH hardening

```bash
sudo /opt/baper/src/deploy/harden-ssh.sh              # audit only
sudo /opt/baper/src/deploy/harden-ssh.sh --apply --dry-run
sudo /opt/baper/src/deploy/harden-ssh.sh --apply      # keep this session open; test a new key login
```

Disables password and keyboard-interactive SSH logins (refuses when no admin key is
installed) and root login entirely (`--allow-root-keys` permits root with a key only), installs fail2ban
with an sshd jail (5 failures in 10 min -> 1 h ban, growing for repeat offenders) and enables
unattended security upgrades. Its package installs run with `NEEDRESTART_SUSPEND=1`, so they
never restart Docker (and with it the other stacks on the host). Re-running changes nothing.

## 7. Data clean-up: always-excluded paths

Clients from before the server enforced its path rules may have uploaded `.git/`,
`node_modules/`, `.baper/cache/`, temp files or OS junk into plain (non-E2EE) vaults.

```bash
docker compose exec baper-backend baper-backend purge-excluded --dry-run            # list per vault
docker compose exec baper-backend baper-backend purge-excluded [--vault <id>]       # tombstone them
```

Each path gets a deletion revision and a change without a device (shown in the vault's
activity); clients never sync these paths, so no computer deletes anything. The files stay in
history/trash until `gc` removes them after the retention period. E2EE vaults are skipped
(their paths are encrypted).

## 8. Error triage, diagnostics, and CLI exit codes

### Correlating client errors with server logs
Every HTTP response carries `X-Request-Id`, and every JSON error body (`{"error", "code", "request_id"}`)
repeats it. When a user reports an error, search the structured JSON logs by `request_id`:

```bash
docker compose logs baper-backend | grep '"request_id":"<id>"'
```

### Health vs. readiness probes
* `GET /healthz` always returns `200` with protocol/features and `"status": "ok" | "degraded"` (for clients).
* `GET /readyz` returns `200` when healthy and `503 service_unavailable` (`db_ok`, `blobs_ok`) when degraded;
  used by the container `HEALTHCHECK`.

### Single-command diagnostics (`doctor`)
```bash
docker compose exec baper-backend baper-backend doctor          # human-readable
docker compose exec baper-backend baper-backend doctor --json   # for scripts
```

Checks SQLite `quick_check`, foreign keys, WAL size, migrations, blob directory writability, and `.tmp`/`.quarantine` counts.

### Common `ErrorCode` triage
| `code` | Status | Retryable? | First place to look |
|---|---:|---|---|
| `internal` | 500 | No | Search logs by `request_id`; check `baper_http_internal_errors_total` and `baper_http_panics_total`. |
| `db_busy` | 503 | Yes | Check `baper_db_writer_wait_seconds` and `baper_db_busy_total`; look for long GC/backup runs or stalled WAL readers. |
| `service_unavailable` | 503 | Yes | `/readyz` (`db_ok` / `blobs_ok`), `baper_db_lock_poisoned`, or `max_concurrent_requests` load shedding. |
| `request_timeout` | 504 | Yes | Check `baper_http_request_duration_seconds` and `BAPER_REQUEST_TIMEOUT_SECS`. |
| `retry_upload` | 503 | Yes | Harmless GC/dedup race; client automatically re-uploads via `baper_sync_proto::retry::RetryPolicy`. |
| `idempotency_conflict` | 409 | No | Client reused an `Idempotency-Key` with a different request payload. |
| `quota_exceeded` | 507 | No | Inspect `scope`, `used_bytes`, `quota_bytes`, `needed_bytes` in the body; run `gc` or raise quota. |
| `rate_limited` / `login_locked` | 429 | After `Retry-After` | Check `baper_http_rate_limited_total` and `baper_login_locked_total`. |

### CLI exit codes (for cron and deploy scripts)
| Exit code | Meaning | Commands |
|---:|---|---|
| `0` | Success | All |
| `1` | Runtime, database, or I/O error | All |
| `2` | Invalid CLI usage or configuration error | All |
| `3` | Integrity or health verification failed | `doctor`, `restore-drill`, `blobs scrub`, `blobs downgrade-raw` |
| `4` | Post-backup hook failed (local backup itself succeeded) | `backup --hook` |
