# Deploying baper-backend with Docker Compose

> Production on a VPS behind the host's nginx (prebuilt GHCR images, `deploy.sh` with backup,
> health check and automatic rollback, offsite backups, restore drills, monitoring, SSH
> hardening): see **[RUNBOOK.md](RUNBOOK.md)** and `vps-nginx.compose.yml`. This page covers the
> self-contained Caddy stack in `docker-compose.yml`.

`docker-compose.yml` runs the server hardened (512 MB memory limit, read-only root FS, no
capabilities) with daily backups to a host directory separate from the data volume.

## First start

```bash
cd deploy
sudo mkdir -p /opt/baper/backups
# The container runs as the unprivileged `baper` user; give it the backup dir:
sudo chown "$(docker compose run --rm --entrypoint id baper-backend -u)" /opt/baper/backups
docker compose up -d --build
```

## Settings (`deploy/.env`)

Every variable in the main [README](../README.md#environment-variables) can be set in `deploy/.env`,
except `BAPER_BIND`, `BAPER_DATA_DIR` and `BAPER_BACKUP_DIR`, which `docker-compose.yml` fixes. Set
`BAPER_SECRET_KEY` (2FA secrets are stored unencrypted without it) and `BAPER_RP_ID` (passkeys work only
on `localhost` without it). Common ones:

| Variable | Compose default | Notes |
|---|---|---|
| `BAPER_AUTO_BACKUP_HOURS` | `24` | Online SQLite backup + blob manifest |
| `BAPER_BACKUP_DIR` | `/backups` | Mounted from `BAPER_BACKUP_HOST_DIR` (default `/opt/baper/backups`) |
| `BAPER_BACKUP_KEEP` | `7` | Older `baper-*.db` / `manifest-*.json` are deleted after each backup |
| `BAPER_BACKUP_COMMAND` | empty | Offsite hook, see below |
| `BAPER_BACKUP_BLOBS` | `true` | Copy new blobs into `<backup dir>/blobs/` with each backup (incremental) |
| `BAPER_ALERT_WEBHOOK` | empty | JSON POST when a backup or its `integrity_check` fails |
| `BAPER_METRICS_TOKEN` | empty | `GET /metrics` with `Authorization: Bearer <token>` (needed for anything coming through Caddy/nginx) |
| `BAPER_METRICS_ALLOW` | empty | CIDRs whose direct requests may read `/metrics` without the token, e.g. `172.16.0.0/12` for a Prometheus container on the Docker network. Loopback is always allowed |
| `BAPER_CORS_ORIGINS` | empty | Browser origins allowed by CORS (comma list, `*` = any). The desktop app needs none |
| `BAPER_MAIL_COMMAND` | empty | Email delivery command; the message arrives on stdin (`sendmail -t`, `msmtp -t ...`). Enables password-reset emails and new-device notices. The image ships no mailer: mount a static `msmtp` (e.g. into `/backups`) or leave it empty and use `user reset-password` |
| `BAPER_MAIL_FROM` | `Baper <baper@localhost>` | `From:` header of those emails |
| `BAPER_MAX_BLOCKING_THREADS` | `16` | Tokio blocking-pool cap |
| `MALLOC_ARENA_MAX` | `2` | Only relevant if the binary is built without `mimalloc` |

Each backup is an integrity-checked SQLite copy plus a manifest, and the blob files are copied
incrementally into `<backup dir>/blobs/` (only blobs not already there), so the backup folder alone
restores the server. `baper-backend restore-drill --from /backups --verify-blobs` proves it; see
RUNBOOK.md for the offsite copy (`offsite-backup.sh`, rclone or restic) and restoring.

## Offsite backup hook

After every automatic backup the server runs `BAPER_BACKUP_COMMAND` with `/bin/sh -c`, passing the
backup `.db` path and the manifest path as arguments (`$1`, `$2`; appended when the command does not
reference them) and as `$BAPER_BACKUP_FILE` / `$BAPER_BACKUP_MANIFEST`; `$BAPER_BACKUP_BLOBS_DIR` is
the shared blob folder (upload it before the DB). Non-zero exit or a 6 h
timeout is logged as an error; the server keeps running. The image does not ship rclone — mount a
static binary and its config, e.g. into `/backups`, and point the command at a script:

```bash
# /opt/baper/backups/offsite.sh  (chmod +x, owned by the container user)
#!/bin/sh
set -e
/backups/rclone --config /backups/rclone.conf copy "$1" offsite:baper/db/
/backups/rclone --config /backups/rclone.conf copy "$2" offsite:baper/db/
```

```bash
# deploy/.env
BAPER_BACKUP_COMMAND=/backups/offsite.sh
BAPER_METRICS_TOKEN=change-me-to-a-long-random-string
```

## Password reset and 2FA recovery (admin)

Without `BAPER_MAIL_COMMAND`, "Forgot password" in the app sends nothing; hand the user a
one-time token (30 min, single use, signs out all their devices):

```bash
docker compose exec baper-backend baper-backend user reset-password user@example.com
# lost authenticator + recovery codes:
docker compose exec baper-backend baper-backend user disable2fa user@example.com
```

## Memory

The binary uses mimalloc (default `mimalloc` cargo feature), which returns freed memory to the OS
after large uploads; with glibc malloc RSS used to plateau around 300 MB. Check with
`docker stats` or the `process_resident_memory_bytes` metric.

## Behind nginx instead of Caddy

Make sure nginx overwrites the forwarded address (rate limits and sign-in lockouts key on it):

```nginx
proxy_set_header X-Forwarded-For $remote_addr;
```

and do not publish port 8787 directly on a public interface.
