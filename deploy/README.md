# Deploying baper-backend with Docker Compose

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

## Settings (`deploy/.env` or the `environment:` block)

| Variable | Compose default | Notes |
|---|---|---|
| `BAPER_AUTO_BACKUP_HOURS` | `24` | Online SQLite backup + blob manifest |
| `BAPER_BACKUP_DIR` | `/backups` | Mounted from `BAPER_BACKUP_HOST_DIR` (default `/opt/baper/backups`) |
| `BAPER_BACKUP_KEEP` | `7` | Older `baper-*.db` / `manifest-*.json` are deleted after each backup |
| `BAPER_BACKUP_COMMAND` | empty | Offsite hook, see below |
| `BAPER_METRICS_TOKEN` | empty | Enables `GET /metrics` with `Authorization: Bearer <token>` |
| `BAPER_MAX_BLOCKING_THREADS` | `16` | Tokio blocking-pool cap |
| `MALLOC_ARENA_MAX` | `2` | Only relevant if the binary is built without `mimalloc` |

Backups contain the SQLite DB and a manifest of blob hashes; the blobs themselves stay in the data
volume (`blobs/`), so for a full offsite copy also sync that directory (e.g. `rclone sync`).

## Offsite backup hook

After every automatic backup the server runs `BAPER_BACKUP_COMMAND` with `/bin/sh -c`, passing the
backup `.db` path and the manifest path as arguments (`$1`, `$2`; appended when the command does not
reference them) and as `$BAPER_BACKUP_FILE` / `$BAPER_BACKUP_MANIFEST`. Non-zero exit or a 6 h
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
