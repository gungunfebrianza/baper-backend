#!/usr/bin/env bash
# Copy the baper-backend backup folder offsite, incrementally, with rclone or restic.
#
# The folder written by `baper-backend backup` / the scheduled backup holds
#   baper-<stamp>.db, manifest-<stamp>.json   one pair per backup (BAPER_BACKUP_KEEP of them)
#   blobs/<aa>/<hash>.zst                     content-addressed blob copies shared by all backups
# Blob files never change under their name (except a size change after
# `blobs downgrade-raw`), so each run uploads only new blobs plus the new DB.
#
# Recommended: run on the HOST from cron, after the daily backup (the image has no rclone/restic):
#   30 4 * * * /opt/baper/src/deploy/offsite-backup.sh --env-file /opt/baper/offsite.env >>/var/log/baper-offsite.log 2>&1
#
# Settings (environment or --env-file):
#   BAPER_OFFSITE_TOOL     rclone | restic                                   (required)
#   BAPER_OFFSITE_TARGET   rclone: remote:path (e.g. b2:my-bucket/baper)     (required for rclone)
#                          restic: the repository (or set RESTIC_REPOSITORY)
#   BAPER_BACKUP_DIR       backup folder (default /opt/baper/backups)
#   BAPER_OFFSITE_KEEP_DAYS  rclone: delete offsite DB/manifest copies older than this (default 30,
#                          0 = never); blobs offsite are never deleted by this script.
#                          restic: `forget --prune` with daily 7 / weekly 4 / monthly 6 (0 = no forget)
#   RCLONE_CONFIG / RESTIC_PASSWORD_FILE / provider credentials as those tools expect
#   BAPER_ALERT_WEBHOOK    optional: JSON POST when the upload fails
#
#   offsite-backup.sh --dry-run    # show what would be uploaded/deleted, change nothing
set -euo pipefail

DRY_RUN=0
while [ $# -gt 0 ]; do
    case "$1" in
        --env-file)
            # shellcheck disable=SC1090
            . "${2:?--env-file needs a path}"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) sed -n '2,27p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

TOOL="${BAPER_OFFSITE_TOOL:-}"
TARGET="${BAPER_OFFSITE_TARGET:-}"
SRC="${BAPER_BACKUP_DIR:-/opt/baper/backups}"
KEEP_DAYS="${BAPER_OFFSITE_KEEP_DAYS:-30}"
WEBHOOK="${BAPER_ALERT_WEBHOOK:-}"

log() { printf '[offsite %s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
fail() {
    log "ERROR: $*"
    if [ -n "$WEBHOOK" ] && [ "$DRY_RUN" = 0 ]; then
        local msg
        msg="offsite backup failed on $(hostname): $*"
        msg="${msg//\\/\\\\}"; msg="${msg//\"/\\\"}"
        curl -fsS -m 20 -X POST -H 'Content-Type: application/json' \
            --data-binary "{\"service\":\"baper-offsite\",\"event\":\"offsite_failed\",\"text\":\"$msg\",\"content\":\"$msg\"}" \
            "$WEBHOOK" >/dev/null || true
    fi
    exit 1
}

[ -d "$SRC" ] || fail "backup folder $SRC not found"
ls "$SRC"/baper-*.db >/dev/null 2>&1 || fail "no baper-*.db in $SRC"

case "$TOOL" in
    rclone)
        command -v rclone >/dev/null || fail "rclone not installed"
        [ -n "$TARGET" ] || fail "BAPER_OFFSITE_TARGET is not set (rclone remote:path)"
        DRY=()
        [ "$DRY_RUN" = 1 ] && DRY=(--dry-run)
        # Blobs first, so an offsite DB never references a blob that is not there yet.
        if [ -d "$SRC/blobs" ]; then
            log "blobs -> $TARGET/blobs"
            rclone copy "${DRY[@]}" --size-only --exclude '*.partial' --transfers 4 \
                "$SRC/blobs" "$TARGET/blobs" || fail "rclone copy of blobs failed"
        fi
        log "databases and manifests -> $TARGET/db"
        rclone copy "${DRY[@]}" --max-depth 1 --include 'baper-*.db' --include 'manifest-*.json' \
            "$SRC" "$TARGET/db" || fail "rclone copy of databases failed"
        if [ "$KEEP_DAYS" -gt 0 ]; then
            log "deleting offsite DB copies older than ${KEEP_DAYS} days"
            rclone delete "${DRY[@]}" --min-age "${KEEP_DAYS}d" "$TARGET/db" || fail "rclone delete failed"
        fi
        ;;
    restic)
        command -v restic >/dev/null || fail "restic not installed"
        [ -z "$TARGET" ] || export RESTIC_REPOSITORY="$TARGET"
        [ -n "${RESTIC_REPOSITORY:-}" ] || fail "set BAPER_OFFSITE_TARGET or RESTIC_REPOSITORY"
        DRY=()
        [ "$DRY_RUN" = 1 ] && DRY=(--dry-run)
        log "restic backup $SRC -> $RESTIC_REPOSITORY"
        restic backup "${DRY[@]}" --tag baper --exclude '*.partial' --exclude '*.corrupt' "$SRC" \
            || fail "restic backup failed"
        if [ "$KEEP_DAYS" -gt 0 ]; then
            log "restic forget --prune (daily 7, weekly 4, monthly 6)"
            restic forget "${DRY[@]}" --tag baper --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune \
                || fail "restic forget failed"
        fi
        ;;
    "") fail "BAPER_OFFSITE_TOOL is not set (rclone or restic)" ;;
    *) fail "unknown BAPER_OFFSITE_TOOL '$TOOL' (rclone or restic)" ;;
esac
log "done$([ "$DRY_RUN" = 1 ] && echo ' (dry run)')"
