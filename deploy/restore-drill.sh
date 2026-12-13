#!/usr/bin/env bash
# Scheduled restore drill: restore the newest backup into a scratch folder with the server
# image and check it (`baper-backend restore-drill`: integrity_check, foreign keys, every
# referenced blob present and, with --verify-blobs, intact). Alerts on failure.
#
#   restore-drill.sh                          # newest backup in /opt/baper/backups, full blob check
#   restore-drill.sh --from /var/tmp/offsite  # a folder restored from offsite (rclone/restic)
#   restore-drill.sh --quick                  # presence of blobs only (faster)
#   restore-drill.sh --dry-run                # print the docker command only
#
# Cron (weekly, after the daily backup):
#   15 5 * * 0 /opt/baper/src/deploy/restore-drill.sh >>/var/log/baper-restore-drill.log 2>&1
#
# Settings: BAPER_ALERT_WEBHOOK (alert on failure), BAPER_IMAGE / --image (default: the image
# of the running baper-backend container, else BAPER_IMAGE from /opt/baper/.env).
# The backup folder is mounted read-only; the scratch restore goes to --work-dir on the host
# (not the container's memory-backed /tmp) and is removed afterwards.
set -euo pipefail

DIR=/opt/baper
FROM=/opt/baper/backups
WORK=/var/tmp/baper-restore-drill
IMAGE="${BAPER_IMAGE:-}"
VERIFY=(--verify-blobs)
DRY_RUN=0
UID_IN_IMAGE=999

while [ $# -gt 0 ]; do
    case "$1" in
        --from) FROM="${2:?}"; shift 2 ;;
        --dir) DIR="${2:?}"; shift 2 ;;
        --work-dir) WORK="${2:?}"; shift 2 ;;
        --image) IMAGE="${2:?}"; shift 2 ;;
        --quick) VERIFY=(); shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

WEBHOOK="${BAPER_ALERT_WEBHOOK:-}"
if [ -z "$WEBHOOK" ] && [ -f "$DIR/.env" ]; then
    WEBHOOK="$(sed -n 's/^BAPER_ALERT_WEBHOOK=//p' "$DIR/.env" | tail -1)"
fi

log() { printf '[drill %s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
alert() {
    local msg
    msg="restore drill FAILED on $(hostname): $*"
    log "$msg"
    if [ -n "$WEBHOOK" ] && [ "$DRY_RUN" = 0 ]; then
        msg="${msg//\\/\\\\}"; msg="${msg//\"/\\\"}"
        curl -fsS -m 20 -X POST -H 'Content-Type: application/json' \
            --data-binary "{\"service\":\"baper-restore-drill\",\"event\":\"restore_drill_failed\",\"text\":\"$msg\",\"content\":\"$msg\"}" \
            "$WEBHOOK" >/dev/null || true
    fi
}

[ -d "$FROM" ] || { alert "backup folder $FROM not found"; exit 1; }
if [ -z "$IMAGE" ]; then
    cid="$(docker compose --project-directory "$DIR" ps -q baper-backend 2>/dev/null || true)"
    if [ -n "$cid" ]; then
        IMAGE="$(docker inspect -f '{{.Image}}' "$cid")"
    elif [ -f "$DIR/.env" ]; then
        IMAGE="$(sed -n 's/^BAPER_IMAGE=//p' "$DIR/.env" | tail -1)"
    fi
fi
[ -n "$IMAGE" ] || { alert "no image: pass --image or set BAPER_IMAGE"; exit 1; }

CMD=(docker run --rm --network none --user "$UID_IN_IMAGE"
    -v "$FROM:/drill/backups:ro" -v "$WORK:/drill/work"
    "$IMAGE" restore-drill --from /drill/backups "${VERIFY[@]}" --work-dir /drill/work)

log "image $IMAGE, backups $FROM"
printf '  $ %s\n' "${CMD[*]}"
[ "$DRY_RUN" = 1 ] && exit 0

mkdir -p "$WORK"
chown "$UID_IN_IMAGE" "$WORK" 2>/dev/null || chmod 1777 "$WORK"
set +e
out="$("${CMD[@]}" 2>&1)"
rc=$?
set -e
printf '%s\n' "$out"
if [ "$rc" -ne 0 ]; then
    alert "$(printf '%s\n' "$out" | grep -E 'PROBLEM|FAILED|error' | head -5 | tr '\n' ' ')"
    exit 1
fi
log "restore drill OK"
