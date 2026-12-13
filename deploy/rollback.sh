#!/usr/bin/env bash
# Roll baper-backend back to the image that ran before the last deploy.sh run (or --to REF),
# with a backup first and the same health check. Uses deploy.sh for the work.
#
#   rollback.sh                 # back to PREVIOUS_IMAGE from /opt/baper/.deploy-state-docker-compose
#   rollback.sh --to <ref>      # any image in the local store or registry
#   rollback.sh --dry-run
#
# Data compatibility: database migrations only add tables, so an older binary opens a newer
# database. Blobs are another matter: binaries before sync protocol 2 cannot read blobs
# stored raw (BRAW). Rolling back to such a binary needs
#   docker compose exec baper-backend baper-backend blobs downgrade-raw --apply
# BEFORE this script (see RUNBOOK.md, "Rollback").
set -euo pipefail

DIR=/opt/baper
COMPOSE_FILE=docker-compose.yml
TO=""
PASS=()

while [ $# -gt 0 ]; do
    case "$1" in
        --to) TO="${2:?--to needs an image}"; shift 2 ;;
        --dir) DIR="${2:?}"; PASS+=("$1" "$2"); shift 2 ;;
        --compose-file) COMPOSE_FILE="${2:?}"; PASS+=("$1" "$2"); shift 2 ;;
        -h|--help)
            sed -n '2,15p' "$0"
            echo "Other options are passed to deploy.sh (--dry-run, --skip-backup, --health-url, ...)."
            exit 0 ;;
        *) PASS+=("$1"); shift ;;
    esac
done

STATE_FILE="$DIR/.deploy-state-${COMPOSE_FILE%.*}"
if [ -z "$TO" ]; then
    [ -f "$STATE_FILE" ] || { echo "no $STATE_FILE: give --to <image>" >&2; exit 1; }
    TO="$(sed -n 's/^PREVIOUS_IMAGE=//p' "$STATE_FILE")"
    [ -n "$TO" ] || { echo "$STATE_FILE records no previous image: give --to <image>" >&2; exit 1; }
fi

echo "[rollback] target image: $TO"
echo "[rollback] if it predates sync protocol 2, run 'blobs downgrade-raw --apply' first (RUNBOOK.md)"
PULL=(--no-pull)
# A registry reference not present locally is pulled.
if ! docker image inspect "$TO" >/dev/null 2>&1; then
    PULL=()
fi
exec "$(dirname "$0")/deploy.sh" --image "$TO" "${PULL[@]}" --no-rollback "${PASS[@]}"
