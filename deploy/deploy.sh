#!/usr/bin/env bash
# Deploy a new baper-backend image with Docker Compose: back up, pull (or build), swap,
# health-check, and roll back automatically when the new container is not healthy.
#
#   deploy.sh --image ghcr.io/<owner>/baper-backend:sha-<commit>   # prebuilt image (preferred)
#   deploy.sh --build                                             # build /opt/baper/src locally
#   deploy.sh --image <ref> --dry-run                             # print what would happen
#
# The compose file must use `image: ${BAPER_IMAGE:-...}` (deploy/vps-nginx.compose.yml does).
# The chosen image is written to BAPER_IMAGE in the env file (/opt/baper/.env), so a plain
# `docker compose up -d` later keeps it. The image that was running before is kept under a
# local tag (baper-backend:rollback-<stamp>) and recorded for rollback.sh.
#
# Run on the VPS as a user that may use docker. Nothing here talks to the server's API except
# the health URL.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: deploy.sh (--image REF | --build) [options]

  --image REF          deploy this image (pulled unless --no-pull)
  --build              build the image from <dir>/src with docker compose build
  --no-pull            use --image as it is in the local image store
  --dir DIR            compose project folder (default: /opt/baper)
  --compose-file FILE  compose file in DIR (default: docker-compose.yml)
  --env-file FILE      env file in DIR holding BAPER_IMAGE (default: .env)
  --service NAME       compose service (default: baper-backend)
  --health-url URL     (default: http://127.0.0.1:4100/readyz)
  --health-timeout S   seconds to wait for a healthy server (default: 120)
  --backup-dir DIR     backup folder inside the container (default: /backups)
  --backup-keep N      backups to keep (default: 7)
  --skip-backup        do not back up first (not recommended)
  --no-rollback        leave a failed deployment running (for debugging)
  --sync-scripts       copy bundled /usr/local/share/baper/deploy/* into <dir>/src/deploy/
  --dry-run            print the steps and commands, change nothing
  -h, --help
EOF
}

DIR=/opt/baper
COMPOSE_FILE=docker-compose.yml
ENV_FILE=.env
SERVICE=baper-backend
HEALTH_URL=http://127.0.0.1:4100/readyz
HEALTH_TIMEOUT=120
BACKUP_DIR=/backups
BACKUP_KEEP=7
IMAGE=""
BUILD=0
PULL=1
SKIP_BACKUP=0
ROLLBACK=1
SYNC_SCRIPTS=0
DRY_RUN=0

while [ $# -gt 0 ]; do
    case "$1" in
        --image) IMAGE="${2:?--image needs a value}"; shift 2 ;;
        --build) BUILD=1; shift ;;
        --no-pull) PULL=0; shift ;;
        --dir) DIR="${2:?}"; shift 2 ;;
        --compose-file) COMPOSE_FILE="${2:?}"; shift 2 ;;
        --env-file) ENV_FILE="${2:?}"; shift 2 ;;
        --service) SERVICE="${2:?}"; shift 2 ;;
        --health-url) HEALTH_URL="${2:?}"; shift 2 ;;
        --health-timeout) HEALTH_TIMEOUT="${2:?}"; shift 2 ;;
        --backup-dir) BACKUP_DIR="${2:?}"; shift 2 ;;
        --backup-keep) BACKUP_KEEP="${2:?}"; shift 2 ;;
        --skip-backup) SKIP_BACKUP=1; shift ;;
        --no-rollback) ROLLBACK=0; shift ;;
        --sync-scripts) SYNC_SCRIPTS=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [ -n "$IMAGE" ] && [ "$BUILD" = 1 ]; then
    echo "use either --image or --build" >&2; exit 2
fi
if [ -z "$IMAGE" ] && [ "$BUILD" = 0 ]; then
    echo "nothing to deploy: give --image REF or --build" >&2; usage >&2; exit 2
fi

STAMP="$(date -u +%Y%m%d-%H%M%S)"
STATE_FILE="$DIR/.deploy-state-${COMPOSE_FILE%.*}"
ENV_PATH="$DIR/$ENV_FILE"

log() { printf '[deploy %s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
die() { printf '[deploy] ERROR: %s\n' "$*" >&2; exit 1; }

# Print a command; run it unless --dry-run (redirecting stdin so piped callers like `ssh ... bash -s` are safe).
run() {
    printf '  $ %s\n' "$*"
    if [ "$DRY_RUN" = 0 ]; then "$@" </dev/null; fi
}

compose() {
    docker compose --project-directory "$DIR" -f "$DIR/$COMPOSE_FILE" --env-file "$ENV_PATH" "$@" </dev/null
}

# Set KEY=VALUE in the env file, keeping every other line (it may hold secrets).
set_env_var() {
    local key="$1" value="$2" tmp
    printf '  set %s=%s in %s\n' "$key" "$value" "$ENV_PATH"
    [ "$DRY_RUN" = 1 ] && return 0
    tmp="$(mktemp "$ENV_PATH.XXXXXX")"
    if [ -f "$ENV_PATH" ]; then
        grep -v "^${key}=" "$ENV_PATH" >"$tmp" || true
        chmod --reference="$ENV_PATH" "$tmp" 2>/dev/null || chmod 600 "$tmp"
    else
        chmod 600 "$tmp"
    fi
    printf '%s=%s\n' "$key" "$value" >>"$tmp"
    mv "$tmp" "$ENV_PATH"
}

# 0 when HEALTH_URL answers {"status":"ok"} within HEALTH_TIMEOUT seconds.
wait_healthy() {
    local deadline body
    deadline=$(( $(date +%s) + HEALTH_TIMEOUT ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        if body="$(curl -fsS -m 5 "$HEALTH_URL" 2>/dev/null)" && printf '%s' "$body" | grep -q '"status":"ok"'; then
            log "healthy: $body"
            return 0
        fi
        sleep 3
    done
    log "not healthy after ${HEALTH_TIMEOUT}s (last answer: ${body:-none})"
    return 1
}

swap_to() {
    local image="$1"
    set_env_var BAPER_IMAGE "$image"
    # The exported value wins over the env file for this run.
    export BAPER_IMAGE="$image"
    run compose up -d --no-deps --no-build "$SERVICE"
}

# ---------------------------------------------------------------------------
[ "$DRY_RUN" = 1 ] && log "DRY RUN: nothing will be changed"
command -v docker >/dev/null || die "docker not found"
docker compose version >/dev/null 2>&1 || die "docker compose v2 not found"
command -v curl >/dev/null || die "curl not found"
[ -f "$DIR/$COMPOSE_FILE" ] || die "$DIR/$COMPOSE_FILE not found"
grep -q 'BAPER_IMAGE' "$DIR/$COMPOSE_FILE" || die "$COMPOSE_FILE does not use \${BAPER_IMAGE} (use deploy/vps-nginx.compose.yml)"
if [ "$BUILD" = 1 ]; then
    [ -f "$DIR/src/deploy/Dockerfile" ] || die "$DIR/src/deploy/Dockerfile not found (upload the source first)"
fi
[ -f "$ENV_PATH" ] || { [ "$DRY_RUN" = 1 ] || touch "$ENV_PATH"; }

# 1. Obtain the new image first (before touching backups or rollback tags, so a failed
#    pull/build leaves zero side effects and the backup is taken right before the swap).
if [ "$BUILD" = 1 ]; then
    IMAGE="baper-backend:build-$STAMP"
    log "building $IMAGE from $DIR/src (slow on a small VPS)"
    export BAPER_IMAGE="$IMAGE"
    run compose build "$SERVICE"
elif [ "$PULL" = 1 ]; then
    log "pulling $IMAGE"
    run docker pull "$IMAGE"
else
    [ "$DRY_RUN" = 1 ] || docker image inspect "$IMAGE" >/dev/null || die "image $IMAGE not in the local store"
fi

# 2. What runs now (kept under an immutable local tag for rollback).
PREVIOUS=""
CID="$(compose ps -q "$SERVICE" 2>/dev/null || true)"
if [ -n "$CID" ]; then
    PREV_ID="$(docker inspect -f '{{.Image}}' "$CID")"
    PREVIOUS="baper-backend:rollback-$STAMP"
    log "running image $PREV_ID -> tagged $PREVIOUS"
    run docker tag "$PREV_ID" "$PREVIOUS"
else
    log "no running $SERVICE container: first deployment, no automatic rollback target"
fi

# 3. Backup immediately before swapping (fails the deployment when it fails).
if [ "$SKIP_BACKUP" = 1 ]; then
    log "skipping backup (--skip-backup)"
elif [ -n "$CID" ]; then
    log "backup"
    run compose exec -T "$SERVICE" baper-backend backup --out "$BACKUP_DIR" --keep "$BACKUP_KEEP" \
        || die "backup failed; nothing deployed"
else
    log "no running container to back up from; skipping backup"
fi

# 4. Swap and check.
log "starting $IMAGE"
swap_to "$IMAGE"
if [ "$DRY_RUN" = 1 ]; then
    log "would wait for $HEALTH_URL, then record $IMAGE (previous: ${PREVIOUS:-none}) in $STATE_FILE"
    exit 0
fi
if wait_healthy; then
    {
        printf 'CURRENT_IMAGE=%s\n' "$IMAGE"
        printf 'PREVIOUS_IMAGE=%s\n' "$PREVIOUS"
        printf 'DEPLOYED_AT=%s\n' "$STAMP"
    } >"$STATE_FILE"
    log "deployed $IMAGE (rollback target: ${PREVIOUS:-none}; see rollback.sh)"
    if [ "$SYNC_SCRIPTS" = 1 ]; then
        if compose exec -T "$SERVICE" test -d /usr/local/share/baper/deploy 2>/dev/null; then
            mkdir -p "$DIR/src/deploy"
            compose cp "$SERVICE:/usr/local/share/baper/deploy/." "$DIR/src/deploy/"
            chmod +x "$DIR/src/deploy/"*.sh 2>/dev/null || true
            log "synced bundled ops scripts into $DIR/src/deploy/"
        else
            log "note: image has no /usr/local/share/baper/deploy; skipping --sync-scripts"
        fi
    fi
    # Keep the three newest rollback tags.
    docker image ls --format '{{.Repository}}:{{.Tag}}' 'baper-backend' </dev/null \
        | grep ':rollback-' | sort -r | tail -n +4 | xargs -r docker rmi </dev/null >/dev/null 2>&1 || true
    # Keep the active image plus the two newest older :sha-* images from the same repository.
    REPO="${IMAGE%:*}"
    if [ "$REPO" != "$IMAGE" ]; then
        docker image ls --format '{{.CreatedAt}}|{{.Repository}}:{{.Tag}}' "$REPO" </dev/null \
            | grep ':sha-' | grep -Fv "$IMAGE" | sort -r | tail -n +3 | cut -d'|' -f2- \
            | xargs -r docker rmi </dev/null >/dev/null 2>&1 || true
    fi
    exit 0
fi

compose logs --tail 50 "$SERVICE" || true
if [ "$ROLLBACK" = 0 ] || [ -z "$PREVIOUS" ]; then
    die "deployment of $IMAGE is not healthy and no rollback was done"
fi
log "rolling back to $PREVIOUS"
swap_to "$PREVIOUS"
if wait_healthy; then
    die "deployment of $IMAGE failed its health check; rolled back to $PREVIOUS (healthy)"
fi
die "deployment of $IMAGE failed AND the rollback to $PREVIOUS is not healthy: act now (RUNBOOK.md)"
