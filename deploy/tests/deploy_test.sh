#!/usr/bin/env bash
# Behavioural tests for deploy.sh and rollback.sh. `docker` and `curl` are replaced by stubs,
# so nothing is deployed and no Docker daemon is needed. Run: bash deploy/tests/deploy_test.sh
# The helpers below are called through `check`, which shellcheck cannot follow.
# shellcheck disable=SC2317,SC2329
set -euo pipefail

SCRIPTS="$(cd "$(dirname "$0")/.." && pwd)"
ROOT="$(mktemp -d)"
trap 'rm -rf "$ROOT"' EXIT
mkdir "$ROOT/bin"

# Logs each call; PULL_FAILS / BACKUP_FAILS make that step fail.
cat >"$ROOT/bin/docker" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"$CALLS"
case "$*" in
    "pull "*) [ -z "${PULL_FAILS:-}" ] ;;
    *" ps -q "*) echo container-1 ;;
    "inspect -f "*) echo sha256:old ;;
    *" baper-backend backup "*) [ -z "${BACKUP_FAILS:-}" ] ;;
    "exec "*) exit 1 ;;
esac
STUB
# Healthy unless the env file selects an image whose name contains "bad".
cat >"$ROOT/bin/curl" <<'STUB'
#!/usr/bin/env bash
if grep -q '^BAPER_IMAGE=.*bad' "$PROJECT/.env"; then exit 22; fi
echo '{"status":"ok"}'
STUB
printf '#!/usr/bin/env bash\n' >"$ROOT/bin/sleep"
chmod +x "$ROOT/bin/"*
export PATH="$ROOT/bin:$PATH"

FAILED=0
check() { # check <description> <command...>
    local what="$1"; shift
    if "$@"; then echo "ok   $CASE: $what"; else echo "FAIL $CASE: $what"; FAILED=1; fi
}
not() { ! "$@"; }
calls() { grep -q -- "$1" "$CALLS"; }
env_has() { grep -qx -- "$1" "$PROJECT/.env"; }
line_of() { grep -n -m1 -- "$1" "$CALLS" | cut -d: -f1; }
before() { [ "$(line_of "$1")" -lt "$(line_of "$2")" ]; }

new_case() {
    CASE="$1"
    PROJECT="$ROOT/$1"
    CALLS="$PROJECT/calls"
    STATE="$PROJECT/.deploy-state-docker-compose"
    export PROJECT CALLS
    mkdir "$PROJECT"
    : >"$CALLS"
    # shellcheck disable=SC2016 # written literally, as in the real compose file
    echo 'image: ${BAPER_IMAGE:-none}' >"$PROJECT/docker-compose.yml"
    printf 'SECRET=keep-me\nBAPER_IMAGE=repo:sha-old\n' >"$PROJECT/.env"
    unset PULL_FAILS BACKUP_FAILS BAPER_IMAGE
}
deploy() {
    RC=0
    "$SCRIPTS/deploy.sh" --dir "$PROJECT" --health-timeout 1 "$@" >"$PROJECT/out" 2>&1 || RC=$?
}

new_case success
deploy --image repo:sha-new
check "exits 0" test "$RC" = 0
check "selects the new image" env_has BAPER_IMAGE=repo:sha-new
check "keeps other settings" env_has SECRET=keep-me
check "backs up before the swap" before "baper-backend backup" "up -d"
check "records the previous image" grep -q '^PREVIOUS_IMAGE=baper-backend:rollback-' "$STATE"

new_case unhealthy
deploy --image repo:sha-bad
check "reports failure" test "$RC" != 0
check "returns to the previous image" grep -q '^BAPER_IMAGE=baper-backend:rollback-' "$PROJECT/.env"
check "starts twice: new, then previous" test "$(grep -c 'up -d' "$CALLS")" = 2
check "keeps other settings" env_has SECRET=keep-me
check "does not record a deployment" not test -e "$STATE"

new_case backup_fails
export BACKUP_FAILS=1
deploy --image repo:sha-new
check "reports failure" test "$RC" != 0
check "does not swap" not calls "up -d"
check "keeps the old image" env_has BAPER_IMAGE=repo:sha-old

new_case pull_fails
export PULL_FAILS=1
deploy --image repo:sha-new
check "reports failure" test "$RC" != 0
check "does not back up or swap" not grep -qE 'backup|up -d' "$CALLS"
check "keeps the old image" env_has BAPER_IMAGE=repo:sha-old

new_case dry_run
deploy --image repo:sha-new --dry-run
check "exits 0" test "$RC" = 0
check "changes nothing" not grep -qE '^pull|^tag|backup|up -d' "$CALLS"
check "keeps the old image" env_has BAPER_IMAGE=repo:sha-old

new_case rollback
echo 'PREVIOUS_IMAGE=repo:sha-previous' >"$STATE"
RC=0
"$SCRIPTS/rollback.sh" --dir "$PROJECT" --health-timeout 1 >"$PROJECT/out" 2>&1 || RC=$?
check "exits 0" test "$RC" = 0
check "selects the recorded image" env_has BAPER_IMAGE=repo:sha-previous
check "uses the local image" not calls "^pull"

new_case rollback_without_state
RC=0
"$SCRIPTS/rollback.sh" --dir "$PROJECT" >"$PROJECT/out" 2>&1 || RC=$?
check "refuses" test "$RC" != 0
check "does not swap" not calls "up -d"

exit "$FAILED"
