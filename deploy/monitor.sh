#!/usr/bin/env bash
# Health monitor for a baper-backend VPS, meant for cron (every 10-15 min):
#   */10 * * * * /opt/baper/src/deploy/monitor.sh --env-file /opt/baper/monitor.env >>/var/log/baper-monitor.log 2>&1
#
# Checks: /healthz answers "ok"; TLS certificate expires in more than N days; disks below N %;
# container memory below N % of its limit; newest backup younger than N hours and no
# `*.db.corrupt` newer than it. Problems go to BAPER_ALERT_WEBHOOK (JSON POST, with `text` and
# `content` for Slack/Discord); the same problem is repeated at most every
# BAPER_MONITOR_REPEAT_HOURS, and a "recovered" message follows when all checks pass again.
# Exit status: 0 all fine, 1 problems found, 2 usage error.
#
# Settings (environment or --env-file, all optional):
#   BAPER_MONITOR_HEALTH_URL     http://127.0.0.1:4100/readyz
#   BAPER_MONITOR_METRICS_URL    http://127.0.0.1:4100/metrics (empty = skip error-rate check)
#   BAPER_MONITOR_METRICS_TOKEN  Bearer token for /metrics (optional if loopback-allowed)
#   BAPER_MONITOR_INTERNAL_MAX   5 (max new internal errors between checks before alerting)
#   BAPER_MONITOR_DB_BUSY_MAX    20 (max new 503 db_busy errors between checks before alerting)
#   BAPER_MONITOR_DOMAIN         host name for the certificate check (skipped when empty)
#   BAPER_MONITOR_CERT_DAYS      21
#   BAPER_MONITOR_DISK_PATHS     "/ /var/lib/docker /opt/baper/backups"
#   BAPER_MONITOR_DISK_PCT       85
#   BAPER_MONITOR_CONTAINER      container name (default: the compose service's container)
#   BAPER_MONITOR_COMPOSE_DIR    /opt/baper   (used to find the container)
#   BAPER_MONITOR_MEM_PCT        90
#   BAPER_MONITOR_BACKUP_DIR     /opt/baper/backups
#   BAPER_MONITOR_BACKUP_HOURS   26
#   BAPER_MONITOR_STATE          /var/tmp/baper-monitor.state
#   BAPER_MONITOR_REPEAT_HOURS   6
#   BAPER_ALERT_WEBHOOK          where alerts go (without it problems are only printed)
set -euo pipefail

DRY_RUN=0
QUIET=0
while [ $# -gt 0 ]; do
    case "$1" in
        --env-file)
            # shellcheck disable=SC1090
            . "${2:?--env-file needs a path}"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        --quiet) QUIET=1; shift ;;
        -h|--help) sed -n '2,27p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

HEALTH_URL="${BAPER_MONITOR_HEALTH_URL:-http://127.0.0.1:4100/readyz}"
METRICS_URL="${BAPER_MONITOR_METRICS_URL:-}"
METRICS_TOKEN="${BAPER_MONITOR_METRICS_TOKEN:-}"
INTERNAL_MAX="${BAPER_MONITOR_INTERNAL_MAX:-5}"
DB_BUSY_MAX="${BAPER_MONITOR_DB_BUSY_MAX:-20}"
DOMAIN="${BAPER_MONITOR_DOMAIN:-}"
CERT_DAYS="${BAPER_MONITOR_CERT_DAYS:-21}"
DISK_PATHS="${BAPER_MONITOR_DISK_PATHS:-/ /var/lib/docker /opt/baper/backups}"
DISK_PCT="${BAPER_MONITOR_DISK_PCT:-85}"
CONTAINER="${BAPER_MONITOR_CONTAINER:-}"
COMPOSE_DIR="${BAPER_MONITOR_COMPOSE_DIR:-/opt/baper}"
MEM_PCT="${BAPER_MONITOR_MEM_PCT:-90}"
BACKUP_DIR="${BAPER_MONITOR_BACKUP_DIR:-/opt/baper/backups}"
BACKUP_HOURS="${BAPER_MONITOR_BACKUP_HOURS:-26}"
STATE="${BAPER_MONITOR_STATE:-/var/tmp/baper-monitor.state}"
REPEAT_HOURS="${BAPER_MONITOR_REPEAT_HOURS:-6}"
WEBHOOK="${BAPER_ALERT_WEBHOOK:-}"

PROBLEMS=()
problem() { PROBLEMS+=("$1"); }
info() { [ "$QUIET" = 1 ] || printf '  ok  %s\n' "$*"; }

# --- /healthz ---------------------------------------------------------------
if body="$(curl -fsS -m 10 "$HEALTH_URL" 2>&1)"; then
    if printf '%s' "$body" | grep -q '"status":"ok"'; then
        info "healthz: $(printf '%s' "$body" | head -c 160)"
    else
        problem "healthz is not ok: $(printf '%s' "$body" | head -c 300)"
    fi
else
    problem "healthz unreachable ($HEALTH_URL): $(printf '%s' "$body" | head -c 200)"
fi

# --- /metrics (optional: internal errors, panics, DB/GC/scrub health) ---------
if [ -n "$METRICS_URL" ]; then
    auth_args=()
    [ -n "$METRICS_TOKEN" ] && auth_args=(-H "Authorization: Bearer $METRICS_TOKEN")
    if mbody="$(curl -fsS -m 10 "${auth_args[@]}" "$METRICS_URL" 2>&1)"; then
        metric_val() { printf '%s\n' "$mbody" | awk -v k="$1" '$1 == k { print $2; exit }'; }
        cur_int="$(metric_val baper_http_internal_errors_total)"; cur_int="${cur_int:-0}"
        cur_pan="$(metric_val baper_http_panics_total)"; cur_pan="${cur_pan:-0}"
        cur_busy="$(metric_val baper_db_busy_total)"; cur_busy="${cur_busy:-0}"
        cur_qfail="$(metric_val baper_blob_scrub_quarantine_failed_total)"; cur_qfail="${cur_qfail:-0}"
        db_poison="$(metric_val baper_db_lock_poisoned)"; db_poison="${db_poison:-0}"
        gc_status="$(metric_val baper_gc_last_status)"
        mstate="${STATE}.metrics"
        prev_int=0; prev_pan=0; prev_busy=0; prev_qfail=0
        if [ -f "$mstate" ]; then
            read -r prev_int prev_pan prev_busy prev_qfail <"$mstate" || true
        fi
        prev_busy="${prev_busy:-0}"; prev_qfail="${prev_qfail:-0}"
        # Counter reset (process restart) starts a new baseline from 0.
        d_int=$(( cur_int >= prev_int ? cur_int - prev_int : cur_int ))
        d_pan=$(( cur_pan >= prev_pan ? cur_pan - prev_pan : cur_pan ))
        d_busy=$(( cur_busy >= prev_busy ? cur_busy - prev_busy : cur_busy ))
        d_qfail=$(( cur_qfail >= prev_qfail ? cur_qfail - prev_qfail : cur_qfail ))
        [ "$DRY_RUN" = 1 ] || printf '%s %s %s %s\n' "$cur_int" "$cur_pan" "$cur_busy" "$cur_qfail" >"$mstate"
        [ "$db_poison" = "1" ] && problem "SQLite connection lock is poisoned (restart required)"
        [ "$gc_status" = "0" ] && problem "last scheduled GC run failed or left undeleted blob files"
        [ "$d_qfail" -gt 0 ] && problem "scrubber failed to quarantine $d_qfail corrupt blob(s)"
        [ "$d_busy" -gt "$DB_BUSY_MAX" ] && problem "server recorded $d_busy SQLite db_busy error(s) since last check (limit $DB_BUSY_MAX)"
        if [ "$d_pan" -gt 0 ]; then
            problem "server recorded $d_pan handler panic(s) since last check (total $cur_pan)"
        elif [ "$d_int" -gt "$INTERNAL_MAX" ]; then
            problem "server recorded $d_int internal error(s) since last check (limit $INTERNAL_MAX, total $cur_int)"
        else
            info "metrics: +${d_int} internal, +${d_pan} panic, +${d_busy} db_busy, poison=${db_poison}"
        fi
    else
        problem "metrics unreachable ($METRICS_URL): $(printf '%s' "$mbody" | head -c 200)"
    fi
fi

# --- certificate --------------------------------------------------------------
if [ -n "$DOMAIN" ]; then
    end="$(echo | timeout 15 openssl s_client -servername "$DOMAIN" -connect "$DOMAIN:443" 2>/dev/null \
        | openssl x509 -noout -enddate 2>/dev/null | sed 's/^notAfter=//')" || end=""
    if [ -z "$end" ]; then
        problem "cannot read the TLS certificate of $DOMAIN"
    else
        days=$(( ( $(date -d "$end" +%s) - $(date +%s) ) / 86400 ))
        if [ "$days" -lt "$CERT_DAYS" ]; then
            problem "TLS certificate of $DOMAIN expires in $days day(s) ($end)"
        else
            info "certificate: $days days left"
        fi
    fi
fi

# --- disks ----------------------------------------------------------------------
for p in $DISK_PATHS; do
    [ -e "$p" ] || continue
    used="$(df --output=pcent "$p" 2>/dev/null | tail -1 | tr -dc '0-9')"
    if [ "${used:-0}" -ge "$DISK_PCT" ]; then
        problem "disk $p is ${used}% full (limit ${DISK_PCT}%)"
    else
        info "disk $p: ${used}%"
    fi
done

# --- container memory -----------------------------------------------------------
if command -v docker >/dev/null 2>&1; then
    if [ -z "$CONTAINER" ] && [ -f "$COMPOSE_DIR/docker-compose.yml" ]; then
        CONTAINER="$(docker compose --project-directory "$COMPOSE_DIR" ps -q baper-backend 2>/dev/null || true)"
    fi
    if [ -n "$CONTAINER" ]; then
        state="$(docker inspect -f '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}' "$CONTAINER" 2>/dev/null || echo missing)"
        case "$state" in
            "running healthy"|"running ") info "container: $state" ;;
            *) problem "container $CONTAINER is '$state'" ;;
        esac
        mem="$(docker stats --no-stream --format '{{.MemPerc}}' "$CONTAINER" 2>/dev/null | tr -d '%' || true)"
        if [ -n "$mem" ]; then
            if [ "${mem%.*}" -ge "$MEM_PCT" ]; then
                problem "container memory at ${mem}% of its limit (limit ${MEM_PCT}%)"
            else
                info "container memory: ${mem}%"
            fi
        fi
    else
        problem "baper-backend container not found"
    fi
fi

# --- backups --------------------------------------------------------------------
if [ -d "$BACKUP_DIR" ]; then
    newest="$(find "$BACKUP_DIR" -maxdepth 1 -name 'baper-*.db' -printf '%T@ %p\n' 2>/dev/null | sort -n | tail -1)"
    if [ -z "$newest" ]; then
        problem "no backup in $BACKUP_DIR"
    else
        age_h=$(( ( $(date +%s) - ${newest%%.*} ) / 3600 ))
        if [ "$age_h" -ge "$BACKUP_HOURS" ]; then
            problem "newest backup is ${age_h} h old (${newest#* })"
        else
            info "backup: ${age_h} h old"
        fi
        corrupt="$(find "$BACKUP_DIR" -maxdepth 1 -name '*.db.corrupt' -newer "${newest#* }" 2>/dev/null | head -1)"
        [ -z "$corrupt" ] || problem "a backup failed its integrity check: $corrupt"
    fi
else
    problem "backup folder $BACKUP_DIR missing"
fi

# --- report / alert ---------------------------------------------------------------
send() {
    local event="$1" message="$2" line payload
    line="[baper-monitor @$(hostname)] $event: $message"
    if [ "$DRY_RUN" = 1 ] || [ -z "$WEBHOOK" ]; then
        printf 'ALERT (not sent%s): %s\n' "$([ "$DRY_RUN" = 1 ] && echo ', dry run' || echo ', no BAPER_ALERT_WEBHOOK')" "$line"
        return 0
    fi
    # JSON-escape backslashes, quotes and newlines.
    esc() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | awk 'BEGIN{ORS="\\n"} {print}' | sed 's/\\n$//'; }
    payload="$(printf '{"service":"baper-monitor","event":"%s","message":"%s","host":"%s","text":"%s","content":"%s"}' \
        "$(esc "$event")" "$(esc "$message")" "$(esc "$(hostname)")" "$(esc "$line")" "$(esc "$line")")"
    curl -fsS -m 20 -X POST -H 'Content-Type: application/json' --data-binary "$payload" "$WEBHOOK" >/dev/null \
        || echo "alert webhook failed" >&2
}

now="$(date +%s)"
if [ "${#PROBLEMS[@]}" -gt 0 ]; then
    summary="$(printf '%s; ' "${PROBLEMS[@]}")"
    summary="${summary%; }"
    printf 'PROBLEM %s\n' "${PROBLEMS[@]}"
    digest="$(printf '%s' "$summary" | sed 's/[0-9]\+/N/g' | md5sum | cut -c1-12)"
    last_digest=""; last_time=0
    if [ -f "$STATE" ]; then
        read -r last_digest last_time <"$STATE" || true
    fi
    if [ "$digest" != "$last_digest" ] || [ $(( now - ${last_time:-0} )) -ge $(( REPEAT_HOURS * 3600 )) ]; then
        send "problem" "$summary"
        [ "$DRY_RUN" = 1 ] || printf '%s %s\n' "$digest" "$now" >"$STATE"
    else
        [ "$QUIET" = 1 ] || echo "(already alerted; repeating after ${REPEAT_HOURS} h)"
    fi
    exit 1
fi

if [ -f "$STATE" ]; then
    send "recovered" "all checks pass again"
    [ "$DRY_RUN" = 1 ] || rm -f "$STATE"
fi
[ "$QUIET" = 1 ] || echo "all checks passed"
exit 0
