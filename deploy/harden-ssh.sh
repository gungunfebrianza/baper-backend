#!/usr/bin/env bash
# SSH and update hardening for a Debian/Ubuntu VPS. Idempotent.
#
#   harden-ssh.sh                  # audit (default): print what is and is not hardened, change nothing
#   harden-ssh.sh --apply --dry-run  # print what --apply would change
#   sudo harden-ssh.sh --apply     # apply
#
# --apply does:
#   * /etc/ssh/sshd_config.d/00-baper-hardening.conf: PasswordAuthentication no,
#     KbdInteractiveAuthentication no, PermitRootLogin no (prohibit-password with
#     --allow-root-keys; --deny-root is the default and kept for compatibility), validated with `sshd -t` before sshd is reloaded. The 00- prefix matters:
#     sshd keeps the FIRST value it reads, and cloud images ship 50-cloud-init.conf with
#     "PasswordAuthentication yes".
#   * fail2ban with an sshd jail (/etc/fail2ban/jail.d/baper-sshd.local, systemd backend).
#   * unattended-upgrades enabled (/etc/apt/apt.conf.d/20auto-upgrades).
#
# Safety: refuses to turn password logins off unless an authorized_keys file with a key exists
# for root or a sudo/admin user. Keep your current SSH session open and test a NEW login
# (ssh -o PreferredAuthentications=publickey ...) before closing it.
set -euo pipefail

MODE=audit
DRY_RUN=0
ROOT_POLICY=no
MAXRETRY=5

while [ $# -gt 0 ]; do
    case "$1" in
        --audit) MODE=audit; shift ;;
        --apply) MODE=apply; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --deny-root) ROOT_POLICY=no; shift ;;
        --allow-root-keys) ROOT_POLICY=prohibit-password; shift ;;
        --maxretry) MAXRETRY="${2:?}"; shift 2 ;;
        -h|--help) sed -n '2,22p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

SSHD_DROPIN=/etc/ssh/sshd_config.d/00-baper-hardening.conf
JAIL=/etc/fail2ban/jail.d/baper-sshd.local
AUTO_UPGRADES=/etc/apt/apt.conf.d/20auto-upgrades

SSHD_CONTENT="# Managed by baper-backend deploy/harden-ssh.sh
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PermitRootLogin $ROOT_POLICY
PermitEmptyPasswords no
MaxAuthTries 4
X11Forwarding no"

JAIL_CONTENT="# Managed by baper-backend deploy/harden-ssh.sh
[sshd]
enabled = true
backend = systemd
maxretry = $MAXRETRY
findtime = 10m
bantime = 1h
bantime.increment = true
bantime.maxtime = 1w"

AUTO_CONTENT='// Managed by baper-backend deploy/harden-ssh.sh
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";'

status() { printf '  %-5s %s\n' "$1" "$2"; }
GAPS=0
gap() { status "GAP" "$1"; GAPS=$((GAPS + 1)); }

audit() {
    echo "SSH / update hardening audit on $(hostname)"
    if command -v sshd >/dev/null 2>&1 && [ "$(id -u)" = 0 ]; then
        local eff
        eff="$(sshd -T 2>/dev/null || true)"
        local pa pr kb
        pa="$(printf '%s\n' "$eff" | awk '$1 == "passwordauthentication" {print $2}')"
        pr="$(printf '%s\n' "$eff" | awk '$1 == "permitrootlogin" {print $2}')"
        kb="$(printf '%s\n' "$eff" | awk '$1 == "kbdinteractiveauthentication" {print $2}')"
        if [ "$pa" = no ]; then
            status ok "PasswordAuthentication no"
        else
            gap "PasswordAuthentication is '${pa:-?}'"
        fi
        if [ "${kb:-no}" = no ]; then
            status ok "KbdInteractiveAuthentication no"
        else
            gap "KbdInteractiveAuthentication is '$kb'"
        fi
        case "$pr" in
            no|prohibit-password|without-password) status ok "PermitRootLogin $pr" ;;
            *) gap "PermitRootLogin is '${pr:-?}'" ;;
        esac
    else
        status "?" "run as root to read the effective sshd settings (sshd -T)"
    fi
    if command -v fail2ban-client >/dev/null 2>&1; then
        if fail2ban-client status sshd >/dev/null 2>&1; then
            status ok "fail2ban sshd jail active"
        else
            gap "fail2ban installed but the sshd jail is not active"
        fi
    else
        gap "fail2ban not installed"
    fi
    if dpkg -s unattended-upgrades >/dev/null 2>&1; then
        if grep -qs 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/*; then
            status ok "unattended-upgrades enabled"
        else
            gap "unattended-upgrades installed but not enabled"
        fi
    else
        gap "unattended-upgrades not installed"
    fi
    if [ -f /var/run/reboot-required ]; then
        status info "a reboot is pending (/var/run/reboot-required)"
    fi
    echo "$GAPS gap(s)"
}

# Write CONTENT to FILE when it differs; return 0 if it changed (or would change).
write_if_changed() {
    local file="$1" content="$2"
    if [ -f "$file" ] && [ "$(cat "$file")" = "$content" ]; then
        echo "  unchanged $file"
        return 1
    fi
    echo "  write $file"
    if [ "$DRY_RUN" = 1 ]; then
        printf '%s\n' "$content" | sed 's/^/      | /'
        return 0
    fi
    install -d -m 755 "$(dirname "$file")"
    printf '%s\n' "$content" >"$file.baper-new"
    chmod 644 "$file.baper-new"
    mv "$file.baper-new" "$file"
    return 0
}

do_run() {
    echo "  \$ $*"
    if [ "$DRY_RUN" = 0 ]; then "$@"; fi
}

has_admin_key() {
    local home user
    for home in /root /home/*; do
        [ -s "$home/.ssh/authorized_keys" ] || continue
        grep -Eq '^(ssh-|ecdsa-|sk-)' "$home/.ssh/authorized_keys" || continue
        user="$(basename "$home")"
        [ "$home" = /root ] && return 0
        if id -nG "$user" 2>/dev/null | grep -Eqw 'sudo|admin|wheel'; then
            return 0
        fi
    done
    return 1
}

apply() {
    if [ "$(id -u)" != 0 ] && [ "$DRY_RUN" = 0 ]; then
        echo "--apply needs root (or add --dry-run)" >&2; exit 1
    fi
    echo "== sshd"
    if ! has_admin_key; then
        echo "  REFUSING to disable password logins: no authorized_keys with a key for root or a sudo user" >&2
        exit 1
    fi
    if ! grep -Eqs '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/\*\.conf' /etc/ssh/sshd_config; then
        echo "  /etc/ssh/sshd_config does not include sshd_config.d/*.conf; add" >&2
        echo "    Include /etc/ssh/sshd_config.d/*.conf" >&2
        echo "  as its first line, then re-run" >&2
        exit 1
    fi
    local backup=""
    if [ -f "$SSHD_DROPIN" ] && [ "$DRY_RUN" = 0 ]; then
        backup="$(mktemp)"; cp "$SSHD_DROPIN" "$backup"
    fi
    if write_if_changed "$SSHD_DROPIN" "$SSHD_CONTENT"; then
        if [ "$DRY_RUN" = 0 ] && ! sshd -t; then
            echo "  sshd -t failed; restoring the previous file" >&2
            if [ -n "$backup" ]; then mv "$backup" "$SSHD_DROPIN"; else rm -f "$SSHD_DROPIN"; fi
            exit 1
        fi
        do_run systemctl reload ssh 2>/dev/null || do_run systemctl reload sshd
    fi
    [ -z "$backup" ] || rm -f "$backup"

    echo "== fail2ban"
    if ! command -v fail2ban-client >/dev/null 2>&1; then
        do_run apt-get update -qq
        do_run env DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get install -y -qq fail2ban
    fi
    if write_if_changed "$JAIL" "$JAIL_CONTENT"; then
        # `fail2ban-client reload` right after a first start fails ("Could not find server"):
        # a restart picks up the jail whether fail2ban was running or not.
        do_run systemctl enable fail2ban
        do_run systemctl restart fail2ban
    fi

    echo "== unattended-upgrades"
    if ! dpkg -s unattended-upgrades >/dev/null 2>&1; then
        do_run env DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get install -y -qq unattended-upgrades
    fi
    if write_if_changed "$AUTO_UPGRADES" "$AUTO_CONTENT"; then
        do_run systemctl enable --now unattended-upgrades
    fi
    echo "Done. Test a NEW ssh login with your key before closing this session."
}

if [ "$MODE" = apply ]; then
    apply
    echo
    [ "$DRY_RUN" = 1 ] || audit
else
    audit
    [ "$GAPS" = 0 ] || exit 1
fi
