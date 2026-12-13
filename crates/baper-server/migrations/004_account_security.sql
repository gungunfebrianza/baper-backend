-- Account security: TOTP 2FA, password reset tokens, security event log, and opaque
-- per-revision client metadata (`meta` on commit put ops).

-- TOTP (RFC 6238). `totp_secret` is set while 2FA is enabled; `totp_pending_secret` holds a
-- secret from /2fa/setup until /2fa/enable confirms it. `totp_last_step` rejects code replay.
ALTER TABLE users ADD COLUMN totp_secret TEXT;
ALTER TABLE users ADD COLUMN totp_pending_secret TEXT;
ALTER TABLE users ADD COLUMN totp_enabled_at INTEGER;
ALTER TABLE users ADD COLUMN totp_last_step INTEGER;

-- Single-use recovery codes, stored as salted SHA-256 hashes.
CREATE TABLE IF NOT EXISTS totp_recovery_codes (
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  TEXT NOT NULL,
    used_at    INTEGER,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, code_hash)
) WITHOUT ROWID;

-- One-time password reset tokens (SHA-256 hashed, 30 min, single use).
CREATE TABLE IF NOT EXISTS password_resets (
    token_hash TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    used_at    INTEGER,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_password_resets_user ON password_resets(user_id);

-- Account security log shown to the user (newest first, bounded per user).
CREATE TABLE IF NOT EXISTS security_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,
    device_id   TEXT,
    device_name TEXT,
    ip          TEXT,
    user_agent  TEXT,
    created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_security_events_user ON security_events(user_id, id DESC);

-- Opaque client metadata (<= 512 bytes) per revision, mirrored on the live row and the change feed.
ALTER TABLE files ADD COLUMN meta TEXT;
ALTER TABLE changes ADD COLUMN meta TEXT;
ALTER TABLE revisions ADD COLUMN meta TEXT;
