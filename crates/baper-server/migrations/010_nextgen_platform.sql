-- Migration 010: Next-gen platform features (performance indexes, rename lineage,
-- rolling vault state hash, virtual/inline blobs, multi-device handoff, refresh theft
-- detection, persisted login guard, KEK/DEK E2EE key wrapping, encrypted snapshots,
-- scoped API tokens, capability shares, webhooks, QR device pairing, passkeys, suspension).

-- 1. Covering index for Time-Machine `manifest?at=` window queries.
CREATE INDEX IF NOT EXISTS idx_revisions_vault_created_path
    ON revisions(vault_id, created_at, path, rev DESC, id DESC);

-- 2. Rename lineage & semantic operation kind.
ALTER TABLE revisions ADD COLUMN prev_path TEXT;
ALTER TABLE changes ADD COLUMN prev_path TEXT;
ALTER TABLE changes ADD COLUMN op TEXT;

-- 3. Vault rolling state hash & E2EE KEK/DEK key wrapping.
ALTER TABLE vaults ADD COLUMN state_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE vaults ADD COLUMN e2ee_wrapped_key TEXT;
ALTER TABLE vaults ADD COLUMN e2ee_key_version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE vault_members ADD COLUMN e2ee_wrapped_key TEXT;

-- 4. Encrypted snapshots flag for E2EE vaults.
ALTER TABLE vault_snapshots ADD COLUMN encrypted INTEGER NOT NULL DEFAULT 0;

-- 5. Blob storage tiering (`file`, `virtual`, `inline`, `s3`) + inline micro-blob table.
ALTER TABLE blobs ADD COLUMN storage TEXT NOT NULL DEFAULT 'file';
CREATE TABLE IF NOT EXISTS blob_inline (
    hash TEXT PRIMARY KEY REFERENCES blobs(hash) ON DELETE CASCADE,
    data BLOB NOT NULL
) WITHOUT ROWID;

-- 6. Device refresh-token theft detection & per-vault sync cursor reporting.
ALTER TABLE devices ADD COLUMN prev_refresh_token_hash TEXT;
ALTER TABLE devices ADD COLUMN prev_refresh_grace_until INTEGER;
ALTER TABLE devices ADD COLUMN synced_seqs_json TEXT;
CREATE INDEX IF NOT EXISTS idx_devices_prev_refresh
    ON devices(prev_refresh_token_hash)
    WHERE prev_refresh_token_hash IS NOT NULL;

-- 7. Account suspension & persisted LoginGuard state.
ALTER TABLE users ADD COLUMN suspended_at INTEGER;

CREATE TABLE IF NOT EXISTS login_guard_state (
    key             TEXT PRIMARY KEY,
    failures        INTEGER NOT NULL,
    window_start_ms INTEGER NOT NULL,
    locked_until_ms INTEGER,
    lockouts        INTEGER NOT NULL,
    last_event_ms   INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS login_trusted_pairs (
    pair_key      TEXT PRIMARY KEY,
    expires_at_ms INTEGER NOT NULL
) WITHOUT ROWID;

-- 8. Multi-device handoff cards with extensible workspace payload.
CREATE TABLE IF NOT EXISTS handoff_devices (
    vault_id     TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id    TEXT NOT NULL,
    doc_path     TEXT NOT NULL DEFAULT '',
    line         INTEGER NOT NULL DEFAULT 0,
    col          INTEGER NOT NULL DEFAULT 0,
    scroll_top   INTEGER NOT NULL DEFAULT 0,
    basket_json  TEXT NOT NULL DEFAULT '[]',
    payload_json TEXT,
    device_name  TEXT NOT NULL DEFAULT '',
    updated_at   INTEGER NOT NULL,
    PRIMARY KEY (vault_id, user_id, device_id)
);
CREATE INDEX IF NOT EXISTS idx_handoff_devices_vault_user
    ON handoff_devices(vault_id, user_id, updated_at DESC);

-- 9. Scoped Personal Access Tokens (PATs).
CREATE TABLE IF NOT EXISTS api_tokens (
    id           TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    vault_id     TEXT REFERENCES vaults(id) ON DELETE CASCADE,
    role         TEXT NOT NULL CHECK (role IN ('viewer', 'editor', 'inbox')),
    path_prefix  TEXT,
    expires_at   INTEGER,
    revoked_at   INTEGER,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_api_tokens_user ON api_tokens(user_id);

-- 10. Capability Share Links (public/unlisted read-only note/folder sharing).
CREATE TABLE IF NOT EXISTS vault_shares (
    id            TEXT PRIMARY KEY,
    vault_id      TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    created_by    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash    TEXT NOT NULL UNIQUE,
    path_prefix   TEXT NOT NULL,
    is_prefix     INTEGER NOT NULL DEFAULT 0,
    password_hash TEXT,
    e2ee_meta     TEXT,
    expires_at    INTEGER,
    max_views     INTEGER,
    view_count    INTEGER NOT NULL DEFAULT 0,
    revoked_at    INTEGER,
    created_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vault_shares_vault ON vault_shares(vault_id);

-- 11. User-configured vault webhooks.
CREATE TABLE IF NOT EXISTS vault_webhooks (
    id                TEXT PRIMARY KEY,
    vault_id          TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    created_by        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    url               TEXT NOT NULL,
    secret            TEXT NOT NULL,
    events            TEXT NOT NULL DEFAULT 'commit,restore',
    path_prefix       TEXT,
    enabled           INTEGER NOT NULL DEFAULT 1,
    failure_count     INTEGER NOT NULL DEFAULT 0,
    last_error        TEXT,
    last_delivered_at INTEGER,
    created_at        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vault_webhooks_vault ON vault_webhooks(vault_id);

-- 12. Zero-knowledge QR / short-code device pairing relay.
CREATE TABLE IF NOT EXISTS device_pairings (
    id                   TEXT PRIMARY KEY,
    code_hash            TEXT NOT NULL UNIQUE,
    requester_pubkey     TEXT NOT NULL,
    device_name          TEXT NOT NULL,
    platform             TEXT NOT NULL DEFAULT '',
    status               TEXT NOT NULL DEFAULT 'pending',
    user_id              TEXT REFERENCES users(id) ON DELETE CASCADE,
    encrypted_bundle     TEXT,
    issued_device_id     TEXT,
    issued_access_token  TEXT,
    issued_refresh_token TEXT,
    access_expires_at    INTEGER,
    refresh_expires_at   INTEGER,
    expires_at           INTEGER NOT NULL,
    created_at           INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_device_pairings_expires ON device_pairings(expires_at);

-- 13. Passkeys / WebAuthn credentials & challenges.
CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id   TEXT NOT NULL UNIQUE,
    public_key_spki TEXT NOT NULL,
    algorithm       TEXT NOT NULL DEFAULT 'ES256',
    sign_count      INTEGER NOT NULL DEFAULT 0,
    name            TEXT NOT NULL,
    created_at      INTEGER NOT NULL,
    last_used_at    INTEGER
);
CREATE INDEX IF NOT EXISTS idx_webauthn_user ON webauthn_credentials(user_id);

CREATE TABLE IF NOT EXISTS webauthn_challenges (
    id         TEXT PRIMARY KEY,
    user_id    TEXT,
    kind       TEXT NOT NULL,
    challenge  TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_exp ON webauthn_challenges(expires_at);
