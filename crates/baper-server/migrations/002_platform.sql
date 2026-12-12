-- Platform expansion: invites, shared vault ACLs, cross-device handoff, and index/semantic snapshots

CREATE TABLE IF NOT EXISTS invites (
    token_hash  TEXT PRIMARY KEY,
    email       TEXT,
    quota_bytes INTEGER,
    created_by  TEXT,
    expires_at  INTEGER NOT NULL,
    used_at     INTEGER,
    used_by     TEXT,
    created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS vault_members (
    vault_id   TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role       TEXT NOT NULL CHECK (role IN ('owner', 'editor', 'viewer')),
    added_at   INTEGER NOT NULL,
    PRIMARY KEY (vault_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_vault_members_user ON vault_members(user_id);

-- Backfill existing vaults so every owner is also represented cleanly if queried via vault_members.
INSERT OR IGNORE INTO vault_members (vault_id, user_id, role, added_at)
SELECT id, user_id, 'owner', created_at FROM vaults;

CREATE TABLE IF NOT EXISTS handoff_state (
    vault_id    TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    doc_path    TEXT NOT NULL DEFAULT '',
    line        INTEGER NOT NULL DEFAULT 0,
    col         INTEGER NOT NULL DEFAULT 0,
    scroll_top  INTEGER NOT NULL DEFAULT 0,
    basket_json TEXT NOT NULL DEFAULT '[]',
    device_id   TEXT NOT NULL,
    device_name TEXT NOT NULL DEFAULT '',
    updated_at  INTEGER NOT NULL,
    PRIMARY KEY (vault_id, user_id)
);

CREATE TABLE IF NOT EXISTS vault_snapshots (
    vault_id   TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('index', 'semantic')),
    seq        INTEGER NOT NULL,
    model_id   TEXT NOT NULL DEFAULT '',
    blob_hash  TEXT NOT NULL,
    size       INTEGER NOT NULL,
    updated_by TEXT,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (vault_id, kind)
);
