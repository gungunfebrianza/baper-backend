-- Initial schema for baper-backend (SQLite WAL mode)

CREATE TABLE IF NOT EXISTS users (
    id            TEXT PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    quota_bytes   INTEGER,
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
    id                 TEXT PRIMARY KEY,
    user_id            TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name               TEXT NOT NULL,
    platform           TEXT NOT NULL DEFAULT '',
    access_token_hash  TEXT NOT NULL UNIQUE,
    refresh_token_hash TEXT NOT NULL UNIQUE,
    access_expires_at  INTEGER NOT NULL,
    refresh_expires_at INTEGER NOT NULL,
    revoked_at         INTEGER,
    created_at         INTEGER NOT NULL,
    last_seen_at       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_devices_user ON devices(user_id);

CREATE TABLE IF NOT EXISTS vaults (
    id          TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    e2ee        INTEGER NOT NULL DEFAULT 0,
    e2ee_salt   TEXT,
    e2ee_check  TEXT,
    archived    INTEGER NOT NULL DEFAULT 0,
    latest_seq  INTEGER NOT NULL DEFAULT 0,
    quota_bytes INTEGER,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vaults_user ON vaults(user_id);

CREATE TABLE IF NOT EXISTS blobs (
    hash        TEXT PRIMARY KEY,
    raw_size    INTEGER NOT NULL,
    stored_size INTEGER NOT NULL,
    compressed  INTEGER NOT NULL DEFAULT 1,
    created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS files (
    vault_id    TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    path        TEXT NOT NULL,
    path_lower  TEXT NOT NULL,
    rev         INTEGER NOT NULL,
    hash        TEXT NOT NULL,
    size        INTEGER NOT NULL,
    mtime_ms    INTEGER NOT NULL,
    deleted     INTEGER NOT NULL DEFAULT 0,
    deleted_at  INTEGER,
    updated_by  TEXT,
    updated_at  INTEGER NOT NULL,
    PRIMARY KEY (vault_id, path)
);
CREATE INDEX IF NOT EXISTS idx_files_vault_lower ON files(vault_id, path_lower);
CREATE INDEX IF NOT EXISTS idx_files_hash ON files(hash);

CREATE TABLE IF NOT EXISTS changes (
    vault_id    TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    seq         INTEGER NOT NULL,
    path        TEXT NOT NULL,
    rev         INTEGER NOT NULL,
    hash        TEXT NOT NULL,
    size        INTEGER NOT NULL,
    mtime_ms    INTEGER NOT NULL,
    deleted     INTEGER NOT NULL DEFAULT 0,
    device_id   TEXT,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (vault_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_changes_vault_path ON changes(vault_id, path);

CREATE TABLE IF NOT EXISTS revisions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    vault_id    TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    path        TEXT NOT NULL,
    rev         INTEGER NOT NULL,
    hash        TEXT NOT NULL,
    size        INTEGER NOT NULL,
    mtime_ms    INTEGER NOT NULL,
    deleted     INTEGER NOT NULL DEFAULT 0,
    device_id   TEXT,
    created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_revisions_vault_path ON revisions(vault_id, path, rev DESC);
CREATE INDEX IF NOT EXISTS idx_revisions_hash ON revisions(hash);
CREATE INDEX IF NOT EXISTS idx_revisions_created ON revisions(created_at);

CREATE TABLE IF NOT EXISTS profile_settings (
    user_id    TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    rev        INTEGER NOT NULL DEFAULT 0,
    settings   TEXT NOT NULL DEFAULT '{}',
    updated_at INTEGER NOT NULL
);
