-- Protocol 2: vault-scoped blob visibility and resumable uploads.
--
-- Blob storage stays content-addressed and deduplicated across the whole server, but a
-- vault may only read/reference a blob that is visible to it: referenced by one of its
-- files, revisions or snapshots, or uploaded to it.

CREATE TABLE IF NOT EXISTS vault_blobs (
    vault_id   TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    hash       TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (vault_id, hash)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_vault_blobs_hash ON vault_blobs(hash);

-- Backfill visibility from everything a vault already references.
INSERT OR IGNORE INTO vault_blobs (vault_id, hash, created_at)
SELECT DISTINCT vault_id, hash, CAST(strftime('%s', 'now') AS INTEGER) * 1000
FROM files WHERE hash != '';

INSERT OR IGNORE INTO vault_blobs (vault_id, hash, created_at)
SELECT DISTINCT vault_id, hash, CAST(strftime('%s', 'now') AS INTEGER) * 1000
FROM revisions WHERE hash != '';

INSERT OR IGNORE INTO vault_blobs (vault_id, hash, created_at)
SELECT DISTINCT vault_id, blob_hash, CAST(strftime('%s', 'now') AS INTEGER) * 1000
FROM vault_snapshots WHERE blob_hash != '';

CREATE INDEX IF NOT EXISTS idx_vault_snapshots_blob ON vault_snapshots(blob_hash);

-- Resumable uploads in progress. Bytes live in `<blobs>/.uploads/<id>.part`.
CREATE TABLE IF NOT EXISTS uploads (
    id         TEXT PRIMARY KEY,
    vault_id   TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    user_id    TEXT NOT NULL,
    hash       TEXT NOT NULL,
    size       INTEGER NOT NULL,
    received   INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_uploads_user ON uploads(user_id, updated_at);
CREATE INDEX IF NOT EXISTS idx_uploads_updated ON uploads(updated_at);
