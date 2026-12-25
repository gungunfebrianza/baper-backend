-- Migration 011: Hardening fixes for virtual composed blobs cross-vault GC,
-- S3 cold-tier sync tracking, and admin HTTP API audit logging.

-- 1. Global recipe table for virtual (`BVIR`) composed blobs, independent of per-vault
--    `blob_chunks` visibility, so GC never deletes chunks of a virtual blob still
--    referenced by another vault.
CREATE TABLE IF NOT EXISTS virtual_blob_chunks (
    hash       TEXT NOT NULL REFERENCES blobs(hash) ON DELETE CASCADE,
    idx        INTEGER NOT NULL,
    chunk_hash TEXT NOT NULL,
    chunk_size INTEGER NOT NULL,
    PRIMARY KEY (hash, idx)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_virtual_blob_chunks_chunk ON virtual_blob_chunks(chunk_hash);

-- Backfill any existing virtual blobs from `blob_chunks`.
INSERT OR IGNORE INTO virtual_blob_chunks (hash, idx, chunk_hash, chunk_size)
SELECT bc.hash, bc.idx, bc.chunk_hash, bc.chunk_size
FROM blob_chunks bc
JOIN blobs b ON b.hash = bc.hash
WHERE b.storage = 'virtual';

-- 2. Track whether a blob object has been uploaded/replicated to S3/R2 cold storage
--    (so `?redirect=presigned` never redirects to a non-existent S3 object).
ALTER TABLE blobs ADD COLUMN s3_synced INTEGER NOT NULL DEFAULT 0;

-- 3. Persistent audit trail for Admin HTTP API mutations.
CREATE TABLE IF NOT EXISTS admin_audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    action     TEXT NOT NULL,
    target     TEXT,
    ip         TEXT,
    detail     TEXT,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_admin_audit_created ON admin_audit_log(created_at DESC);
