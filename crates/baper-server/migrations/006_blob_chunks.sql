-- Chunked uploads (feature `chunked_blobs`): the recipe of a blob a vault composed from
-- chunk blobs with `POST /v1/vaults/{id}/blobs/compose`.
--
-- The composed blob itself is stored whole like any other blob; this table only records
-- which chunks (in order) it was made from, so clients can download just the chunks they
-- lack. Recipes are per vault because blob visibility is per vault. GC keeps a recipe's
-- chunks while the vault still references the composed blob, and drops the recipe once
-- the vault can no longer see that blob.

CREATE TABLE IF NOT EXISTS blob_chunks (
    vault_id   TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    hash       TEXT NOT NULL,
    idx        INTEGER NOT NULL,
    chunk_hash TEXT NOT NULL,
    chunk_size INTEGER NOT NULL,
    PRIMARY KEY (vault_id, hash, idx)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_blob_chunks_chunk ON blob_chunks(vault_id, chunk_hash);
-- GC asks whether any live recipe names a blob as a chunk (`gc::UNREFERENCED`).
CREATE INDEX IF NOT EXISTS idx_blob_chunks_chunk_hash ON blob_chunks(chunk_hash);
