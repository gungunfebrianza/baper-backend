-- Track whether each vault blob has been committed/referenced so pending-upload quota
-- checks scan only uncommitted rows instead of all vault blobs.
ALTER TABLE vault_blobs ADD COLUMN committed INTEGER NOT NULL DEFAULT 0;

UPDATE vault_blobs SET committed = 1
WHERE EXISTS (SELECT 1 FROM files f WHERE f.vault_id = vault_blobs.vault_id AND f.hash = vault_blobs.hash)
   OR EXISTS (SELECT 1 FROM revisions r WHERE r.vault_id = vault_blobs.vault_id AND r.hash = vault_blobs.hash)
   OR EXISTS (SELECT 1 FROM vault_snapshots s WHERE s.vault_id = vault_blobs.vault_id AND s.blob_hash = vault_blobs.hash);

CREATE INDEX IF NOT EXISTS idx_vault_blobs_uncommitted
    ON vault_blobs(vault_id)
    WHERE committed = 0;
