-- Partial index for trash listing and tombstone GC so large vaults never scan live files.
CREATE INDEX IF NOT EXISTS idx_files_vault_deleted
    ON files(vault_id, deleted_at)
    WHERE deleted = 1;
