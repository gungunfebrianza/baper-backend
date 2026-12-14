-- Per-vault live storage counter, so commits and /v1/usage no longer SUM every file row.
-- Kept exact by triggers on `files`, so every writer (commit, restore, purge-excluded,
-- admin ops) is covered. GC recounts and repairs any drift.

ALTER TABLE vaults ADD COLUMN live_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vaults ADD COLUMN live_files INTEGER NOT NULL DEFAULT 0;

UPDATE vaults SET
    live_bytes = (SELECT COALESCE(SUM(size), 0) FROM files f WHERE f.vault_id = vaults.id AND f.deleted = 0),
    live_files = (SELECT COUNT(*) FROM files f WHERE f.vault_id = vaults.id AND f.deleted = 0);

CREATE TRIGGER IF NOT EXISTS trg_files_live_ins AFTER INSERT ON files
WHEN NEW.deleted = 0
BEGIN
    UPDATE vaults SET live_bytes = live_bytes + NEW.size, live_files = live_files + 1 WHERE id = NEW.vault_id;
END;

CREATE TRIGGER IF NOT EXISTS trg_files_live_del AFTER DELETE ON files
WHEN OLD.deleted = 0
BEGIN
    UPDATE vaults SET live_bytes = live_bytes - OLD.size, live_files = live_files - 1 WHERE id = OLD.vault_id;
END;

CREATE TRIGGER IF NOT EXISTS trg_files_live_upd AFTER UPDATE OF size, deleted, vault_id ON files
BEGIN
    UPDATE vaults SET
        live_bytes = live_bytes - CASE WHEN OLD.deleted = 0 THEN OLD.size ELSE 0 END,
        live_files = live_files - CASE WHEN OLD.deleted = 0 THEN 1 ELSE 0 END
    WHERE id = OLD.vault_id;
    UPDATE vaults SET
        live_bytes = live_bytes + CASE WHEN NEW.deleted = 0 THEN NEW.size ELSE 0 END,
        live_files = live_files + CASE WHEN NEW.deleted = 0 THEN 1 ELSE 0 END
    WHERE id = NEW.vault_id;
END;
