use crate::error::{AppError, AppResult};
use rusqlite::{Connection, OpenFlags};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MIGRATIONS: &[(&str, &str)] = &[
    ("001_initial", include_str!("../migrations/001_initial.sql")),
    ("002_platform", include_str!("../migrations/002_platform.sql")),
    ("003_vault_blobs_uploads", include_str!("../migrations/003_vault_blobs_uploads.sql")),
    ("004_account_security", include_str!("../migrations/004_account_security.sql")),
    ("005_blob_chunks", include_str!("../migrations/005_blob_chunks.sql")),
];

/// SQLite WAL database handle with 1 dedicated writer connection and a pool of
/// concurrent read-only WAL reader connections (eliminates read stalls during commits/GC).
#[derive(Clone)]
pub struct Db {
    path: PathBuf,
    writer: Arc<Mutex<Connection>>,
    readers: Arc<Vec<Mutex<Connection>>>,
    next_reader: Arc<AtomicUsize>,
}

impl Db {
    pub fn open(path: &Path) -> AppResult<Self> {
        Self::open_with_readers(path, 4)
    }

    pub fn open_with_readers(path: &Path, reader_count: usize) -> AppResult<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let writer = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        Self::configure_writer(&writer)?;
        Self::migrate(&writer)?;

        let n = reader_count.clamp(1, 16);
        let mut readers = Vec::with_capacity(n);
        for _ in 0..n {
            let rc =
                Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
            rc.busy_timeout(Duration::from_secs(10))?;
            rc.pragma_update(None, "query_only", "ON")?;
            rc.pragma_update(None, "temp_store", "MEMORY")?;
            readers.push(Mutex::new(rc));
        }

        Ok(Self {
            path: path.to_path_buf(),
            writer: Arc::new(Mutex::new(writer)),
            readers: Arc::new(readers),
            next_reader: Arc::new(AtomicUsize::new(0)),
        })
    }

    fn configure_writer(conn: &Connection) -> AppResult<()> {
        conn.busy_timeout(Duration::from_secs(10))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        Ok(())
    }

    fn migrate(conn: &Connection) -> AppResult<()> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version TEXT PRIMARY KEY,
                applied_at INTEGER NOT NULL
            );",
        )?;
        let now = now_ms();
        for &(version, sql) in MIGRATIONS {
            let applied: bool =
                conn.query_row("SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = ?1)", [version], |r| {
                    r.get(0)
                })?;
            if !applied {
                // Apply each migration atomically together with its bookkeeping row.
                let tx = conn.unchecked_transaction()?;
                tx.execute_batch(sql)?;
                tx.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
                    rusqlite::params![version, now],
                )?;
                tx.commit()?;
            }
        }
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Execute a read/write closure on the dedicated SQLite writer connection.
    pub async fn run<F, T>(&self, f: F) -> AppResult<T>
    where
        F: FnOnce(&mut Connection) -> AppResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let conn = self.writer.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().map_err(|_| AppError::Internal("db writer lock poisoned".into()))?;
            f(&mut guard)
        })
        .await
        .map_err(AppError::internal)?
    }

    /// Execute a read-only query concurrently on the SQLite WAL reader pool.
    pub async fn run_read<F, T>(&self, f: F) -> AppResult<T>
    where
        F: FnOnce(&Connection) -> AppResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let readers = self.readers.clone();
        let idx = self.next_reader.fetch_add(1, Ordering::Relaxed) % readers.len();
        tokio::task::spawn_blocking(move || {
            let guard = readers[idx].lock().map_err(|_| AppError::Internal("db reader lock poisoned".into()))?;
            f(&guard)
        })
        .await
        .map_err(AppError::internal)?
    }

    /// Synchronous access to writer connection for CLI commands (`user`, `gc`, `backup`).
    pub fn with_conn<F, T>(&self, f: F) -> AppResult<T>
    where
        F: FnOnce(&mut Connection) -> AppResult<T>,
    {
        let mut guard = self.writer.lock().map_err(|_| AppError::Internal("db lock poisoned".into()))?;
        f(&mut guard)
    }

    /// Quick health check query on a reader connection.
    pub async fn ping(&self) -> bool {
        self.run_read(|conn| {
            let one: i64 = conn.query_row("SELECT 1", [], |r| r.get(0))?;
            Ok(one == 1)
        })
        .await
        .unwrap_or(false)
    }

    /// Perform an online SQLite backup to `dest` using SQLite's native backup API.
    pub fn backup_to(&self, dest: &Path) -> AppResult<()> {
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut dst = Connection::open(dest)?;
        self.with_conn(|src| {
            let backup = rusqlite::backup::Backup::new(src, &mut dst)?;
            backup.run_to_completion(100, Duration::from_millis(10), None)?;
            Ok(())
        })
    }
}

pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

pub fn now_secs() -> i64 {
    chrono::Utc::now().timestamp()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn opens_wal_reader_pool_and_runs_migrations_idempotently() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("baper.db");
        let db = Db::open(&db_path).unwrap();
        assert!(db.ping().await);

        let mode: String = db.with_conn(|c| Ok(c.pragma_query_value(None, "journal_mode", |r| r.get(0))?)).unwrap();
        assert_eq!(mode.to_lowercase(), "wal");

        // Concurrent reads execute cleanly on the reader pool.
        let (a, b) = tokio::join!(
            db.run_read(|c| Ok(c.query_row("SELECT 1 + 1", [], |r| r.get::<_, i64>(0))?)),
            db.run_read(|c| Ok(c.query_row("SELECT 2 + 2", [], |r| r.get::<_, i64>(0))?))
        );
        assert_eq!(a.unwrap(), 2);
        assert_eq!(b.unwrap(), 4);

        let bak = dir.path().join("backup.db");
        db.backup_to(&bak).unwrap();
        assert!(bak.is_file());
    }

    #[test]
    fn migration_003_backfills_vault_blob_visibility_from_existing_data() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("baper.db");
        // Simulate a production DB created before protocol 2 (only 001 + 002 applied).
        {
            let c = Connection::open(&db_path).unwrap();
            c.execute_batch("CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at INTEGER NOT NULL);")
                .unwrap();
            for &(version, sql) in &MIGRATIONS[..2] {
                c.execute_batch(sql).unwrap();
                c.execute("INSERT INTO schema_migrations VALUES (?1, 0)", [version]).unwrap();
            }
            let h = |ch: char| ch.to_string().repeat(64);
            c.execute_batch(&format!(
                "INSERT INTO users VALUES ('u1', 'a@b.c', 'x', NULL, 0, 0);
                 INSERT INTO vaults (id, user_id, name, created_at, updated_at) VALUES ('v1', 'u1', 'V', 0, 0);
                 INSERT INTO vaults (id, user_id, name, created_at, updated_at) VALUES ('v2', 'u1', 'W', 0, 0);
                 INSERT INTO files VALUES ('v1', 'a.md', 'a.md', 1, '{a}', 1, 0, 0, NULL, NULL, 0);
                 INSERT INTO files VALUES ('v1', 'gone.md', 'gone.md', 2, '', 0, 0, 1, 0, NULL, 0);
                 INSERT INTO revisions (vault_id, path, rev, hash, size, mtime_ms, deleted, created_at)
                   VALUES ('v1', 'gone.md', 1, '{b}', 1, 0, 0, 0);
                 INSERT INTO vault_snapshots VALUES ('v2', 'index', 0, '', '{c}', 1, NULL, 0);",
                a = h('a'),
                b = h('b'),
                c = h('c')
            ))
            .unwrap();
        }

        let db = Db::open(&db_path).unwrap();
        let rows: Vec<(String, String)> = db
            .with_conn(|c| {
                let mut s = c.prepare("SELECT vault_id, substr(hash, 1, 1) FROM vault_blobs ORDER BY 1, 2")?;
                let rows = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .unwrap();
        assert_eq!(rows, vec![("v1".into(), "a".into()), ("v1".into(), "b".into()), ("v2".into(), "c".into())]);

        // Deleting a vault drops its visibility rows (FK cascade).
        db.with_conn(|c| {
            c.execute("DELETE FROM vaults WHERE id = 'v1'", [])?;
            Ok(())
        })
        .unwrap();
        let n: i64 = db.with_conn(|c| Ok(c.query_row("SELECT COUNT(*) FROM vault_blobs", [], |r| r.get(0))?)).unwrap();
        assert_eq!(n, 1);

        // Re-opening is idempotent.
        drop(db);
        Db::open(&db_path).unwrap();
    }
}
