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
    ("005_live_bytes", include_str!("../migrations/005_live_bytes.sql")),
    ("006_blob_chunks", include_str!("../migrations/006_blob_chunks.sql")),
    ("007_idempotency_keys", include_str!("../migrations/007_idempotency_keys.sql")),
    ("008_indexes", include_str!("../migrations/008_indexes.sql")),
    ("009_vault_blobs_committed", include_str!("../migrations/009_vault_blobs_committed.sql")),
    ("010_nextgen_platform", include_str!("../migrations/010_nextgen_platform.sql")),
    ("011_hardening_fixes", include_str!("../migrations/011_hardening_fixes.sql")),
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
            rc.pragma_update(None, "cache_size", -4000)?;
            rc.pragma_update(None, "mmap_size", 67_108_864)?;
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
        conn.pragma_update(None, "cache_size", -16000)?;
        conn.pragma_update(None, "mmap_size", 67_108_864)?;
        conn.pragma_update(None, "wal_autocheckpoint", 1000)?;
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
            let wait_start = std::time::Instant::now();
            let mut guard = conn.lock().map_err(|_| {
                tracing::error!("db writer lock poisoned");
                AppError::internal("db writer lock poisoned")
            })?;
            crate::metrics::record_db_writer_wait(wait_start.elapsed());
            f(&mut guard)
        })
        .await?
    }

    /// Execute a read-only query concurrently on the SQLite WAL reader pool.
    pub async fn run_read<F, T>(&self, f: F) -> AppResult<T>
    where
        F: FnOnce(&Connection) -> AppResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let db = self.clone();
        tokio::task::spawn_blocking(move || db.with_read_conn(f)).await?
    }

    /// Synchronous access to a pooled read-only connection. Takes the first idle reader
    /// (starting at a rotating index), and only waits on a busy one when all are busy, so a
    /// slow query never stalls requests while other readers sit idle.
    pub fn with_read_conn<F, T>(&self, f: F) -> AppResult<T>
    where
        F: FnOnce(&Connection) -> AppResult<T>,
    {
        let n = self.readers.len();
        let start = self.next_reader.fetch_add(1, Ordering::Relaxed) % n;
        for i in 0..n {
            match self.readers[(start + i) % n].try_lock() {
                Ok(guard) => return f(&guard),
                Err(std::sync::TryLockError::WouldBlock) => {}
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    tracing::error!("db reader lock poisoned");
                    return Err(AppError::internal("db reader lock poisoned"));
                }
            }
        }
        let guard = self.readers[start].lock().map_err(|_| {
            tracing::error!("db reader lock poisoned");
            AppError::internal("db reader lock poisoned")
        })?;
        f(&guard)
    }

    /// Synchronous access to writer connection for CLI commands (`user`, `gc`, `backup`).
    pub fn with_conn<F, T>(&self, f: F) -> AppResult<T>
    where
        F: FnOnce(&mut Connection) -> AppResult<T>,
    {
        let wait_start = std::time::Instant::now();
        let mut guard = self.writer.lock().map_err(|_| {
            tracing::error!("db lock poisoned");
            AppError::internal("db lock poisoned")
        })?;
        crate::metrics::record_db_writer_wait(wait_start.elapsed());
        f(&mut guard)
    }

    /// Whether any connection mutex has been poisoned by a panic while holding it.
    pub fn is_poisoned(&self) -> bool {
        self.writer.is_poisoned() || self.readers.iter().any(|r| r.is_poisoned())
    }

    /// Quick health check query on a reader connection.
    pub async fn ping(&self) -> bool {
        if self.is_poisoned() {
            return false;
        }
        self.run_read(|conn| {
            let one: i64 = conn.query_row("SELECT 1", [], |r| r.get(0))?;
            Ok(one == 1)
        })
        .await
        .unwrap_or(false)
    }

    /// Truncate the SQLite WAL file back into the main database file (non-fatal if readers
    /// are busy; returns `(busy, log_frames, checkpointed_frames)`).
    pub fn checkpoint_truncate(&self) -> AppResult<(i64, i64, i64)> {
        self.with_conn(|conn| {
            let row = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
            })?;
            Ok(row)
        })
    }

    /// Perform an online SQLite backup to `dest` using SQLite's native backup API.
    ///
    /// The source is a dedicated read-only connection, copied in a single step: in WAL mode
    /// that is one consistent read snapshot and never takes the writer lock, so commits keep
    /// flowing during a backup of any size. (Stepping page batches would restart the copy
    /// whenever another connection writes, and holding the writer would stall every commit.)
    pub fn backup_to(&self, dest: &Path) -> AppResult<()> {
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let src = Connection::open_with_flags(
            &self.path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        src.busy_timeout(Duration::from_secs(10))?;
        let mut dst = Connection::open(dest)?;
        let backup = rusqlite::backup::Backup::new(&src, &mut dst)?;
        loop {
            match backup.step(-1)? {
                rusqlite::backup::StepResult::Done => break,
                rusqlite::backup::StepResult::More => {}
                rusqlite::backup::StepResult::Busy | rusqlite::backup::StepResult::Locked => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                _ => std::thread::sleep(Duration::from_millis(50)),
            }
        }
        Ok(())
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
        let (busy, _log, _ckpt) = db.checkpoint_truncate().unwrap();
        assert_eq!(busy, 0);
        db.backup_to(&bak).unwrap();
        assert!(bak.is_file());
    }

    /// Backups read from their own connection: a long-held writer does not delay them.
    #[test]
    fn backup_does_not_wait_for_the_writer() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("baper.db")).unwrap();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let db_w = db.clone();
        let writer = std::thread::spawn(move || {
            db_w.with_conn(|c| {
                c.execute_batch("CREATE TABLE t (x); INSERT INTO t VALUES (1);")?;
                started_tx.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(800));
                Ok(())
            })
            .unwrap();
        });
        started_rx.recv().unwrap();
        let t0 = std::time::Instant::now();
        db.backup_to(&dir.path().join("b.db")).unwrap();
        assert!(t0.elapsed() < Duration::from_millis(600), "backup waited for the writer: {:?}", t0.elapsed());
        writer.join().unwrap();
    }

    /// A slow query on one reader does not stall reads that could use another.
    #[test]
    fn busy_reader_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open_with_readers(&dir.path().join("baper.db"), 2).unwrap();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let db_r = db.clone();
        let slow = std::thread::spawn(move || {
            db_r.with_read_conn(|_| {
                started_tx.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(800));
                Ok(())
            })
            .unwrap();
        });
        started_rx.recv().unwrap();
        let t0 = std::time::Instant::now();
        for _ in 0..6 {
            db.with_read_conn(|c| Ok(c.query_row("SELECT 1", [], |r| r.get::<_, i64>(0))?)).unwrap();
        }
        assert!(t0.elapsed() < Duration::from_millis(400), "reads queued behind the busy reader");
        slow.join().unwrap();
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
