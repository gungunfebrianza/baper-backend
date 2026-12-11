use crate::error::{AppError, AppResult};
use rusqlite::{Connection, OpenFlags};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MIGRATIONS: &[(&str, &str)] = &[("001_initial", include_str!("../migrations/001_initial.sql"))];

/// SQLite WAL metadata database handle. All I/O executes on Tokio's blocking pool.
#[derive(Clone)]
pub struct Db {
    path: PathBuf,
    conn: Arc<Mutex<Connection>>,
}

impl Db {
    pub fn open(path: &Path) -> AppResult<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        Self::configure(&conn)?;
        Self::migrate(&conn)?;
        Ok(Self { path: path.to_path_buf(), conn: Arc::new(Mutex::new(conn)) })
    }

    fn configure(conn: &Connection) -> AppResult<()> {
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
                conn.execute_batch(sql)?;
                conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
                    rusqlite::params![version, now],
                )?;
            }
        }
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Execute a closure against the SQLite connection on Tokio's blocking pool.
    pub async fn run<F, T>(&self, f: F) -> AppResult<T>
    where
        F: FnOnce(&mut Connection) -> AppResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().map_err(|_| AppError::Internal("db lock poisoned".into()))?;
            f(&mut guard)
        })
        .await
        .map_err(AppError::internal)?
    }

    /// Synchronous access for CLI commands (`user`, `gc`, `backup`).
    pub fn with_conn<F, T>(&self, f: F) -> AppResult<T>
    where
        F: FnOnce(&mut Connection) -> AppResult<T>,
    {
        let mut guard = self.conn.lock().map_err(|_| AppError::Internal("db lock poisoned".into()))?;
        f(&mut guard)
    }

    /// Quick health check query.
    pub async fn ping(&self) -> bool {
        self.run(|conn| {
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
    async fn opens_wal_and_runs_migrations_idempotently() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("baper.db");
        let db = Db::open(&db_path).unwrap();
        assert!(db.ping().await);

        let mode: String = db.with_conn(|c| Ok(c.pragma_query_value(None, "journal_mode", |r| r.get(0))?)).unwrap();
        assert_eq!(mode.to_lowercase(), "wal");

        // Re-opening runs migrations idempotently without error.
        let db2 = Db::open(&db_path).unwrap();
        assert!(db2.ping().await);

        // Online backup succeeds and produces a readable database.
        let bak = dir.path().join("backup.db");
        db2.backup_to(&bak).unwrap();
        assert!(bak.is_file());
    }
}
