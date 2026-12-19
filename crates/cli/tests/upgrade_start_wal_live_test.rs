//! A start with database work to do before it can serve (#449): migrations that
//! index a large query log, or a WAL the previous run left behind.
//!
//! - the WAL a start's migrations wrote is copied back before the ports open, so a
//!   stop right after the start leaves no large WAL for the next one;
//! - a long copy of a leftover WAL keeps saying it is running and that the `-wal`
//!   file must not be deleted.

mod server_process;

use server_process::{server_log, Server, TestConfig};
use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode};
use sqlx::{ConnectOptions, Connection, SqliteConnection};
use std::borrow::Cow;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant};

static MIGRATOR: Migrator = sqlx::migrate!("../../migrations/sqlite");

/// The first migration v1.0.1 did not ship; it indexes every `query_log` row.
const FIRST_AFTER_V1_0_1: i64 = 20261202000001;

/// `?` client rows over the last day.
const LOG_ROWS: &str = "
    WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < ?)
    INSERT INTO query_log (domain, record_type, client_ip, response_time_ms, query_source, created_at)
    SELECT 'host' || (x % 5000) || '.example', 'A', '10.0.0.' || (x % 250), x % 90000, 'client',
           datetime('now', '-' || (x % 86400) || ' seconds')
    FROM n";

fn options(db: &Path) -> SqliteConnectOptions {
    SqliteConnectOptions::new()
        .filename(db)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
}

fn wal(db: &Path) -> PathBuf {
    let mut wal = db.as_os_str().to_owned();
    wal.push("-wal");
    PathBuf::from(wal)
}

/// Waits until the log holds one of `needles` and returns the log.
fn wait_for_any(dir: &Path, needles: &[&str], limit: Duration) -> String {
    let deadline = Instant::now() + limit;
    loop {
        let log = server_log(dir);
        if needles.iter().any(|needle| log.contains(needle)) || Instant::now() > deadline {
            return log;
        }
        sleep(Duration::from_millis(100));
    }
}

#[test]
fn test_a_start_that_applies_a_migration_opens_its_ports_with_the_wal_folded() {
    let config = TestConfig::new();
    let db = config.dir.path().join("ferrous.db");
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let mut conn = options(&db).connect().await.unwrap();
        let v1_0_1 = Migrator {
            migrations: Cow::Owned(
                MIGRATOR
                    .migrations
                    .iter()
                    .filter(|m| m.version < FIRST_AFTER_V1_0_1)
                    .cloned()
                    .collect(),
            ),
            ..Migrator::DEFAULT
        };
        v1_0_1.run(&mut conn).await.unwrap();
        // Indexing these writes about 25 MB of WAL.
        sqlx::query(LOG_ROWS)
            .bind(300_000)
            .execute(&mut conn)
            .await
            .unwrap();
        conn.close().await.unwrap();
    });
    assert!(!wal(&db).exists(), "closing the database left its WAL");

    let _server = config.start();

    let log = server_log(config.dir.path());
    let wal_bytes = fs::metadata(wal(&db)).map_or(0, |m| m.len());
    assert!(
        wal_bytes < 4 * 1024 * 1024,
        "the ports opened with {wal_bytes} bytes of WAL left by the migrations:\n{log}"
    );
    assert!(
        log.contains("query log response time index"),
        "the start did not name the migration it applied:\n{log}"
    );
}

#[test]
fn test_a_long_wal_copy_at_startup_logs_progress_and_warns_not_to_delete_the_wal() {
    let config = TestConfig::new();
    let db = config.dir.path().join("ferrous.db");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    // The writer leaves its frames in the WAL, and the reader keeps reading them, so
    // the start's TRUNCATE waits for the reader up to the 30 s write busy timeout.
    let (_writer, _reader) = runtime.block_on(async {
        let mut writer = options(&db)
            .pragma("wal_autocheckpoint", "0")
            .connect()
            .await
            .unwrap();
        MIGRATOR.run(&mut writer).await.unwrap();
        sqlx::query(LOG_ROWS)
            .bind(1_000)
            .execute(&mut writer)
            .await
            .unwrap();
        let mut reader = options(&db).connect().await.unwrap();
        sqlx::query("BEGIN").execute(&mut reader).await.unwrap();
        sqlx::query("SELECT count(*) FROM query_log")
            .execute(&mut reader)
            .await
            .unwrap();
        (writer, reader)
    });
    assert!(wal(&db).exists(), "the setup left no WAL to copy back");

    let _server = Server {
        child: config.spawn_logged(config.command()),
    };

    let log = wait_for_any(
        config.dir.path(),
        &[
            "Still copying the WAL back",
            "WAL checkpointed and truncated",
            "Another connection kept the WAL busy",
        ],
        Duration::from_secs(60),
    );
    let progress = log
        .lines()
        .find(|line| line.contains("Still copying the WAL back"))
        .unwrap_or_else(|| panic!("the WAL copy logged no progress while it ran:\n{log}"));
    assert!(
        progress.contains("do not delete the -wal file"),
        "the progress line does not warn against deleting the WAL:\n{log}"
    );
}
