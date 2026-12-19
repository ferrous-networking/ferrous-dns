//! A start with database work to do before it can serve (#449): migrations that
//! index a large query log, or a WAL the previous run left behind.
//!
//! - the WAL a start's migrations wrote is copied back before the ports open, so a
//!   stop right after the start leaves no large WAL for the next one;
//! - a start with nothing to migrate does neither;
//! - a long copy of a leftover WAL keeps saying it is running, and every line about
//!   that WAL says the `-wal` file must not be deleted.

mod server_process;

use server_process::{wait_for_log_line, Server, TestConfig};
use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode};
use sqlx::ConnectOptions;
use std::borrow::Cow;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

static MIGRATOR: Migrator = sqlx::migrate!("../../migrations/sqlite");

/// The first migration v1.0.1 did not ship; it indexes every `query_log` row.
const FIRST_AFTER_V1_0_1: i64 = 20261202000001;

const SERVING: &str = "Web server started successfully";
const LEFTOVER_COPY: &str = "Copying the WAL the previous run left back";
const STILL_COPYING: &str = "Still copying the WAL back";
const BUSY: &str = "Another connection kept the WAL busy";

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

/// The first log line holding `needle`.
fn line<'a>(log: &'a str, needle: &str) -> &'a str {
    log.lines()
        .find(|line| line.contains(needle))
        .unwrap_or_else(|| panic!("no `{needle}` line:\n{log}"))
}

fn warns_against_deleting_the_wal(line: &str) -> bool {
    line.to_lowercase().contains("do not delete the -wal file")
}

/// A runtime with no worker threads. Under tarpaulin's ptrace (CI coverage), a server
/// spawned while threads of this process were exiting crashed on its first
/// allocation, so these tests start as few threads as they can and keep every one
/// alive until their server has been killed.
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn test_a_start_that_applies_a_migration_opens_its_ports_with_the_wal_folded() {
    let config = TestConfig::new();
    let db = config.dir.path().join("ferrous.db");
    let runtime = runtime();
    // Left open, idle, until the server is gone: closing it ends sqlx's connection
    // thread (see `runtime`). Its frames are copied back and the WAL emptied instead.
    let _conn = runtime.block_on(async {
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
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&mut conn)
            .await
            .unwrap();
        conn
    });
    let wal_left = fs::metadata(wal(&db)).map_or(0, |m| m.len());
    assert_eq!(wal_left, 0, "the setup left frames in the WAL");

    let _server = config.start();
    // `start` returns once anything accepts on the web port; this line says it was ours.
    let log = wait_for_log_line(config.dir.path(), SERVING, Duration::from_secs(60));

    let wal_bytes = fs::metadata(wal(&db)).map_or(0, |m| m.len());
    assert!(
        wal_bytes < 4 * 1024 * 1024,
        "the ports opened with {wal_bytes} bytes of WAL left by the migrations:\n{log}"
    );
    let folded = log.find("WAL checkpointed and truncated");
    let serving = log.find(SERVING);
    assert!(
        matches!((folded, serving), (Some(f), Some(s)) if f < s),
        "the WAL was not copied back before the ports opened:\n{log}"
    );
    assert!(
        log.contains("query log response time index"),
        "the start did not name the migration it applied:\n{log}"
    );
}

#[test]
fn test_a_start_with_nothing_to_migrate_names_no_migration_and_copies_no_wal() {
    let config = TestConfig::new();
    // The first start creates the schema; killing it leaves a WAL for the second.
    drop(config.start());

    let _server = config.start();
    let log = wait_for_log_line(config.dir.path(), SERVING, Duration::from_secs(60));

    for migrating in [
        "Creating the database schema",
        "database migration(s)",
        "the migrations wrote",
    ] {
        assert!(
            !log.contains(migrating),
            "a start with nothing to migrate logged `{migrating}`:\n{log}"
        );
    }
}

#[test]
fn test_a_long_wal_copy_at_startup_logs_progress_and_warns_not_to_delete_the_wal() {
    let config = TestConfig::new();
    // The copy reports progress at 15 s, then gives up on the reader below at 20 s.
    let toml = fs::read_to_string(&config.path)
        .unwrap()
        .replace("[database]\n", "[database]\nwrite_busy_timeout_secs = 20\n");
    fs::write(&config.path, toml).unwrap();
    let db = config.dir.path().join("ferrous.db");
    let runtime = runtime();
    // The writer leaves its frames in the WAL, and the reader keeps reading them, so
    // the start's TRUNCATE waits for the reader until the write busy timeout.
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

    // Not `start`: its wait for the web port would have to outlast the copy.
    let _server = Server {
        child: config.spawn_logged(config.command()),
    };
    let log = wait_for_log_line(config.dir.path(), LEFTOVER_COPY, Duration::from_secs(120));
    assert!(
        log.contains(LEFTOVER_COPY),
        "the start never began the copy:\n{log}"
    );
    let log = wait_for_log_line(config.dir.path(), BUSY, Duration::from_secs(60));

    let progress = line(&log, STILL_COPYING);
    let elapsed: u64 = progress
        .split("elapsed_secs=")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|secs| secs.parse().ok())
        .unwrap_or_else(|| panic!("the progress line has no elapsed_secs:\n{log}"));
    assert!(
        elapsed < 20,
        "the first progress line came after {elapsed} s:\n{log}"
    );
    for needle in [LEFTOVER_COPY, STILL_COPYING, BUSY] {
        assert!(
            warns_against_deleting_the_wal(line(&log, needle)),
            "the `{needle}` line does not warn against deleting the WAL:\n{log}"
        );
    }
}
