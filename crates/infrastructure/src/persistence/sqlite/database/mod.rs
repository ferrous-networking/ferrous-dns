use ferrous_dns_domain::config::DatabaseConfig;
use ferrous_dns_domain::DomainError;
use sqlx::migrate::{Migration, Migrator};
use sqlx::sqlite::{
    SqliteAutoVacuum, SqliteConnectOptions, SqliteConnection, SqliteJournalMode, SqlitePool,
    SqlitePoolOptions, SqliteSynchronous,
};
use sqlx::{AssertSqlSafe, Connection};
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, File};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, Instant};
use tracing::{info, warn};

mod backup;
mod compact;

pub use backup::{backup_database, BackupReport};
pub(crate) use compact::is_busy;
pub use compact::{compact_database, CompactionReport};

/// This release's SQLite migrations.
pub(crate) static MIGRATOR: Migrator = sqlx::migrate!("../../migrations/sqlite");

/// Creates new databases with incremental auto-vacuum, so retention can give the pages it
/// frees back to the file. The pragma only takes effect on an empty database (sqlx issues
/// it before `journal_mode`); on an older file it is a no-op until `--compact-database`.
fn base_options(database_url: &str) -> Result<SqliteConnectOptions, sqlx::Error> {
    SqliteConnectOptions::from_str(database_url).map(|o| {
        o.create_if_missing(true)
            .foreign_keys(true)
            .auto_vacuum(SqliteAutoVacuum::Incremental)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
    })
}

/// `path` with `suffix` added to its file name, as SQLite names `-wal` and `-shm`.
fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name: OsString = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn db_err(e: sqlx::Error) -> DomainError {
    DomainError::DatabaseError(e.to_string())
}

fn io_err(path: &Path, e: std::io::Error) -> DomainError {
    DomainError::IoError(format!("{}: {e}", path.display()))
}

fn remove_if_present(path: &Path) -> Result<(), DomainError> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io_err(path, e)),
        _ => Ok(()),
    }
}

/// Syncs the directory holding `path`, so a rename or link into it survives a crash.
fn sync_parent_dir(path: &Path) -> Result<(), DomainError> {
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io_err(dir, e))
}

/// Applied on every connection: these pragmas are per-connection state, and each pool
/// commits through its own connections (auto-checkpoints fire on the committing connection).
async fn apply_per_connection_pragmas(
    conn: &mut SqliteConnection,
    cache_size_kb: u32,
    mmap_size_mb: u32,
    wal_autocheckpoint: u32,
) -> Result<(), sqlx::Error> {
    let cache_pragma = format!("PRAGMA cache_size = -{}", cache_size_kb);
    let mmap_pragma = format!("PRAGMA mmap_size = {}", mmap_size_mb as u64 * 1024 * 1024);
    let checkpoint_pragma = format!("PRAGMA wal_autocheckpoint = {}", wal_autocheckpoint);
    sqlx::query(AssertSqlSafe(cache_pragma))
        .execute(&mut *conn)
        .await?;
    sqlx::query(AssertSqlSafe(mmap_pragma))
        .execute(&mut *conn)
        .await?;
    sqlx::query(AssertSqlSafe(checkpoint_pragma))
        .execute(&mut *conn)
        .await?;
    sqlx::query("PRAGMA temp_store = MEMORY")
        .execute(&mut *conn)
        .await?;
    Ok(())
}

async fn build_pool(
    database_url: &str,
    cfg: &DatabaseConfig,
    max_connections: u32,
    min_connections: u32,
    busy_timeout: Duration,
    acquire_timeout: Duration,
) -> Result<SqlitePool, sqlx::Error> {
    let options = base_options(database_url)?.busy_timeout(busy_timeout);
    let cache_kb = cfg.sqlite_cache_size_kb;
    let mmap_mb = cfg.sqlite_mmap_size_mb;
    let autocheckpoint = cfg.wal_autocheckpoint;
    SqlitePoolOptions::new()
        .max_connections(max_connections)
        .min_connections(min_connections)
        .acquire_timeout(acquire_timeout)
        .after_connect(move |conn, _| {
            Box::pin(async move {
                apply_per_connection_pragmas(conn, cache_kb, mmap_mb, autocheckpoint).await
            })
        })
        .connect_with(options)
        .await
}

fn wal_file_len(db_path: &Path) -> u64 {
    let mut wal = db_path.as_os_str().to_owned();
    wal.push("-wal");
    std::fs::metadata(wal).map_or(0, |m| m.len())
}

/// How often a startup step that holds the ports closed says it is still running.
const PROGRESS_INTERVAL: Duration = Duration::from_secs(15);

/// Logged while a WAL is copied back: SQLite reports no progress, the ports stay
/// closed, and a start that looks hung is when the `-wal` gets deleted.
const STILL_COPYING_WAL: &str = "Still copying the WAL back into the database; do not delete \
     the -wal file, it holds committed changes, and a stop now starts the copy over";

/// Runs `step`, logging `still` with the time spent every [`PROGRESS_INTERVAL`] until it ends.
async fn with_progress<T>(still: &'static str, step: impl Future<Output = T>) -> T {
    let started = Instant::now();
    let mut ticker = tokio::time::interval_at(
        tokio::time::Instant::now() + PROGRESS_INTERVAL,
        PROGRESS_INTERVAL,
    );
    let mut step = std::pin::pin!(step);
    loop {
        tokio::select! {
            out = &mut step => return out,
            _ = ticker.tick() => info!(elapsed_secs = started.elapsed().as_secs(), "{still}"),
        }
    }
}

/// Copies the WAL back into the database and truncates it, on a connection of its own;
/// `copying` is logged first when there is a WAL to copy.
async fn truncate_wal(
    options: &SqliteConnectOptions,
    copying: &'static str,
) -> Result<(), sqlx::Error> {
    let wal_bytes = wal_file_len(options.get_filename());
    if wal_bytes > 0 {
        info!(wal_bytes, "{copying}");
    }

    let started = Instant::now();
    let (busy, log_frames, checkpointed_frames): (i64, i64, i64) =
        with_progress(STILL_COPYING_WAL, async {
            let mut conn = SqliteConnection::connect_with(options).await?;
            let row = sqlx::query_as("PRAGMA wal_checkpoint(TRUNCATE)")
                .fetch_one(&mut conn)
                .await?;
            conn.close().await?;
            Ok::<_, sqlx::Error>(row)
        })
        .await?;

    if busy != 0 {
        warn!(
            log_frames,
            checkpointed_frames,
            "Another connection kept the WAL busy; starting without truncating it. Do not \
             delete the -wal file: it holds committed changes"
        );
    } else if wal_bytes > 0 {
        // A successful TRUNCATE reports the emptied log, so its frame counts are zero.
        info!(
            duration_ms = started.elapsed().as_millis() as u64,
            "WAL checkpointed and truncated"
        );
    }
    Ok(())
}

/// Copies the WAL a previous run left behind back into the database and truncates it.
///
/// A killed run never cleans up its WAL, and the first connection after it rebuilds the
/// WAL index by reading the whole file. On slow storage a large WAL takes minutes; inside
/// a pool that would race `acquire_timeout` and fail every start the same way, so this
/// runs on a connection of its own, before any pool exists.
async fn checkpoint_leftover_wal(options: &SqliteConnectOptions) -> Result<(), sqlx::Error> {
    truncate_wal(
        options,
        "Copying the WAL the previous run left back into the database; a large one takes \
         minutes on slow storage. Do not delete the -wal file: it holds committed changes",
    )
    .await
}

/// The migrations this start applies, oldest first; `None` on a file that has none yet.
async fn pending_migrations(
    pool: &SqlitePool,
) -> Result<Option<Vec<&'static Migration>>, sqlx::Error> {
    let has_table: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = '_sqlx_migrations'",
    )
    .fetch_one(pool)
    .await?;
    if has_table == 0 {
        return Ok(None);
    }
    let applied: HashSet<i64> = sqlx::query_scalar("SELECT version FROM _sqlx_migrations")
        .fetch_all(pool)
        .await?
        .into_iter()
        .collect();
    Ok(Some(
        MIGRATOR
            .iter()
            .filter(|m| !applied.contains(&m.version))
            .collect(),
    ))
}

/// Planner statistics for the `query_log` indexes, written when `sqlite_stat1` has none.
/// The id range and the distinct sources are index seeks (min and max in separate
/// subqueries, or SQLite scans), so this costs milliseconds at any size. Only the first
/// two numbers steer a plan here (retention skip-scans on rows per `query_source`), so
/// the finer-grained trailing columns stay at 1 (and `(response_time_ms IS NULL)` keeps
/// `per_source` because nearly every client row is non-null).
const SEED_QUERY_LOG_STATS: &str = "
    WITH bounds AS (
        SELECT (SELECT max(id) FROM query_log) - (SELECT min(id) FROM query_log) + 1 AS row_count,
               (WITH RECURSIVE source(v) AS (
                    SELECT min(query_source) FROM query_log
                    UNION ALL
                    SELECT (SELECT min(query_source) FROM query_log WHERE query_source > v)
                    FROM source WHERE v IS NOT NULL
                ) SELECT count(v) FROM source) AS source_count
    ),
    specs(idx, suffix) AS (
        SELECT 'idx_query_log_window', ' 1 1'
        UNION ALL
        SELECT 'idx_query_log_client_response_time', ' 1 1 1'
        UNION ALL
        SELECT 'idx_query_log_client_response_time_asc',
               ' ' || ((row_count + source_count - 1) / source_count) || ' 1 1 1'
        FROM bounds
        WHERE row_count > 0 AND source_count > 0
    )
    INSERT INTO sqlite_stat1 (tbl, idx, stat)
    SELECT 'query_log', specs.idx,
           bounds.row_count || ' '
               || ((bounds.row_count + bounds.source_count - 1) / bounds.source_count)
               || specs.suffix
    FROM bounds
    JOIN specs
    WHERE bounds.row_count > 0
      AND bounds.source_count > 0
      AND EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = specs.idx)
      AND NOT EXISTS (SELECT 1 FROM sqlite_stat1 WHERE idx = specs.idx)";

/// Estimates the query log's missing statistics so the `PRAGMA optimize` that follows has
/// no reason to ANALYZE it.
///
/// ANALYZE counts every entry of an index exactly, whatever `analysis_limit` says. The
/// window index was built over the existing rows on upgrade, so on a multi-GB query log
/// that count read the whole index before DNS could start, and a boot killed during it
/// left no statistics for the next one.
async fn seed_missing_query_log_stats(conn: &mut SqliteConnection) -> Result<(), sqlx::Error> {
    // Creates sqlite_stat1 on a database that was never analyzed.
    sqlx::query("ANALYZE sqlite_schema")
        .execute(&mut *conn)
        .await?;
    let seeded = sqlx::query(SEED_QUERY_LOG_STATS)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    if seeded > 0 {
        // Statistics load with the schema; this reloads them on this connection.
        sqlx::query("ANALYZE sqlite_schema")
            .execute(&mut *conn)
            .await?;
        info!("Estimated the query log's planner statistics instead of analyzing it");
    }
    Ok(())
}

/// Free space an old database must hold before startup warns about it.
const UNRECLAIMABLE_WARN_BYTES: u64 = 64 * 1024 * 1024;

/// The free bytes the file holds and can never give back, because it was created
/// without auto-vacuum (`0`, before it was enabled); `None` for a file that can.
pub async fn unreclaimable_free_bytes(pool: &SqlitePool) -> Result<Option<u64>, sqlx::Error> {
    let auto_vacuum: i64 = sqlx::query_scalar("PRAGMA auto_vacuum")
        .fetch_one(pool)
        .await?;
    if auto_vacuum != 0 {
        return Ok(None);
    }
    let freelist_pages: i64 = sqlx::query_scalar("PRAGMA freelist_count")
        .fetch_one(pool)
        .await?;
    let page_size: i64 = sqlx::query_scalar("PRAGMA page_size")
        .fetch_one(pool)
        .await?;
    Ok(Some(freelist_pages.saturating_mul(page_size) as u64))
}

async fn warn_about_unreclaimable_space(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    match unreclaimable_free_bytes(pool).await? {
        Some(free) if free >= UNRECLAIMABLE_WARN_BYTES => warn!(
            free_mib = free / (1024 * 1024),
            "The database file holds free space it cannot give back, because it was created \
             before incremental auto-vacuum; stop the server and run \
             `ferrous-dns --compact-database` once to reclaim it"
        ),
        _ => {}
    }
    Ok(())
}

/// Tokens whose key earlier releases kept in plaintext; zero once the column is gone.
async fn count_plaintext_api_keys(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    let has_column: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pragma_table_info('api_tokens') WHERE name = 'key_raw'",
    )
    .fetch_one(pool)
    .await?;
    if has_column == 0 {
        return Ok(0);
    }
    sqlx::query_scalar("SELECT count(*) FROM api_tokens WHERE key_raw IS NOT NULL")
        .fetch_one(pool)
        .await
}

/// Rewrites the file once after the upgrade replaced plaintext API keys and
/// session ids: SQLite leaves a dropped column's and an updated key's old
/// bytes in free pages, where a copy of the file would still carry keys and
/// cookies that sign in. A failure leaves the server running and says how to
/// finish the job, since the next start has nothing left to detect.
async fn wipe_replaced_credentials(pool: &SqlitePool) {
    let started = Instant::now();
    info!(
        "Rewriting the database once, so the plaintext API keys and session ids earlier \
         releases stored leave the file; this can take a while on a large query log"
    );
    let wiped = async {
        let mut conn = pool.acquire().await?;
        sqlx::query("VACUUM").execute(&mut *conn).await?;
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&mut *conn)
            .await
    }
    .await;
    match wiped {
        Ok(_) => info!(
            duration_ms = started.elapsed().as_millis() as u64,
            "Database rewritten"
        ),
        Err(e) => warn!(
            error = %e,
            "Could not rewrite the database: the file may still hold the plaintext API keys \
             and session ids of earlier releases; stop the server and run \
             `ferrous-dns --compact-database` once"
        ),
    }
}

pub async fn create_write_pool(
    database_url: &str,
    cfg: &DatabaseConfig,
) -> Result<SqlitePool, sqlx::Error> {
    let busy = Duration::from_secs(cfg.write_busy_timeout_secs);
    let options = base_options(database_url)?.busy_timeout(busy);
    checkpoint_leftover_wal(&options).await?;

    let pool = build_pool(
        database_url,
        cfg,
        cfg.write_pool_max_connections,
        1,
        busy,
        busy,
    )
    .await?;

    let plaintext_keys = count_plaintext_api_keys(&pool).await?;
    // A migration that rewrites the query log writes all of it into the WAL. It is copied
    // back before the ports open, so a stop right after the start cannot leave it behind.
    let migrating = match pending_migrations(&pool).await? {
        None => {
            info!("Creating the database schema");
            true
        }
        Some(pending) if !pending.is_empty() => {
            let names: Vec<&str> = pending.iter().map(|m| &*m.description).collect();
            info!(
                "Applying {} database migration(s): {}",
                pending.len(),
                names.join("; ")
            );
            true
        }
        Some(_) => false,
    };
    with_progress(
        "Still applying database migrations; do not delete the -wal file, it holds \
         committed changes, and a stop now starts them over",
        MIGRATOR.run(&pool),
    )
    .await?;
    crate::persistence::sqlite::client_subnet_repository::canonicalize_stored_subnets(&pool)
        .await?;
    let hashed_sessions =
        crate::persistence::sqlite::session_repository::hash_legacy_session_ids(&pool).await?;
    if plaintext_keys > 0 || hashed_sessions > 0 {
        wipe_replaced_credentials(&pool).await;
    }

    let mut conn = pool.acquire().await?;
    seed_missing_query_log_stats(&mut conn).await?;
    sqlx::query("PRAGMA optimize").execute(&mut *conn).await?;
    drop(conn);
    warn_about_unreclaimable_space(&pool).await?;
    if migrating {
        truncate_wal(
            &options,
            "Copying the WAL the migrations wrote back into the database. Do not delete the \
             -wal file: it holds committed changes",
        )
        .await?;
    }

    Ok(pool)
}

pub async fn create_query_log_pool(
    database_url: &str,
    cfg: &DatabaseConfig,
) -> Result<SqlitePool, sqlx::Error> {
    let busy = Duration::from_secs(cfg.write_busy_timeout_secs);
    build_pool(
        database_url,
        cfg,
        cfg.query_log_pool_max_connections,
        1,
        busy,
        busy,
    )
    .await
}

pub async fn create_read_pool(
    database_url: &str,
    cfg: &DatabaseConfig,
) -> Result<SqlitePool, sqlx::Error> {
    build_pool(
        database_url,
        cfg,
        cfg.read_pool_max_connections,
        2,
        Duration::from_secs(cfg.read_busy_timeout_secs),
        Duration::from_secs(cfg.read_acquire_timeout_secs),
    )
    .await
}
