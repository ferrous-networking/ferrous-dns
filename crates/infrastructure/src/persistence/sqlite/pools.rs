use super::database::{create_query_log_pool, create_read_pool, create_write_pool};
use ferrous_dns_domain::config::DatabaseConfig;
use sqlx::SqlitePool;
use std::time::Duration;
use tracing::{error, info, warn};

/// `docker stop` sends SIGKILL 10 s after SIGTERM; closing must finish well before.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// The connection URL of the SQLite file at `path`.
pub fn database_url(path: &str) -> String {
    format!("sqlite:{path}")
}

/// The three pools: writes, the query-log writer, and reads.
#[derive(Clone)]
pub struct SqlitePools {
    pub write: SqlitePool,
    pub query_log: SqlitePool,
    pub read: SqlitePool,
}

impl SqlitePools {
    /// Opens the database at `cfg.path`, migrating it through the write pool.
    pub async fn open(cfg: &DatabaseConfig) -> Result<Self, sqlx::Error> {
        let database_url = database_url(&cfg.path);
        info!("Initializing database: {}", database_url);

        let write = create_write_pool(&database_url, cfg)
            .await
            .inspect_err(|e| error!("Failed to initialize write pool: {}", e))?;
        let query_log = create_query_log_pool(&database_url, cfg)
            .await
            .inspect_err(|e| error!("Failed to initialize query log pool: {}", e))?;
        let read = create_read_pool(&database_url, cfg)
            .await
            .inspect_err(|e| error!("Failed to initialize read pool: {}", e))?;

        info!(
            "Database initialized successfully (write_pool max={}, query_log_pool max={}, read_pool max={})",
            cfg.write_pool_max_connections,
            cfg.query_log_pool_max_connections,
            cfg.read_pool_max_connections,
        );

        Ok(Self {
            write,
            query_log,
            read,
        })
    }

    /// Reads the newest query-log rows in the background, so the first dashboard
    /// load finds them in SQLite's page cache.
    pub fn warm_page_cache(&self) {
        let pool = self.read.clone();
        tokio::spawn(async move {
            let result = sqlx::query("SELECT id FROM query_log ORDER BY id DESC LIMIT 5000")
                .fetch_all(&pool)
                .await;
            match result {
                Ok(rows) => info!(rows = rows.len(), "SQLite page cache warmed"),
                Err(e) => error!(error = %e, "SQLite warmup query failed (non-critical)"),
            }
        });
    }

    pub async fn close(&self) {
        close_pools(&[
            self.write.clone(),
            self.query_log.clone(),
            self.read.clone(),
        ])
        .await;
    }
}

/// Closes every pool. When the last connection closes SQLite copies the WAL back into
/// the database and deletes it, so the next start has nothing to recover.
pub async fn close_pools(pools: &[SqlitePool]) {
    let close_all = async {
        for pool in pools {
            // sqlx's close() returns once every permit is back, so a connection a job
            // returns during that wait goes back into the idle queue, still open.
            loop {
                pool.close().await;
                if pool.size() == 0 {
                    break;
                }
            }
        }
    };
    match tokio::time::timeout(CLOSE_TIMEOUT, close_all).await {
        Ok(()) => info!("Database closed"),
        Err(_) => warn!(
            timeout_secs = CLOSE_TIMEOUT.as_secs(),
            "Database still in use at shutdown; the next start will recover its WAL. Do not \
             delete the -wal file: it holds committed changes"
        ),
    }
}
