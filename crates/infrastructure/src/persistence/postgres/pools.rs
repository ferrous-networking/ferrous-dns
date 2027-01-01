use ferrous_dns_domain::DomainError;
use ferrous_dns_domain::config::{DatabaseConfig, url_has_password, url_without_password};
use sqlx::migrate::Migrator;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, ConnectOptions, PgConnection, PgPool};
use std::str::FromStr;
use std::time::Duration;
use tracing::{info, warn};

/// This release's PostgreSQL migrations.
pub(crate) static MIGRATOR: Migrator = sqlx::migrate!("../../migrations/postgres");

/// Pools on PostgreSQL wait this long at most to close their connections.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Options for `url`, with `password` filled in when the URL carries none, in its
/// user info or its query string. Leaves out
/// `extra_float_digits`, a startup parameter PgBouncer refuses unless told to ignore it.
pub fn connect_options(url: &str, password: Option<&str>) -> Result<PgConnectOptions, sqlx::Error> {
    let options = PgConnectOptions::from_str(url)?
        .application_name("ferrous-dns")
        .extra_float_digits(None);
    Ok(match password {
        Some(password) if !url_has_password(url) => options.password(password),
        _ => options,
    })
}

/// Runs the PostgreSQL migrations on one connection of their own, then makes sure the
/// database plans every statement for its own parameters. sqlx holds a session
/// advisory lock while it migrates, which a pooler in transaction mode cannot keep, so
/// behind PgBouncer `options` should come from `migrations_url`.
pub async fn migrate(options: &PgConnectOptions) -> Result<(), sqlx::Error> {
    let mut conn = options.connect().await?;
    MIGRATOR.run(&mut conn).await?;
    plan_for_each_call(&mut conn).await?;
    sqlx::Connection::close(conn).await
}

/// After five runs PostgreSQL may switch a prepared statement to a generic plan, which
/// cannot tell a 24-hour window from a 30-day one: the Query Log counts then walked
/// the whole log by id. Set at every start, since a `pg_dump` restore without
/// `--create` drops it and ownership may come later; a user that does not own the
/// database keeps the default, with a warning.
async fn plan_for_each_call(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    let mode: String = sqlx::query_scalar("SHOW plan_cache_mode")
        .fetch_one(&mut *conn)
        .await?;
    if mode == "force_custom_plan" {
        return Ok(());
    }
    let database: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&mut *conn)
        .await?;
    let alter = format!(
        "ALTER DATABASE \"{}\" SET plan_cache_mode = force_custom_plan",
        database.replace('"', "\"\"")
    );
    match sqlx::query(AssertSqlSafe(alter)).execute(&mut *conn).await {
        Ok(_) => Ok(()),
        Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42501") => {
            warn!(
                database = %database,
                "plan_cache_mode not set: this user does not own the database; Query Log \
                 counts may be slower"
            );
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// The three pools: writes, the query-log writer, and reads.
#[derive(Clone)]
pub struct PostgresPools {
    pub write: PgPool,
    pub query_log: PgPool,
    pub read: PgPool,
}

impl PostgresPools {
    /// Migrates the database, then opens the pools.
    pub async fn open(cfg: &DatabaseConfig, password: Option<&str>) -> Result<Self, sqlx::Error> {
        let config_err = |e: DomainError| sqlx::Error::Configuration(e.to_string().into());
        let url = cfg.postgres_url().map_err(config_err)?;
        info!(url = %url_without_password(url), "Initializing PostgreSQL database");

        let options = connect_options(url, password)?;
        let migrations_url = cfg.postgres_migrations_url().map_err(config_err)?;
        migrate(&connect_options(migrations_url, password)?).await?;

        let write_timeout = Duration::from_secs(cfg.write_busy_timeout_secs);
        let write = PgPoolOptions::new()
            .max_connections(cfg.write_pool_max_connections)
            .min_connections(1)
            .acquire_timeout(write_timeout)
            .connect_with(options.clone())
            .await?;
        let query_log = PgPoolOptions::new()
            .max_connections(cfg.query_log_pool_max_connections)
            .min_connections(1)
            .acquire_timeout(write_timeout)
            .connect_with(options.clone())
            .await?;
        let read = PgPoolOptions::new()
            .max_connections(cfg.read_pool_max_connections)
            .min_connections(2)
            .acquire_timeout(Duration::from_secs(cfg.read_acquire_timeout_secs))
            .connect_with(options)
            .await?;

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

    pub async fn close(&self) {
        let close_all = async {
            for pool in [&self.write, &self.query_log, &self.read] {
                pool.close().await;
            }
        };
        match tokio::time::timeout(CLOSE_TIMEOUT, close_all).await {
            Ok(()) => info!("Database closed"),
            Err(_) => warn!(
                timeout_secs = CLOSE_TIMEOUT.as_secs(),
                "Database still in use at shutdown"
            ),
        }
    }
}
