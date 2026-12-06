//! A database named by URL, for the tools that take one instead of the config:
//! `migrate-database --url` and `copy-database`.

use super::{postgres, sqlite};
use ferrous_dns_domain::config::{is_postgres_url, url_without_password, DatabaseConfig};
use ferrous_dns_domain::DomainError;
use std::fmt;

/// One database, from its URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// A SQLite file: `sqlite:<path>`, `sqlite://<path>` or `sqlite:///<absolute path>`.
    Sqlite(String),
    /// `postgres://` or `postgresql://`.
    Postgres(String),
}

impl Endpoint {
    pub fn parse(url: &str) -> Result<Self, DomainError> {
        if is_postgres_url(url) {
            return Ok(Endpoint::Postgres(url.to_string()));
        }
        let path = url
            .strip_prefix("sqlite://")
            .or_else(|| url.strip_prefix("sqlite:"))
            .filter(|path| !path.is_empty())
            .ok_or_else(|| {
                DomainError::InvalidInput(format!(
                    "{url} is not a database URL: use sqlite:<path> or postgres://…"
                ))
            })?;
        Ok(Endpoint::Sqlite(path.to_string()))
    }

    /// The configured database, as its migrations reach it: through `migrations_url`
    /// when PostgreSQL sits behind a pooler.
    pub fn for_migrations(cfg: &DatabaseConfig) -> Result<Self, DomainError> {
        Ok(match cfg.sqlite_path() {
            Some(path) => Endpoint::Sqlite(path.to_string()),
            None => Endpoint::Postgres(cfg.postgres_migrations_url()?.to_string()),
        })
    }
}

/// The database as a log line names it, without its password.
impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Endpoint::Sqlite(path) => write!(f, "SQLite database {path}"),
            Endpoint::Postgres(url) => {
                write!(f, "PostgreSQL database {}", url_without_password(url))
            }
        }
    }
}

/// Applies this release's migrations to `endpoint`, as the server does when it
/// starts: on SQLite with its upgrade steps, on PostgreSQL with the planner setting.
/// `password` is the PostgreSQL password, used when the URL carries none.
pub async fn migrate(
    endpoint: &Endpoint,
    cfg: &DatabaseConfig,
    password: Option<&str>,
) -> Result<(), DomainError> {
    let db_err = |e: sqlx::Error| DomainError::DatabaseError(e.to_string());
    match endpoint {
        Endpoint::Sqlite(path) => {
            // Opening the write pool runs the migrations and the upgrade steps.
            sqlite::database::create_write_pool(&sqlite::database_url(path), cfg)
                .await
                .map_err(db_err)?
                .close()
                .await;
        }
        Endpoint::Postgres(url) => {
            let options = postgres::connect_options(url, password).map_err(db_err)?;
            postgres::migrate(&options).await.map_err(db_err)?;
        }
    }
    Ok(())
}
