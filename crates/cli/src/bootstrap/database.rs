use ferrous_dns_domain::config::{DatabaseBackend, DatabaseConfig};
use ferrous_dns_infrastructure::persistence::sqlite::database;
use std::path::Path;
use std::time::Instant;
use tracing::info;

/// The environment variable that carries the PostgreSQL password.
pub const PASSWORD_ENV: &str = "FERROUS_POSTGRES_DATABASE_PASSWORD";

/// The PostgreSQL password from [`PASSWORD_ENV`]; `None` when unset or empty.
/// Read here and passed down, so it never lands in `Config`, the TOML or a backup.
pub fn database_password() -> Option<String> {
    std::env::var(PASSWORD_ENV).ok().filter(|p| !p.is_empty())
}

/// Refuses a SQLite file tool (`flag`) when the database is on PostgreSQL.
pub fn require_sqlite(cfg: &DatabaseConfig, flag: &str) -> anyhow::Result<()> {
    if cfg.backend == DatabaseBackend::Postgres {
        anyhow::bail!(
            "{flag} works on a SQLite file; on PostgreSQL use the server's own tools (pg_dump, VACUUM)"
        );
    }
    Ok(())
}

/// `--compact-database`: rewrites the file without its free space and with incremental
/// auto-vacuum, so a database created by an older release can shrink.
pub async fn compact_database(database_url: &str) -> anyhow::Result<()> {
    info!(
        "Compacting {}; this needs free disk space about the size of its data",
        database_url
    );
    let started = Instant::now();
    let report = database::compact_database(database_url).await?;
    info!(
        bytes_before = report.bytes_before,
        bytes_after = report.bytes_after,
        duration_ms = started.elapsed().as_millis() as u64,
        "Database compacted"
    );
    Ok(())
}

/// `--backup-database`: a consistent copy of the live database, kept only once it
/// passes an integrity check.
pub async fn backup_database(database_url: &str, target: &str) -> anyhow::Result<()> {
    info!(path = target, "Backing up {}", database_url);
    let started = Instant::now();
    let report = database::backup_database(database_url, Path::new(target)).await?;
    info!(
        path = target,
        bytes = report.bytes,
        duration_ms = started.elapsed().as_millis() as u64,
        "Database backed up"
    );
    Ok(())
}

