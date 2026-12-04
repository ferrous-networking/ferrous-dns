use ferrous_dns_domain::config::DatabaseConfig;
use ferrous_dns_infrastructure::persistence::copy::{self, CopyOptions};
use ferrous_dns_infrastructure::persistence::{self, Endpoint};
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

/// The file a SQLite file tool (`flag`) works on; refused on a database server.
fn sqlite_file<'a>(cfg: &'a DatabaseConfig, flag: &str) -> anyhow::Result<&'a str> {
    cfg.sqlite_path().ok_or_else(|| {
        anyhow::anyhow!(
            "{flag} works on a SQLite file; with backend = \"{}\" use the server's own tools \
             (on PostgreSQL: pg_dump, VACUUM)",
            cfg.backend
        )
    })
}

/// `--compact-database`: rewrites the file without its free space and with incremental
/// auto-vacuum, so a database created by an older release can shrink.
pub async fn compact_database(cfg: &DatabaseConfig) -> anyhow::Result<()> {
    let path = sqlite_file(cfg, "--compact-database")?;
    info!(
        "Compacting {}; this needs free disk space about the size of its data",
        path
    );
    let started = Instant::now();
    let report = persistence::compact_sqlite(path).await?;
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
pub async fn backup_database(cfg: &DatabaseConfig, target: &str) -> anyhow::Result<()> {
    let path = sqlite_file(cfg, "--backup-database")?;
    info!(path = target, "Backing up {}", path);
    let started = Instant::now();
    let report = persistence::backup_sqlite(path, Path::new(target)).await?;
    info!(
        path = target,
        bytes = report.bytes,
        duration_ms = started.elapsed().as_millis() as u64,
        "Database backed up"
    );
    Ok(())
}

/// `migrate-database`: applies this release's migrations to `url`, or to the
/// configured database, the way the server does at startup, then returns.
pub async fn migrate_database(cfg: &DatabaseConfig, url: Option<&str>) -> anyhow::Result<()> {
    let endpoint = match url {
        Some(url) => Endpoint::parse(url)?,
        None => Endpoint::for_migrations(cfg)?,
    };
    info!("Migrating the {endpoint}");
    persistence::migrate(&endpoint, cfg, database_password().as_deref()).await?;
    info!("Database migrated");
    Ok(())
}

/// `copy-database`: copies every row of `from` into `to`, the other backend.
pub async fn copy_database(from: &str, to: &str, without_query_log: bool) -> anyhow::Result<()> {
    let (from, to) = (Endpoint::parse(from)?, Endpoint::parse(to)?);
    let password = database_password();
    info!("Copying the database; the server must be stopped");
    let started = Instant::now();
    let report = copy::copy_database(
        &from,
        &to,
        &CopyOptions {
            without_query_log,
            password: password.as_deref(),
        },
    )
    .await?;
    let rows: u64 = report.tables.iter().map(|(_, rows)| rows).sum();
    info!(
        tables = report.tables.len(),
        rows,
        duration_ms = started.elapsed().as_millis() as u64,
        "Database copied and checked; point [database] at the new one and start the server"
    );
    Ok(())
}
