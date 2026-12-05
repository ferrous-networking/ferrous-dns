use clap::{Parser, Subcommand};
use ferrous_dns_domain::BindAddress;

#[derive(Parser)]
#[command(name = "ferrous-dns")]
#[command(version)]
#[command(about = "Ferrous DNS - High-performance DNS server with ad-blocking")]
pub struct Cli {
    #[arg(short = 'c', long, value_name = "FILE")]
    pub config: Option<String>,

    #[arg(short = 'd', long)]
    pub dns_port: Option<u16>,

    #[arg(short = 'w', long)]
    pub web_port: Option<u16>,

    /// Address every listener binds to: "auto" (IPv4 and IPv6) or an IP literal.
    #[arg(short = 'b', long)]
    pub bind: Option<BindAddress>,

    #[arg(long)]
    pub database: Option<String>,

    #[arg(long)]
    pub log_level: Option<String>,

    /// Rewrite the database file without its free space, then exit. Stop the server first.
    #[arg(long, conflicts_with = "backup_database")]
    pub compact_database: bool,

    /// Copy the database to PATH while the server keeps running, check the copy, then
    /// exit. PATH must not exist yet.
    #[arg(long, value_name = "PATH", conflicts_with = "healthcheck")]
    pub backup_database: Option<String>,

    /// Ask the running server's GET /health on this config's web port, then exit:
    /// 0 when it answers 200, 1 otherwise. For container health checks.
    #[arg(long)]
    pub healthcheck: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

/// Database tools that run instead of the server and exit.
#[derive(Subcommand)]
pub enum Command {
    /// Apply this release's migrations to the database, then exit. Reads the
    /// config like the server; under PostgreSQL it connects through
    /// `migrations_url` when that is set.
    MigrateDatabase {
        /// Migrate this database instead of the configured one:
        /// sqlite:<path> or postgres://…
        #[arg(long, value_name = "URL")]
        url: Option<String>,
    },
    /// Copy every row from one database to another, SQLite to PostgreSQL or back,
    /// then exit. Stop the server first. The target must be new or empty.
    CopyDatabase {
        /// The database to copy: sqlite:<path> or postgres://…
        #[arg(long, value_name = "URL")]
        from: String,
        /// The database to fill: sqlite:<path> or postgres://… (direct, not through
        /// a pooler)
        #[arg(long, value_name = "URL")]
        to: String,
        /// Leave the query log and its statistics behind.
        #[arg(long)]
        without_query_log: bool,
    },
}
