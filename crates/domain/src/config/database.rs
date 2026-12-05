use serde::{Deserialize, Serialize};
use std::fmt;

use crate::DomainError;

/// The database server the data lives in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DatabaseBackend {
    /// A file at `path`.
    #[default]
    Sqlite,
    /// A PostgreSQL server at `url`.
    Postgres,
}

impl DatabaseBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
            Self::Postgres => "postgres",
        }
    }
}

impl fmt::Display for DatabaseBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether `url` names a PostgreSQL server.
pub fn is_postgres_url(url: &str) -> bool {
    url.starts_with("postgres://") || url.starts_with("postgresql://")
}

/// `url` as `scheme://`, authority, path, the query without its `?`, and the
/// fragment with its `#`.
fn url_parts(url: &str) -> Option<(&str, &str, &str, Option<&str>, &str)> {
    let scheme_end = url.find("://")? + 3;
    let rest = &url[scheme_end..];
    let (authority, after) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    let (before_fragment, fragment) = after.split_at(after.find('#').unwrap_or(after.len()));
    let (path, query) = match before_fragment.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (before_fragment, None),
    };
    Some((&url[..scheme_end], authority, path, query, fragment))
}

/// Whether `authority` reads as a host with an optional numeric port, as it does
/// unless a password with an unencoded `/`, `?` or `#` cut it short.
fn is_host_and_port(authority: &str) -> bool {
    match authority.rfind(':') {
        Some(colon) if !authority[colon..].contains(']') => {
            authority[colon + 1..].bytes().all(|b| b.is_ascii_digit())
        }
        _ => true,
    }
}

/// The query parameter sqlx reads a password from, besides the user info.
fn is_password_param(param: &str) -> bool {
    param.split('=').next() == Some("password")
}

/// Whether `url` carries a non-empty password, in its user info or in its query string.
pub fn url_has_password(url: &str) -> bool {
    let Some((_, authority, _, query, _)) = url_parts(url) else {
        return false;
    };
    let in_userinfo = authority
        .rfind('@')
        .and_then(|at| authority[..at].split_once(':'))
        .is_some_and(|(_, password)| !password.is_empty());
    let in_query = query.is_some_and(|query| {
        query.split('&').any(|param| {
            param
                .strip_prefix("password=")
                .is_some_and(|v| !v.is_empty())
        })
    });
    in_userinfo || in_query
}

/// `url` without its password, from the user info and the query string, for showing it.
pub fn url_without_password(url: &str) -> String {
    let Some((scheme, authority, path, query, fragment)) = url_parts(url) else {
        return url.to_string();
    };
    if !authority.contains('@') && !is_host_and_port(authority) {
        // Such a URL never connects; hide everything up to its last `@`.
        if let Some(at) = url.rfind('@') {
            let user = authority.split(':').next().unwrap_or_default();
            return url_without_password(&format!("{scheme}{user}{}", &url[at..]));
        }
    }
    let authority = match authority.rfind('@') {
        Some(at) => {
            let user = authority[..at].split(':').next().unwrap_or_default();
            format!("{user}{}", &authority[at..])
        }
        None => authority.to_string(),
    };
    let params: Vec<&str> = query
        .into_iter()
        .flat_map(|query| query.split('&'))
        .filter(|param| !is_password_param(param))
        .collect();
    let query = if params.is_empty() {
        String::new()
    } else {
        format!("?{}", params.join("&"))
    };
    format!("{scheme}{authority}{path}{query}{fragment}")
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct DatabaseConfig {
    pub backend: DatabaseBackend,
    /// The SQLite file. Under PostgreSQL its directory still holds the list cache.
    pub path: String,
    /// The PostgreSQL server; the password comes from `FERROUS_POSTGRES_DATABASE_PASSWORD`.
    pub url: Option<String>,
    /// A direct connection for migrations, when `url` goes through a pooler
    /// in transaction mode.
    pub migrations_url: Option<String>,
    pub log_queries: bool,
    pub queries_log_stored: u32,
    pub client_tracking_interval: u64,
    pub query_log_channel_capacity: usize,
    pub query_log_max_batch_size: usize,
    pub query_log_flush_interval_ms: u64,
    pub query_log_sample_rate: u32,
    pub client_channel_capacity: usize,
    pub write_pool_max_connections: u32,
    pub query_log_pool_max_connections: u32,
    pub read_pool_max_connections: u32,
    pub write_busy_timeout_secs: u64,
    pub read_busy_timeout_secs: u64,
    pub read_acquire_timeout_secs: u64,
    pub wal_autocheckpoint: u32,
    pub sqlite_cache_size_kb: u32,
    pub sqlite_mmap_size_mb: u32,
    pub wal_checkpoint_interval_secs: u64,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            backend: DatabaseBackend::Sqlite,
            path: "./ferrous-dns.db".to_string(),
            url: None,
            migrations_url: None,
            log_queries: true,
            queries_log_stored: 30,
            client_tracking_interval: 60,
            query_log_channel_capacity: 10_000,
            query_log_max_batch_size: 500,
            query_log_flush_interval_ms: 100,
            query_log_sample_rate: 1,
            client_channel_capacity: 4_096,
            write_pool_max_connections: 2,
            query_log_pool_max_connections: 2,
            read_pool_max_connections: 4,
            write_busy_timeout_secs: 30,
            read_busy_timeout_secs: 15,
            read_acquire_timeout_secs: 15,
            wal_autocheckpoint: 0,
            sqlite_cache_size_kb: 16_384,
            sqlite_mmap_size_mb: 64,
            wal_checkpoint_interval_secs: 120,
        }
    }
}

impl DatabaseConfig {
    /// Rejects a PostgreSQL backend without a server, or with a URL of another scheme.
    pub fn validate_backend(&self) -> Result<(), DomainError> {
        if self.backend != DatabaseBackend::Postgres {
            return Ok(());
        }
        let Some(url) = self.url.as_deref() else {
            return Err(DomainError::ConfigError(
                "database.url is required when database.backend is \"postgres\"".to_string(),
            ));
        };
        for (field, value) in [
            ("url", Some(url)),
            ("migrations_url", self.migrations_url.as_deref()),
        ] {
            if let Some(value) = value {
                if !is_postgres_url(value) {
                    return Err(DomainError::ConfigError(format!(
                        "database.{field} must start with postgres:// or postgresql://"
                    )));
                }
            }
        }
        Ok(())
    }
}
