use async_trait::async_trait;
use ferrous_dns_domain::DomainError;
use std::path::PathBuf;

/// Where the database lives, as Pi-hole's `GET /info/database` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatabaseLocation {
    /// A file on this host, which the caller can `stat`.
    File(PathBuf),
    /// A database server; only its size is known here.
    Server { size_bytes: u64 },
}

#[async_trait]
pub trait DatabaseInfoPort: Send + Sync {
    async fn location(&self) -> Result<DatabaseLocation, DomainError>;
}
