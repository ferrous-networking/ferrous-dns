use async_trait::async_trait;
use ferrous_dns_application::ports::{DatabaseInfoPort, DatabaseLocation};
use ferrous_dns_domain::DomainError;
use std::path::PathBuf;

/// The SQLite database is the file at `path`.
pub struct SqliteDatabaseInfo {
    path: PathBuf,
}

impl SqliteDatabaseInfo {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

#[async_trait]
impl DatabaseInfoPort for SqliteDatabaseInfo {
    async fn location(&self) -> Result<DatabaseLocation, DomainError> {
        Ok(DatabaseLocation::File(self.path.clone()))
    }
}
