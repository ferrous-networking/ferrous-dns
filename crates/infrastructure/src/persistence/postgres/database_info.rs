use crate::persistence::shared::db_err;
use async_trait::async_trait;
use ferrous_dns_application::ports::{DatabaseInfoPort, DatabaseLocation};
use ferrous_dns_domain::DomainError;
use sqlx::PgPool;

/// A PostgreSQL database has no file here; its size is the server's count.
pub struct PostgresDatabaseInfo {
    pool: PgPool,
}

impl PostgresDatabaseInfo {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl DatabaseInfoPort for PostgresDatabaseInfo {
    async fn location(&self) -> Result<DatabaseLocation, DomainError> {
        let size: i64 = sqlx::query_scalar("SELECT pg_database_size(current_database())")
            .fetch_one(&self.pool)
            .await
            .map_err(db_err("Failed to read the database size"))?;
        Ok(DatabaseLocation::Server {
            size_bytes: size.max(0) as u64,
        })
    }
}
