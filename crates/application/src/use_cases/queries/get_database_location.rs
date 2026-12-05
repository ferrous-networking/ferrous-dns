use crate::ports::{DatabaseInfoPort, DatabaseLocation};
use ferrous_dns_domain::DomainError;
use std::sync::Arc;

pub struct GetDatabaseLocationUseCase {
    database: Arc<dyn DatabaseInfoPort>,
}

impl GetDatabaseLocationUseCase {
    pub fn new(database: Arc<dyn DatabaseInfoPort>) -> Self {
        Self { database }
    }

    pub async fn execute(&self) -> Result<DatabaseLocation, DomainError> {
        self.database.location().await
    }
}
