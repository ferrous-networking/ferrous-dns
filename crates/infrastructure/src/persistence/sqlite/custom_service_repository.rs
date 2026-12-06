use crate::persistence::shared::db_err;
use crate::persistence::shared::mappers::{
    self, domains_to_json, row_to_custom_service, CUSTOM_SERVICE_COLUMNS,
};
use crate::persistence::shared::write_errors;
use crate::persistence::sqlite::sql_now;
use async_trait::async_trait;
use ferrous_dns_application::ports::CustomServiceRepository;
use ferrous_dns_domain::{CustomService, DomainError};
use sqlx::{AssertSqlSafe, SqlitePool};
use tracing::instrument;

type CustomServiceRow = mappers::CustomServiceRow<String>;

pub struct SqliteCustomServiceRepository {
    pool: SqlitePool,
}

impl SqliteCustomServiceRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl CustomServiceRepository for SqliteCustomServiceRepository {
    #[instrument(skip(self, domains))]
    async fn create(
        &self,
        service_id: &str,
        name: &str,
        category_name: &str,
        domains: &[String],
    ) -> Result<CustomService, DomainError> {
        let now = sql_now();

        let row = sqlx::query_as::<_, CustomServiceRow>(
            AssertSqlSafe(format!("INSERT INTO custom_services (service_id, name, category_name, domains, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?)
             RETURNING {CUSTOM_SERVICE_COLUMNS}")),
        )
        .bind(service_id)
        .bind(name)
        .bind(category_name)
        .bind(domains_to_json(domains)?)
        .bind(&now)
        .bind(&now)
        .fetch_one(&self.pool)
        .await
        .map_err(write_errors::custom_service("Failed to create custom service", service_id))?;

        Ok(row_to_custom_service(row))
    }

    #[instrument(skip(self))]
    async fn get_by_service_id(
        &self,
        service_id: &str,
    ) -> Result<Option<CustomService>, DomainError> {
        let row = sqlx::query_as::<_, CustomServiceRow>(AssertSqlSafe(format!(
            "SELECT {CUSTOM_SERVICE_COLUMNS}
             FROM custom_services WHERE service_id = ?"
        )))
        .bind(service_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err("Failed to query custom service by service_id"))?;

        Ok(row.map(row_to_custom_service))
    }

    #[instrument(skip(self))]
    async fn get_all(&self) -> Result<Vec<CustomService>, DomainError> {
        let rows = sqlx::query_as::<_, CustomServiceRow>(AssertSqlSafe(format!(
            "SELECT {CUSTOM_SERVICE_COLUMNS}
             FROM custom_services ORDER BY name ASC"
        )))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to query all custom services"))?;

        Ok(rows.into_iter().map(row_to_custom_service).collect())
    }

    #[instrument(skip(self))]
    async fn update(
        &self,
        service_id: &str,
        name: Option<String>,
        category_name: Option<String>,
        domains: Option<Vec<String>>,
    ) -> Result<CustomService, DomainError> {
        let domains_json = domains.as_deref().map(domains_to_json).transpose()?;

        let row = sqlx::query_as::<_, CustomServiceRow>(AssertSqlSafe(format!(
            "UPDATE custom_services
             SET name = COALESCE(?, name),
                 category_name = COALESCE(?, category_name),
                 domains = COALESCE(?, domains),
                 updated_at = ?
             WHERE service_id = ?
             RETURNING {CUSTOM_SERVICE_COLUMNS}"
        )))
        .bind(&name)
        .bind(&category_name)
        .bind(&domains_json)
        .bind(sql_now())
        .bind(service_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err("Failed to update custom service"))?;

        row.map(row_to_custom_service)
            .ok_or_else(|| DomainError::CustomServiceNotFound(service_id.to_string()))
    }

    #[instrument(skip(self))]
    async fn delete(&self, service_id: &str) -> Result<(), DomainError> {
        let result = sqlx::query("DELETE FROM custom_services WHERE service_id = ?")
            .bind(service_id)
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to delete custom service"))?;

        if result.rows_affected() == 0 {
            return Err(DomainError::CustomServiceNotFound(service_id.to_string()));
        }

        Ok(())
    }
}
