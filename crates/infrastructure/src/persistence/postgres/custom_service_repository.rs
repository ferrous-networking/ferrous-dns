use crate::persistence::shared::db_err;
use crate::persistence::shared::mappers::{
    self, domains_to_json, row_to_custom_service, CUSTOM_SERVICE_COLUMNS,
};
use crate::persistence::shared::write_errors;
use async_trait::async_trait;
use ferrous_dns_application::ports::CustomServiceRepository;
use ferrous_dns_domain::{CustomService, DomainError};
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::{AssertSqlSafe, PgPool};
use tracing::instrument;

type CustomServiceRow = mappers::CustomServiceRow<jiff_sqlx::Timestamp>;

pub struct PostgresCustomServiceRepository {
    pool: PgPool,
}

impl PostgresCustomServiceRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl CustomServiceRepository for PostgresCustomServiceRepository {
    #[instrument(skip(self, domains))]
    async fn create(
        &self,
        service_id: &str,
        name: &str,
        category_name: &str,
        domains: &[String],
    ) -> Result<CustomService, DomainError> {
        let now = Timestamp::now();

        let row = sqlx::query_as::<_, CustomServiceRow>(
            AssertSqlSafe(format!("INSERT INTO custom_services (service_id, name, category_name, domains, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             RETURNING {CUSTOM_SERVICE_COLUMNS}")),
        )
        .bind(service_id)
        .bind(name)
        .bind(category_name)
        .bind(domains_to_json(domains)?)
        .bind(now.to_sqlx())
        .bind(now.to_sqlx())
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
             FROM custom_services WHERE service_id = $1"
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
             FROM custom_services ORDER BY name COLLATE \"C\" ASC"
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
             SET name = COALESCE($1, name),
                 category_name = COALESCE($2, category_name),
                 domains = COALESCE($3, domains),
                 updated_at = $4
             WHERE service_id = $5
             RETURNING {CUSTOM_SERVICE_COLUMNS}"
        )))
        .bind(&name)
        .bind(&category_name)
        .bind(&domains_json)
        .bind(Timestamp::now().to_sqlx())
        .bind(service_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err("Failed to update custom service"))?;

        row.map(row_to_custom_service)
            .ok_or_else(|| DomainError::CustomServiceNotFound(service_id.to_string()))
    }

    #[instrument(skip(self))]
    async fn delete(&self, service_id: &str) -> Result<(), DomainError> {
        let result = sqlx::query("DELETE FROM custom_services WHERE service_id = $1")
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
