use crate::persistence::shared::db_err;
use crate::persistence::shared::mappers::{self, row_to_blocked_service, BLOCKED_SERVICE_COLUMNS};
use crate::persistence::shared::write_errors;
use async_trait::async_trait;
use ferrous_dns_application::ports::BlockedServiceRepository;
use ferrous_dns_domain::{BlockedService, DomainError};
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::{AssertSqlSafe, PgPool};
use tracing::instrument;

type BlockedServiceRow = mappers::BlockedServiceRow<jiff_sqlx::Timestamp>;

pub struct PostgresBlockedServiceRepository {
    pool: PgPool,
}

impl PostgresBlockedServiceRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl BlockedServiceRepository for PostgresBlockedServiceRepository {
    #[instrument(skip(self))]
    async fn block_service(
        &self,
        service_id: &str,
        group_id: i64,
    ) -> Result<BlockedService, DomainError> {
        let row: BlockedServiceRow = sqlx::query_as(AssertSqlSafe(format!(
            "INSERT INTO blocked_services (service_id, group_id, created_at) VALUES ($1, $2, $3)
             RETURNING {BLOCKED_SERVICE_COLUMNS}"
        )))
        .bind(service_id)
        .bind(group_id)
        .bind(Timestamp::now().to_sqlx())
        .fetch_one(&self.pool)
        .await
        .map_err(write_errors::blocked_service(
            "Failed to block service",
            service_id,
            group_id,
        ))?;

        Ok(row_to_blocked_service(row))
    }

    #[instrument(skip(self))]
    async fn unblock_service(&self, service_id: &str, group_id: i64) -> Result<(), DomainError> {
        let result =
            sqlx::query("DELETE FROM blocked_services WHERE service_id = $1 AND group_id = $2")
                .bind(service_id)
                .bind(group_id)
                .execute(&self.pool)
                .await
                .map_err(db_err("Failed to unblock service"))?;

        if result.rows_affected() == 0 {
            return Err(DomainError::NotFound(format!(
                "Blocked service {service_id} for group {group_id}"
            )));
        }

        Ok(())
    }

    #[instrument(skip(self))]
    async fn get_blocked_for_group(
        &self,
        group_id: i64,
    ) -> Result<Vec<BlockedService>, DomainError> {
        let rows = sqlx::query_as::<_, BlockedServiceRow>(AssertSqlSafe(format!(
            "SELECT {BLOCKED_SERVICE_COLUMNS}
             FROM blocked_services WHERE group_id = $1 ORDER BY service_id COLLATE \"C\" ASC"
        )))
        .bind(group_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to get blocked services for group"))?;

        Ok(rows.into_iter().map(row_to_blocked_service).collect())
    }

    #[instrument(skip(self))]
    async fn get_all_blocked(&self) -> Result<Vec<BlockedService>, DomainError> {
        let rows = sqlx::query_as::<_, BlockedServiceRow>(AssertSqlSafe(format!(
            "SELECT {BLOCKED_SERVICE_COLUMNS}
             FROM blocked_services ORDER BY service_id COLLATE \"C\" ASC"
        )))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to get all blocked services"))?;

        Ok(rows.into_iter().map(row_to_blocked_service).collect())
    }

    #[instrument(skip(self))]
    async fn delete_all_for_service(&self, service_id: &str) -> Result<u64, DomainError> {
        let result = sqlx::query("DELETE FROM blocked_services WHERE service_id = $1")
            .bind(service_id)
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to delete all blocked services for service"))?;

        Ok(result.rows_affected())
    }

    #[instrument(skip(self))]
    async fn set_rules_fingerprint(
        &self,
        service_id: &str,
        group_id: i64,
        fingerprint: &str,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE blocked_services SET rules_fingerprint = $1 WHERE service_id = $2 AND group_id = $3",
        )
        .bind(fingerprint)
        .bind(service_id)
        .bind(group_id)
        .execute(&self.pool)
        .await
        .map_err(db_err("Failed to record blocked service rules"))?;
        Ok(())
    }
}
