use super::client_sql::{ClientRow, CLIENT_SELECT_BY_GROUP};
use crate::persistence::shared::db_err;
use crate::persistence::shared::mappers::{self, row_to_client, row_to_group, GROUP_COLUMNS};
use crate::persistence::shared::write_errors;
use async_trait::async_trait;
use ferrous_dns_application::ports::GroupRepository;
use ferrous_dns_domain::{Client, DomainError, Group};
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::{AssertSqlSafe, PgPool};
use tracing::instrument;

type GroupWithClientsRow = mappers::GroupWithClientsRow<jiff_sqlx::Timestamp>;
type GroupRow = mappers::GroupRow<jiff_sqlx::Timestamp>;

pub struct PostgresGroupRepository {
    pool: PgPool,
}

impl PostgresGroupRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl GroupRepository for PostgresGroupRepository {
    #[instrument(skip(self))]
    async fn create(
        &self,
        name: String,
        comment: Option<String>,
        enabled: bool,
        malware_detection_enabled: bool,
    ) -> Result<Group, DomainError> {
        let now = Timestamp::now();

        let row = sqlx::query_as::<_, GroupRow>(AssertSqlSafe(format!(
            "INSERT INTO groups
                 (name, enabled, comment, is_default, malware_detection_enabled, created_at, updated_at)
             VALUES ($1, $2, $3, FALSE, $4, $5, $6)
             RETURNING {GROUP_COLUMNS}"
        )))
        .bind(&name)
        .bind(enabled)
        .bind(&comment)
        .bind(malware_detection_enabled)
        .bind(now.to_sqlx())
        .bind(now.to_sqlx())
        .fetch_one(&self.pool)
        .await
        .map_err(write_errors::group("Failed to create group", &name))?;

        Ok(row_to_group(row))
    }

    #[instrument(skip(self))]
    async fn get_by_id(&self, id: i64) -> Result<Option<Group>, DomainError> {
        let row = sqlx::query_as::<_, GroupRow>(AssertSqlSafe(format!(
            "SELECT {GROUP_COLUMNS} FROM groups WHERE id = $1"
        )))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err("Failed to query group by id"))?;

        Ok(row.map(row_to_group))
    }

    #[instrument(skip(self))]
    async fn get_by_name(&self, name: &str) -> Result<Option<Group>, DomainError> {
        let row = sqlx::query_as::<_, GroupRow>(AssertSqlSafe(format!(
            "SELECT {GROUP_COLUMNS} FROM groups WHERE name = $1"
        )))
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err("Failed to query group by name"))?;

        Ok(row.map(row_to_group))
    }

    #[instrument(skip(self))]
    async fn get_all(&self) -> Result<Vec<Group>, DomainError> {
        let rows = sqlx::query_as::<_, GroupRow>(AssertSqlSafe(format!(
            "SELECT {GROUP_COLUMNS} FROM groups ORDER BY is_default DESC, name COLLATE \"C\" ASC"
        )))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to query all groups"))?;

        Ok(rows.into_iter().map(row_to_group).collect())
    }

    #[instrument(skip(self))]
    async fn get_all_with_client_counts(&self) -> Result<Vec<(Group, u64)>, DomainError> {
        let rows = sqlx::query_as::<_, GroupWithClientsRow>(
            "SELECT g.id, g.name, g.enabled, g.comment, g.is_default, g.malware_detection_enabled,
                    g.created_at, g.updated_at, COUNT(c.id) as client_count
             FROM groups g
             LEFT JOIN clients c ON c.group_id = g.id
             GROUP BY g.id
             ORDER BY g.is_default DESC, g.name COLLATE \"C\" ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to query groups with client counts"))?;

        Ok(rows
            .into_iter()
            .map(|row| (row_to_group(row.group), row.client_count as u64))
            .collect())
    }

    #[instrument(skip(self))]
    async fn update(
        &self,
        id: i64,
        name: Option<String>,
        enabled: Option<bool>,
        comment: Option<String>,
        malware_detection_enabled: Option<bool>,
    ) -> Result<Group, DomainError> {
        let row = sqlx::query_as::<_, GroupRow>(AssertSqlSafe(format!(
            "UPDATE groups
             SET name = COALESCE($1, name),
                 enabled = COALESCE($2, enabled),
                 comment = COALESCE($3, comment),
                 malware_detection_enabled = COALESCE($4, malware_detection_enabled),
                 updated_at = $5
             WHERE id = $6
             RETURNING {GROUP_COLUMNS}"
        )))
        .bind(&name)
        .bind(enabled)
        .bind(&comment)
        .bind(malware_detection_enabled)
        .bind(Timestamp::now().to_sqlx())
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(write_errors::group(
            "Failed to update group",
            name.as_deref().unwrap_or_default(),
        ))?;

        row.map(row_to_group).ok_or(DomainError::GroupNotFound(id))
    }

    #[instrument(skip(self))]
    async fn delete(&self, id: i64) -> Result<(), DomainError> {
        let result = sqlx::query("DELETE FROM groups WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to delete group"))?;

        if result.rows_affected() == 0 {
            return Err(DomainError::GroupNotFound(id));
        }

        Ok(())
    }

    #[instrument(skip(self))]
    async fn get_clients_in_group(&self, group_id: i64) -> Result<Vec<Client>, DomainError> {
        let rows = sqlx::query_as::<_, ClientRow>(CLIENT_SELECT_BY_GROUP)
            .bind(group_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err("Failed to query clients in group"))?;

        Ok(rows.into_iter().filter_map(row_to_client).collect())
    }

    #[instrument(skip(self))]
    async fn count_clients_in_group(&self, group_id: i64) -> Result<u64, DomainError> {
        let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM clients WHERE group_id = $1")
            .bind(group_id)
            .fetch_one(&self.pool)
            .await
            .map_err(db_err("Failed to count clients in group"))?;

        Ok(count.0 as u64)
    }

    #[instrument(skip(self))]
    async fn count_doh_ids_in_group(&self, group_id: i64) -> Result<u64, DomainError> {
        let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM doh_ids WHERE group_id = $1")
            .bind(group_id)
            .fetch_one(&self.pool)
            .await
            .map_err(db_err("Failed to count DoH IDs in group"))?;

        Ok(count.0 as u64)
    }
}
