use crate::persistence::shared::db_err;
use crate::persistence::shared::mappers::{self, row_to_doh_id, DOH_ID_COLUMNS};
use crate::persistence::shared::write_errors;
use crate::persistence::sqlite::sql_now;
use async_trait::async_trait;
use ferrous_dns_application::ports::DohIdRepository;
use ferrous_dns_domain::{DohId, DomainError};
use sqlx::{AssertSqlSafe, SqlitePool};
use tracing::instrument;

type DohIdRow = mappers::DohIdRow<String>;

pub struct SqliteDohIdRepository {
    pool: SqlitePool,
}

impl SqliteDohIdRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

/// Whether a duplicate key is the client ID rather than the name.
fn is_client_id_taken(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(db) if db.message().contains("doh_ids.client_id"))
}

#[async_trait]
impl DohIdRepository for SqliteDohIdRepository {
    #[instrument(skip(self))]
    async fn create(
        &self,
        name: String,
        client_id: String,
        group_id: i64,
        comment: Option<String>,
    ) -> Result<DohId, DomainError> {
        let now = sql_now();

        let row = sqlx::query_as::<_, DohIdRow>(AssertSqlSafe(format!(
            "INSERT INTO doh_ids (name, client_id, group_id, comment, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?)
             RETURNING {DOH_ID_COLUMNS}"
        )))
        .bind(&name)
        .bind(&client_id)
        .bind(group_id)
        .bind(&comment)
        .bind(&now)
        .bind(&now)
        .fetch_one(&self.pool)
        .await
        .map_err(write_errors::doh_id(
            "Failed to create DoH ID",
            &name,
            Some(&client_id),
            Some(group_id),
            is_client_id_taken,
        ))?;

        Ok(row_to_doh_id(row))
    }

    #[instrument(skip(self))]
    async fn get_by_id(&self, id: i64) -> Result<Option<DohId>, DomainError> {
        let row = sqlx::query_as::<_, DohIdRow>(AssertSqlSafe(format!(
            "SELECT {DOH_ID_COLUMNS} FROM doh_ids WHERE id = ?"
        )))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err("Failed to query DoH ID by id"))?;

        Ok(row.map(row_to_doh_id))
    }

    #[instrument(skip(self))]
    async fn get_by_client_id(&self, client_id: &str) -> Result<Option<DohId>, DomainError> {
        let row = sqlx::query_as::<_, DohIdRow>(AssertSqlSafe(format!(
            "SELECT {DOH_ID_COLUMNS} FROM doh_ids WHERE client_id = ?"
        )))
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err("Failed to query DoH ID by client_id"))?;

        Ok(row.map(row_to_doh_id))
    }

    #[instrument(skip(self))]
    async fn get_all(&self) -> Result<Vec<DohId>, DomainError> {
        let rows = sqlx::query_as::<_, DohIdRow>(AssertSqlSafe(format!(
            "SELECT {DOH_ID_COLUMNS} FROM doh_ids ORDER BY created_at DESC, id DESC"
        )))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to query all DoH IDs"))?;

        Ok(rows.into_iter().map(row_to_doh_id).collect())
    }

    #[instrument(skip(self))]
    async fn update(
        &self,
        id: i64,
        name: String,
        client_id: Option<String>,
        group_id: i64,
        comment: Option<String>,
    ) -> Result<DohId, DomainError> {
        let row = sqlx::query_as::<_, DohIdRow>(AssertSqlSafe(format!(
            "UPDATE doh_ids
             SET name = ?,
                 client_id = COALESCE(?, client_id),
                 group_id = ?,
                 comment = ?,
                 updated_at = ?
             WHERE id = ?
             RETURNING {DOH_ID_COLUMNS}"
        )))
        .bind(&name)
        .bind(&client_id)
        .bind(group_id)
        .bind(&comment)
        .bind(sql_now())
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(write_errors::doh_id(
            "Failed to update DoH ID",
            &name,
            client_id.as_deref(),
            Some(group_id),
            is_client_id_taken,
        ))?;

        row.map(row_to_doh_id).ok_or(DomainError::DohIdNotFound(id))
    }

    #[instrument(skip(self))]
    async fn delete(&self, id: i64) -> Result<(), DomainError> {
        let result = sqlx::query("DELETE FROM doh_ids WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to delete DoH ID"))?;

        if result.rows_affected() == 0 {
            return Err(DomainError::DohIdNotFound(id));
        }

        Ok(())
    }
}
