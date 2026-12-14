use crate::persistence::shared::db_err;
use crate::persistence::shared::mappers::{self, row_to_doh_id, DOH_ID_COLUMNS};
use crate::persistence::shared::write_errors;
use async_trait::async_trait;
use ferrous_dns_application::ports::DohIdRepository;
use ferrous_dns_domain::{DohId, DomainError};
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::{AssertSqlSafe, PgPool};
use tracing::instrument;

type DohIdRow = mappers::DohIdRow<jiff_sqlx::Timestamp>;

/// PostgreSQL's name for the `UNIQUE` on `doh_ids.client_id`.
const CLIENT_ID_UNIQUE: &str = "doh_ids_client_id_key";

pub struct PostgresDohIdRepository {
    pool: PgPool,
}

impl PostgresDohIdRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

/// Whether a duplicate key is the client ID rather than the name.
fn is_client_id_taken(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(db) if db.constraint() == Some(CLIENT_ID_UNIQUE))
}

#[async_trait]
impl DohIdRepository for PostgresDohIdRepository {
    #[instrument(skip(self))]
    async fn create(
        &self,
        name: String,
        client_id: String,
        group_id: i64,
        comment: Option<String>,
    ) -> Result<DohId, DomainError> {
        let now = Timestamp::now();

        let row = sqlx::query_as::<_, DohIdRow>(AssertSqlSafe(format!(
            "INSERT INTO doh_ids (name, client_id, group_id, comment, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             RETURNING {DOH_ID_COLUMNS}"
        )))
        .bind(&name)
        .bind(&client_id)
        .bind(group_id)
        .bind(&comment)
        .bind(now.to_sqlx())
        .bind(now.to_sqlx())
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
            "SELECT {DOH_ID_COLUMNS} FROM doh_ids WHERE id = $1"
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
            "SELECT {DOH_ID_COLUMNS} FROM doh_ids WHERE client_id = $1"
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
            "SELECT {DOH_ID_COLUMNS} FROM doh_ids ORDER BY date_trunc('second', created_at) DESC, id DESC"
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
             SET name = $1,
                 client_id = COALESCE($2, client_id),
                 group_id = $3,
                 comment = $4,
                 updated_at = $5
             WHERE id = $6
             RETURNING {DOH_ID_COLUMNS}"
        )))
        .bind(&name)
        .bind(&client_id)
        .bind(group_id)
        .bind(&comment)
        .bind(Timestamp::now().to_sqlx())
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
        let result = sqlx::query("DELETE FROM doh_ids WHERE id = $1")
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
