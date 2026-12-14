//! SQL shared by the blocklist and whitelist source repositories; the schemas differ only in table names.

use crate::persistence::shared::db_err;
use crate::persistence::shared::list_sources::{
    self, normalize, record, SourceRecord, SourceTables, SOURCE_COLUMNS,
};
use crate::persistence::shared::write_errors;
use ferrous_dns_domain::DomainError;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::{AssertSqlSafe, PgConnection, PgExecutor, PgPool};
use std::collections::HashMap;
use tracing::instrument;

type SourceRow = list_sources::SourceRow<jiff_sqlx::Timestamp>;

async fn fetch_group_ids<'e>(
    exec: impl PgExecutor<'e>,
    t: &SourceTables,
    source_id: i64,
) -> Result<Vec<i64>, DomainError> {
    sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT group_id FROM {} WHERE source_id = $1 ORDER BY group_id",
        t.groups
    )))
    .bind(source_id)
    .fetch_all(exec)
    .await
    .map_err(db_err("Failed to fetch source group_ids"))
}

async fn insert_group_ids(
    conn: &mut PgConnection,
    t: &SourceTables,
    source_id: i64,
    group_ids: &[i64],
) -> Result<(), DomainError> {
    let sql = format!(
        "INSERT INTO {} (source_id, group_id) VALUES ($1, $2)",
        t.groups
    );
    for &gid in group_ids {
        sqlx::query(AssertSqlSafe(sql.as_str()))
            .bind(source_id)
            .bind(gid)
            .execute(&mut *conn)
            .await
            .map_err(db_err("Failed to insert source groups"))?;
    }
    Ok(())
}

pub(super) struct SourceStore {
    pool: PgPool,
    t: &'static SourceTables,
}

impl SourceStore {
    pub(super) fn new(pool: PgPool, t: &'static SourceTables) -> Self {
        Self { pool, t }
    }

    #[instrument(skip(self), fields(table = self.t.sources))]
    pub(super) async fn create(
        &self,
        name: String,
        url: Option<String>,
        group_ids: Vec<i64>,
        comment: Option<String>,
        enabled: bool,
    ) -> Result<SourceRecord, DomainError> {
        let now = Timestamp::now();
        let group_ids = normalize(group_ids);

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(db_err("Failed to begin transaction"))?;

        let row = sqlx::query_as::<_, SourceRow>(AssertSqlSafe(format!(
            "INSERT INTO {} (name, url, comment, enabled, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             RETURNING {SOURCE_COLUMNS}",
            self.t.sources
        )))
        .bind(&name)
        .bind(&url)
        .bind(&comment)
        .bind(enabled)
        .bind(now.to_sqlx())
        .bind(now.to_sqlx())
        .fetch_one(&mut *tx)
        .await
        .map_err(write_errors::list_source(
            "Failed to create source",
            self.t.label,
            Some(&name),
        ))?;

        insert_group_ids(&mut tx, self.t, row.id, &group_ids).await?;

        tx.commit()
            .await
            .map_err(db_err("Failed to commit source creation"))?;

        Ok(record(row, group_ids))
    }

    #[instrument(skip(self), fields(table = self.t.sources))]
    pub(super) async fn get_by_id(&self, id: i64) -> Result<Option<SourceRecord>, DomainError> {
        let row = sqlx::query_as::<_, SourceRow>(AssertSqlSafe(format!(
            "SELECT {SOURCE_COLUMNS} FROM {} WHERE id = $1",
            self.t.sources
        )))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err("Failed to query source by id"))?;

        match row {
            None => Ok(None),
            Some(row) => {
                let group_ids = fetch_group_ids(&self.pool, self.t, row.id).await?;
                Ok(Some(record(row, group_ids)))
            }
        }
    }

    #[instrument(skip(self), fields(table = self.t.sources))]
    pub(super) async fn get_all(&self) -> Result<Vec<SourceRecord>, DomainError> {
        let rows = sqlx::query_as::<_, SourceRow>(AssertSqlSafe(format!(
            "SELECT {SOURCE_COLUMNS} FROM {} ORDER BY name COLLATE \"C\" ASC",
            self.t.sources
        )))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to query all sources"))?;

        let pivot = sqlx::query_as::<_, (i64, i64)>(AssertSqlSafe(format!(
            "SELECT source_id, group_id FROM {} ORDER BY source_id, group_id",
            self.t.groups
        )))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to fetch source group_ids"))?;

        let mut groups_by_source: HashMap<i64, Vec<i64>> = HashMap::with_capacity(rows.len());
        for (source_id, group_id) in pivot {
            groups_by_source
                .entry(source_id)
                .or_default()
                .push(group_id);
        }

        Ok(rows
            .into_iter()
            .map(|row| {
                let group_ids = groups_by_source.remove(&row.id).unwrap_or_default();
                record(row, group_ids)
            })
            .collect())
    }

    /// Merges in the UPDATE itself so concurrent partial updates never write back stale fields.
    #[instrument(skip(self), fields(table = self.t.sources))]
    pub(super) async fn update(
        &self,
        id: i64,
        name: Option<String>,
        url: Option<Option<String>>,
        group_ids: Option<Vec<i64>>,
        comment: Option<String>,
        enabled: Option<bool>,
    ) -> Result<SourceRecord, DomainError> {
        let group_ids = group_ids.map(normalize);
        let replace_url = url.is_some();
        let url = url.flatten();

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(db_err("Failed to begin transaction"))?;

        let row = sqlx::query_as::<_, SourceRow>(AssertSqlSafe(format!(
            "UPDATE {}
             SET name = COALESCE($1, name),
                 url = CASE WHEN $2 THEN $3 ELSE url END,
                 comment = COALESCE($4, comment),
                 enabled = COALESCE($5, enabled),
                 updated_at = $6
             WHERE id = $7
             RETURNING {SOURCE_COLUMNS}",
            self.t.sources
        )))
        .bind(&name)
        .bind(replace_url)
        .bind(&url)
        .bind(&comment)
        .bind(enabled)
        .bind(Timestamp::now().to_sqlx())
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(write_errors::list_source(
            "Failed to update source",
            self.t.label,
            name.as_deref(),
        ))?
        .ok_or_else(|| (self.t.not_found)(id))?;

        let group_ids = match group_ids {
            Some(group_ids) => {
                sqlx::query(AssertSqlSafe(format!(
                    "DELETE FROM {} WHERE source_id = $1",
                    self.t.groups
                )))
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(db_err("Failed to delete old source groups"))?;
                insert_group_ids(&mut tx, self.t, id, &group_ids).await?;
                group_ids
            }
            None => fetch_group_ids(&mut *tx, self.t, id).await?,
        };

        tx.commit()
            .await
            .map_err(db_err("Failed to commit source update"))?;

        Ok(record(row, group_ids))
    }

    #[instrument(skip(self), fields(table = self.t.sources))]
    pub(super) async fn delete(&self, id: i64) -> Result<(), DomainError> {
        let result = sqlx::query(AssertSqlSafe(format!(
            "DELETE FROM {} WHERE id = $1",
            self.t.sources
        )))
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(db_err("Failed to delete source"))?;

        if result.rows_affected() == 0 {
            return Err((self.t.not_found)(id));
        }
        Ok(())
    }
}
