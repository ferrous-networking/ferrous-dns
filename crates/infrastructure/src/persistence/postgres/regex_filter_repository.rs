use crate::persistence::shared::db_err;
use crate::persistence::shared::mappers::{self, row_to_regex_filter, REGEX_FILTER_COLUMNS};
use crate::persistence::shared::write_errors;
use async_trait::async_trait;
use fancy_regex::Regex;
use ferrous_dns_application::ports::{RegexFilterRepository, RegexFilterUpdate};
use ferrous_dns_domain::{DomainAction, DomainError, RegexFilter};
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::{AssertSqlSafe, PgPool};
use tracing::instrument;

type RegexFilterRow = mappers::RegexFilterRow<jiff_sqlx::Timestamp>;

pub struct PostgresRegexFilterRepository {
    pool: PgPool,
}

impl PostgresRegexFilterRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    fn validate_regex_syntax(pattern: &str) -> Result<(), DomainError> {
        Regex::new(pattern).map(|_| ()).map_err(|e| {
            DomainError::InvalidRegexFilter(format!("Invalid regex pattern '{pattern}': {e}"))
        })
    }
}

#[async_trait]
impl RegexFilterRepository for PostgresRegexFilterRepository {
    #[instrument(skip(self))]
    async fn create(
        &self,
        name: String,
        pattern: String,
        action: DomainAction,
        group_id: i64,
        comment: Option<String>,
        enabled: bool,
    ) -> Result<RegexFilter, DomainError> {
        Self::validate_regex_syntax(&pattern)?;

        let now = Timestamp::now();

        let row = sqlx::query_as::<_, RegexFilterRow>(
            AssertSqlSafe(format!("INSERT INTO regex_filters (name, pattern, action, group_id, comment, enabled, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             RETURNING {REGEX_FILTER_COLUMNS}")),
        )
        .bind(&name)
        .bind(&pattern)
        .bind(action.to_str())
        .bind(group_id)
        .bind(&comment)
        .bind(enabled)
        .bind(now.to_sqlx())
        .bind(now.to_sqlx())
        .fetch_one(&self.pool)
        .await
        .map_err(write_errors::regex_filter("Failed to create regex filter", Some(&name), Some(group_id)))?;

        Ok(row_to_regex_filter(row))
    }

    #[instrument(skip(self))]
    async fn get_by_id(&self, id: i64) -> Result<Option<RegexFilter>, DomainError> {
        let row = sqlx::query_as::<_, RegexFilterRow>(AssertSqlSafe(format!(
            "SELECT {REGEX_FILTER_COLUMNS}
             FROM regex_filters WHERE id = $1"
        )))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err("Failed to query regex filter by id"))?;

        Ok(row.map(row_to_regex_filter))
    }

    #[instrument(skip(self))]
    async fn get_all(&self) -> Result<Vec<RegexFilter>, DomainError> {
        let rows = sqlx::query_as::<_, RegexFilterRow>(AssertSqlSafe(format!(
            "SELECT {REGEX_FILTER_COLUMNS}
             FROM regex_filters ORDER BY name COLLATE \"C\" ASC"
        )))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to query all regex filters"))?;

        Ok(rows.into_iter().map(row_to_regex_filter).collect())
    }

    #[instrument(skip(self))]
    async fn update(&self, id: i64, update: RegexFilterUpdate) -> Result<RegexFilter, DomainError> {
        let RegexFilterUpdate {
            name,
            pattern,
            action,
            group_id,
            comment,
            enabled,
        } = update;
        let replace_comment = comment.is_some();
        let comment = comment.flatten();
        if let Some(p) = &pattern {
            Self::validate_regex_syntax(p)?;
        }

        let row = sqlx::query_as::<_, RegexFilterRow>(AssertSqlSafe(format!(
            "UPDATE regex_filters
             SET name = COALESCE($1, name),
                 pattern = COALESCE($2, pattern),
                 action = COALESCE($3, action),
                 group_id = COALESCE($4, group_id),
                 comment = CASE WHEN $5 THEN $6 ELSE comment END,
                 enabled = COALESCE($7, enabled),
                 updated_at = $8
             WHERE id = $9
             RETURNING {REGEX_FILTER_COLUMNS}"
        )))
        .bind(&name)
        .bind(&pattern)
        .bind(action.map(|a| a.to_str()))
        .bind(group_id)
        .bind(replace_comment)
        .bind(&comment)
        .bind(enabled)
        .bind(Timestamp::now().to_sqlx())
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(write_errors::regex_filter(
            "Failed to update regex filter",
            name.as_deref(),
            group_id,
        ))?;

        row.map(row_to_regex_filter)
            .ok_or(DomainError::RegexFilterNotFound(id))
    }

    #[instrument(skip(self))]
    async fn delete(&self, id: i64) -> Result<(), DomainError> {
        let result = sqlx::query("DELETE FROM regex_filters WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to delete regex filter"))?;

        if result.rows_affected() == 0 {
            return Err(DomainError::RegexFilterNotFound(id));
        }

        Ok(())
    }

    #[instrument(skip(self))]
    async fn get_enabled(&self) -> Result<Vec<RegexFilter>, DomainError> {
        let rows = sqlx::query_as::<_, RegexFilterRow>(AssertSqlSafe(format!(
            "SELECT {REGEX_FILTER_COLUMNS}
             FROM regex_filters WHERE enabled ORDER BY name COLLATE \"C\" ASC"
        )))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to query enabled regex filters"))?;

        Ok(rows.into_iter().map(row_to_regex_filter).collect())
    }
}
