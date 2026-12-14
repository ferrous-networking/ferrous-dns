use crate::persistence::shared::db_err;
use crate::persistence::shared::mappers::{
    self, row_to_safe_search_config, SAFE_SEARCH_CONFIG_COLUMNS,
};
use crate::persistence::shared::rfc3339;
use crate::persistence::shared::write_errors;
use async_trait::async_trait;
use ferrous_dns_application::ports::SafeSearchConfigRepository;
use ferrous_dns_domain::{DomainError, SafeSearchConfig, SafeSearchEngine, YouTubeMode};
use jiff::Timestamp;
use sqlx::{AssertSqlSafe, SqlitePool};

type ConfigRow = mappers::SafeSearchConfigRow<String>;

pub struct SqliteSafeSearchConfigRepository {
    pool: SqlitePool,
}

impl SqliteSafeSearchConfigRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl SafeSearchConfigRepository for SqliteSafeSearchConfigRepository {
    async fn get_all(&self) -> Result<Vec<SafeSearchConfig>, DomainError> {
        let rows = sqlx::query_as::<_, ConfigRow>(AssertSqlSafe(format!(
            "SELECT {SAFE_SEARCH_CONFIG_COLUMNS}
             FROM safe_search_configs
             ORDER BY group_id, engine"
        )))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to query all safe search configs"))?;

        Ok(rows
            .into_iter()
            .filter_map(row_to_safe_search_config)
            .collect())
    }

    async fn get_by_group(&self, group_id: i64) -> Result<Vec<SafeSearchConfig>, DomainError> {
        let rows = sqlx::query_as::<_, ConfigRow>(AssertSqlSafe(format!(
            "SELECT {SAFE_SEARCH_CONFIG_COLUMNS}
             FROM safe_search_configs
             WHERE group_id = ?
             ORDER BY engine"
        )))
        .bind(group_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to query safe search configs by group"))?;

        Ok(rows
            .into_iter()
            .filter_map(row_to_safe_search_config)
            .collect())
    }

    async fn upsert(
        &self,
        group_id: i64,
        engine: SafeSearchEngine,
        enabled: bool,
        youtube_mode: YouTubeMode,
    ) -> Result<SafeSearchConfig, DomainError> {
        let now = rfc3339(Timestamp::now());

        let row = sqlx::query_as::<_, ConfigRow>(
            AssertSqlSafe(format!("INSERT INTO safe_search_configs (group_id, engine, enabled, youtube_mode, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT(group_id, engine) DO UPDATE SET
               enabled      = excluded.enabled,
               youtube_mode = excluded.youtube_mode,
               updated_at   = excluded.updated_at
             RETURNING {SAFE_SEARCH_CONFIG_COLUMNS}")),
        )
        .bind(group_id)
        .bind(engine.to_str())
        .bind(enabled)
        .bind(youtube_mode.to_str())
        .bind(&now)
        .bind(&now)
        .fetch_one(&self.pool)
        .await
        .map_err(write_errors::group_member("Failed to upsert safe search config", group_id))?;

        row_to_safe_search_config(row)
            .ok_or_else(|| DomainError::DatabaseError("Invalid safe search config row".into()))
    }

    async fn delete_by_group(&self, group_id: i64) -> Result<(), DomainError> {
        sqlx::query("DELETE FROM safe_search_configs WHERE group_id = ?")
            .bind(group_id)
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to delete safe search configs by group"))?;
        Ok(())
    }
}
