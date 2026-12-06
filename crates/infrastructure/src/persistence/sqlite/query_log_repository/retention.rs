//! The writes of a Query Log retention run; the order and pacing are in
//! `shared::query_log::retention`.

use super::rollup;
use super::SqliteQueryLogRepository;
use crate::persistence::shared::query_log::retention::{RetentionStore, RETENTION_BATCH_ROWS};
use crate::persistence::shared::sql_ts;
use chrono::{DateTime, Utc};

impl RetentionStore for SqliteQueryLogRepository {
    async fn prune_rollups_before(&self, cutoff_secs: i64) -> Result<(), sqlx::Error> {
        rollup::prune_before(&self.write_pool, cutoff_secs).await
    }

    async fn delete_rows_before(&self, cutoff: DateTime<Utc>) -> Result<u64, sqlx::Error> {
        sqlx::query(
            "DELETE FROM query_log WHERE rowid IN (SELECT rowid FROM query_log WHERE created_at < ? LIMIT ?)",
        )
        .bind(sql_ts(cutoff))
        .bind(RETENTION_BATCH_ROWS)
        .execute(&self.write_pool)
        .await
        .map(|done| done.rows_affected())
    }
}
