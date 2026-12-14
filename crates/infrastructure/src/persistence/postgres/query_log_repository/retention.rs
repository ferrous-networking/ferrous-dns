//! The writes of a Query Log retention run; the order and pacing are in
//! `shared::query_log::retention`.

use super::super::whole_second;
use super::rollup;
use super::PostgresQueryLogRepository;
use crate::persistence::shared::query_log::retention::{RetentionStore, RETENTION_BATCH_ROWS};
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;

impl RetentionStore for PostgresQueryLogRepository {
    async fn prune_rollups_before(&self, cutoff_secs: i64) -> Result<(), sqlx::Error> {
        rollup::prune_before(&self.write_pool, cutoff_secs).await
    }

    /// Walks `idx_query_log_window` from the oldest row of each `query_source`, found
    /// by a recursive `MIN`, so a batch stops at the cutoff whatever the statistics
    /// say. Filtering on `created_at` alone, a batch right after a run deleted its
    /// backlog trusted the stale estimate and scanned the whole table to find
    /// nothing; PostgreSQL before 18 cannot skip the index's leading column.
    /// Autovacuum gives the space back to the table.
    async fn delete_rows_before(&self, cutoff: Timestamp) -> Result<u64, sqlx::Error> {
        sqlx::query(
            "DELETE FROM query_log WHERE id IN (
                 WITH RECURSIVE sources(source) AS (
                     SELECT MIN(query_source) FROM query_log
                     UNION ALL
                     SELECT (SELECT MIN(query_source) FROM query_log
                             WHERE query_source > sources.source)
                     FROM sources WHERE sources.source IS NOT NULL
                 )
                 SELECT batch.id FROM sources
                 CROSS JOIN LATERAL (
                     SELECT id FROM query_log
                     WHERE query_source = sources.source AND created_at < $1
                     ORDER BY created_at LIMIT $2
                 ) batch
                 LIMIT $2)",
        )
        .bind(whole_second(cutoff).to_sqlx())
        .bind(RETENTION_BATCH_ROWS)
        .execute(&self.write_pool)
        .await
        .map(|done| done.rows_affected())
    }
}
