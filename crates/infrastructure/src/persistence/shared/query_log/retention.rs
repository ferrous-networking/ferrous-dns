//! Query Log retention: the order and pacing of its deletes. Stores supply the two
//! writes.

use crate::persistence::shared::db_err;
use ferrous_dns_domain::DomainError;
use jiff::{SignedDuration, Timestamp};
use std::time::{Duration, Instant};
use tracing::info;

/// Rows retention deletes per statement.
pub(crate) const RETENTION_BATCH_ROWS: i64 = 1000;

/// How long retention waits after a batch before taking the write lock again: at least
/// as long as the batch held it, so a large backlog on slow storage never keeps the
/// query-log writer, client tracking or sessions waiting out their busy timeout.
pub fn retention_pause(batch_elapsed: Duration) -> Duration {
    batch_elapsed.max(Duration::from_millis(50))
}

/// The writes of a retention run, in a store's SQL.
pub(crate) trait RetentionStore {
    /// Drops the rollup buckets that start before `cutoff_secs`.
    async fn prune_rollups_before(&self, cutoff_secs: i64) -> Result<(), sqlx::Error>;

    /// Deletes up to [`RETENTION_BATCH_ROWS`] rows logged before `cutoff`; returns how
    /// many it deleted.
    async fn delete_rows_before(&self, cutoff: Timestamp) -> Result<u64, sqlx::Error>;
}

/// Deletes the Query Log rows older than `days`, rollups first, then the raw rows in
/// paced batches.
pub(crate) async fn delete_older_than(
    store: &impl RetentionStore,
    days: u32,
) -> Result<u64, DomainError> {
    // A retention reaching past the calendar's start means no row is old enough.
    // A day here is exactly 86_400 seconds, as `TimeDelta::days` was.
    let Ok(cutoff) =
        Timestamp::now().checked_sub(SignedDuration::from_secs(i64::from(days) * 86_400))
    else {
        return Ok(0);
    };

    // Rollups first: from here on, reads take everything before the cutoff from the
    // raw rows, so they stay exact while the batches below delete them. A bucket
    // straddling the cutoff goes whole, so `days = 0` clears everything.
    store
        .prune_rollups_before(cutoff.as_second())
        .await
        .map_err(db_err("Failed to prune query log rollups"))?;

    let mut total_deleted: u64 = 0;
    loop {
        let batch_started = Instant::now();
        let deleted = store
            .delete_rows_before(cutoff)
            .await
            .map_err(db_err("Failed to delete old query logs"))?;
        if deleted == 0 {
            break;
        }
        total_deleted += deleted;
        tokio::time::sleep(retention_pause(batch_started.elapsed())).await;
    }

    info!(
        deleted = total_deleted,
        days, "Old query logs deleted (batched)"
    );
    Ok(total_deleted)
}
