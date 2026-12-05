//! One flush of the query log: the rows and their minute rollup in one transaction.
//! Stores supply the transaction and the statements; what happens when a row is
//! refused, and the rule that keeps the rollup exact, live here.

use super::buckets::minute_bucket;
use super::entry::QueryLogEntry;
use super::minute_rollup::MinuteRollup;
use crate::persistence::shared::Bind;
use chrono::{DateTime, Utc};
use std::future::Future;
use std::time::Instant;
use tracing::{debug, error, warn};

/// Where the query log's batches go.
pub(crate) trait BatchWriter: Send + Sync + 'static {
    type Tx: BatchTx;

    /// Opens a flush whose rows are stamped `now`.
    fn begin(
        &self,
        now: DateTime<Utc>,
    ) -> impl Future<Output = Result<Self::Tx, sqlx::Error>> + Send;
}

/// A flush's open transaction, in a store's SQL.
pub(crate) trait BatchTx: Send {
    /// Rows one insert statement can take.
    const ROWS_PER_INSERT: usize;

    /// Inserts `rows` in one statement. On error none of them is written and the
    /// transaction stays usable.
    fn insert(
        &mut self,
        rows: &[QueryLogEntry],
    ) -> impl Future<Output = Result<(), sqlx::Error>> + Send;

    /// Runs one rollup upsert, written with `?` placeholders.
    fn upsert(
        &mut self,
        sql: &'static str,
        binds: &[Bind<'_>],
    ) -> impl Future<Output = Result<(), sqlx::Error>> + Send;

    fn commit(self) -> impl Future<Output = Result<(), sqlx::Error>> + Send;
}

/// An error that belongs to the statement, such as a constraint or a value the column
/// refuses, rather than to the connection.
fn is_row_error(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(_))
}

/// Writes `batch` and its minute rollup in one transaction. A refused statement goes
/// again row by row, so one bad row (a group deleted since it was logged, say) costs
/// only itself.
pub(crate) async fn write_batch<W: BatchWriter>(writer: &W, batch: &[QueryLogEntry]) {
    let count = batch.len();
    let start = Instant::now();
    // One clock read stamps the raw rows and picks the rollup bucket, so the two
    // can never disagree about which minute a row belongs to.
    let now = Utc::now();
    let mut tx = match writer.begin(now).await {
        Ok(tx) => tx,
        Err(e) => {
            error!(error = %e, count, "Failed to begin transaction for batch flush");
            return;
        }
    };

    // Only rows that landed are counted, so the rollup stays an exact aggregate of
    // the raw table.
    let mut rollup = MinuteRollup::default();
    let mut rejected = 0usize;
    for chunk in batch.chunks(W::Tx::ROWS_PER_INSERT) {
        match tx.insert(chunk).await {
            Ok(()) => chunk.iter().for_each(|entry| rollup.add(entry)),
            Err(e) if is_row_error(&e) => {
                warn!(error = %e, rows = chunk.len(), "Query log rows rejected; inserting them one by one");
                for entry in chunk {
                    match tx.insert(std::slice::from_ref(entry)).await {
                        Ok(()) => rollup.add(entry),
                        Err(e) if is_row_error(&e) => {
                            rejected += 1;
                            warn!(error = %e, domain = %entry.domain, "Query log row rejected");
                        }
                        Err(e) => {
                            error!(error = %e, count, "Failed to insert query log batch");
                            return;
                        }
                    }
                }
            }
            Err(e) => {
                error!(error = %e, count, "Failed to insert query log batch");
                return;
            }
        }
    }

    for (sql, binds) in rollup.upserts(minute_bucket(now.timestamp())) {
        if let Err(e) = tx.upsert(sql, &binds).await {
            // Dropping `tx` rolls the raw rows back too: better to lose a batch than
            // to leave dashboard counts disagreeing with the log.
            error!(error = %e, count, "Failed to update query log rollups; batch discarded");
            return;
        }
    }

    match tx.commit().await {
        Ok(()) => {
            let inserted = count - rejected;
            let elapsed = start.elapsed();
            debug!(
                count = inserted,
                rejected,
                duration_ms = elapsed.as_millis(),
                throughput = (inserted as f64 / elapsed.as_secs_f64()) as u64,
                "Batch flushed"
            );
        }
        Err(e) => error!(error = %e, count, "Failed to commit batch transaction"),
    }
}
