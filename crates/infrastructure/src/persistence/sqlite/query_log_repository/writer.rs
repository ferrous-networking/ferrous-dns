use super::rollup;
use crate::persistence::shared::query_log::buckets::minute_bucket;
use crate::persistence::shared::query_log::entry::QueryLogEntry;
use crate::persistence::shared::query_log::intake::BatchWriter;
use crate::persistence::shared::query_log::minute_rollup::MinuteRollup;
use crate::persistence::shared::sql_ts;
use chrono::Utc;
use sqlx::{AssertSqlSafe, SqlitePool};
use tracing::{debug, error, warn};

const COLS_PER_ROW: usize = 21;
const ROWS_PER_CHUNK: usize = 999 / COLS_PER_ROW;

fn build_multi_insert_sql(n: usize) -> String {
    debug_assert!(n > 0 && n <= ROWS_PER_CHUNK);
    const HEADER: &str = "INSERT INTO query_log \
        (domain, record_type, client_ip, blocked, response_time_ms, cache_hit, \
         cache_refresh, dnssec_status, dns64_synthesized, upstream_server, upstream_pool, response_status, query_source, group_id, block_source, answers, protocol, coalesced, cookie, doh_client_id, created_at) \
        VALUES ";
    const PLACEHOLDER: &str = "(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)";
    let mut sql = String::with_capacity(HEADER.len() + n * (PLACEHOLDER.len() + 1));
    sql.push_str(HEADER);
    for i in 0..n {
        if i > 0 {
            sql.push(',');
        }
        sql.push_str(PLACEHOLDER);
    }
    sql
}

/// Writes each batch as multi-row inserts plus its minute rollup, in one transaction.
pub(super) struct SqliteBatchWriter {
    pub(super) pool: SqlitePool,
}

impl BatchWriter for SqliteBatchWriter {
    async fn write(&self, batch: &[QueryLogEntry]) {
        let count = batch.len();
        let start = std::time::Instant::now();
        // One clock read stamps the raw rows and picks the rollup bucket, so the two
        // can never disagree about which minute a row belongs to.
        let now = Utc::now();
        let created_at = sql_ts(now);
        let bucket = minute_bucket(now.timestamp());

        let mut tx = match self.pool.begin().await {
            Ok(tx) => tx,
            Err(e) => {
                error!(error = %e, count, "Failed to begin transaction for batch flush");
                return;
            }
        };

        let mut minute_rollup = MinuteRollup::default();
        let mut inserted = 0usize;
        let mut errors = 0usize;

        for chunk in batch.chunks(ROWS_PER_CHUNK) {
            let sql = build_multi_insert_sql(chunk.len());
            // Rendered up-front so the borrows outlive the bind loop below.
            let answers: Vec<Option<String>> =
                chunk.iter().map(QueryLogEntry::formatted_answers).collect();
            let mut q = sqlx::query(AssertSqlSafe(sql));
            for (entry, answers) in chunk.iter().zip(&answers) {
                q = q
                    .bind(entry.domain.as_str())
                    .bind(entry.record_type.as_str())
                    .bind(entry.client_ip.as_str())
                    .bind(if entry.blocked { 1i64 } else { 0i64 })
                    .bind(entry.response_time_us)
                    .bind(if entry.cache_hit { 1i64 } else { 0i64 })
                    .bind(if entry.cache_refresh { 1i64 } else { 0i64 })
                    .bind(entry.dnssec_status.map(|s| s.as_str()))
                    .bind(if entry.dns64_synthesized { 1i64 } else { 0i64 })
                    .bind(entry.upstream_server.as_deref())
                    .bind(entry.upstream_pool.as_deref())
                    .bind(entry.response_status)
                    .bind(entry.query_source.as_str())
                    .bind(entry.group_id)
                    .bind(entry.block_source.map(|s| s.to_str()))
                    .bind(answers.as_deref())
                    .bind(entry.protocol)
                    .bind(entry.coalesced)
                    .bind(entry.cookie)
                    .bind(entry.doh_client_id.as_deref())
                    .bind(created_at.as_str());
            }
            match q.execute(&mut *tx).await {
                Ok(r) => {
                    inserted += r.rows_affected() as usize;
                    // Only rows that landed are counted, so the rollup stays an
                    // exact aggregate of the raw table.
                    chunk.iter().for_each(|entry| minute_rollup.add(entry));
                }
                Err(e) => {
                    errors += chunk.len();
                    warn!(error = %e, chunk_size = chunk.len(), "Failed to insert query log chunk");
                }
            }
        }

        if let Err(e) = rollup::persist(&minute_rollup, &mut tx, bucket).await {
            // Dropping `tx` rolls the raw rows back too: better to lose a batch than
            // to leave dashboard counts disagreeing with the log.
            error!(error = %e, count, "Failed to update query log rollups; batch discarded");
            return;
        }

        match tx.commit().await {
            Ok(_) => {
                let elapsed = start.elapsed();
                debug!(
                    count = inserted,
                    errors,
                    duration_ms = elapsed.as_millis(),
                    throughput = (inserted as f64 / elapsed.as_secs_f64()) as u64,
                    "Batch flushed"
                );
            }
            Err(e) => {
                error!(error = %e, count, "Failed to commit batch transaction");
            }
        }
    }
}
