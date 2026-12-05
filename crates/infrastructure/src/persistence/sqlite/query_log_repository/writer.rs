use super::super::bind_all;
use crate::persistence::shared::query_log::batch::{BatchTx, BatchWriter};
use crate::persistence::shared::query_log::entry::QueryLogEntry;
use crate::persistence::shared::{sql_ts, Bind};
use chrono::{DateTime, Utc};
use sqlx::{AssertSqlSafe, Sqlite, SqlitePool, Transaction};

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

/// Inserts `rows` as one multi-row statement.
async fn insert_rows(
    tx: &mut sqlx::SqliteConnection,
    rows: &[QueryLogEntry],
    created_at: &str,
) -> Result<(), sqlx::Error> {
    let sql = build_multi_insert_sql(rows.len());
    // Rendered up-front so the borrows outlive the bind loop below.
    let answers: Vec<Option<String>> = rows.iter().map(|e| e.formatted_answers()).collect();
    let mut q = sqlx::query(AssertSqlSafe(sql));
    for (entry, answers) in rows.iter().zip(&answers) {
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
            .bind(created_at);
    }
    q.execute(&mut *tx).await.map(drop)
}

/// Writes each batch as multi-row inserts plus its minute rollup, in one transaction.
pub(super) struct SqliteBatchWriter {
    pub(super) pool: SqlitePool,
}

/// One flush's transaction and the time its rows are stamped with.
pub(super) struct SqliteBatch {
    tx: Transaction<'static, Sqlite>,
    created_at: String,
}

impl BatchWriter for SqliteBatchWriter {
    type Tx = SqliteBatch;

    async fn begin(&self, now: DateTime<Utc>) -> Result<SqliteBatch, sqlx::Error> {
        Ok(SqliteBatch {
            tx: self.pool.begin().await?,
            created_at: sql_ts(now),
        })
    }
}

impl BatchTx for SqliteBatch {
    /// SQLite takes at most 999 binds per statement.
    const ROWS_PER_INSERT: usize = ROWS_PER_CHUNK;

    /// A failed statement leaves a SQLite transaction usable, and writes none of its
    /// rows.
    async fn insert(&mut self, rows: &[QueryLogEntry]) -> Result<(), sqlx::Error> {
        insert_rows(&mut self.tx, rows, &self.created_at).await
    }

    async fn upsert(&mut self, sql: &'static str, binds: &[Bind<'_>]) -> Result<(), sqlx::Error> {
        bind_all(sqlx::query(sql), binds)
            .execute(&mut *self.tx)
            .await
            .map(drop)
    }

    async fn commit(self) -> Result<(), sqlx::Error> {
        self.tx.commit().await
    }
}
