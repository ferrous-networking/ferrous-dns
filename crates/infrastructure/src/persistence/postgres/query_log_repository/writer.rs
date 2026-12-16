use super::super::{bind_all, numbered, pg_text, whole_second};
use crate::persistence::shared::query_log::batch::{BatchTx, BatchWriter};
use crate::persistence::shared::query_log::entry::QueryLogEntry;
use crate::persistence::shared::Bind;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::{Acquire, AssertSqlSafe, PgPool, Postgres, Transaction};
use std::borrow::Cow;

/// One statement per batch: each column travels as one array, so a batch of any
/// size costs one round trip and no bind-count limit.
const INSERT_BATCH: &str = "INSERT INTO query_log
     (domain, record_type, client_ip, blocked, response_time_ms, cache_hit, cache_refresh,
      dnssec_status, dns64_synthesized, upstream_server, upstream_pool, response_status,
      query_source, group_id, block_source, answers, protocol, coalesced, cookie, doh_client_id,
      created_at)
     SELECT domain, record_type, client_ip, blocked, response_time_ms, cache_hit, cache_refresh,
            dnssec_status, dns64_synthesized, upstream_server, upstream_pool, response_status,
            query_source, group_id, block_source, answers, protocol, coalesced, cookie,
            doh_client_id, $21
     FROM UNNEST($1::TEXT[], $2::TEXT[], $3::TEXT[], $4::BOOLEAN[], $5::BIGINT[], $6::BOOLEAN[],
                 $7::BOOLEAN[], $8::TEXT[], $9::BOOLEAN[], $10::TEXT[], $11::TEXT[], $12::TEXT[],
                 $13::TEXT[], $14::BIGINT[], $15::TEXT[], $16::TEXT[], $17::TEXT[], $18::TEXT[],
                 $19::TEXT[], $20::TEXT[])
       AS t(domain, record_type, client_ip, blocked, response_time_ms, cache_hit, cache_refresh,
            dnssec_status, dns64_synthesized, upstream_server, upstream_pool, response_status,
            query_source, group_id, block_source, answers, protocol, coalesced, cookie,
            doh_client_id)";

/// Writes each batch as one array insert plus its minute rollup, in one transaction.
pub(super) struct PostgresBatchWriter {
    pub(super) pool: PgPool,
}

/// One flush's transaction and the time its rows are stamped with.
pub(super) struct PostgresBatch {
    tx: Transaction<'static, Postgres>,
    created_at: Timestamp,
}

/// The batch as one array per column.
struct Columns<'a> {
    domain: Vec<Cow<'a, str>>,
    record_type: Vec<&'static str>,
    client_ip: Vec<&'a str>,
    blocked: Vec<bool>,
    response_time_us: Vec<Option<i64>>,
    cache_hit: Vec<bool>,
    cache_refresh: Vec<bool>,
    dnssec_status: Vec<Option<&'static str>>,
    dns64_synthesized: Vec<bool>,
    upstream_server: Vec<Option<Cow<'a, str>>>,
    upstream_pool: Vec<Option<Cow<'a, str>>>,
    response_status: Vec<Option<&'static str>>,
    query_source: Vec<&'static str>,
    group_id: Vec<Option<i64>>,
    block_source: Vec<Option<&'static str>>,
    answers: Vec<Option<String>>,
    protocol: Vec<Option<&'static str>>,
    coalesced: Vec<Option<&'static str>>,
    cookie: Vec<Option<&'static str>>,
    doh_client_id: Vec<Option<Cow<'a, str>>>,
}

impl<'a> Columns<'a> {
    fn of(rows: &'a [QueryLogEntry]) -> Self {
        fn column<'a, T>(rows: &'a [QueryLogEntry], f: impl Fn(&'a QueryLogEntry) -> T) -> Vec<T> {
            rows.iter().map(f).collect()
        }
        Self {
            domain: column(rows, |e| pg_text(e.domain.as_str())),
            record_type: column(rows, |e| e.record_type.as_str()),
            client_ip: column(rows, |e| e.client_ip.as_str()),
            blocked: column(rows, |e| e.blocked),
            response_time_us: column(rows, |e| e.response_time_us),
            cache_hit: column(rows, |e| e.cache_hit),
            cache_refresh: column(rows, |e| e.cache_refresh),
            dnssec_status: column(rows, |e| e.dnssec_status.map(|s| s.as_str())),
            dns64_synthesized: column(rows, |e| e.dns64_synthesized),
            upstream_server: column(rows, |e| e.upstream_server.as_deref().map(pg_text)),
            upstream_pool: column(rows, |e| e.upstream_pool.as_deref().map(pg_text)),
            response_status: column(rows, |e| e.response_status),
            query_source: column(rows, |e| e.query_source.as_str()),
            group_id: column(rows, |e| e.group_id),
            block_source: column(rows, |e| e.block_source.map(|s| s.to_str())),
            answers: column(rows, |e| e.formatted_answers()),
            protocol: column(rows, |e| e.protocol),
            coalesced: column(rows, |e| e.coalesced),
            cookie: column(rows, |e| e.cookie),
            doh_client_id: column(rows, |e| e.doh_client_id.as_deref().map(pg_text)),
        }
    }
}

impl BatchWriter for PostgresBatchWriter {
    type Tx = PostgresBatch;

    /// Rows are stamped to the whole second, as SQLite stores them, so a row sits in
    /// the same minute on either backend.
    async fn begin(&self, now: Timestamp) -> Result<PostgresBatch, sqlx::Error> {
        Ok(PostgresBatch {
            tx: self.pool.begin().await?,
            created_at: whole_second(now),
        })
    }
}

impl BatchTx for PostgresBatch {
    /// Each column travels as one array, so a statement takes a batch of any size.
    const ROWS_PER_INSERT: usize = usize::MAX;

    /// Inside a savepoint: an error aborts a PostgreSQL transaction, and rolling back
    /// to the savepoint keeps it usable.
    async fn insert(&mut self, rows: &[QueryLogEntry]) -> Result<(), sqlx::Error> {
        let c = Columns::of(rows);
        let mut savepoint = self.tx.begin().await?;
        let inserted = sqlx::query(INSERT_BATCH)
            .bind(&c.domain)
            .bind(&c.record_type)
            .bind(&c.client_ip)
            .bind(&c.blocked)
            .bind(&c.response_time_us)
            .bind(&c.cache_hit)
            .bind(&c.cache_refresh)
            .bind(&c.dnssec_status)
            .bind(&c.dns64_synthesized)
            .bind(&c.upstream_server)
            .bind(&c.upstream_pool)
            .bind(&c.response_status)
            .bind(&c.query_source)
            .bind(&c.group_id)
            .bind(&c.block_source)
            .bind(&c.answers)
            .bind(&c.protocol)
            .bind(&c.coalesced)
            .bind(&c.cookie)
            .bind(&c.doh_client_id)
            .bind(self.created_at.to_sqlx())
            .execute(&mut *savepoint)
            .await;
        match inserted {
            Ok(_) => savepoint.commit().await,
            Err(e) => {
                savepoint.rollback().await?;
                Err(e)
            }
        }
    }

    async fn upsert(&mut self, sql: &'static str, binds: &[Bind<'_>]) -> Result<(), sqlx::Error> {
        bind_all(sqlx::query(AssertSqlSafe(numbered(sql))), binds)
            .execute(&mut *self.tx)
            .await
            .map(drop)
    }

    async fn commit(self) -> Result<(), sqlx::Error> {
        self.tx.commit().await
    }
}
