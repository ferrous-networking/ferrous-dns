use super::super::{before_now, bind_all, earliest, hours_before_now, numbered, whole_second};
use super::hour_rollup;
use super::rollup;
use crate::persistence::shared::db_err;
use crate::persistence::shared::query_log::buckets::{bucket_time, window_start_bucket};
use crate::persistence::shared::query_log::filter::SqlDialect;
use crate::persistence::shared::query_log::page::{
    assemble_page, page_sql, select_rows, PageSql, QueryLogRow,
};
use crate::persistence::shared::query_log::stats::{
    cache_stats, query_stats, DomainVerdict, MinuteTotals,
};
use ferrous_dns_application::ports::{ClientActivity, PageAt, PagedQueryResult, QueryLogStorage};
use ferrous_dns_domain::entities::query_log::{DnssecStats, QueryLogFilter};
use ferrous_dns_domain::{DomainError, QueryLog, QueryStats};
use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use sqlx::postgres::PgRow;
use sqlx::{AssertSqlSafe, FromRow, PgPool, Row};
use std::time::Instant;
use tracing::instrument;

/// A Query Log row as this store decodes it.
type LogRow = QueryLogRow<jiff_sqlx::Timestamp>;

/// A read that must see one snapshot: the rollup coverage and the rows it splits.
/// Under READ COMMITTED each statement would see its own, and a retention run
/// between them could move the coverage under the read.
const SNAPSHOT_READ: &str = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY";

/// Client rows logged since `start`: raw rows up to the first complete minute,
/// then the minute rollups, read in one snapshot so a retention run cannot move
/// the switch between the two.
async fn count_client_rows_since(pool: &PgPool, start: Timestamp) -> Result<i64, sqlx::Error> {
    let mut tx = pool.begin_with(SNAPSHOT_READ).await?;
    let switch_bucket =
        rollup::first_complete_minute(&mut *tx, whole_second(start).as_second()).await?;
    let count = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM query_log
                 WHERE query_source = 'client' AND created_at >= $1 AND created_at < $2)
              + (SELECT COALESCE(SUM(total), 0)::BIGINT FROM query_log_minute
                 WHERE query_source = 'client' AND bucket >= $3)",
    )
    .bind(start.to_sqlx())
    .bind(bucket_time(switch_bucket)?.to_sqlx())
    .bind(switch_bucket)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(count)
}

/// Runs `sql` over the last `period_hours` split for the hourly rollups, binding the
/// raw lead ($1, $2), the buckets ($3, $4) and the raw tail ($5), then `limit` ($6)
/// if given. The split and the read share one transaction, so a retention run cannot
/// move the coverage between them.
async fn fetch_over_hour_split(
    pool: &PgPool,
    sql: &'static str,
    period_hours: f32,
    limit: Option<u32>,
) -> Result<Vec<PgRow>, sqlx::Error> {
    let mut tx = pool.begin_with(SNAPSHOT_READ).await?;
    let split = hour_rollup::split_hours(&mut *tx, hours_before_now(period_hours)).await?;
    let mut query = sqlx::query(sql)
        .bind(split.cutoff.to_sqlx())
        .bind(split.lead_end.to_sqlx())
        .bind(split.from)
        .bind(split.until)
        .bind(split.tail_start.to_sqlx());
    if let Some(limit) = limit {
        query = query.bind(i64::from(limit));
    }
    let rows = query.fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(rows)
}

#[instrument(skip(pool))]
pub(super) async fn get_recent(
    pool: &PgPool,
    limit: u32,
    period_hours: f32,
) -> Result<Vec<QueryLog>, DomainError> {
    let rows = sqlx::query_as::<_, LogRow>(AssertSqlSafe(format!(
        "{} WHERE q.created_at >= $1
            AND q.query_source = 'client'
          ORDER BY q.created_at DESC, q.id DESC
          LIMIT $2",
        select_rows(SqlDialect::Postgres)
    )))
    .bind(hours_before_now(period_hours).to_sqlx())
    .bind(limit as i64)
    .fetch_all(pool)
    .await
    .map_err(db_err("Failed to fetch recent queries"))?;

    Ok(rows
        .into_iter()
        .filter_map(LogRow::into_query_log)
        .collect())
}

#[instrument(skip(pool))]
pub(super) async fn get_recent_paged(
    pool: &PgPool,
    limit: u32,
    page: PageAt,
    period_hours: f32,
    filter: &QueryLogFilter,
) -> Result<PagedQueryResult, DomainError> {
    let window_start = hours_before_now(period_hours);
    let PageSql {
        rows: (rows_sql, rows_binds),
        filtered_count,
    } = page_sql(filter, page, limit, window_start, SqlDialect::Postgres)?;
    let filtered_count = filtered_count.map(|(sql, binds)| (numbered(&sql), binds));

    let (rows, filtered, total) = tokio::join!(
        bind_all(sqlx::query(AssertSqlSafe(numbered(&rows_sql))), &rows_binds)
            .try_map(|row| LogRow::from_row(&row))
            .fetch_all(pool),
        async {
            let Some((sql, binds)) = &filtered_count else {
                return Ok(None);
            };
            bind_all(sqlx::query(AssertSqlSafe(sql.as_str())), binds)
                .fetch_one(pool)
                .await
                .map(|row| Some(row.get::<i64, _>(0)))
        },
        count_client_rows_since(pool, window_start)
    );

    Ok(assemble_page(
        rows.map_err(db_err("Failed to fetch paginated queries"))?,
        limit,
        filter,
        total.map_err(db_err("Failed to count total queries"))?,
        filtered.map_err(db_err("Failed to count filtered queries"))?,
    ))
}

#[instrument(skip(pool))]
pub(super) async fn get_stats(
    pool: &PgPool,
    period_hours: f32,
    started_at: Instant,
) -> Result<QueryStats, DomainError> {
    let since = window_start_bucket(period_hours);

    let (totals, record_types, block_sources, upstreams) = tokio::join!(
        sqlx::query_as::<_, MinuteTotals>(
            "SELECT COALESCE(SUM(total), 0)::BIGINT AS total,
                    COALESCE(SUM(blocked), 0)::BIGINT AS blocked,
                    COALESCE(SUM(rate_limited), 0)::BIGINT AS rate_limited,
                    COALESCE(SUM(malware), 0)::BIGINT AS malware,
                    COALESCE(SUM(dnssec_bogus), 0)::BIGINT AS dnssec_bogus,
                    COALESCE(SUM(dns64_synthesized), 0)::BIGINT AS dns64_synthesized,
                    COALESCE(SUM(cache_hits), 0)::BIGINT AS cache_hits,
                    COALESCE(SUM(cache_misses), 0)::BIGINT AS cache_misses,
                    COALESCE(SUM(local_dns), 0)::BIGINT AS local_dns,
                    COALESCE(SUM(timed), 0)::BIGINT AS timed,
                    COALESCE(SUM(response_us_sum), 0)::BIGINT AS response_us_sum,
                    COALESCE(SUM(cache_timed), 0)::BIGINT AS cache_timed,
                    COALESCE(SUM(cache_response_us_sum), 0)::BIGINT AS cache_response_us_sum,
                    COALESCE(SUM(upstream_timed), 0)::BIGINT AS upstream_timed,
                    COALESCE(SUM(upstream_response_us_sum), 0)::BIGINT AS upstream_response_us_sum
             FROM query_log_minute
             WHERE bucket >= $1 AND query_source = 'client'",
        )
        .bind(since)
        .fetch_one(pool),
        sqlx::query_as::<_, (String, i64)>(
            "SELECT record_type, SUM(count)::BIGINT AS count
             FROM query_log_minute_record_type
             WHERE bucket >= $1
             GROUP BY record_type",
        )
        .bind(since)
        .fetch_all(pool),
        sqlx::query_as::<_, (String, i64)>(
            "SELECT block_source, SUM(count)::BIGINT AS count
             FROM query_log_minute_block_source
             WHERE bucket >= $1
             GROUP BY block_source",
        )
        .bind(since)
        .fetch_all(pool),
        sqlx::query_as::<_, (String, String, i64)>(
            "SELECT upstream_pool, upstream_server, SUM(count)::BIGINT AS count
             FROM query_log_minute_upstream
             WHERE bucket >= $1
             GROUP BY upstream_pool, upstream_server",
        )
        .bind(since)
        .fetch_all(pool),
    );

    let stats = query_stats(
        totals.map_err(db_err("Failed to fetch statistics"))?,
        record_types.map_err(db_err("Failed to fetch type distribution"))?,
        block_sources.map_err(db_err("Failed to fetch block source statistics"))?,
        upstreams.map_err(db_err("Failed to fetch upstream statistics"))?,
        started_at.elapsed().as_secs(),
    );
    Ok(stats)
}

#[instrument(skip(pool))]
pub(super) async fn get_dnssec_stats(
    pool: &PgPool,
    period_hours: f32,
) -> Result<DnssecStats, DomainError> {
    let row = sqlx::query(
        "SELECT COALESCE(SUM(total), 0)::BIGINT AS total,
                COALESCE(SUM(dnssec_validated), 0)::BIGINT AS validated,
                COALESCE(SUM(dnssec_secure), 0)::BIGINT AS secure,
                COALESCE(SUM(dnssec_insecure), 0)::BIGINT AS insecure,
                COALESCE(SUM(dnssec_bogus), 0)::BIGINT AS bogus,
                COALESCE(SUM(dnssec_indeterminate), 0)::BIGINT AS indeterminate
         FROM query_log_minute
         WHERE bucket >= $1 AND query_source = 'client'",
    )
    .bind(window_start_bucket(period_hours))
    .fetch_one(pool)
    .await
    .map_err(db_err("Failed to fetch DNSSEC statistics"))?;

    let count = |col: &str| row.get::<i64, _>(col) as u64;
    Ok(DnssecStats {
        total: count("total"),
        validated: count("validated"),
        secure: count("secure"),
        insecure: count("insecure"),
        bogus: count("bogus"),
        indeterminate: count("indeterminate"),
    })
}

/// Exact-to-the-second, so it reads the raw rows; the window index makes it an
/// index-only range count.
#[instrument(skip(pool))]
pub(super) async fn count_queries_since(
    pool: &PgPool,
    seconds_ago: i64,
) -> Result<u64, DomainError> {
    let cutoff = before_now(SignedDuration::from_secs(seconds_ago));
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM query_log WHERE created_at >= $1 AND query_source = 'client'",
    )
    .bind(cutoff.to_sqlx())
    .fetch_one(pool)
    .await
    .map_err(db_err("Failed to count queries"))?;

    Ok(count as u64)
}

#[instrument(skip(pool))]
pub(super) async fn get_cache_stats(
    pool: &PgPool,
    period_hours: f32,
) -> Result<ferrous_dns_application::ports::CacheStats, DomainError> {
    // Refreshes are internal lookups, so only they are counted across sources.
    let (hits, refreshes, misses) = sqlx::query_as::<_, (i64, i64, i64)>(
        "SELECT COALESCE(SUM(CASE WHEN query_source = 'client' THEN cache_hits END), 0)::BIGINT AS hits,
                COALESCE(SUM(cache_refreshes), 0)::BIGINT AS refreshes,
                COALESCE(SUM(CASE WHEN query_source = 'client' THEN cache_misses END), 0)::BIGINT AS misses
         FROM query_log_minute
         WHERE bucket >= $1",
    )
    .bind(window_start_bucket(period_hours))
    .fetch_one(pool)
    .await
    .map_err(db_err("Failed to fetch cache statistics"))?;

    Ok(cache_stats(hits, misses, refreshes))
}

/// Counts per `$key` over a window split by `split_hours`: the raw lead, the hourly
/// rollup `$table`, and the raw tail, each narrowed by `$verdict`.
macro_rules! hour_split_counts_sql {
    ($key:literal, $table:literal, $verdict:literal) => {
        concat!(
            "SELECT ",
            $key,
            ", SUM(n)::BIGINT AS count FROM (
                 SELECT ",
            $key,
            ", COUNT(*) AS n FROM query_log
                 WHERE query_source = 'client' AND created_at >= $1 AND created_at < $2",
            $verdict,
            "
                 GROUP BY ",
            $key,
            "
                 UNION ALL
                 SELECT ",
            $key,
            ", SUM(count) AS n FROM ",
            $table,
            "
                 WHERE bucket >= $3 AND bucket < $4",
            $verdict,
            "
                 GROUP BY ",
            $key,
            "
                 UNION ALL
                 SELECT ",
            $key,
            ", COUNT(*) AS n FROM query_log
                 WHERE query_source = 'client' AND created_at >= $5",
            $verdict,
            "
                 GROUP BY ",
            $key,
            "
             ) parts
             GROUP BY ",
            $key,
            "
             ORDER BY count DESC
             LIMIT $6"
        )
    };
}

macro_rules! top_domains_sql {
    ($verdict:literal) => {
        hour_split_counts_sql!("domain", "query_log_hour_domain", $verdict)
    };
}

/// Hourly rollups where they hold the window, raw rows around them.
#[instrument(skip(pool))]
pub(super) async fn get_top_domains(
    pool: &PgPool,
    verdict: DomainVerdict,
    limit: u32,
    period_hours: f32,
) -> Result<Vec<(String, u64)>, DomainError> {
    let (sql, context) = match verdict {
        DomainVerdict::Blocked => (
            top_domains_sql!(" AND blocked"),
            "Failed to fetch top blocked domains",
        ),
        DomainVerdict::Allowed => (
            top_domains_sql!(" AND NOT blocked"),
            "Failed to fetch top allowed domains",
        ),
        DomainVerdict::Any => (
            top_domains_sql!(""),
            "Failed to fetch distinct recent domains",
        ),
    };
    let rows = fetch_over_hour_split(pool, sql, period_hours, Some(limit))
        .await
        .map_err(db_err(context))?;

    Ok(rows
        .into_iter()
        .map(|r| (r.get("domain"), r.get::<i64, _>("count") as u64))
        .collect())
}

#[instrument(skip(pool))]
pub(super) async fn count_distinct_domains(
    pool: &PgPool,
    period_hours: f32,
) -> Result<u64, DomainError> {
    let rows = fetch_over_hour_split(
        pool,
        "SELECT COUNT(*) AS count FROM (
             SELECT domain FROM query_log
             WHERE query_source = 'client' AND created_at >= $1 AND created_at < $2
             UNION
             SELECT domain FROM query_log_hour_domain WHERE bucket >= $3 AND bucket < $4
             UNION
             SELECT domain FROM query_log WHERE query_source = 'client' AND created_at >= $5
         ) domains",
        period_hours,
        None,
    )
    .await
    .map_err(db_err("Failed to count distinct domains"))?;

    Ok(rows.first().map_or(0, |r| r.get::<i64, _>("count")) as u64)
}

/// The top clients by count, with the hostname / DoH ID name looked up once per listed client.
macro_rules! top_clients_sql {
    ($verdict:literal) => {
        concat!(
            "SELECT t.client_ip, COALESCE(d.name, c.hostname) AS hostname, t.count FROM (
                 SELECT client_ip, SUM(n)::BIGINT AS count FROM (
                     SELECT COALESCE(doh_client_id, client_ip) AS client_ip, COUNT(*) AS n FROM query_log
                     WHERE query_source = 'client' AND created_at >= $1 AND created_at < $2", $verdict, "
                     GROUP BY COALESCE(doh_client_id, client_ip)
                     UNION ALL
                     SELECT client_ip, SUM(count) AS n FROM query_log_hour_client
                     WHERE bucket >= $3 AND bucket < $4", $verdict, "
                     GROUP BY client_ip
                     UNION ALL
                     SELECT COALESCE(doh_client_id, client_ip) AS client_ip, COUNT(*) AS n FROM query_log
                     WHERE query_source = 'client' AND created_at >= $5", $verdict, "
                     GROUP BY COALESCE(doh_client_id, client_ip)
                 ) parts
                 GROUP BY client_ip
                 ORDER BY count DESC
                 LIMIT $6
             ) t
             LEFT JOIN doh_ids d ON t.client_ip = d.client_id
             LEFT JOIN clients c ON t.client_ip = c.ip_address
             ORDER BY t.count DESC"
        )
    };
}

#[instrument(skip(pool))]
pub(super) async fn get_top_clients(
    pool: &PgPool,
    limit: u32,
    period_hours: f32,
    blocked_only: bool,
) -> Result<Vec<(String, Option<String>, u64)>, DomainError> {
    let sql = if blocked_only {
        top_clients_sql!(" AND blocked")
    } else {
        top_clients_sql!("")
    };
    let rows = fetch_over_hour_split(pool, sql, period_hours, Some(limit))
        .await
        .map_err(db_err("Failed to fetch top clients"))?;

    Ok(rows
        .into_iter()
        .map(|r| {
            let ip: String = r.get("client_ip");
            let hostname: Option<String> = r.get("hostname");
            let count = r.get::<i64, _>("count") as u64;
            (ip, hostname, count)
        })
        .collect())
}

/// Per-bucket counts from the raw log: the rollups do not keep the client.
/// Clients outside `clients` come back with a NULL ip, one row per bucket.
#[instrument(skip(pool, clients))]
pub(super) async fn get_client_activity(
    pool: &PgPool,
    clients: &[String],
    bucket_secs: u32,
    period_hours: f32,
) -> Result<Vec<ClientActivity>, DomainError> {
    let rows = sqlx::query(
        "SELECT (floor(extract(epoch FROM created_at))::BIGINT / $1) * $1 AS bucket,
                CASE WHEN COALESCE(doh_client_id, client_ip) = ANY($2)
                     THEN COALESCE(doh_client_id, client_ip) END AS client,
                COUNT(*) AS count
         FROM query_log
         WHERE created_at >= $3
           AND query_source = 'client'
         GROUP BY 1, 2
         ORDER BY 1 ASC",
    )
    .bind(i64::from(bucket_secs))
    .bind(clients)
    .bind(hours_before_now(period_hours).to_sqlx())
    .fetch_all(pool)
    .await
    .map_err(db_err("Failed to fetch client activity"))?;

    Ok(rows
        .into_iter()
        .map(|r| ClientActivity {
            bucket: r.get("bucket"),
            client_ip: r.get("client"),
            count: r.get::<i64, _>("count") as u64,
        })
        .collect())
}

/// The whole client log and the period's share of it, counted from the minute
/// rollups; the oldest timestamp of each and the newest id are index seeks.
#[instrument(skip(pool))]
pub(super) async fn get_storage(
    pool: &PgPool,
    period_hours: f32,
) -> Result<QueryLogStorage, DomainError> {
    const CONTEXT: &str = "Failed to read query log storage";
    let window_start = hours_before_now(period_hours);
    let (stored, recent) = tokio::try_join!(
        count_client_rows_since(pool, earliest()),
        count_client_rows_since(pool, window_start),
    )
    .map_err(db_err(CONTEXT))?;
    let row = sqlx::query(
        "SELECT COALESCE((SELECT floor(extract(epoch FROM MIN(created_at)))::DOUBLE PRECISION
                          FROM query_log WHERE query_source = 'client'), 0.0) AS stored_earliest,
                COALESCE((SELECT floor(extract(epoch FROM MIN(created_at)))::DOUBLE PRECISION
                          FROM query_log
                          WHERE query_source = 'client' AND created_at >= $1), 0.0) AS recent_earliest,
                COALESCE((SELECT id FROM query_log WHERE query_source = 'client'
                          ORDER BY id DESC LIMIT 1), 0) AS newest_id,
                 current_setting('server_version') AS engine_version",
    )
    .bind(window_start.to_sqlx())
    .fetch_one(pool)
    .await
    .map_err(db_err(CONTEXT))?;

    Ok(QueryLogStorage {
        recent_queries: recent as u64,
        recent_earliest: row.get("recent_earliest"),
        stored_queries: stored as u64,
        stored_earliest: row.get("stored_earliest"),
        newest_id: row.get("newest_id"),
        engine_version: row.get("engine_version"),
    })
}
