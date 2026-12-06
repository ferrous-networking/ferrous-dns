use super::super::bind_all;
use super::hour_rollup;
use super::rollup;
use crate::persistence::shared::query_log::buckets::window_start_bucket;
use crate::persistence::shared::query_log::filter::SqlDialect;
use crate::persistence::shared::query_log::page::{
    assemble_page, page_sql, select_rows, PageSql, QueryLogRow,
};
use crate::persistence::shared::query_log::retention::retention_pause;
use crate::persistence::shared::query_log::stats::{
    cache_stats, query_stats, DomainVerdict, MinuteTotals,
};
use crate::persistence::shared::{db_err, hours_ago, sql_ts};
use crate::persistence::sqlite::{hours_ago_cutoff, seconds_ago_cutoff};
use chrono::{DateTime, Utc};
use ferrous_dns_application::ports::{ClientActivity, PageAt, PagedQueryResult, QueryLogStorage};
use ferrous_dns_domain::entities::query_log::{DnssecStats, QueryLogFilter};
use ferrous_dns_domain::{DomainError, QueryLog, QueryStats};
use sqlx::sqlite::SqliteRow;
use sqlx::{AssertSqlSafe, FromRow, Row, SqlitePool};
use std::time::Instant;
use tracing::{debug, instrument};

/// A Query Log row as this store decodes it.
type LogRow = QueryLogRow<String>;

/// Client rows logged since `start`: raw rows up to the first complete minute,
/// then the minute rollups, read in one transaction so a retention run cannot move
/// the switch between the two.
async fn count_client_rows_since(
    pool: &SqlitePool,
    start: DateTime<Utc>,
) -> Result<i64, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let switch_bucket = rollup::first_complete_minute(&mut *tx, start.timestamp()).await?;
    let count = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM query_log
                 WHERE query_source = 'client' AND created_at >= ? AND created_at < ?)
              + (SELECT COALESCE(SUM(total), 0) FROM query_log_minute
                 WHERE query_source = 'client' AND bucket >= ?)",
    )
    .bind(sql_ts(start))
    .bind(rollup::bucket_ts(switch_bucket)?)
    .bind(switch_bucket)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(count)
}

/// Runs `sql` over the last `period_hours` split for the hourly rollups, binding the
/// raw lead, the buckets and the raw tail in that order, then `limit` if given. The
/// split and the read share one transaction, so a retention run cannot move the
/// coverage between them.
async fn fetch_over_hour_split(
    pool: &SqlitePool,
    sql: &'static str,
    period_hours: f32,
    limit: Option<u32>,
) -> Result<Vec<SqliteRow>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let split = hour_rollup::split_hours(&mut *tx, hours_ago(period_hours)).await?;
    let mut query = sqlx::query(sql)
        .bind(&split.cutoff)
        .bind(&split.lead_end)
        .bind(split.from)
        .bind(split.until)
        .bind(&split.tail_start);
    if let Some(limit) = limit {
        query = query.bind(i64::from(limit));
    }
    let rows = query.fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(rows)
}

#[instrument(skip(pool))]
pub(super) async fn get_recent(
    pool: &SqlitePool,
    limit: u32,
    period_hours: f32,
) -> Result<Vec<QueryLog>, DomainError> {
    debug!(
        limit,
        period_hours, "Fetching recent queries with time filter"
    );

    let rows = sqlx::query_as::<_, LogRow>(AssertSqlSafe(format!(
        "{} WHERE q.created_at >= ?
            AND q.query_source = 'client'
          ORDER BY q.created_at DESC, q.id DESC
          LIMIT ?",
        select_rows(SqlDialect::Sqlite)
    )))
    .bind(hours_ago_cutoff(period_hours))
    .bind(limit as i64)
    .fetch_all(pool)
    .await
    .map_err(db_err("Failed to fetch recent queries"))?;

    let entries: Vec<QueryLog> = rows
        .into_iter()
        .filter_map(LogRow::into_query_log)
        .collect();
    debug!(count = entries.len(), "Recent queries fetched successfully");
    Ok(entries)
}

#[instrument(skip(pool))]
pub(super) async fn get_recent_paged(
    pool: &SqlitePool,
    limit: u32,
    page: PageAt,
    period_hours: f32,
    filter: &QueryLogFilter,
) -> Result<PagedQueryResult, DomainError> {
    debug!(
        limit,
        ?page,
        period_hours,
        ?filter,
        "Fetching paginated queries"
    );

    let window_start = hours_ago(period_hours);
    let PageSql {
        rows: (rows_sql, rows_binds),
        filtered_count,
    } = page_sql(filter, page, limit, window_start, SqlDialect::Sqlite)?;

    let (rows, filtered, total) = tokio::join!(
        bind_all(sqlx::query(AssertSqlSafe(rows_sql)), &rows_binds)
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
    pool: &SqlitePool,
    period_hours: f32,
    started_at: Instant,
) -> Result<QueryStats, DomainError> {
    let since = window_start_bucket(period_hours);

    let (totals, record_types, block_sources, upstreams) = tokio::join!(
        sqlx::query_as::<_, MinuteTotals>(
            "SELECT COALESCE(SUM(total), 0) AS total,
                    COALESCE(SUM(blocked), 0) AS blocked,
                    COALESCE(SUM(rate_limited), 0) AS rate_limited,
                    COALESCE(SUM(malware), 0) AS malware,
                    COALESCE(SUM(dnssec_bogus), 0) AS dnssec_bogus,
                    COALESCE(SUM(dns64_synthesized), 0) AS dns64_synthesized,
                    COALESCE(SUM(cache_hits), 0) AS cache_hits,
                    COALESCE(SUM(cache_misses), 0) AS cache_misses,
                    COALESCE(SUM(local_dns), 0) AS local_dns,
                    COALESCE(SUM(timed), 0) AS timed,
                    COALESCE(SUM(response_us_sum), 0) AS response_us_sum,
                    COALESCE(SUM(cache_timed), 0) AS cache_timed,
                    COALESCE(SUM(cache_response_us_sum), 0) AS cache_response_us_sum,
                    COALESCE(SUM(upstream_timed), 0) AS upstream_timed,
                    COALESCE(SUM(upstream_response_us_sum), 0) AS upstream_response_us_sum
             FROM query_log_minute
             WHERE bucket >= ? AND query_source = 'client'",
        )
        .bind(since)
        .fetch_one(pool),
        sqlx::query_as::<_, (String, i64)>(
            "SELECT record_type, SUM(count) AS count
             FROM query_log_minute_record_type
             WHERE bucket >= ?
             GROUP BY record_type",
        )
        .bind(since)
        .fetch_all(pool),
        sqlx::query_as::<_, (String, i64)>(
            "SELECT block_source, SUM(count) AS count
             FROM query_log_minute_block_source
             WHERE bucket >= ?
             GROUP BY block_source",
        )
        .bind(since)
        .fetch_all(pool),
        sqlx::query_as::<_, (String, String, i64)>(
            "SELECT upstream_pool, upstream_server, SUM(count) AS count
             FROM query_log_minute_upstream
             WHERE bucket >= ?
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
    debug!(
        queries_total = stats.queries_total,
        queries_blocked = stats.queries_blocked,
        cache_hit_rate = stats.cache_hit_rate,
        "Statistics fetched successfully"
    );
    Ok(stats)
}

#[instrument(skip(pool))]
pub(super) async fn get_dnssec_stats(
    pool: &SqlitePool,
    period_hours: f32,
) -> Result<DnssecStats, DomainError> {
    let row = sqlx::query(
        "SELECT COALESCE(SUM(total), 0) AS total,
                COALESCE(SUM(dnssec_validated), 0) AS validated,
                COALESCE(SUM(dnssec_secure), 0) AS secure,
                COALESCE(SUM(dnssec_insecure), 0) AS insecure,
                COALESCE(SUM(dnssec_bogus), 0) AS bogus,
                COALESCE(SUM(dnssec_indeterminate), 0) AS indeterminate
         FROM query_log_minute
         WHERE bucket >= ? AND query_source = 'client'",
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
    pool: &SqlitePool,
    seconds_ago: i64,
) -> Result<u64, DomainError> {
    let cutoff = seconds_ago_cutoff(seconds_ago);
    let row = sqlx::query(
        "SELECT COUNT(*) as count FROM query_log WHERE created_at >= ? AND query_source = 'client'",
    )
    .bind(cutoff)
    .fetch_one(pool)
    .await
    .map_err(db_err("Failed to count queries"))?;

    Ok(row.get::<i64, _>("count") as u64)
}

#[instrument(skip(pool))]
pub(super) async fn get_cache_stats(
    pool: &SqlitePool,
    period_hours: f32,
) -> Result<ferrous_dns_application::ports::CacheStats, DomainError> {
    // Refreshes are internal lookups, so only they are counted across sources.
    let (hits, refreshes, misses) = sqlx::query_as::<_, (i64, i64, i64)>(
        "SELECT COALESCE(SUM(CASE WHEN query_source = 'client' THEN cache_hits END), 0) AS hits,
                COALESCE(SUM(cache_refreshes), 0) AS refreshes,
                COALESCE(SUM(CASE WHEN query_source = 'client' THEN cache_misses END), 0) AS misses
         FROM query_log_minute
         WHERE bucket >= ?",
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
            ", SUM(n) AS count FROM (
                 SELECT ",
            $key,
            ", COUNT(*) AS n FROM query_log
                 WHERE query_source = 'client' AND created_at >= ? AND created_at < ?",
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
                 WHERE bucket >= ? AND bucket < ?",
            $verdict,
            "
                 GROUP BY ",
            $key,
            "
                 UNION ALL
                 SELECT ",
            $key,
            ", COUNT(*) AS n FROM query_log
                 WHERE query_source = 'client' AND created_at >= ?",
            $verdict,
            "
                 GROUP BY ",
            $key,
            "
             )
             GROUP BY ",
            $key,
            "
             ORDER BY count DESC
             LIMIT ?"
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
    pool: &SqlitePool,
    verdict: DomainVerdict,
    limit: u32,
    period_hours: f32,
) -> Result<Vec<(String, u64)>, DomainError> {
    let (sql, context) = match verdict {
        DomainVerdict::Blocked => (
            top_domains_sql!(" AND blocked = 1"),
            "Failed to fetch top blocked domains",
        ),
        DomainVerdict::Allowed => (
            top_domains_sql!(" AND blocked = 0"),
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
    pool: &SqlitePool,
    period_hours: f32,
) -> Result<u64, DomainError> {
    let rows = fetch_over_hour_split(
        pool,
        "SELECT COUNT(*) AS count FROM (
             SELECT domain FROM query_log
             WHERE query_source = 'client' AND created_at >= ? AND created_at < ?
             UNION
             SELECT domain FROM query_log_hour_domain WHERE bucket >= ? AND bucket < ?
             UNION
             SELECT domain FROM query_log WHERE query_source = 'client' AND created_at >= ?
         )",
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
                 SELECT client_ip, SUM(n) AS count FROM (
                     SELECT COALESCE(doh_client_id, client_ip) AS client_ip, COUNT(*) AS n FROM query_log
                     WHERE query_source = 'client' AND created_at >= ? AND created_at < ?",
            $verdict,
            "
                     GROUP BY COALESCE(doh_client_id, client_ip)
                     UNION ALL
                     SELECT client_ip, SUM(count) AS n FROM query_log_hour_client
                     WHERE bucket >= ? AND bucket < ?",
            $verdict,
            "
                     GROUP BY client_ip
                     UNION ALL
                     SELECT COALESCE(doh_client_id, client_ip) AS client_ip, COUNT(*) AS n FROM query_log
                     WHERE query_source = 'client' AND created_at >= ?",
            $verdict,
            "
                     GROUP BY COALESCE(doh_client_id, client_ip)
                 )
                 GROUP BY client_ip
                 ORDER BY count DESC
                 LIMIT ?
             ) t
             LEFT JOIN doh_ids d ON t.client_ip = d.client_id
             LEFT JOIN clients c ON t.client_ip = c.ip_address
             ORDER BY t.count DESC"
        )
    };
}

#[instrument(skip(pool))]
pub(super) async fn get_top_clients(
    pool: &SqlitePool,
    limit: u32,
    period_hours: f32,
    blocked_only: bool,
) -> Result<Vec<(String, Option<String>, u64)>, DomainError> {
    let sql = if blocked_only {
        top_clients_sql!(" AND blocked = 1")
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
    pool: &SqlitePool,
    clients: &[String],
    bucket_secs: u32,
    period_hours: f32,
) -> Result<Vec<ClientActivity>, DomainError> {
    let cutoff = hours_ago_cutoff(period_hours);
    let clients_json = serde_json::to_string(clients)
        .map_err(|e| DomainError::InvalidInput(format!("invalid client list: {e}")))?;
    let rows = sqlx::query(
        "SELECT (CAST(strftime('%s', created_at) AS INTEGER) / ?) * ? AS bucket,
                CASE WHEN COALESCE(doh_client_id, client_ip) IN (SELECT value FROM json_each(?))
                     THEN COALESCE(doh_client_id, client_ip) END AS client,
                COUNT(*) AS count
         FROM query_log
         WHERE created_at >= ?
           AND query_source = 'client'
         GROUP BY bucket, client
         ORDER BY bucket ASC",
    )
    .bind(i64::from(bucket_secs))
    .bind(i64::from(bucket_secs))
    .bind(clients_json)
    .bind(cutoff)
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
    pool: &SqlitePool,
    period_hours: f32,
) -> Result<QueryLogStorage, DomainError> {
    const CONTEXT: &str = "Failed to read query log storage";
    let window_start = hours_ago(period_hours);
    let (stored, recent) = tokio::try_join!(
        count_client_rows_since(pool, DateTime::<Utc>::MIN_UTC),
        count_client_rows_since(pool, window_start),
    )
    .map_err(db_err(CONTEXT))?;
    // `+query_source` keeps the window index out of the newest-id lookup: walking ids
    // down from the top finds a client row at once, the index would sort them all.
    let row = sqlx::query(
        "SELECT COALESCE((SELECT CAST(strftime('%s', MIN(created_at)) AS REAL)
                          FROM query_log WHERE query_source = 'client'), 0.0) AS stored_earliest,
                COALESCE((SELECT CAST(strftime('%s', MIN(created_at)) AS REAL)
                          FROM query_log
                          WHERE query_source = 'client' AND created_at >= ?), 0.0) AS recent_earliest,
                COALESCE((SELECT id FROM query_log WHERE +query_source = 'client'
                          ORDER BY id DESC LIMIT 1), 0) AS newest_id,
                sqlite_version() AS engine_version",
    )
    .bind(sql_ts(window_start))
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

/// `PRAGMA auto_vacuum` value of a database that can give pages back step by step.
const AUTO_VACUUM_INCREMENTAL: i64 = 2;

/// Pages given back per step: 8 MiB at SQLite's default 4 KiB page.
const RECLAIM_PAGES_PER_STEP: i64 = 2048;

/// Gives the free pages back to the file, whichever delete freed them, paced like the
/// deletes. A passive checkpoint follows each step, so the WAL holds one step's pages
/// rather than everything moved since the checkpoint job's last pass. A database
/// created before auto-vacuum was enabled cannot give pages back; it returns 0.
///
/// Separate from `delete_older_than`: Pi-hole's flush deletes through that call while
/// a client waits, and on a large file the paced steps take minutes.
pub(super) async fn reclaim_free_pages(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    let auto_vacuum: i64 = sqlx::query_scalar("PRAGMA auto_vacuum")
        .fetch_one(pool)
        .await?;
    if auto_vacuum != AUTO_VACUUM_INCREMENTAL {
        return Ok(0);
    }

    let mut free: i64 = sqlx::query_scalar("PRAGMA freelist_count")
        .fetch_one(pool)
        .await?;
    let mut reclaimed = 0;
    while free > 0 {
        let step_started = Instant::now();
        // Each result row of incremental_vacuum is one page moved; `execute` steps
        // through all of them.
        sqlx::query(AssertSqlSafe(format!(
            "PRAGMA incremental_vacuum({RECLAIM_PAGES_PER_STEP})"
        )))
        .execute(pool)
        .await?;
        sqlx::query("PRAGMA wal_checkpoint(PASSIVE)")
            .execute(pool)
            .await?;
        let left: i64 = sqlx::query_scalar("PRAGMA freelist_count")
            .fetch_one(pool)
            .await?;
        if left >= free {
            break;
        }
        reclaimed += free - left;
        free = left;
        tokio::time::sleep(retention_pause(step_started.elapsed())).await;
    }
    Ok(reclaimed)
}
