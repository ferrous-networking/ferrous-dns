use super::helpers::row_to_query_log;
use super::hour_rollup;
use super::rollup;
use crate::persistence::shared::query_log::buckets::window_start_bucket;
use crate::persistence::shared::query_log::filter::{build_filters, check_page, FilterBind};
use crate::persistence::shared::query_log::retention::retention_pause;
use crate::persistence::shared::query_log::stats::{cache_hit_rate, mean_ms, DomainVerdict};
use crate::persistence::shared::{db_err, hours_ago, hours_ago_cutoff, seconds_ago_cutoff, sql_ts};
use chrono::{DateTime, TimeDelta, Utc};
use ferrous_dns_application::ports::{ClientActivity, PageAt, PagedQueryResult, QueryLogStorage};
use ferrous_dns_domain::entities::query_log::{
    DnssecStats, QueryLogFilter, QueryLogOrder, QueryLogSort,
};
use ferrous_dns_domain::{DomainError, QueryLog, QueryStats};
use sqlx::query::Query;
use sqlx::sqlite::{Sqlite, SqliteArguments, SqliteRow};
use sqlx::{AssertSqlSafe, Row, SqlitePool};
use std::time::Instant;
use tracing::{debug, info, instrument};

/// Binds the `?` of a `FilterSql`, in order.
fn bind_filter<'q>(
    mut query: Query<'q, Sqlite, SqliteArguments>,
    binds: &'q [FilterBind<'q>],
) -> Query<'q, Sqlite, SqliteArguments> {
    for bind in binds {
        query = match bind {
            FilterBind::Text(text) => query.bind(text.as_ref()),
            FilterBind::Int(n) => query.bind(*n),
            FilterBind::Time(t) => query.bind(sql_ts(*t)),
        };
    }
    query
}

/// Every column `row_to_query_log` reads, joined to the client hostname / DoH ID name, followed by `$tail`.
macro_rules! select_query_log {
    ($tail:literal) => {
        concat!(
            "SELECT q.id, q.domain, q.record_type, q.client_ip, q.blocked, q.response_time_ms,
                    q.cache_hit, q.cache_refresh, q.dnssec_status, q.dns64_synthesized, q.answers, q.upstream_server,
                    q.upstream_pool, q.response_status, q.query_source, q.protocol, q.group_id, q.block_source, q.coalesced, q.cookie,
                    q.doh_client_id, datetime(q.created_at) AS created_at,
                    COALESCE(d.name, q.doh_client_id, c.hostname) AS hostname
             FROM query_log q
             LEFT JOIN clients c ON q.client_ip = c.ip_address
             LEFT JOIN doh_ids d ON q.doh_client_id = d.client_id",
            $tail
        )
    };
}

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

    let rows = sqlx::query(select_query_log!(
        " WHERE q.created_at >= ?
            AND q.query_source = 'client'
          ORDER BY q.created_at DESC, q.id DESC
          LIMIT ?"
    ))
    .bind(hours_ago_cutoff(period_hours))
    .bind(limit as i64)
    .fetch_all(pool)
    .await
    .map_err(db_err("Failed to fetch recent queries"))?;

    let entries: Vec<QueryLog> = rows.into_iter().filter_map(row_to_query_log).collect();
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

    check_page(filter, page)?;

    let fetch_limit = limit as i64 + 1;
    let window_start = hours_ago(period_hours);
    let cutoff = sql_ts(window_start);
    let filter_sql = build_filters(filter);
    let filters = filter_sql.clauses.as_str();
    // A snapshot page counts its matches within the snapshot too.
    let newest_id = match page {
        PageAt::Snapshot { newest_id, .. } => Some(newest_id),
        PageAt::Offset(_) | PageAt::Cursor(_) => None,
    };
    let snapshot_clause = if newest_id.is_some() {
        " AND q.id <= ?"
    } else {
        ""
    };
    // With nothing to filter on, the filtered count is the total.
    let is_unfiltered = filters.is_empty() && newest_id.is_none();

    // SQLite orders NULL last in DESC indexes, so `response_time_ms DESC` puts
    // missing timings last without an expression prefix. When `min_response_time_us`
    // is set, `response_time_ms >= ?` already excludes NULL rows so ASC can reverse-scan
    // the DESC index directly; unfiltered ASC uses the IS NULL expression index.
    let order_clause = match (
        filter.sort,
        filter.order,
        filter.min_response_time_us.is_some(),
    ) {
        (QueryLogSort::Time, _, _) => " ORDER BY q.created_at DESC, q.id DESC",
        (QueryLogSort::ResponseTime, QueryLogOrder::Desc, _) => {
            " ORDER BY q.response_time_ms DESC, q.id DESC"
        }
        (QueryLogSort::ResponseTime, QueryLogOrder::Asc, true) => {
            " ORDER BY q.response_time_ms ASC, q.id ASC"
        }
        (QueryLogSort::ResponseTime, QueryLogOrder::Asc, false) => {
            " ORDER BY q.response_time_ms IS NULL ASC, q.response_time_ms ASC, q.id ASC"
        }
    };
    // Disqualify `created_at` from index lookup when sorting by response time so
    // SQLite walks the response-time index (filtering `created_at` from its
    // trailing column) instead of scanning `idx_query_log_window` and sorting in
    // a temp B-tree.
    let created_at_predicate = if filter.sort == QueryLogSort::ResponseTime {
        "+q.created_at >= ?"
    } else {
        "q.created_at >= ?"
    };

    let (rows_result, filtered_count_result, total_count_result) = tokio::join!(
        async {
            // Time-sorted pages order by `(created_at, id)`: `id` breaks the ties
            // of a flush, which stamps its whole batch alike. A cursor page
            // continues after the cursor row's key, not its id alone, since a
            // backwards clock step gives newer rows (higher ids) older timestamps.
            // A cursor row deleted by retention has no key left, so the page
            // continues below its id, which is monotonic.
            match page {
                PageAt::Cursor(cursor_id) => {
                    let sql = format!(
                        select_query_log!(
                            " WHERE CASE WHEN EXISTS (SELECT 1 FROM query_log c WHERE c.id = ?)
                                    THEN (q.created_at, q.id) <
                                         (SELECT c.created_at, c.id FROM query_log c WHERE c.id = ?)
                                    ELSE q.id < ? END
                                AND q.query_source = 'client'
                                AND q.created_at >= ?{filters}
                              ORDER BY q.created_at DESC, q.id DESC
                              LIMIT ?"
                        ),
                        filters = filters
                    );
                    let q = sqlx::query(AssertSqlSafe(sql))
                        .bind(cursor_id)
                        .bind(cursor_id)
                        .bind(cursor_id)
                        .bind(&cutoff);
                    bind_filter(q, &filter_sql.binds)
                        .bind(fetch_limit)
                        .fetch_all(pool)
                        .await
                }
                PageAt::Offset(offset) => {
                    let sql = format!(
                        select_query_log!(
                            " WHERE {created_at_predicate}
                                AND q.query_source = 'client'{filters}{order_clause}
                              LIMIT ? OFFSET ?"
                        ),
                        created_at_predicate = created_at_predicate,
                        filters = filters,
                        order_clause = order_clause,
                    );
                    let q = sqlx::query(AssertSqlSafe(sql)).bind(&cutoff);
                    bind_filter(q, &filter_sql.binds)
                        .bind(fetch_limit)
                        .bind(i64::from(offset))
                        .fetch_all(pool)
                        .await
                }
                PageAt::Snapshot { newest_id, offset } => {
                    let sql = format!(
                        select_query_log!(
                            " WHERE {created_at_predicate}
                                AND q.query_source = 'client'
                                AND q.id <= ?{filters}{order_clause}
                              LIMIT ? OFFSET ?"
                        ),
                        created_at_predicate = created_at_predicate,
                        filters = filters,
                        order_clause = order_clause,
                    );
                    let q = sqlx::query(AssertSqlSafe(sql))
                        .bind(&cutoff)
                        .bind(newest_id);
                    bind_filter(q, &filter_sql.binds)
                        .bind(fetch_limit)
                        .bind(i64::from(offset))
                        .fetch_all(pool)
                        .await
                }
            }
        },
        async {
            if is_unfiltered {
                return Ok(None);
            }
            let count_sql = format!(
                "SELECT COUNT(*) as cnt FROM query_log q
                 LEFT JOIN clients c ON q.client_ip = c.ip_address
                 LEFT JOIN doh_ids d ON q.doh_client_id = d.client_id
                 WHERE q.query_source = 'client' AND q.created_at >= ?{snapshot_clause}{filters}"
            );
            let mut q = sqlx::query(AssertSqlSafe(count_sql)).bind(&cutoff);
            if let Some(newest_id) = newest_id {
                q = q.bind(newest_id);
            }
            bind_filter(q, &filter_sql.binds)
                .fetch_one(pool)
                .await
                .map(|row| Some(row.get::<i64, _>("cnt")))
        },
        count_client_rows_since(pool, window_start)
    );

    let mut rows = rows_result.map_err(db_err("Failed to fetch paginated queries"))?;
    let records_total = total_count_result.map_err(db_err("Failed to count total queries"))? as u64;
    let records_filtered = filtered_count_result
        .map_err(db_err("Failed to count filtered queries"))?
        .map_or(records_total, |n| n as u64);

    let has_more = rows.len() as u32 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor =
        if has_more && filter.sort == QueryLogSort::Time && filter.order == QueryLogOrder::Desc {
            rows.last().map(|r| r.get::<i64, _>("id"))
        } else {
            None
        };

    let entries: Vec<QueryLog> = rows.into_iter().filter_map(row_to_query_log).collect();

    debug!(
        count = entries.len(),
        records_total, records_filtered, next_cursor, "Paginated queries fetched"
    );
    Ok(PagedQueryResult {
        queries: entries,
        records_total,
        records_filtered,
        next_cursor,
    })
}

#[instrument(skip(pool))]
pub(super) async fn get_stats(
    pool: &SqlitePool,
    period_hours: f32,
    started_at: Instant,
) -> Result<QueryStats, DomainError> {
    let since = window_start_bucket(period_hours);

    let (totals, type_rows, block_source_rows, upstream_rows) = tokio::join!(
        sqlx::query(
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
        sqlx::query(
            "SELECT record_type, SUM(count) AS count
             FROM query_log_minute_record_type
             WHERE bucket >= ?
             GROUP BY record_type",
        )
        .bind(since)
        .fetch_all(pool),
        sqlx::query(
            "SELECT block_source, SUM(count) AS count
             FROM query_log_minute_block_source
             WHERE bucket >= ?
             GROUP BY block_source",
        )
        .bind(since)
        .fetch_all(pool),
        sqlx::query(
            "SELECT upstream_pool, upstream_server, SUM(count) AS count
             FROM query_log_minute_upstream
             WHERE bucket >= ?
             GROUP BY upstream_pool, upstream_server",
        )
        .bind(since)
        .fetch_all(pool),
    );

    let row = totals.map_err(db_err("Failed to fetch statistics"))?;
    let type_rows = type_rows.map_err(db_err("Failed to fetch type distribution"))?;
    let block_source_rows =
        block_source_rows.map_err(db_err("Failed to fetch block source statistics"))?;
    let upstream_rows = upstream_rows.map_err(db_err("Failed to fetch upstream statistics"))?;

    let col = |name: &str| row.get::<i64, _>(name);
    let total = col("total") as u64;
    let cache_hits = col("cache_hits") as u64;
    let cache_hit_rate = cache_hit_rate(cache_hits, col("cache_misses") as u64);

    let mut queries_by_type = std::collections::HashMap::new();
    for type_row in type_rows {
        let type_str: String = type_row.get("record_type");
        if let Ok(record_type) = type_str.parse::<ferrous_dns_domain::RecordType>() {
            queries_by_type.insert(record_type, type_row.get::<i64, _>("count") as u64);
        }
    }

    let mut source_stats = std::collections::HashMap::new();
    source_stats.insert("cache".to_string(), cache_hits);
    source_stats.insert("local_dns".to_string(), col("local_dns") as u64);
    for upstream_row in upstream_rows {
        let count = upstream_row.get::<i64, _>("count") as u64;
        if count == 0 {
            continue;
        }
        // '' is the rollup's encoding of an unrecorded pool/server.
        let name = |column: &str| {
            let value: String = upstream_row.get(column);
            if value.is_empty() {
                "unknown".to_string()
            } else {
                value
            }
        };
        source_stats.insert(
            format!("{}:{}", name("upstream_pool"), name("upstream_server")),
            count,
        );
    }
    for block_row in block_source_rows {
        let count = block_row.get::<i64, _>("count") as u64;
        if count > 0 {
            source_stats.insert(block_row.get("block_source"), count);
        }
    }

    let stats = QueryStats {
        queries_total: total,
        queries_blocked: col("blocked") as u64,
        queries_rate_limited: col("rate_limited") as u64,
        queries_malware_detected: col("malware") as u64,
        queries_dnssec_bogus: col("dnssec_bogus") as u64,
        queries_dns64_synthesized: col("dns64_synthesized") as u64,
        unique_clients: 0,
        uptime_seconds: started_at.elapsed().as_secs(),
        cache_hit_rate,
        avg_query_time_ms: mean_ms(col("response_us_sum"), col("timed")),
        avg_cache_time_ms: mean_ms(col("cache_response_us_sum"), col("cache_timed")),
        avg_upstream_time_ms: mean_ms(col("upstream_response_us_sum"), col("upstream_timed")),
        source_stats,
        queries_by_type: std::collections::HashMap::new(),
        most_queried_type: None,
        record_type_distribution: Vec::new(),
    }
    .with_analytics(queries_by_type);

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
    let row = sqlx::query(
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

    let total_hits = row.get::<i64, _>("hits") as u64;
    let total_misses = row.get::<i64, _>("misses") as u64;
    let total_refreshes = row.get::<i64, _>("refreshes") as u64;
    let hit_rate = cache_hit_rate(total_hits, total_misses);

    let refresh_rate = if total_hits > 0 {
        (total_refreshes as f64 / total_hits as f64) * 100.0
    } else {
        0.0
    };

    Ok(ferrous_dns_application::ports::CacheStats {
        total_hits,
        total_misses,
        total_refreshes,
        hit_rate,
        refresh_rate,
    })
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

pub(super) async fn delete_older_than(pool: &SqlitePool, days: u32) -> Result<u64, DomainError> {
    // A retention reaching past the calendar's start means no row is old enough.
    let Some(cutoff_at) = Utc::now().checked_sub_signed(TimeDelta::days(i64::from(days))) else {
        return Ok(0);
    };
    let cutoff = sql_ts(cutoff_at);
    let mut total_deleted: u64 = 0;

    // Rollups first: from here on, reads take everything before the cutoff from the
    // raw rows, so they stay exact while the batches below delete them. A bucket
    // straddling the cutoff goes whole, so `days = 0` clears everything.
    rollup::prune_before(pool, cutoff_at.timestamp())
        .await
        .map_err(db_err("Failed to prune query log rollups"))?;

    loop {
        let batch_started = Instant::now();
        let deleted = sqlx::query(
            "DELETE FROM query_log WHERE rowid IN (SELECT rowid FROM query_log WHERE created_at < ? LIMIT 1000)",
        )
        .bind(&cutoff)
        .execute(pool)
        .await
        .map_err(db_err("Failed to delete old query logs"))?
        .rows_affected();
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
