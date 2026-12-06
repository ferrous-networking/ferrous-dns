//! A Query Log page as both stores read it: the SQL with its binds, the row, and the
//! page built from the rows.

use super::filter::{build_filters, check_page, SqlDialect};
use super::stats::{parse_answers, to_static_response_status};
use crate::persistence::shared::mappers::StoredTime;
use crate::persistence::shared::Bind;
use chrono::{DateTime, Utc};
use ferrous_dns_application::ports::{PageAt, PagedQueryResult};
use ferrous_dns_domain::entities::query_log::{QueryLogFilter, QueryLogOrder, QueryLogSort};
use ferrous_dns_domain::{DomainError, QueryLog, QuerySource};
use std::sync::Arc;
use tracing::debug;

impl SqlDialect {
    /// `created_at` as a row reads it: SQLite gives the stored text back normalized.
    fn created_at_column(self) -> &'static str {
        match self {
            Self::Sqlite => "datetime(q.created_at)",
            Self::Postgres => "q.created_at",
        }
    }

    /// The order of a page. Missing timings sort last in both directions.
    fn page_order(self, filter: &QueryLogFilter) -> &'static str {
        match (self, filter.sort, filter.order) {
            (_, QueryLogSort::Time, _) => " ORDER BY q.created_at DESC, q.id DESC",
            // SQLite orders NULL last in DESC indexes, so `response_time_ms DESC` puts
            // missing timings last without an expression prefix.
            (Self::Sqlite, QueryLogSort::ResponseTime, QueryLogOrder::Desc) => {
                " ORDER BY q.response_time_ms DESC, q.id DESC"
            }
            // With `min_response_time_us` set, `response_time_ms >= ?` already excludes
            // NULL rows, so ASC can reverse-scan the DESC index; unfiltered ASC uses the
            // IS NULL expression index.
            (Self::Sqlite, QueryLogSort::ResponseTime, QueryLogOrder::Asc) => {
                if filter.min_response_time_us.is_some() {
                    " ORDER BY q.response_time_ms ASC, q.id ASC"
                } else {
                    " ORDER BY q.response_time_ms IS NULL ASC, q.response_time_ms ASC, q.id ASC"
                }
            }
            // The two response-time indexes are built in this order.
            (Self::Postgres, QueryLogSort::ResponseTime, QueryLogOrder::Desc) => {
                " ORDER BY q.response_time_ms DESC NULLS LAST, q.id DESC"
            }
            (Self::Postgres, QueryLogSort::ResponseTime, QueryLogOrder::Asc) => {
                " ORDER BY q.response_time_ms ASC NULLS LAST, q.id ASC"
            }
        }
    }

    /// The window bound of a page's rows. Sorting by response time, SQLite must not
    /// use `created_at` for the index lookup (`+`), so it walks the response-time
    /// index, filtering `created_at` from its trailing column, instead of scanning
    /// `idx_query_log_window` and sorting in a temp B-tree.
    fn window_predicate(self, sort: QueryLogSort) -> &'static str {
        match (self, sort) {
            (Self::Sqlite, QueryLogSort::ResponseTime) => "+q.created_at >= ?",
            _ => "q.created_at >= ?",
        }
    }
}

/// Every column of a [`QueryLogRow`], joined to the client hostname / DoH ID name.
pub(crate) fn select_rows(dialect: SqlDialect) -> String {
    format!(
        "SELECT q.id, q.domain, q.record_type, q.client_ip, q.blocked, q.response_time_ms,
                q.cache_hit, q.cache_refresh, q.dnssec_status, q.dns64_synthesized, q.answers, q.upstream_server,
                q.upstream_pool, q.response_status, q.query_source, q.protocol, q.group_id, q.block_source, q.coalesced, q.cookie,
                q.doh_client_id, {} AS created_at,
                COALESCE(d.name, q.doh_client_id, c.hostname) AS hostname
         FROM query_log q
         LEFT JOIN clients c ON q.client_ip = c.ip_address
         LEFT JOIN doh_ids d ON q.doh_client_id = d.client_id",
        dialect.created_at_column()
    )
}

/// SQL with `?` placeholders and its binds, in order.
pub(crate) type Statement<'a> = (String, Vec<Bind<'a>>);

/// What a Query Log page read runs: the rows, fetched one past the limit, and the
/// count of the rows the filters match, unless that is the client total.
pub(crate) struct PageSql<'a> {
    pub rows: Statement<'a>,
    pub filtered_count: Option<Statement<'a>>,
}

/// The page of client rows logged since `window_start` that `page` and `filter` ask
/// for, as `dialect` writes it.
pub(crate) fn page_sql(
    filter: &QueryLogFilter,
    page: PageAt,
    limit: u32,
    window_start: DateTime<Utc>,
    dialect: SqlDialect,
) -> Result<PageSql<'_>, DomainError> {
    check_page(filter, page)?;
    let filter_sql = build_filters(filter, dialect);
    let filters = filter_sql.clauses.as_str();
    let select = select_rows(dialect);
    let order = dialect.page_order(filter);
    let window = dialect.window_predicate(filter.sort);
    let fetch_limit = Bind::Int(i64::from(limit) + 1);

    // Time-sorted pages order by `(created_at, id)`: `id` breaks the ties of a flush,
    // which stamps its whole batch alike. A cursor page continues after the cursor
    // row's key, not its id alone, since a backwards clock step gives newer rows
    // (higher ids) older timestamps. A cursor row deleted by retention has no key
    // left, so the page continues below its id, which is monotonic.
    let (sql, mut binds, tail) = match page {
        PageAt::Cursor(cursor_id) => (
            format!(
                "{select} WHERE CASE WHEN EXISTS (SELECT 1 FROM query_log c WHERE c.id = ?)
                        THEN (q.created_at, q.id) <
                             (SELECT c.created_at, c.id FROM query_log c WHERE c.id = ?)
                        ELSE q.id < ? END
                    AND q.query_source = 'client'
                    AND q.created_at >= ?{filters}
                  ORDER BY q.created_at DESC, q.id DESC
                  LIMIT ?"
            ),
            vec![
                Bind::Int(cursor_id),
                Bind::Int(cursor_id),
                Bind::Int(cursor_id),
                Bind::Time(window_start),
            ],
            vec![fetch_limit],
        ),
        PageAt::Offset(offset) => (
            format!(
                "{select} WHERE {window} AND q.query_source = 'client'{filters}{order}
                  LIMIT ? OFFSET ?"
            ),
            vec![Bind::Time(window_start)],
            vec![fetch_limit, Bind::Int(i64::from(offset))],
        ),
        PageAt::Snapshot { newest_id, offset } => (
            format!(
                "{select} WHERE {window} AND q.query_source = 'client'
                    AND q.id <= ?{filters}{order}
                  LIMIT ? OFFSET ?"
            ),
            vec![Bind::Time(window_start), Bind::Int(newest_id)],
            vec![fetch_limit, Bind::Int(i64::from(offset))],
        ),
    };
    binds.extend(filter_sql.binds.iter().cloned());
    binds.extend(tail);

    // A snapshot page counts its matches within the snapshot too.
    let newest_id = match page {
        PageAt::Snapshot { newest_id, .. } => Some(newest_id),
        PageAt::Offset(_) | PageAt::Cursor(_) => None,
    };
    // With nothing to filter on, the filtered count is the total.
    let filtered_count = (!filters.is_empty() || newest_id.is_some()).then(|| {
        let snapshot = if newest_id.is_some() {
            " AND q.id <= ?"
        } else {
            ""
        };
        let mut count_binds = vec![Bind::Time(window_start)];
        count_binds.extend(newest_id.map(Bind::Int));
        count_binds.extend(filter_sql.binds.iter().cloned());
        (
            format!(
                "SELECT COUNT(*) FROM query_log q
                 LEFT JOIN clients c ON q.client_ip = c.ip_address
                 LEFT JOIN doh_ids d ON q.doh_client_id = d.client_id
                 WHERE q.query_source = 'client' AND q.created_at >= ?{snapshot}{filters}"
            ),
            count_binds,
        )
    });

    Ok(PageSql {
        rows: (sql, binds),
        filtered_count,
    })
}

/// Every column a Query Log read selects; `T` is the store's timestamp type.
#[derive(sqlx::FromRow)]
pub(crate) struct QueryLogRow<T> {
    id: i64,
    domain: String,
    record_type: String,
    client_ip: String,
    blocked: bool,
    response_time_ms: Option<i64>,
    cache_hit: bool,
    cache_refresh: bool,
    dnssec_status: Option<String>,
    dns64_synthesized: bool,
    answers: Option<String>,
    upstream_server: Option<String>,
    upstream_pool: Option<String>,
    response_status: Option<String>,
    query_source: Option<String>,
    protocol: Option<String>,
    group_id: Option<i64>,
    block_source: Option<String>,
    coalesced: Option<String>,
    cookie: Option<String>,
    doh_client_id: Option<String>,
    created_at: Option<T>,
    hostname: Option<String>,
}

impl<T: StoredTime> QueryLogRow<T> {
    /// `None` for a row whose record type or client address no longer parses.
    pub(crate) fn into_query_log(self) -> Option<QueryLog> {
        Some(QueryLog {
            id: Some(self.id),
            domain: Arc::from(self.domain),
            record_type: self.record_type.parse().ok()?,
            client_ip: self.client_ip.parse().ok()?,
            client_hostname: self.hostname.map(Arc::from),
            blocked: self.blocked,
            response_time_us: self.response_time_ms.map(|t| t as u64),
            cache_hit: self.cache_hit,
            cache_refresh: self.cache_refresh,
            dnssec_status: self.dnssec_status.and_then(|s| s.parse().ok()),
            dns64_synthesized: self.dns64_synthesized,
            answers: parse_answers(self.answers),
            upstream_server: self.upstream_server.map(Arc::from),
            upstream_pool: self.upstream_pool.map(Arc::from),
            response_status: self
                .response_status
                .and_then(|s| to_static_response_status(&s)),
            timestamp: self.created_at.map(StoredTime::into_text),
            query_source: self
                .query_source
                .and_then(|s| s.parse().ok())
                .unwrap_or(QuerySource::Client),
            protocol: self.protocol.and_then(|s| s.parse().ok()),
            group_id: self.group_id,
            block_source: self.block_source.and_then(|s| s.parse().ok()),
            coalesced: self.coalesced.and_then(|s| s.parse().ok()),
            cookie: self.cookie.and_then(|s| s.parse().ok()),
            doh_client_id: self.doh_client_id.map(Arc::from),
        })
    }
}

/// The page out of `rows`, fetched one past `limit`: the extra row only tells that
/// more follow. A newest-first time page hands out its last row's id as the next
/// cursor; the other orders page by offset. Without a filtered count, the filtered
/// rows are all of them.
pub(crate) fn assemble_page<T: StoredTime>(
    mut rows: Vec<QueryLogRow<T>>,
    limit: u32,
    filter: &QueryLogFilter,
    records_total: i64,
    records_filtered: Option<i64>,
) -> PagedQueryResult {
    let records_total = records_total as u64;
    let records_filtered = records_filtered.map_or(records_total, |n| n as u64);
    let has_more = rows.len() as u32 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor =
        if has_more && filter.sort == QueryLogSort::Time && filter.order == QueryLogOrder::Desc {
            rows.last().map(|row| row.id)
        } else {
            None
        };

    let queries: Vec<QueryLog> = rows
        .into_iter()
        .filter_map(QueryLogRow::into_query_log)
        .collect();
    debug!(
        count = queries.len(),
        records_total, records_filtered, next_cursor, "Paginated queries fetched"
    );
    PagedQueryResult {
        queries,
        records_total,
        records_filtered,
        next_cursor,
    }
}
