//! The Query Log page's filters as SQL, written once for every adapter. Every
//! fragment is static SQL with `?` placeholders; user input only ever reaches the
//! query as a bind, in the order of `FilterSql::binds`. `SqlDialect` covers what
//! the backends spell differently: flag literals and case-insensitive matching.

use crate::persistence::shared::{Bind, contains_pattern};
use ferrous_dns_application::ports::PageAt;
use ferrous_dns_domain::entities::query_log::{
    ClientProtocol, CookieFilter, CookieStatus, DnssecStatusFilter, QueryCategory, QueryLogFilter,
    QueryLogOrder, QueryLogSort,
};
use ferrous_dns_domain::{BlockResponseMode, DomainError};
use jiff::Timestamp;
use std::borrow::Cow;
use std::net::IpAddr;

/// The SQL a backend spells its own way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlDialect {
    /// Flags are 0/1 integers, `LIKE` ignores ASCII case.
    Sqlite,
    /// Flags are booleans, `ILIKE` ignores case.
    Postgres,
}

impl SqlDialect {
    /// `column` holds a set flag (`true`) or a clear one.
    fn flag(self, column: &str, set: bool) -> String {
        match (self, set) {
            (Self::Sqlite, true) => format!("{column} = 1"),
            (Self::Sqlite, false) => format!("{column} = 0"),
            (Self::Postgres, true) => column.to_string(),
            (Self::Postgres, false) => format!("NOT {column}"),
        }
    }

    fn like(self) -> &'static str {
        match self {
            Self::Sqlite => "LIKE",
            Self::Postgres => "ILIKE",
        }
    }
}

/// SQL mirror of `BlockSource::is_malware`; the rollup backfill carries the same list.
pub const MALWARE_FILTER: &str = " AND q.block_source IN ('dns_tunneling', 'dns_rebinding', 'nxdomain_hijack', 'response_ip_filter', 'dga_detection')";

/// SQL mirror of `QueryLog::reply_kind`, yielding `ReplyKind::as_str`; change
/// both together. `block_mode` picks the branch for an ordinary block.
pub(crate) fn reply_kind_sql(block_mode: BlockResponseMode, dialect: SqlDialect) -> String {
    let blocked = match block_mode {
        BlockResponseMode::NullIp => {
            "CASE WHEN q.record_type IN ('A', 'AAAA') THEN 'IP' ELSE 'NODATA' END"
        }
        BlockResponseMode::NoData => "'NODATA'",
        BlockResponseMode::NxDomain => "'NXDOMAIN'",
        BlockResponseMode::Refused => "'REFUSED'",
    };
    let blocked_row = dialect.flag("q.blocked", true);
    format!(
        "CASE
            WHEN {blocked_row} THEN CASE
                WHEN q.block_source IN ('nxdomain_hijack', 'special_domain') THEN 'NXDOMAIN'
                WHEN q.block_source = 'dns_cookie' THEN CASE
                    WHEN q.response_status = 'REFUSED' THEN 'REFUSED' ELSE 'OTHER' END
                WHEN q.response_status = 'RATE_LIMITED' THEN 'REFUSED'
                WHEN q.response_status = 'RATE_LIMITED_TC' THEN 'OTHER'
                ELSE {blocked} END
            WHEN q.response_status IN ('NOERROR', 'LOCAL_DNS')
                 AND q.answers IS NOT NULL AND q.answers <> '' THEN 'IP'
            WHEN q.response_status = 'NOERROR' AND q.record_type IN ('A', 'AAAA') THEN 'NODATA'
            WHEN q.response_status = 'NOERROR' THEN 'OTHER'
            WHEN q.response_status = 'SAFE_SEARCH' THEN 'CNAME'
            WHEN q.response_status IN ('NXDOMAIN', 'SERVFAIL', 'REFUSED') THEN q.response_status
            WHEN q.response_status = 'TIMEOUT' THEN 'NONE'
            ELSE 'UNKNOWN' END"
    )
}

/// Refuses the sort and paging combinations the Query Log does not serve.
pub(crate) fn check_page(filter: &QueryLogFilter, page: PageAt) -> Result<(), DomainError> {
    if filter.sort == QueryLogSort::Time && filter.order == QueryLogOrder::Asc {
        return Err(DomainError::InvalidInput(
            "order=asc requires sort=response_time; time sorting remains newest first".to_string(),
        ));
    }
    if matches!(page, PageAt::Cursor(_)) && filter.sort != QueryLogSort::Time {
        return Err(DomainError::InvalidInput(
            "cursor paging is not supported with response_time sorting; use offset".to_string(),
        ));
    }
    Ok(())
}

/// The filter fragments of a Query Log read and their binds, in order.
#[derive(Debug, Clone, PartialEq)]
pub struct FilterSql<'a> {
    /// `" AND …"` fragments, or empty with nothing to filter on.
    pub clauses: String,
    pub binds: Vec<Bind<'a>>,
}

pub fn build_filters(filter: &QueryLogFilter, dialect: SqlDialect) -> FilterSql<'_> {
    let mut clauses = String::new();
    let mut binds = Vec::new();
    let flag = |column: &str, set: bool| dialect.flag(column, set);
    let like = dialect.like();

    if let Some(domain) = filter.domain.as_deref().filter(|d| !d.is_empty()) {
        clauses.push_str(&format!(" AND q.domain {like} ? ESCAPE '\\'"));
        binds.push(Bind::Text(Cow::Owned(contains_pattern(domain))));
    }
    match filter.category {
        Some(QueryCategory::Allowed) => {
            clauses.push_str(&format!(" AND {}", flag("q.blocked", false)));
        }
        Some(QueryCategory::Blocked) => {
            clauses.push_str(&format!(" AND {}", flag("q.blocked", true)));
        }
        Some(QueryCategory::Cache) => {
            clauses.push_str(&format!(" AND {}", flag("q.cache_hit", true)));
        }
        Some(QueryCategory::Upstream) => clauses.push_str(&format!(
            " AND {} AND {} AND (q.response_status IS NULL OR q.response_status NOT IN ('LOCAL_DNS', 'RATE_LIMITED', 'RATE_LIMITED_TC'))",
            flag("q.cache_hit", false),
            flag("q.blocked", false)
        )),
        Some(QueryCategory::RateLimited) => {
            clauses.push_str(" AND q.response_status IN ('RATE_LIMITED', 'RATE_LIMITED_TC')");
        }
        Some(QueryCategory::Malware) => clauses.push_str(MALWARE_FILTER),
        None => {}
    }
    if let Some(client) = filter.client.as_deref().filter(|c| !c.is_empty()) {
        match client.parse::<IpAddr>() {
            Ok(ip) if !client.ends_with("::") => {
                clauses.push_str(" AND q.client_ip = ?");
                binds.push(Bind::Text(Cow::Owned(ip.to_string())));
            }
            _ => {
                clauses.push_str(&format!(" AND (q.client_ip {like} ? ESCAPE '\\' OR c.hostname {like} ? ESCAPE '\\' OR q.doh_client_id {like} ? ESCAPE '\\' OR d.name {like} ? ESCAPE '\\')"));
                let pattern = contains_pattern(client.trim_matches('*'));
                for _ in 0..4 {
                    binds.push(Bind::Text(Cow::Owned(pattern.clone())));
                }
            }
        }
    }
    if let Some(record_type) = filter.record_type {
        clauses.push_str(" AND q.record_type = ?");
        binds.push(Bind::Text(Cow::Borrowed(record_type.as_str())));
    }
    if let Some(upstream) = filter.upstream.as_deref() {
        clauses.push_str(" AND q.upstream_server = ?");
        binds.push(Bind::Text(Cow::Borrowed(upstream)));
    }
    match filter.dnssec_status {
        Some(DnssecStatusFilter::Any) => clauses.push_str(" AND q.dnssec_status IS NOT NULL"),
        Some(DnssecStatusFilter::Is(status)) => {
            clauses.push_str(" AND q.dnssec_status = ?");
            binds.push(Bind::Text(Cow::Borrowed(status.as_str())));
        }
        Some(DnssecStatusFilter::NotValidated) => clauses.push_str(" AND q.dnssec_status IS NULL"),
        None => {}
    }
    if let Some(synthesized) = filter.dns64_synthesized {
        clauses.push_str(&format!(
            " AND {}",
            flag("q.dns64_synthesized", synthesized)
        ));
    }
    clauses.push_str(match filter.protocol {
        Some(ClientProtocol::Udp) => " AND q.protocol = 'udp'",
        Some(ClientProtocol::Tcp) => " AND q.protocol = 'tcp'",
        Some(ClientProtocol::Dot) => " AND q.protocol = 'dot'",
        Some(ClientProtocol::Doh) => " AND q.protocol = 'doh'",
        Some(ClientProtocol::Doq) => " AND q.protocol = 'doq'",
        None => "",
    });
    clauses.push_str(match filter.cookie {
        Some(CookieFilter::Any) => " AND q.cookie IS NOT NULL",
        Some(CookieFilter::Status(CookieStatus::ClientOnly)) => " AND q.cookie = 'client'",
        Some(CookieFilter::Status(CookieStatus::Valid)) => " AND q.cookie = 'valid'",
        Some(CookieFilter::Status(CookieStatus::Invalid)) => " AND q.cookie = 'invalid'",
        Some(CookieFilter::Without) => " AND q.cookie IS NULL",
        None => "",
    });
    // A Unix time past jiff's range bounds nothing a stored row could hold.
    if let Some(until) = filter
        .until
        .and_then(|secs| Timestamp::from_second(secs).ok())
    {
        clauses.push_str(" AND q.created_at < ?");
        binds.push(Bind::Time(until));
    }
    if !filter.excluded_record_types.is_empty() {
        let placeholders = vec!["?"; filter.excluded_record_types.len()].join(", ");
        clauses.push_str(&format!(" AND q.record_type NOT IN ({placeholders})"));
        for record_type in &filter.excluded_record_types {
            binds.push(Bind::Text(Cow::Borrowed(record_type.as_str())));
        }
    }
    if let Some(reply) = filter.reply {
        clauses.push_str(&format!(
            " AND ({}) = ?",
            reply_kind_sql(reply.block_mode, dialect)
        ));
        binds.push(Bind::Text(Cow::Borrowed(reply.kind.as_str())));
    }
    if let Some(min_response_time_us) = filter.min_response_time_us {
        clauses.push_str(" AND q.response_time_ms >= ?");
        binds.push(Bind::Int(min_response_time_us));
    }

    FilterSql { clauses, binds }
}
