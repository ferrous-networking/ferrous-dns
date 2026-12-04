//! The Query Log page's filters as SQL, written once for every adapter. Every
//! fragment is static SQL with `?` placeholders; user input only ever reaches the
//! query as a bind, in the order of `FilterSql::binds`.

use crate::persistence::shared::contains_pattern;
use chrono::{DateTime, Utc};
use ferrous_dns_application::ports::PageAt;
use ferrous_dns_domain::entities::query_log::{
    ClientProtocol, CookieFilter, CookieStatus, DnssecStatusFilter, QueryCategory, QueryLogFilter,
    QueryLogOrder, QueryLogSort,
};
use ferrous_dns_domain::{BlockResponseMode, DomainError};
use std::borrow::Cow;

/// SQL mirror of `BlockSource::is_malware`; the rollup backfill carries the same list.
pub const MALWARE_FILTER: &str = " AND q.block_source IN ('dns_tunneling', 'dns_rebinding', 'nxdomain_hijack', 'response_ip_filter', 'dga_detection')";

/// SQL mirror of `QueryLog::reply_kind`, yielding `ReplyKind::as_str`; change
/// both together. `block_mode` picks the branch for an ordinary block.
pub fn reply_kind_sql(block_mode: BlockResponseMode) -> String {
    let blocked = match block_mode {
        BlockResponseMode::NullIp => {
            "CASE WHEN q.record_type IN ('A', 'AAAA') THEN 'IP' ELSE 'NODATA' END"
        }
        BlockResponseMode::NoData => "'NODATA'",
        BlockResponseMode::NxDomain => "'NXDOMAIN'",
        BlockResponseMode::Refused => "'REFUSED'",
    };
    format!(
        "CASE
            WHEN q.blocked = 1 THEN CASE
                WHEN q.block_source = 'nxdomain_hijack' THEN 'NXDOMAIN'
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
pub fn check_page(filter: &QueryLogFilter, page: PageAt) -> Result<(), DomainError> {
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

/// A value for one `?` of `FilterSql::clauses`.
#[derive(Debug, Clone, PartialEq)]
pub enum FilterBind<'a> {
    Text(Cow<'a, str>),
    Int(i64),
    Time(DateTime<Utc>),
}

/// The filter fragments of a Query Log read and their binds, in order.
#[derive(Debug, Clone, PartialEq)]
pub struct FilterSql<'a> {
    /// `" AND …"` fragments, or empty with nothing to filter on.
    pub clauses: String,
    pub binds: Vec<FilterBind<'a>>,
}

pub fn build_filters(filter: &QueryLogFilter) -> FilterSql<'_> {
    let mut clauses = String::new();
    let mut binds = Vec::new();

    if let Some(domain) = filter.domain.as_deref().filter(|d| !d.is_empty()) {
        clauses.push_str(" AND q.domain LIKE ? ESCAPE '\\'");
        binds.push(FilterBind::Text(Cow::Owned(contains_pattern(domain))));
    }
    clauses.push_str(match filter.category {
        Some(QueryCategory::Allowed) => " AND q.blocked = 0",
        Some(QueryCategory::Blocked) => " AND q.blocked = 1",
        Some(QueryCategory::Cache) => " AND q.cache_hit = 1",
        Some(QueryCategory::Upstream) => " AND q.cache_hit = 0 AND q.blocked = 0 AND (q.response_status IS NULL OR q.response_status NOT IN ('LOCAL_DNS', 'RATE_LIMITED', 'RATE_LIMITED_TC'))",
        Some(QueryCategory::RateLimited) => " AND q.response_status IN ('RATE_LIMITED', 'RATE_LIMITED_TC')",
        Some(QueryCategory::Malware) => MALWARE_FILTER,
        None => "",
    });
    if let Some(client) = filter.client.as_deref().filter(|c| !c.is_empty()) {
        clauses.push_str(" AND (q.client_ip LIKE ? ESCAPE '\\' OR c.hostname LIKE ? ESCAPE '\\' OR q.doh_client_id LIKE ? ESCAPE '\\' OR d.name LIKE ? ESCAPE '\\')");
        let pattern = contains_pattern(client);
        for _ in 0..4 {
            binds.push(FilterBind::Text(Cow::Owned(pattern.clone())));
        }
    }
    if let Some(record_type) = filter.record_type {
        clauses.push_str(" AND q.record_type = ?");
        binds.push(FilterBind::Text(Cow::Borrowed(record_type.as_str())));
    }
    if let Some(upstream) = filter.upstream.as_deref() {
        clauses.push_str(" AND q.upstream_server = ?");
        binds.push(FilterBind::Text(Cow::Borrowed(upstream)));
    }
    match filter.dnssec_status {
        Some(DnssecStatusFilter::Any) => clauses.push_str(" AND q.dnssec_status IS NOT NULL"),
        Some(DnssecStatusFilter::Is(status)) => {
            clauses.push_str(" AND q.dnssec_status = ?");
            binds.push(FilterBind::Text(Cow::Borrowed(status.as_str())));
        }
        Some(DnssecStatusFilter::NotValidated) => clauses.push_str(" AND q.dnssec_status IS NULL"),
        None => {}
    }
    clauses.push_str(match filter.dns64_synthesized {
        Some(true) => " AND q.dns64_synthesized = 1",
        Some(false) => " AND q.dns64_synthesized = 0",
        None => "",
    });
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
    // A Unix time past chrono's range bounds nothing a stored row could hold.
    if let Some(until) = filter
        .until
        .and_then(|secs| DateTime::<Utc>::from_timestamp(secs, 0))
    {
        clauses.push_str(" AND q.created_at < ?");
        binds.push(FilterBind::Time(until));
    }
    if !filter.excluded_record_types.is_empty() {
        let placeholders = vec!["?"; filter.excluded_record_types.len()].join(", ");
        clauses.push_str(&format!(" AND q.record_type NOT IN ({placeholders})"));
        for record_type in &filter.excluded_record_types {
            binds.push(FilterBind::Text(Cow::Borrowed(record_type.as_str())));
        }
    }
    if let Some(reply) = filter.reply {
        clauses.push_str(&format!(" AND ({}) = ?", reply_kind_sql(reply.block_mode)));
        binds.push(FilterBind::Text(Cow::Borrowed(reply.kind.as_str())));
    }
    if let Some(min_response_time_us) = filter.min_response_time_us {
        clauses.push_str(" AND q.response_time_ms >= ?");
        binds.push(FilterBind::Int(min_response_time_us));
    }

    FilterSql { clauses, binds }
}
