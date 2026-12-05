//! Row decoding and arithmetic shared by the query-log readers.

use ferrous_dns_application::ports::CacheStats;
use ferrous_dns_domain::{QueryStats, RecordType};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

/// Which rows a top-domains ranking counts.
#[derive(Debug, Clone, Copy)]
pub(crate) enum DomainVerdict {
    Blocked,
    Allowed,
    Any,
}

/// Mean of a microsecond sum over `n` samples, in milliseconds.
pub(crate) fn mean_ms(sum_us: i64, n: i64) -> f64 {
    if n > 0 {
        sum_us as f64 / n as f64 / 1000.0
    } else {
        0.0
    }
}

/// Percentage of the answered queries served from cache. A blocked query is
/// neither a hit nor a miss: it never reached the cache.
pub fn cache_hit_rate(hits: u64, misses: u64) -> f64 {
    let answered = hits + misses;
    if answered > 0 {
        (hits as f64 / answered as f64) * 100.0
    } else {
        0.0
    }
}

pub(crate) fn to_static_response_status(s: &str) -> Option<&'static str> {
    match s {
        "NOERROR" => Some("NOERROR"),
        "NXDOMAIN" => Some("NXDOMAIN"),
        "SERVFAIL" => Some("SERVFAIL"),
        "REFUSED" => Some("REFUSED"),
        "TIMEOUT" => Some("TIMEOUT"),
        "BLOCKED" => Some("BLOCKED"),
        "LOCAL_DNS" => Some("LOCAL_DNS"),
        "RATE_LIMITED" => Some("RATE_LIMITED"),
        "RATE_LIMITED_TC" => Some("RATE_LIMITED_TC"),
        "SAFE_SEARCH" => Some("SAFE_SEARCH"),
        "BADCOOKIE" => Some("BADCOOKIE"),
        _ => None,
    }
}

/// Parses the comma-separated `answers` column back into addresses. Unparseable
/// entries are skipped; an empty result is treated as "no answers logged".
pub(crate) fn parse_answers(raw: Option<String>) -> Option<Arc<Vec<IpAddr>>> {
    let addresses: Vec<IpAddr> = raw?
        .split(',')
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .collect();
    (!addresses.is_empty()).then(|| Arc::new(addresses))
}

/// A window's client totals, summed from the minute rollups.
#[derive(sqlx::FromRow)]
pub(crate) struct MinuteTotals {
    total: i64,
    blocked: i64,
    rate_limited: i64,
    malware: i64,
    dnssec_bogus: i64,
    dns64_synthesized: i64,
    cache_hits: i64,
    cache_misses: i64,
    local_dns: i64,
    timed: i64,
    response_us_sum: i64,
    cache_timed: i64,
    cache_response_us_sum: i64,
    upstream_timed: i64,
    upstream_response_us_sum: i64,
}

/// The dashboard's numbers for a window, from its rollup sums: `record_types` and
/// `block_sources` as `(name, count)`, `upstreams` as `(pool, server, count)`.
pub(crate) fn query_stats(
    totals: MinuteTotals,
    record_types: Vec<(String, i64)>,
    block_sources: Vec<(String, i64)>,
    upstreams: Vec<(String, String, i64)>,
    uptime_seconds: u64,
) -> QueryStats {
    let queries_by_type = record_types
        .into_iter()
        .filter_map(|(name, count)| Some((name.parse::<RecordType>().ok()?, count as u64)))
        .collect();

    let mut source_stats = HashMap::new();
    source_stats.insert("cache".to_string(), totals.cache_hits as u64);
    source_stats.insert("local_dns".to_string(), totals.local_dns as u64);
    // '' is the rollup's encoding of an unrecorded pool/server.
    let named = |name: String| {
        if name.is_empty() {
            "unknown".to_string()
        } else {
            name
        }
    };
    for (pool, server, count) in upstreams {
        if count > 0 {
            source_stats.insert(format!("{}:{}", named(pool), named(server)), count as u64);
        }
    }
    for (source, count) in block_sources {
        if count > 0 {
            source_stats.insert(source, count as u64);
        }
    }

    QueryStats {
        queries_total: totals.total as u64,
        queries_blocked: totals.blocked as u64,
        queries_rate_limited: totals.rate_limited as u64,
        queries_malware_detected: totals.malware as u64,
        queries_dnssec_bogus: totals.dnssec_bogus as u64,
        queries_dns64_synthesized: totals.dns64_synthesized as u64,
        unique_clients: 0,
        uptime_seconds,
        cache_hit_rate: cache_hit_rate(totals.cache_hits as u64, totals.cache_misses as u64),
        avg_query_time_ms: mean_ms(totals.response_us_sum, totals.timed),
        avg_cache_time_ms: mean_ms(totals.cache_response_us_sum, totals.cache_timed),
        avg_upstream_time_ms: mean_ms(totals.upstream_response_us_sum, totals.upstream_timed),
        source_stats,
        queries_by_type: HashMap::new(),
        most_queried_type: None,
        record_type_distribution: Vec::new(),
    }
    .with_analytics(queries_by_type)
}

/// The cache's numbers for a window. Refreshes are internal lookups, so they are
/// counted across sources and rated against the client hits.
pub(crate) fn cache_stats(hits: i64, misses: i64, refreshes: i64) -> CacheStats {
    let (total_hits, total_misses, total_refreshes) =
        (hits as u64, misses as u64, refreshes as u64);
    let refresh_rate = if total_hits > 0 {
        (total_refreshes as f64 / total_hits as f64) * 100.0
    } else {
        0.0
    };
    CacheStats {
        total_hits,
        total_misses,
        total_refreshes,
        hit_rate: cache_hit_rate(total_hits, total_misses),
        refresh_rate,
    }
}
