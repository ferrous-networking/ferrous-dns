//! Row decoding and arithmetic shared by the query-log readers.

use std::net::IpAddr;
use std::sync::Arc;

/// Which rows a top-domains ranking counts.
#[derive(Debug, Clone, Copy)]
pub enum DomainVerdict {
    Blocked,
    Allowed,
    Any,
}

/// Mean of a microsecond sum over `n` samples, in milliseconds.
pub fn mean_ms(sum_us: i64, n: i64) -> f64 {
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
