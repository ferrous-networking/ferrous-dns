use compact_str::{CompactString, ToCompactString};
use ferrous_dns_domain::{BlockSource, DnssecStatus, QueryLog, QuerySource, RecordType};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Arc;

/// Upper bound on how many answer addresses are persisted per row. CDN domains
/// routinely return a dozen; keeping the first few bounds the size of a table
/// that grows to millions of rows.
const MAX_LOGGED_ANSWERS: usize = 4;

/// One query on its way from the DNS path to the writer.
pub(crate) struct QueryLogEntry {
    pub(crate) domain: CompactString,
    pub(crate) record_type: RecordType,
    pub(crate) client_ip: CompactString,
    pub(crate) blocked: bool,
    pub(crate) response_time_us: Option<i64>,
    pub(crate) cache_hit: bool,
    pub(crate) cache_refresh: bool,
    pub(crate) dnssec_status: Option<DnssecStatus>,
    pub(crate) dns64_synthesized: bool,
    pub(crate) answers: Option<Arc<Vec<IpAddr>>>,
    pub(crate) upstream_server: Option<Arc<str>>,
    pub(crate) upstream_pool: Option<Arc<str>>,
    pub(crate) response_status: Option<&'static str>,
    pub(crate) query_source: QuerySource,
    pub(crate) group_id: Option<i64>,
    pub(crate) block_source: Option<BlockSource>,
    pub(crate) protocol: Option<&'static str>,
    pub(crate) coalesced: Option<&'static str>,
    pub(crate) cookie: Option<&'static str>,
    pub(crate) doh_client_id: Option<Arc<str>>,
}

impl QueryLogEntry {
    pub(crate) fn from_query_log(q: &QueryLog) -> Self {
        Self {
            domain: CompactString::from(q.domain.as_ref()),
            record_type: q.record_type,
            client_ip: q.client_ip.to_compact_string(),
            blocked: q.blocked,
            response_time_us: q.response_time_us.map(|t| t as i64),
            cache_hit: q.cache_hit,
            cache_refresh: q.cache_refresh,
            dnssec_status: q.dnssec_status,
            dns64_synthesized: q.dns64_synthesized,
            // Only an `Arc` clone here: this runs synchronously on the DNS hot
            // path. Formatting happens in the flush task (see `formatted_answers`).
            answers: q.answers.clone().filter(|a| !a.is_empty()),
            upstream_server: q.upstream_server.clone(),
            upstream_pool: q.upstream_pool.clone(),
            response_status: q.response_status,
            query_source: q.query_source,
            group_id: q.group_id,
            block_source: q.block_source,
            protocol: q.protocol.map(|p| p.as_str()),
            coalesced: q.coalesced.map(|role| role.as_str()),
            cookie: q.cookie.map(|status| status.as_str()),
            doh_client_id: q.doh_client_id.clone(),
        }
    }

    /// The `answers` column: comma-joined text form of the first `MAX_LOGGED_ANSWERS`
    /// addresses.
    pub(crate) fn formatted_answers(&self) -> Option<String> {
        let addresses = self.answers.as_deref()?;
        let mut out = String::new();
        for (i, ip) in addresses.iter().take(MAX_LOGGED_ANSWERS).enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(out, "{ip}");
        }
        Some(out)
    }
}
