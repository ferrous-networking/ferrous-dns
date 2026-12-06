use ferrous_dns_application::ports::CacheStats;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

#[derive(Deserialize, Debug, IntoParams)]
pub struct CacheStatsQuery {
    #[serde(default = "crate::utils::default_period")]
    pub period: String,
}

#[derive(Serialize, Debug, Clone, Default, ToSchema)]
pub struct CacheStatsResponse {
    pub total_entries: usize,
    pub total_hits: u64,
    pub total_misses: u64,
    pub total_refreshes: u64,
    /// Percentage of answered client queries served from cache:
    /// hits / (hits + misses). Blocked queries count in neither.
    pub hit_rate: f64,
    pub refresh_rate: f64,
}

impl CacheStatsResponse {
    pub fn new(total_entries: usize, stats: &CacheStats) -> Self {
        Self {
            total_entries,
            total_hits: stats.total_hits,
            total_misses: stats.total_misses,
            total_refreshes: stats.total_refreshes,
            hit_rate: stats.hit_rate,
            refresh_rate: stats.refresh_rate,
        }
    }
}

#[derive(Serialize, Debug, Clone, ToSchema)]
pub struct CacheMetricsResponse {
    pub total_entries: usize,
    pub hits: u64,
    pub misses: u64,
    pub insertions: u64,
    pub evictions: u64,
    pub optimistic_refreshes: u64,
    pub stale_hits: u64,
    pub lazy_deletions: u64,
    pub compactions: u64,
    /// Positive entries removed past their TTL since start; `compactions`
    /// also counts negative answers.
    pub expirations: u64,
    pub batch_evictions: u64,
    pub hit_rate: f64,
    pub transient_upstream_errors: u64,
    /// Serve-stale repairs dropped because the stale refresh queue was full.
    pub stale_refresh_drops: u64,
    /// Renewals ahead of expiry given up on: a due entry that died waiting
    /// for a permit.
    pub optimistic_refresh_shed: u64,
}

#[derive(Deserialize, Debug, IntoParams)]
pub struct CacheEntriesQuery {
    /// Entries per page, 1 to 500; default 25.
    #[serde(default = "default_entries_limit")]
    pub limit: u32,
    #[serde(default)]
    pub offset: u32,
    /// Case-insensitive substring match on the cached domain.
    pub domain: Option<String>,
    /// Record type name, e.g. `A`, `AAAA`, `CNAME`.
    #[serde(rename = "type")]
    pub record_type: Option<String>,
    /// One of `hits`, `refreshes`, `cached_at`, `expires_at`, `domain`, `type`.
    /// Defaults to `cached_at`.
    pub sort: Option<String>,
    /// `asc` or `desc`. Defaults to `desc`.
    pub order: Option<String>,
}

fn default_entries_limit() -> u32 {
    25
}

#[derive(Deserialize, Debug, IntoParams)]
pub struct DeleteCacheEntryQuery {
    pub domain: String,
    #[serde(rename = "type")]
    pub record_type: String,
    /// The client group whose own view holds the entry, as listed; absent
    /// for the view every client shares.
    pub group_id: Option<i64>,
}

#[derive(Serialize, Debug, Clone, ToSchema)]
pub struct CacheEntryResponse {
    pub domain: String,
    #[serde(rename = "type")]
    #[schema(value_type = String)]
    pub record_type: &'static str,
    /// The client group whose own view holds this split-horizon answer;
    /// `null` for the view every client shares.
    pub group_id: Option<i64>,
    /// Addresses for A/AAAA entries; empty for every other record type.
    pub answers: Vec<String>,
    pub canonical_name: Option<String>,
    #[schema(value_type = Option<String>)]
    pub dnssec_status: Option<&'static str>,
    pub ttl: u32,
    /// Seconds left before expiry; `null` for permanent entries.
    pub remaining_ttl: Option<u32>,
    /// Unix epoch seconds when the entry was inserted.
    pub cached_at: u64,
    /// Unix epoch seconds when the entry expires; `null` for permanent entries.
    pub expires_at: Option<u64>,
    /// Hits served from the cache, per-thread L1 hits included; L1 hands
    /// them over in batches, so the count can trail by the last second.
    pub hits: u64,
    /// Times the entry was renewed from upstream since it was stored.
    pub refreshes: u64,
    pub last_access: u64,
    pub permanent: bool,
    /// Past its TTL but still served within the stale grace period.
    pub stale: bool,
}

#[derive(Serialize, Debug, ToSchema)]
pub struct PaginatedCacheEntries {
    pub data: Vec<CacheEntryResponse>,
    /// Entries matching the applied filters.
    pub total: usize,
    /// Entries in the cache, ignoring the filters.
    pub records_total: usize,
    /// Page size applied: the requested `limit`, clamped to 1..=500.
    pub limit: u32,
    pub offset: u32,
}

#[derive(Serialize, Debug, ToSchema)]
pub struct CacheTopRefreshedResponse {
    pub domain: String,
    #[serde(rename = "type")]
    #[schema(value_type = String)]
    pub record_type: &'static str,
    /// Times the entry was renewed from upstream since it was stored.
    pub refreshes: u64,
}

#[derive(Serialize, Debug, ToSchema)]
pub struct CacheOverviewResponse {
    /// The entries renewed most since they were stored, most renewed first.
    /// Entries never renewed are left out.
    pub top_refreshed: Vec<CacheTopRefreshedResponse>,
    /// Entries whose TTL ends within the next `expiring_window_secs`.
    pub expiring_soon: usize,
    pub expiring_window_secs: u64,
    /// Entries stored since the server started.
    pub inserted: u64,
    /// Entries removed past their TTL since the server started.
    pub expired: u64,
}

#[derive(Serialize, Debug, ToSchema)]
pub struct CacheFlushResponse {
    /// Cached answers removed, in the view every client shares and in every
    /// client group's view, NXDOMAIN and NODATA answers included.
    pub removed: usize,
    /// Local DNS records kept: configuration, not cached answers.
    pub local_records_kept: usize,
}
