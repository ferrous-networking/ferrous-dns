#![allow(dead_code)]
#![allow(unused_imports)]

use async_trait::async_trait;
use ferrous_dns_application::ports::{
    BlockFilterEnginePort, BlocklistSourceRepository, BulkManagedDomain, ClientRepository,
    CreateManyOutcome, DnsResolution, DnsResolver, FilterDecision, GroupRepository,
    GroupSaveUpdate, GroupSaveWrites, MalwareExemptionPort, ManagedDomainRepository,
    ManagedDomainUpdate, NewManagedDomain, QueryLogRepository, TimeGranularity,
    WhitelistSourceRepository,
};
use ferrous_dns_domain::{
    BlockSource, BlocklistSource, Client, ClientStats, DnsQuery, DnssecStats, DomainAction,
    DomainError, Group, GroupDivergence, HostnameSource, ManagedDomain, ManagedDomainGroup,
    QueryLog, QueryStats, RecordType, WhitelistSource,
};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use tokio::sync::RwLock;

/// The (domain, group) of every query a `MockDnsResolver` saw.
type SeenGroups = Arc<std::sync::Mutex<Vec<(String, Option<i64>)>>>;

/// RFC 3339 "now", the form the mocks store in `first_seen`/`last_seen`.
fn now_rfc3339() -> String {
    jiff::Timestamp::now().to_string()
}

/// RFC 3339 `secs` seconds before now, for active-since cutoffs.
fn rfc3339_ago(secs: i64) -> String {
    jiff::Timestamp::now()
        .checked_sub(jiff::SignedDuration::from_secs(secs))
        .unwrap()
        .to_string()
}

/// RFC 3339 `millis` milliseconds before now, for sub-second cutoffs.
fn rfc3339_ago_millis(millis: i64) -> String {
    jiff::Timestamp::now()
        .checked_sub(jiff::SignedDuration::from_millis(millis))
        .unwrap()
        .to_string()
}

/// "YYYY-MM-DD HH:MM:SS" UTC, the form the mocks store in `expires_at`.
fn now_storage() -> String {
    jiff::Timestamp::now()
        .to_zoned_datetime(jiff::tz::TimeZone::UTC)
        .strftime("%Y-%m-%d %H:%M:%S")
        .to_string()
}

#[derive(Clone)]
pub struct MockDnsResolver {
    responses: Arc<RwLock<HashMap<String, DnsResolution>>>,
    should_fail: Arc<RwLock<bool>>,
    cache_responses: Arc<std::sync::RwLock<HashMap<String, DnsResolution>>>,
    error_responses: Arc<std::sync::RwLock<HashMap<String, DomainError>>>,
    seen_groups: SeenGroups,
}

impl MockDnsResolver {
    pub fn new() -> Self {
        Self {
            responses: Arc::new(RwLock::new(HashMap::new())),
            should_fail: Arc::new(RwLock::new(false)),
            cache_responses: Arc::new(std::sync::RwLock::new(HashMap::new())),
            error_responses: Arc::new(std::sync::RwLock::new(HashMap::new())),
            seen_groups: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    /// The (domain, group) of every cache probe and resolution, in order.
    pub fn seen_groups(&self) -> Vec<(String, Option<i64>)> {
        self.seen_groups.lock().unwrap().clone()
    }

    pub fn set_cached_response(&self, domain: &str, resolution: DnsResolution) {
        self.cache_responses
            .write()
            .unwrap()
            .insert(domain.to_string(), resolution);
    }

    pub async fn set_response_error(&self, domain: &str, error: DomainError) {
        self.error_responses
            .write()
            .unwrap()
            .insert(domain.to_string(), error);
    }

    pub async fn set_response(&self, domain: &str, resolution: DnsResolution) {
        self.responses
            .write()
            .await
            .insert(domain.to_string(), resolution);
    }

    pub async fn set_responses(&self, responses: Vec<(&str, DnsResolution)>) {
        let mut map = self.responses.write().await;
        for (domain, resolution) in responses {
            map.insert(domain.to_string(), resolution);
        }
    }

    pub async fn set_should_fail(&self, should_fail: bool) {
        *self.should_fail.write().await = should_fail;
    }

    pub async fn clear(&self) {
        self.responses.write().await.clear();
    }
}

impl Default for MockDnsResolver {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl DnsResolver for MockDnsResolver {
    async fn resolve(&self, query: &DnsQuery) -> Result<DnsResolution, DomainError> {
        self.seen_groups
            .lock()
            .unwrap()
            .push((query.domain.to_string(), query.group_id));
        if *self.should_fail.read().await {
            return Err(DomainError::InvalidDomainName(
                "Mock resolver failed".to_string(),
            ));
        }

        if let Some(err) = self
            .error_responses
            .read()
            .unwrap()
            .get(query.domain.as_ref())
            .cloned()
        {
            return Err(err);
        }

        let responses = self.responses.read().await;
        responses
            .get(query.domain.as_ref())
            .cloned()
            .ok_or_else(|| {
                DomainError::InvalidDomainName(format!("No mock response for {}", query.domain))
            })
    }

    fn try_cache(&self, query: &DnsQuery) -> Option<DnsResolution> {
        self.seen_groups
            .lock()
            .unwrap()
            .push((query.domain.to_string(), query.group_id));
        self.cache_responses
            .read()
            .unwrap()
            .get(query.domain.as_ref())
            .cloned()
    }
}

#[derive(Clone)]
pub struct MockQueryLogRepository {
    logs: Arc<RwLock<Vec<QueryLog>>>,
    sync_logs: Arc<std::sync::Mutex<Vec<QueryLog>>>,
}

impl MockQueryLogRepository {
    pub fn new() -> Self {
        Self {
            logs: Arc::new(RwLock::new(Vec::new())),
            sync_logs: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    pub fn sync_log_count(&self) -> usize {
        self.sync_logs.lock().unwrap().len()
    }

    pub fn get_sync_logs(&self) -> Vec<QueryLog> {
        self.sync_logs.lock().unwrap().clone()
    }

    pub fn clear_sync_logs(&self) {
        self.sync_logs.lock().unwrap().clear();
    }

    pub async fn get_all_logs(&self) -> Vec<QueryLog> {
        self.logs.read().await.clone()
    }

    pub async fn count(&self) -> usize {
        self.logs.read().await.len()
    }

    pub async fn get_blocked_logs(&self) -> Vec<QueryLog> {
        self.logs
            .read()
            .await
            .iter()
            .filter(|log| log.blocked)
            .cloned()
            .collect()
    }

    pub async fn get_cache_hits(&self) -> Vec<QueryLog> {
        self.logs
            .read()
            .await
            .iter()
            .filter(|log| log.cache_hit)
            .cloned()
            .collect()
    }

    pub async fn clear(&self) {
        self.logs.write().await.clear();
    }
}

impl Default for MockQueryLogRepository {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl QueryLogRepository for MockQueryLogRepository {
    async fn log_query(&self, query: &QueryLog) -> Result<(), DomainError> {
        self.logs.write().await.push(query.clone());
        Ok(())
    }

    fn log_query_sync(&self, query: &QueryLog) -> Result<(), DomainError> {
        self.sync_logs.lock().unwrap().push(query.clone());
        Ok(())
    }

    async fn get_recent(
        &self,
        limit: u32,
        _period_hours: f32,
    ) -> Result<Vec<QueryLog>, DomainError> {
        let logs = self.logs.read().await;
        let start = logs.len().saturating_sub(limit as usize);
        Ok(logs[start..].to_vec())
    }

    async fn get_recent_paged(
        &self,
        limit: u32,
        page: ferrous_dns_application::ports::PageAt,
        period_hours: f32,
        _filter: &ferrous_dns_domain::QueryLogFilter,
    ) -> Result<ferrous_dns_application::ports::PagedQueryResult, DomainError> {
        let ferrous_dns_application::ports::PageAt::Offset(offset) = page else {
            unimplemented!()
        };
        let all = self.get_recent(limit + offset, period_hours).await?;
        let total = all.len() as u64;
        let start = (offset as usize).min(all.len());
        let end = (start + limit as usize).min(all.len());
        let page = all[start..end].to_vec();
        let next_cursor = if end < all.len() {
            page.last().and_then(|q| q.id)
        } else {
            None
        };
        Ok(ferrous_dns_application::ports::PagedQueryResult {
            queries: page,
            records_total: total,
            records_filtered: total,
            next_cursor,
        })
    }

    async fn get_stats(&self, _period_hours: f32) -> Result<QueryStats, DomainError> {
        let logs = self.logs.read().await;
        let queries_total = logs.len() as u64;
        let queries_blocked = logs.iter().filter(|l| l.blocked).count() as u64;

        let mut source_stats = HashMap::new();
        source_stats.insert(
            "cache".to_string(),
            logs.iter().filter(|l| l.cache_hit).count() as u64,
        );
        for log in logs.iter().filter(|l| !l.cache_hit && !l.blocked) {
            let pool = log.upstream_pool.as_deref().unwrap_or("unknown");
            let server = log.upstream_server.as_deref().unwrap_or("unknown");
            let key = format!("{pool}:{server}");
            *source_stats.entry(key).or_insert(0) += 1;
        }
        source_stats.insert("local_dns".to_string(), 0u64);

        for (key, block_source) in [
            ("blocklist", BlockSource::Blocklist),
            ("managed_domain", BlockSource::ManagedDomain),
            ("regex_filter", BlockSource::RegexFilter),
            ("cname_cloaking", BlockSource::CnameCloaking),
        ] {
            let count = logs
                .iter()
                .filter(|l| l.block_source == Some(block_source))
                .count() as u64;
            if count > 0 {
                source_stats.insert(key.to_string(), count);
            }
        }

        Ok(QueryStats {
            queries_total,
            queries_blocked,
            queries_rate_limited: 0,
            queries_malware_detected: 0,
            queries_dnssec_bogus: 0,
            queries_dns64_synthesized: 0,
            unique_clients: 0,
            uptime_seconds: 0,
            cache_hit_rate: 0.0,
            avg_query_time_ms: 0.0,
            avg_cache_time_ms: 0.0,
            avg_upstream_time_ms: 0.0,
            source_stats,
            queries_by_type: HashMap::new(),
            most_queried_type: None,
            record_type_distribution: Vec::new(),
        })
    }

    async fn get_dnssec_stats(&self, _period_hours: f32) -> Result<DnssecStats, DomainError> {
        Ok(DnssecStats::default())
    }

    async fn get_timeline(
        &self,
        _period_hours: f32,
        _granularity: TimeGranularity,
    ) -> Result<Vec<ferrous_dns_application::ports::TimelineBucket>, DomainError> {
        Ok(Vec::new())
    }

    async fn count_queries_since(&self, _seconds_ago: i64) -> Result<u64, DomainError> {
        let logs = self.logs.read().await;
        Ok(logs.len() as u64)
    }

    async fn get_cache_stats(
        &self,
        _period_hours: f32,
    ) -> Result<ferrous_dns_application::ports::CacheStats, DomainError> {
        let logs = self.logs.read().await;
        let total_hits = logs
            .iter()
            .filter(|l| l.cache_hit && !l.cache_refresh)
            .count() as u64;
        let total_misses = logs
            .iter()
            .filter(|l| !l.cache_hit && !l.cache_refresh && !l.blocked)
            .count() as u64;
        let total_refreshes = logs.iter().filter(|l| l.cache_refresh).count() as u64;
        let total_queries = total_hits + total_misses;

        let hit_rate = if total_queries > 0 {
            (total_hits as f64 / total_queries as f64) * 100.0
        } else {
            0.0
        };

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

    async fn get_top_blocked_domains(
        &self,
        _limit: u32,
        _period_hours: f32,
    ) -> Result<Vec<(String, u64)>, DomainError> {
        Ok(Vec::new())
    }

    async fn get_top_allowed_domains(
        &self,
        _limit: u32,
        _period_hours: f32,
    ) -> Result<Vec<(String, u64)>, DomainError> {
        Ok(Vec::new())
    }

    async fn get_distinct_recent_domains(
        &self,
        _limit: u32,
        _period_hours: f32,
    ) -> Result<Vec<(String, u64)>, DomainError> {
        Ok(Vec::new())
    }

    async fn count_distinct_domains(&self, _period_hours: f32) -> Result<u64, DomainError> {
        Ok(0)
    }

    async fn get_top_clients(
        &self,
        _limit: u32,
        _period_hours: f32,
    ) -> Result<Vec<(String, Option<String>, u64)>, DomainError> {
        Ok(Vec::new())
    }

    async fn delete_older_than(&self, _days: u32) -> Result<u64, DomainError> {
        Ok(0)
    }
}

#[derive(Clone)]
pub struct MockClientRepository {
    clients: Arc<RwLock<HashMap<i64, Client>>>,
    next_id: Arc<RwLock<i64>>,
}

impl MockClientRepository {
    pub fn new() -> Self {
        Self {
            clients: Arc::new(RwLock::new(HashMap::new())),
            next_id: Arc::new(RwLock::new(1)),
        }
    }

    pub async fn with_clients(clients: Vec<Client>) -> Self {
        let mut map = HashMap::new();
        let mut max_id = 0i64;
        for mut client in clients {
            let id = client.id.unwrap_or_else(|| {
                max_id += 1;
                max_id
            });
            client.id = Some(id);
            map.insert(id, client);
            if id > max_id {
                max_id = id;
            }
        }

        Self {
            clients: Arc::new(RwLock::new(map)),
            next_id: Arc::new(RwLock::new(max_id + 1)),
        }
    }

    pub async fn count(&self) -> usize {
        self.clients.read().await.len()
    }

    pub async fn clear(&self) {
        self.clients.write().await.clear();
        *self.next_id.write().await = 1;
    }

    pub async fn get_all_clients(&self) -> Vec<Client> {
        self.clients.read().await.values().cloned().collect()
    }

    async fn filter_active_since(&self, days: u32) -> Vec<Client> {
        let cutoff = rfc3339_ago(i64::from(days) * 86_400);
        self.clients
            .read()
            .await
            .values()
            .filter(|c| {
                c.last_seen
                    .as_ref()
                    .is_some_and(|ls| ls.as_str() > cutoff.as_str())
            })
            .cloned()
            .collect()
    }
}

impl Default for MockClientRepository {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ClientRepository for MockClientRepository {
    async fn get_or_create(&self, ip_address: IpAddr) -> Result<Client, DomainError> {
        let mut clients = self.clients.write().await;

        if let Some(client) = clients.values().find(|c| c.ip_address == ip_address) {
            return Ok(client.clone());
        }

        let mut next_id = self.next_id.write().await;
        let id = *next_id;
        *next_id += 1;

        let now = now_rfc3339();
        let client = Client {
            id: Some(id),
            ip_address,
            mac_address: None,
            hostname: None,
            first_seen: Some(now.clone()),
            last_seen: Some(now),
            query_count: 0,
            last_mac_update: None,
            last_hostname_update: None,
            group_id: Some(1),
            comment: None,
        };

        clients.insert(id, client.clone());
        Ok(client)
    }

    async fn update_last_seen(&self, ip_address: IpAddr) -> Result<(), DomainError> {
        let mut clients = self.clients.write().await;

        if let Some(client) = clients.values_mut().find(|c| c.ip_address == ip_address) {
            client.last_seen = Some(now_rfc3339());
            client.query_count += 1;
            return Ok(());
        }

        let mut next_id = self.next_id.write().await;
        let id = *next_id;
        *next_id += 1;

        let now = now_rfc3339();
        let client = Client {
            id: Some(id),
            ip_address,
            mac_address: None,
            hostname: None,
            first_seen: Some(now.clone()),
            last_seen: Some(now),
            query_count: 1,
            last_mac_update: None,
            last_hostname_update: None,
            group_id: Some(1),
            comment: None,
        };

        clients.insert(id, client);
        Ok(())
    }

    async fn update_mac_address(&self, ip_address: IpAddr, mac: String) -> Result<(), DomainError> {
        let mut clients = self.clients.write().await;

        if let Some(client) = clients.values_mut().find(|c| c.ip_address == ip_address) {
            client.mac_address = Some(Arc::from(mac));
            client.last_mac_update = Some(jiff::Timestamp::now().as_second());
            Ok(())
        } else {
            Err(DomainError::ClientNotFound(format!(
                "Client with IP {} not found",
                ip_address
            )))
        }
    }

    async fn batch_update_mac_addresses(
        &self,
        updates: Vec<(IpAddr, String)>,
    ) -> Result<u64, DomainError> {
        let mut count = 0u64;
        for (ip, mac) in updates {
            if self.update_mac_address(ip, mac).await.is_ok() {
                count += 1;
            }
        }
        Ok(count)
    }

    async fn update_hostname(
        &self,
        ip_address: IpAddr,
        hostname: String,
        _source: HostnameSource,
    ) -> Result<(), DomainError> {
        let mut clients = self.clients.write().await;

        if let Some(client) = clients.values_mut().find(|c| c.ip_address == ip_address) {
            client.hostname = Some(Arc::from(hostname));
            client.last_hostname_update = Some(jiff::Timestamp::now().as_second());
            Ok(())
        } else {
            Err(DomainError::ClientNotFound(format!(
                "Client with IP {} not found",
                ip_address
            )))
        }
    }

    async fn get_all(&self, limit: u32, offset: u32) -> Result<Vec<Client>, DomainError> {
        let clients = self.clients.read().await;
        let mut all: Vec<Client> = clients.values().cloned().collect();
        all.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));

        let start = offset as usize;
        let end = (start + limit as usize).min(all.len());
        Ok(all[start..end].to_vec())
    }

    async fn get_page(
        &self,
        active_days: Option<u32>,
        limit: u32,
        offset: u32,
    ) -> Result<(Vec<Client>, u64), DomainError> {
        let mut clients = match active_days {
            Some(days) => self.filter_active_since(days).await,
            None => self.get_all_clients().await,
        };
        clients.sort_by(|a, b| b.last_seen.cmp(&a.last_seen).then(b.id.cmp(&a.id)));
        let total = clients.len() as u64;
        let page = clients
            .into_iter()
            .skip(offset as usize)
            .take(limit as usize)
            .collect();
        Ok((page, total))
    }

    async fn get_stats(&self) -> Result<ClientStats, DomainError> {
        let clients = self.clients.read().await;
        let total_clients = clients.len() as u64;
        let with_mac = clients.values().filter(|c| c.mac_address.is_some()).count() as u64;
        let with_hostname = clients.values().filter(|c| c.hostname.is_some()).count() as u64;

        let cutoff_24h = rfc3339_ago(86_400);
        let cutoff_7d = rfc3339_ago(7 * 86_400);

        let active_24h = clients
            .values()
            .filter(|c| {
                c.last_seen
                    .as_ref()
                    .map(|ls| ls.as_str() > cutoff_24h.as_str())
                    .unwrap_or(false)
            })
            .count() as u64;

        let active_7d = clients
            .values()
            .filter(|c| {
                c.last_seen
                    .as_ref()
                    .map(|ls| ls.as_str() > cutoff_7d.as_str())
                    .unwrap_or(false)
            })
            .count() as u64;

        Ok(ClientStats {
            total_clients,
            with_mac,
            with_hostname,
            active_24h,
            active_7d,
        })
    }

    async fn count_active_since(&self, hours: f32) -> Result<u64, DomainError> {
        let clients = self.clients.read().await;
        let cutoff = rfc3339_ago_millis((hours * 3_600_000.0) as i64);

        let count = clients
            .values()
            .filter(|c| {
                c.last_seen
                    .as_ref()
                    .map(|ls| ls.as_str() >= cutoff.as_str())
                    .unwrap_or(false)
            })
            .count() as u64;

        Ok(count)
    }

    async fn delete_older_than(&self, days: u32) -> Result<u64, DomainError> {
        let mut clients = self.clients.write().await;
        let cutoff = rfc3339_ago(i64::from(days) * 86_400);

        let to_remove: Vec<i64> = clients
            .iter()
            .filter(|(_, c)| {
                c.last_seen
                    .as_ref()
                    .map(|ls| ls.as_str() < cutoff.as_str())
                    .unwrap_or(true)
            })
            .map(|(id, _)| *id)
            .collect();

        let count = to_remove.len() as u64;
        for id in to_remove {
            clients.remove(&id);
        }

        Ok(count)
    }

    async fn get_needs_mac_update(&self, limit: u32) -> Result<Vec<Client>, DomainError> {
        let clients = self.clients.read().await;
        let needs_update: Vec<Client> = clients
            .values()
            .filter(|c| c.mac_address.is_none())
            .take(limit as usize)
            .cloned()
            .collect();
        Ok(needs_update)
    }

    async fn get_needs_hostname_update(&self, limit: u32) -> Result<Vec<Client>, DomainError> {
        let clients = self.clients.read().await;
        let needs_update: Vec<Client> = clients
            .values()
            .filter(|c| c.hostname.is_none())
            .take(limit as usize)
            .cloned()
            .collect();
        Ok(needs_update)
    }

    async fn get_by_id(&self, id: i64) -> Result<Option<Client>, DomainError> {
        let clients = self.clients.read().await;
        Ok(clients.get(&id).cloned())
    }

    async fn get_by_ip(&self, ip_address: IpAddr) -> Result<Option<Client>, DomainError> {
        let clients = self.clients.read().await;
        Ok(clients
            .values()
            .find(|c| c.ip_address == ip_address)
            .cloned())
    }

    async fn assign_group(&self, client_id: i64, group_id: i64) -> Result<(), DomainError> {
        let mut clients = self.clients.write().await;

        if let Some(client) = clients.get_mut(&client_id) {
            client.group_id = Some(group_id);
            Ok(())
        } else {
            Err(DomainError::ClientNotFound(format!(
                "Client {} not found",
                client_id
            )))
        }
    }

    async fn delete(&self, id: i64) -> Result<(), DomainError> {
        let mut clients = self.clients.write().await;

        if clients.remove(&id).is_some() {
            Ok(())
        } else {
            Err(DomainError::ClientNotFound(format!(
                "Client {} not found",
                id
            )))
        }
    }

    async fn set_comment(&self, id: i64, comment: Option<String>) -> Result<(), DomainError> {
        let mut clients = self.clients.write().await;
        let client = clients
            .get_mut(&id)
            .ok_or_else(|| DomainError::ClientNotFound(format!("Client {id} not found")))?;
        client.comment = comment.map(Arc::from);
        Ok(())
    }
}

#[derive(Clone)]
pub struct MockBlocklistSourceRepository {
    sources: Arc<RwLock<Vec<BlocklistSource>>>,
    next_id: Arc<RwLock<i64>>,
}

impl MockBlocklistSourceRepository {
    pub fn new() -> Self {
        Self {
            sources: Arc::new(RwLock::new(Vec::new())),
            next_id: Arc::new(RwLock::new(1)),
        }
    }

    pub async fn get_all_sources(&self) -> Vec<BlocklistSource> {
        self.sources.read().await.clone()
    }

    pub async fn count(&self) -> usize {
        self.sources.read().await.len()
    }
}

impl Default for MockBlocklistSourceRepository {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl BlocklistSourceRepository for MockBlocklistSourceRepository {
    async fn create(
        &self,
        name: String,
        url: Option<String>,
        group_ids: Vec<i64>,
        comment: Option<String>,
        enabled: bool,
    ) -> Result<BlocklistSource, DomainError> {
        let mut sources = self.sources.write().await;

        if sources.iter().any(|s| s.name.as_ref() == name.as_str()) {
            return Err(DomainError::AlreadyExists(format!(
                "Blocklist source '{}' already exists",
                name
            )));
        }

        let mut next_id = self.next_id.write().await;
        let id = *next_id;
        *next_id += 1;

        let source = BlocklistSource {
            id: Some(id),
            name: Arc::from(name.as_str()),
            url: url.as_deref().map(Arc::from),
            group_ids,
            comment: comment.as_deref().map(Arc::from),
            enabled,
            created_at: Some("2026-01-01 00:00:00".to_string()),
            updated_at: Some("2026-01-01 00:00:00".to_string()),
            last_synced_at: None,
            last_status: None,
        };

        sources.push(source.clone());
        Ok(source)
    }

    async fn get_by_id(&self, id: i64) -> Result<Option<BlocklistSource>, DomainError> {
        let sources = self.sources.read().await;
        Ok(sources.iter().find(|s| s.id == Some(id)).cloned())
    }

    async fn get_all(&self) -> Result<Vec<BlocklistSource>, DomainError> {
        Ok(self.sources.read().await.clone())
    }

    async fn update(
        &self,
        id: i64,
        name: Option<String>,
        url: Option<Option<String>>,
        group_ids: Option<Vec<i64>>,
        comment: Option<String>,
        enabled: Option<bool>,
    ) -> Result<BlocklistSource, DomainError> {
        let mut sources = self.sources.write().await;

        let source = sources
            .iter_mut()
            .find(|s| s.id == Some(id))
            .ok_or(DomainError::BlocklistSourceNotFound(id))?;

        if let Some(n) = name {
            source.name = Arc::from(n.as_str());
        }
        if let Some(u_opt) = url {
            source.url = u_opt.as_deref().map(Arc::from);
        }
        if let Some(ids) = group_ids {
            source.group_ids = ids;
        }
        if let Some(c) = comment {
            source.comment = Some(Arc::from(c.as_str()));
        }
        if let Some(e) = enabled {
            source.enabled = e;
        }

        Ok(source.clone())
    }

    async fn delete(&self, id: i64) -> Result<(), DomainError> {
        let mut sources = self.sources.write().await;
        let len_before = sources.len();
        sources.retain(|s| s.id != Some(id));
        if sources.len() == len_before {
            return Err(DomainError::BlocklistSourceNotFound(id));
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct MockGroupRepository {
    groups: Arc<RwLock<Vec<Group>>>,
    next_id: Arc<RwLock<i64>>,
    doh_id_counts: Arc<RwLock<HashMap<i64, u64>>>,
}

impl MockGroupRepository {
    pub fn new() -> Self {
        let protected = Group {
            id: Some(1),
            name: Arc::from("Protected"),
            enabled: true,
            comment: Some(Arc::from("Default group")),
            is_default: true,
            malware_detection_enabled: true,
            created_at: None,
            updated_at: None,
        };
        Self {
            groups: Arc::new(RwLock::new(vec![protected])),
            next_id: Arc::new(RwLock::new(2)),
            doh_id_counts: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn empty() -> Self {
        Self {
            groups: Arc::new(RwLock::new(Vec::new())),
            next_id: Arc::new(RwLock::new(1)),
            doh_id_counts: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub async fn set_doh_id_count(&self, group_id: i64, count: u64) {
        self.doh_id_counts.write().await.insert(group_id, count);
    }
}

impl Default for MockGroupRepository {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl GroupRepository for MockGroupRepository {
    async fn create(
        &self,
        name: String,
        comment: Option<String>,
        enabled: bool,
        malware_detection_enabled: bool,
    ) -> Result<Group, DomainError> {
        let mut groups = self.groups.write().await;
        if groups.iter().any(|g| g.name.as_ref() == name.as_str()) {
            return Err(DomainError::AlreadyExists(format!(
                "Group '{name}' already exists"
            )));
        }
        let mut next_id = self.next_id.write().await;
        let id = *next_id;
        *next_id += 1;

        let group = Group {
            id: Some(id),
            name: Arc::from(name.as_str()),
            enabled,
            comment: comment.as_deref().map(Arc::from),
            is_default: false,
            malware_detection_enabled,
            created_at: None,
            updated_at: None,
        };
        groups.push(group.clone());
        Ok(group)
    }

    async fn get_by_id(&self, id: i64) -> Result<Option<Group>, DomainError> {
        let groups = self.groups.read().await;
        Ok(groups.iter().find(|g| g.id == Some(id)).cloned())
    }

    async fn get_by_name(&self, name: &str) -> Result<Option<Group>, DomainError> {
        let groups = self.groups.read().await;
        Ok(groups.iter().find(|g| g.name.as_ref() == name).cloned())
    }

    async fn get_all(&self) -> Result<Vec<Group>, DomainError> {
        Ok(self.groups.read().await.clone())
    }

    async fn get_all_with_client_counts(&self) -> Result<Vec<(Group, u64)>, DomainError> {
        let groups = self.groups.read().await;
        Ok(groups.iter().map(|g| (g.clone(), 0u64)).collect())
    }

    async fn update(
        &self,
        id: i64,
        name: Option<String>,
        enabled: Option<bool>,
        comment: Option<String>,
        malware_detection_enabled: Option<bool>,
    ) -> Result<Group, DomainError> {
        let mut groups = self.groups.write().await;
        let group = groups
            .iter_mut()
            .find(|g| g.id == Some(id))
            .ok_or(DomainError::GroupNotFound(id))?;

        if let Some(n) = name {
            group.name = Arc::from(n.as_str());
        }
        if let Some(e) = enabled {
            group.enabled = e;
        }
        if let Some(c) = comment {
            group.comment = Some(Arc::from(c.as_str()));
        }
        if let Some(m) = malware_detection_enabled {
            group.malware_detection_enabled = m;
        }
        Ok(group.clone())
    }

    async fn delete(&self, id: i64) -> Result<(), DomainError> {
        let mut groups = self.groups.write().await;
        let len_before = groups.len();
        groups.retain(|g| g.id != Some(id));
        if groups.len() == len_before {
            return Err(DomainError::GroupNotFound(id));
        }
        Ok(())
    }

    async fn get_clients_in_group(
        &self,
        _group_id: i64,
    ) -> Result<Vec<ferrous_dns_domain::Client>, DomainError> {
        Ok(Vec::new())
    }

    async fn count_clients_in_group(&self, _group_id: i64) -> Result<u64, DomainError> {
        Ok(0)
    }

    async fn count_doh_ids_in_group(&self, group_id: i64) -> Result<u64, DomainError> {
        Ok(*self.doh_id_counts.read().await.get(&group_id).unwrap_or(&0))
    }
}

#[derive(Clone)]
pub struct MockWhitelistSourceRepository {
    sources: Arc<RwLock<Vec<WhitelistSource>>>,
    next_id: Arc<RwLock<i64>>,
}

impl MockWhitelistSourceRepository {
    pub fn new() -> Self {
        Self {
            sources: Arc::new(RwLock::new(Vec::new())),
            next_id: Arc::new(RwLock::new(1)),
        }
    }

    pub async fn get_all_sources(&self) -> Vec<WhitelistSource> {
        self.sources.read().await.clone()
    }

    pub async fn count(&self) -> usize {
        self.sources.read().await.len()
    }
}

impl Default for MockWhitelistSourceRepository {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl WhitelistSourceRepository for MockWhitelistSourceRepository {
    async fn create(
        &self,
        name: String,
        url: Option<String>,
        group_ids: Vec<i64>,
        comment: Option<String>,
        enabled: bool,
    ) -> Result<WhitelistSource, DomainError> {
        let mut sources = self.sources.write().await;

        if sources.iter().any(|s| s.name.as_ref() == name.as_str()) {
            return Err(DomainError::AlreadyExists(format!(
                "Whitelist source '{}' already exists",
                name
            )));
        }

        let mut next_id = self.next_id.write().await;
        let id = *next_id;
        *next_id += 1;

        let source = WhitelistSource {
            id: Some(id),
            name: Arc::from(name.as_str()),
            url: url.as_deref().map(Arc::from),
            group_ids,
            comment: comment.as_deref().map(Arc::from),
            enabled,
            created_at: Some("2026-01-01 00:00:00".to_string()),
            updated_at: Some("2026-01-01 00:00:00".to_string()),
            last_synced_at: None,
            last_status: None,
        };

        sources.push(source.clone());
        Ok(source)
    }

    async fn get_by_id(&self, id: i64) -> Result<Option<WhitelistSource>, DomainError> {
        let sources = self.sources.read().await;
        Ok(sources.iter().find(|s| s.id == Some(id)).cloned())
    }

    async fn get_all(&self) -> Result<Vec<WhitelistSource>, DomainError> {
        Ok(self.sources.read().await.clone())
    }

    async fn update(
        &self,
        id: i64,
        name: Option<String>,
        url: Option<Option<String>>,
        group_ids: Option<Vec<i64>>,
        comment: Option<String>,
        enabled: Option<bool>,
    ) -> Result<WhitelistSource, DomainError> {
        let mut sources = self.sources.write().await;

        let source = sources
            .iter_mut()
            .find(|s| s.id == Some(id))
            .ok_or(DomainError::WhitelistSourceNotFound(id))?;

        if let Some(n) = name {
            source.name = Arc::from(n.as_str());
        }
        if let Some(u_opt) = url {
            source.url = u_opt.as_deref().map(Arc::from);
        }
        if let Some(ids) = group_ids {
            source.group_ids = ids;
        }
        if let Some(c) = comment {
            source.comment = Some(Arc::from(c.as_str()));
        }
        if let Some(e) = enabled {
            source.enabled = e;
        }

        Ok(source.clone())
    }

    async fn delete(&self, id: i64) -> Result<(), DomainError> {
        let mut sources = self.sources.write().await;
        let len_before = sources.len();
        sources.retain(|s| s.id != Some(id));
        if sources.len() == len_before {
            return Err(DomainError::WhitelistSourceNotFound(id));
        }
        Ok(())
    }
}

pub struct DnsResolutionBuilder {
    addresses: Vec<IpAddr>,
    cache_hit: bool,
    dnssec_status: Option<ferrous_dns_domain::DnssecStatus>,
    cname_chain: Arc<[Arc<str>]>,
    upstream_server: Option<Arc<str>>,
}

impl DnsResolutionBuilder {
    pub fn new() -> Self {
        Self {
            addresses: vec![IpAddr::from_str("93.184.216.34").unwrap()],
            cache_hit: false,
            dnssec_status: None,
            cname_chain: Arc::from(vec![]),
            upstream_server: None,
        }
    }

    pub fn with_address(mut self, addr: &str) -> Self {
        self.addresses = vec![IpAddr::from_str(addr).unwrap()];
        self
    }

    pub fn cache_hit(mut self) -> Self {
        self.cache_hit = true;
        self
    }

    pub fn cache_miss(mut self) -> Self {
        self.cache_hit = false;
        self
    }

    pub fn with_dnssec(mut self, status: ferrous_dns_domain::DnssecStatus) -> Self {
        self.dnssec_status = Some(status);
        self
    }

    pub fn with_upstream(mut self, server: &str) -> Self {
        self.upstream_server = Some(Arc::from(server));
        self
    }

    pub fn with_cname_chain(mut self, chain: Vec<&str>) -> Self {
        self.cname_chain = chain.into_iter().map(Arc::from).collect::<Arc<[_]>>();
        self
    }

    pub fn build(self) -> DnsResolution {
        DnsResolution {
            addresses: std::sync::Arc::new(self.addresses),
            cache_hit: self.cache_hit,
            local_dns: false,
            local_nxdomain: false,
            upstream_nxdomain: false,
            coalesced: None,
            dnssec_status: self.dnssec_status,
            cname_chain: self.cname_chain,
            upstream_server: self.upstream_server,
            upstream_pool: None,
            min_ttl: None,
            negative_soa_ttl: None,
            upstream_wire_data: None,
        }
    }
}

impl Default for DnsResolutionBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
pub struct MockManagedDomainRepository {
    domains: Arc<RwLock<Vec<ManagedDomain>>>,
    next_id: Arc<RwLock<i64>>,
}

impl MockManagedDomainRepository {
    pub fn new() -> Self {
        Self {
            domains: Arc::new(RwLock::new(Vec::new())),
            next_id: Arc::new(RwLock::new(1)),
        }
    }

    pub async fn count(&self) -> usize {
        self.domains.read().await.len()
    }

    pub async fn get_all_domains(&self) -> Vec<ManagedDomain> {
        self.domains.read().await.clone()
    }

    /// Moves the expiry of rule `id` into the past.
    pub async fn expire(&self, id: i64) {
        let mut domains = self.domains.write().await;
        if let Some(managed) = domains.iter_mut().find(|d| d.id == Some(id)) {
            managed.expires_at = Some("2000-01-01 00:00:00".to_string());
        }
    }
}

impl Default for MockManagedDomainRepository {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ManagedDomainRepository for MockManagedDomainRepository {
    async fn create(&self, new: NewManagedDomain) -> Result<ManagedDomain, DomainError> {
        let NewManagedDomain {
            name,
            domain,
            action,
            group_id,
            comment,
            enabled,
            expires_in,
            record_type,
            block_mode,
        } = new;
        let mut domains = self.domains.write().await;

        // The schema's two uniqueness keys: one rule per name and domain, and
        // one typed rule per domain, group, record type and action. The domain
        // key is partial and treats NULLs as distinct, as the real index does:
        // an untyped rule never clashes with another, temporary rules and
        // blocked services' rules sit outside it.
        if domains.iter().any(|d| {
            d.name.as_ref() == name.as_str()
                && d.group_id == group_id
                && d.domain.as_ref() == domain.as_str()
        }) {
            return Err(DomainError::AlreadyExists(format!(
                "Managed domain '{name}' for '{domain}' already exists"
            )));
        }
        if record_type.is_some()
            && expires_in.is_none()
            && domains.iter().any(|d| {
                d.group_id == group_id
                    && d.domain.as_ref() == domain.as_str()
                    && d.record_type == record_type
                    && d.action == action
                    && d.expires_at.is_none()
                    && d.service_id.is_none()
            })
        {
            return Err(DomainError::AlreadyExists(format!(
                "A rule for '{domain}' already exists in the group"
            )));
        }

        let mut next_id = self.next_id.write().await;
        let id = *next_id;
        *next_id += 1;

        let managed = ManagedDomain {
            id: Some(id),
            name: Arc::from(name.as_str()),
            domain: Arc::from(domain.as_str()),
            action,
            group_id,
            comment: comment.as_deref().map(Arc::from),
            enabled,
            service_id: None,
            created_at: Some("2026-01-01 00:00:00".to_string()),
            updated_at: Some("2026-01-01 00:00:00".to_string()),
            expires_at: expires_in.map(|d| {
                jiff::Timestamp::now()
                    .checked_add(d)
                    .unwrap()
                    .to_zoned_datetime(jiff::tz::TimeZone::UTC)
                    .strftime("%Y-%m-%d %H:%M:%S")
                    .to_string()
            }),
            record_type,
            block_mode,
        };

        domains.push(managed.clone());
        Ok(managed)
    }

    async fn apply_group_save(&self, writes: GroupSaveWrites) -> Result<u64, DomainError> {
        let GroupSaveWrites {
            remove_ids,
            update,
            creates,
        } = writes;
        // The mock applies the whole save under a single write lock, the
        // closest it comes to the real stores' transaction. It cannot reproduce
        // a mid-save failure and rollback — which is why the atomicity tests
        // run against the real SQLite store, not this mock. The adds are
        // pre-checked by the use case, so they are inserted without re-checking
        // the uniqueness keys.
        let mut domains = self.domains.write().await;

        domains.retain(|d| !remove_ids.contains(&d.id.unwrap_or_default()));

        let mut updated = 0;
        if let Some(GroupSaveUpdate {
            name,
            group_id,
            update,
        }) = update
        {
            let ManagedDomainUpdate {
                name: new_name,
                domain: new_domain,
                action,
                group_id: new_group_id,
                comment,
                enabled,
                record_type,
                block_mode,
            } = update;
            for managed in domains.iter_mut() {
                if managed.name.as_ref() != name.as_str() || managed.group_id != group_id {
                    continue;
                }
                if let Some(n) = &new_name {
                    managed.name = Arc::from(n.as_str());
                }
                if let Some(d) = &new_domain {
                    managed.domain = Arc::from(d.as_str());
                }
                if let Some(a) = action {
                    managed.action = a;
                }
                if let Some(gid) = new_group_id {
                    managed.group_id = gid;
                }
                if let Some(c) = &comment {
                    managed.comment = c.as_deref().map(Arc::from);
                }
                if let Some(e) = enabled {
                    managed.enabled = e;
                }
                if let Some(rt) = record_type {
                    managed.record_type = rt;
                }
                if let Some(m) = block_mode {
                    managed.block_mode = m;
                }
                updated += 1;
            }
        }

        let mut next_id = self.next_id.write().await;
        for new in creates {
            let NewManagedDomain {
                name,
                domain,
                action,
                group_id,
                comment,
                enabled,
                expires_in,
                record_type,
                block_mode,
            } = new;
            let id = *next_id;
            *next_id += 1;

            domains.push(ManagedDomain {
                id: Some(id),
                name: Arc::from(name.as_str()),
                domain: Arc::from(domain.as_str()),
                action,
                group_id,
                comment: comment.as_deref().map(Arc::from),
                enabled,
                service_id: None,
                created_at: Some("2026-01-01 00:00:00".to_string()),
                updated_at: Some("2026-01-01 00:00:00".to_string()),
                expires_at: expires_in.map(|d| {
                    jiff::Timestamp::now()
                        .checked_add(d)
                        .unwrap()
                        .to_zoned_datetime(jiff::tz::TimeZone::UTC)
                        .strftime("%Y-%m-%d %H:%M:%S")
                        .to_string()
                }),
                record_type,
                block_mode,
            });
        }

        Ok(updated as u64)
    }

    async fn create_many(
        &self,
        entries: Vec<BulkManagedDomain>,
    ) -> Result<Vec<CreateManyOutcome>, DomainError> {
        let mut outcomes = Vec::with_capacity(entries.len());
        for BulkManagedDomain {
            rule,
            fallback_name,
        } in entries
        {
            let present = self.domains.read().await.iter().any(|d| {
                d.group_id == rule.group_id
                    && d.expires_at.is_none()
                    && d.service_id.is_none()
                    && d.domain.eq_ignore_ascii_case(&rule.domain)
                    && d.action == rule.action
                    && d.enabled == rule.enabled
                    && d.record_type == rule.record_type
            });
            if present {
                outcomes.push(CreateManyOutcome::AlreadyPresent);
                continue;
            }
            let names: Vec<String> = std::iter::once(rule.name.clone())
                .chain(fallback_name)
                .collect();
            let mut created = None;
            for name in &names {
                match self
                    .create(NewManagedDomain {
                        name: name.clone(),
                        ..rule.clone()
                    })
                    .await
                {
                    Ok(managed) => {
                        created = Some(managed);
                        break;
                    }
                    Err(DomainError::AlreadyExists(_)) => {}
                    Err(e) => return Err(e),
                }
            }
            outcomes.push(created.map_or(
                CreateManyOutcome::NameTaken(names),
                CreateManyOutcome::Created,
            ));
        }
        Ok(outcomes)
    }

    async fn get_by_id(&self, id: i64) -> Result<Option<ManagedDomain>, DomainError> {
        let domains = self.domains.read().await;
        Ok(domains.iter().find(|d| d.id == Some(id)).cloned())
    }

    async fn get_all(&self) -> Result<Vec<ManagedDomain>, DomainError> {
        Ok(self.domains.read().await.clone())
    }

    async fn get_all_paged(
        &self,
        limit: u32,
        offset: u32,
        search: Option<&str>,
    ) -> Result<(Vec<ManagedDomain>, u64), DomainError> {
        let domains = self.domains.read().await;
        let needle = search.map(str::to_ascii_lowercase);
        let matches: Vec<&ManagedDomain> = domains
            .iter()
            .filter(|d| {
                needle.as_deref().is_none_or(|n| {
                    d.name.to_ascii_lowercase().contains(n)
                        || d.domain.to_ascii_lowercase().contains(n)
                })
            })
            .collect();
        let total = matches.len() as u64;
        let paged = matches
            .into_iter()
            .skip(offset as usize)
            .take(limit as usize)
            .cloned()
            .collect();
        Ok((paged, total))
    }

    async fn get_groups_paged(
        &self,
        limit: u32,
        offset: u32,
        search: Option<&str>,
    ) -> Result<(Vec<ManagedDomainGroup>, u64), DomainError> {
        use std::collections::BTreeMap;

        let domains = self.domains.read().await;
        let needle = search.map(str::to_ascii_lowercase);
        let mut by_key: BTreeMap<(String, i64), Vec<&ManagedDomain>> = BTreeMap::new();
        for rule in domains.iter() {
            by_key
                .entry((rule.name.to_string(), rule.group_id))
                .or_default()
                .push(rule);
        }

        let mut groups: Vec<ManagedDomainGroup> = by_key
            .into_iter()
            // A group appears when any of its rules matches, and then carries
            // every rule it owns, not only the matched ones.
            .filter(|(_, rules)| {
                needle.as_deref().is_none_or(|n| {
                    rules.iter().any(|r| {
                        r.name.to_ascii_lowercase().contains(n)
                            || r.domain.to_ascii_lowercase().contains(n)
                    })
                })
            })
            .map(|((name, group_id), rules)| {
                let first = &rules[0];
                let mut domains: Vec<String> = rules.iter().map(|r| r.domain.to_string()).collect();
                domains.sort();

                let action_uniform = rules.iter().all(|r| r.action == first.action);
                let enabled_uniform = rules.iter().all(|r| r.enabled == first.enabled);
                let comment_uniform = rules.iter().all(|r| r.comment == first.comment);
                let record_type_uniform = rules.iter().all(|r| r.record_type == first.record_type);
                let block_mode_uniform = rules.iter().all(|r| r.block_mode == first.block_mode);
                let expires_uniform = rules.iter().all(|r| r.expires_at == first.expires_at);
                let service_uniform = rules.iter().all(|r| r.service_id == first.service_id);

                ManagedDomainGroup {
                    name,
                    group_id,
                    rule_count: rules.len() as i64,
                    domains,
                    action: action_uniform.then_some(first.action),
                    enabled: enabled_uniform.then_some(first.enabled),
                    comment: if comment_uniform {
                        first.comment.as_deref().map(String::from)
                    } else {
                        None
                    },
                    record_type: if record_type_uniform {
                        first.record_type
                    } else {
                        None
                    },
                    block_mode: if block_mode_uniform {
                        first.block_mode
                    } else {
                        None
                    },
                    expires_at: if expires_uniform {
                        first.expires_at.clone()
                    } else {
                        None
                    },
                    service_id: if service_uniform {
                        first.service_id.as_deref().map(String::from)
                    } else {
                        None
                    },
                    created_at: rules.iter().filter_map(|r| r.created_at.clone()).min(),
                    updated_at: rules.iter().filter_map(|r| r.updated_at.clone()).max(),
                    divergence: GroupDivergence {
                        action: !action_uniform,
                        enabled: !enabled_uniform,
                        comment: !comment_uniform,
                        record_type: !record_type_uniform,
                        block_mode: !block_mode_uniform,
                        expires_at: !expires_uniform,
                    },
                }
            })
            .collect();

        let total = groups.len() as u64;
        let paged = groups
            .drain(offset as usize..)
            .take(limit as usize)
            .collect();
        Ok((paged, total))
    }

    async fn list_by_name_group(
        &self,
        name: &str,
        group_id: i64,
    ) -> Result<Vec<ManagedDomain>, DomainError> {
        let domains = self.domains.read().await;
        let mut matched: Vec<ManagedDomain> = domains
            .iter()
            .filter(|d| d.name.as_ref() == name && d.group_id == group_id)
            .cloned()
            .collect();
        matched.sort_by(|a, b| a.domain.cmp(&b.domain));
        Ok(matched)
    }

    async fn find_holding(
        &self,
        group_id: i64,
        domains: &[String],
    ) -> Result<Vec<ManagedDomain>, DomainError> {
        let held = self.domains.read().await;
        Ok(held
            .iter()
            .filter(|d| {
                d.group_id == group_id
                    && d.expires_at.is_none()
                    && d.service_id.is_none()
                    && domains
                        .iter()
                        .any(|want| d.domain.eq_ignore_ascii_case(want))
            })
            .cloned()
            .collect())
    }

    async fn update_by_name_group(
        &self,
        name: &str,
        group_id: i64,
        update: ManagedDomainUpdate,
    ) -> Result<u64, DomainError> {
        let ManagedDomainUpdate {
            name: new_name,
            domain: new_domain,
            action,
            group_id: new_group_id,
            comment,
            enabled,
            record_type,
            block_mode,
        } = update;
        let mut domains = self.domains.write().await;
        let mut changed = 0;
        for managed in domains.iter_mut() {
            if managed.name.as_ref() != name || managed.group_id != group_id {
                continue;
            }
            if let Some(n) = &new_name {
                managed.name = Arc::from(n.as_str());
            }
            if let Some(d) = &new_domain {
                managed.domain = Arc::from(d.as_str());
            }
            if let Some(a) = action {
                managed.action = a;
            }
            if let Some(gid) = new_group_id {
                managed.group_id = gid;
            }
            if let Some(c) = &comment {
                managed.comment = c.as_deref().map(Arc::from);
            }
            if let Some(e) = enabled {
                managed.enabled = e;
            }
            if let Some(rt) = record_type {
                managed.record_type = rt;
            }
            if let Some(m) = block_mode {
                managed.block_mode = m;
            }
            changed += 1;
        }
        Ok(changed)
    }

    async fn delete_by_name_group(&self, name: &str, group_id: i64) -> Result<u64, DomainError> {
        let mut domains = self.domains.write().await;
        let len_before = domains.len();
        domains.retain(|d| !(d.name.as_ref() == name && d.group_id == group_id));
        Ok((len_before - domains.len()) as u64)
    }

    async fn update(
        &self,
        id: i64,
        update: ManagedDomainUpdate,
    ) -> Result<ManagedDomain, DomainError> {
        let mut domains = self.domains.write().await;

        let managed = domains
            .iter_mut()
            .find(|d| d.id == Some(id))
            .ok_or(DomainError::ManagedDomainNotFound(id))?;

        if let Some(n) = update.name {
            managed.name = Arc::from(n.as_str());
        }
        if let Some(d) = update.domain {
            managed.domain = Arc::from(d.as_str());
        }
        if let Some(a) = update.action {
            managed.action = a;
        }
        if let Some(gid) = update.group_id {
            managed.group_id = gid;
        }
        if let Some(c) = update.comment {
            managed.comment = c.as_deref().map(Arc::from);
        }
        if let Some(e) = update.enabled {
            managed.enabled = e;
        }
        if let Some(rt) = update.record_type {
            managed.record_type = rt;
        }
        if let Some(m) = update.block_mode {
            managed.block_mode = m;
        }

        Ok(managed.clone())
    }

    async fn delete(&self, id: i64) -> Result<(), DomainError> {
        let mut domains = self.domains.write().await;
        let len_before = domains.len();
        domains.retain(|d| d.id != Some(id));
        if domains.len() == len_before {
            return Err(DomainError::ManagedDomainNotFound(id));
        }
        Ok(())
    }

    async fn delete_expired(&self) -> Result<u64, DomainError> {
        let now = now_storage();
        let mut domains = self.domains.write().await;
        let len_before = domains.len();
        domains.retain(|d| d.expires_at.as_deref().is_none_or(|at| at > now.as_str()));
        Ok((len_before - domains.len()) as u64)
    }

    async fn bulk_create_for_service(
        &self,
        service_id: &str,
        group_id: i64,
        domains: Vec<(String, String)>,
    ) -> Result<usize, DomainError> {
        let mut store = self.domains.write().await;
        let mut count = 0;
        let mut next_id = self.next_id.write().await;
        for (name, domain) in domains {
            let id = *next_id;
            *next_id += 1;
            store.push(ManagedDomain {
                id: Some(id),
                name: Arc::from(name.as_str()),
                domain: Arc::from(domain.as_str()),
                action: DomainAction::Deny,
                group_id,
                comment: None,
                enabled: true,
                service_id: Some(Arc::from(service_id)),
                created_at: Some("2026-01-01 00:00:00".to_string()),
                updated_at: Some("2026-01-01 00:00:00".to_string()),
                expires_at: None,
                record_type: None,
                block_mode: None,
            });
            count += 1;
        }
        Ok(count)
    }

    async fn delete_by_service(&self, service_id: &str, group_id: i64) -> Result<u64, DomainError> {
        let mut domains = self.domains.write().await;
        let len_before = domains.len();
        domains
            .retain(|d| !(d.service_id.as_deref() == Some(service_id) && d.group_id == group_id));
        Ok((len_before - domains.len()) as u64)
    }

    async fn delete_all_by_service(&self, service_id: &str) -> Result<u64, DomainError> {
        let mut domains = self.domains.write().await;
        let len_before = domains.len();
        domains.retain(|d| d.service_id.as_deref() != Some(service_id));
        Ok((len_before - domains.len()) as u64)
    }
}

#[derive(Clone)]
pub struct MockBlockFilterEngine {
    reload_count: Arc<RwLock<u32>>,
    load_client_groups_count: Arc<RwLock<u32>>,
    should_fail_reload: Arc<RwLock<bool>>,
    blocked_domains: Arc<std::sync::RwLock<HashSet<String>>>,
    cname_blocked_domains: Arc<std::sync::RwLock<HashSet<String>>>,
    explicitly_allowed_domains: Arc<std::sync::RwLock<HashSet<String>>>,
    group_allowed_domains: Arc<std::sync::RwLock<HashSet<(String, i64)>>>,
    /// `(domain, record-type code)` → the mode a scoped deny answers with,
    /// as a record-type-scoped managed domain does.
    typed_blocked:
        Arc<std::sync::RwLock<HashMap<(String, u16), ferrous_dns_domain::RecordTypeBlockMode>>>,
    client_group: Arc<std::sync::RwLock<i64>>,
    doh_id_groups: Arc<std::sync::RwLock<HashMap<String, i64>>>,
}

impl MockBlockFilterEngine {
    pub fn new() -> Self {
        Self {
            reload_count: Arc::new(RwLock::new(0)),
            load_client_groups_count: Arc::new(RwLock::new(0)),
            should_fail_reload: Arc::new(RwLock::new(false)),
            blocked_domains: Arc::new(std::sync::RwLock::new(HashSet::new())),
            cname_blocked_domains: Arc::new(std::sync::RwLock::new(HashSet::new())),
            explicitly_allowed_domains: Arc::new(std::sync::RwLock::new(HashSet::new())),
            group_allowed_domains: Arc::new(std::sync::RwLock::new(HashSet::new())),
            typed_blocked: Arc::new(std::sync::RwLock::new(HashMap::new())),
            client_group: Arc::new(std::sync::RwLock::new(1)),
            doh_id_groups: Arc::new(std::sync::RwLock::new(HashMap::new())),
        }
    }

    /// Blocks `domain` for queries of `record_type` only, answering with
    /// `mode` — a record-type-scoped managed deny.
    pub fn block_record_type(
        &self,
        domain: &str,
        record_type: ferrous_dns_domain::RecordType,
        mode: ferrous_dns_domain::RecordTypeBlockMode,
    ) {
        self.typed_blocked
            .write()
            .unwrap()
            .insert((domain.to_string(), record_type.to_u16()), mode);
    }

    /// The group every client resolves to (1, the default group, unless set).
    pub fn set_client_group(&self, group_id: i64) {
        *self.client_group.write().unwrap() = group_id;
    }

    /// Registers `client_id` as a DoH ID whose requests resolve to `group_id`.
    pub fn set_doh_id_group(&self, client_id: &str, group_id: i64) {
        self.doh_id_groups
            .write()
            .unwrap()
            .insert(client_id.to_string(), group_id);
    }

    pub async fn reload_count(&self) -> u32 {
        *self.reload_count.read().await
    }

    pub async fn load_client_groups_count(&self) -> u32 {
        *self.load_client_groups_count.read().await
    }

    pub async fn set_should_fail_reload(&self, fail: bool) {
        *self.should_fail_reload.write().await = fail;
    }

    pub fn block_domain(&self, domain: &str) {
        self.blocked_domains
            .write()
            .unwrap()
            .insert(domain.to_string());
    }

    /// Marks `domain` as allowed by a rule the operator wrote themselves, which
    /// is what exempts it from the heuristic detectors.
    pub fn allow_domain(&self, domain: &str) {
        self.explicitly_allowed_domains
            .write()
            .unwrap()
            .insert(domain.to_string());
    }

    /// Allows `domain` for the clients of `group_id` only, as a managed
    /// domain does.
    pub fn allow_domain_in_group(&self, domain: &str, group_id: i64) {
        self.group_allowed_domains
            .write()
            .unwrap()
            .insert((domain.to_string(), group_id));
    }

    pub fn is_cname_blocked(&self, domain: &str) -> bool {
        self.cname_blocked_domains.read().unwrap().contains(domain)
    }
}

impl Default for MockBlockFilterEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl BlockFilterEnginePort for MockBlockFilterEngine {
    fn resolve_group(&self, _ip: IpAddr) -> i64 {
        *self.client_group.read().unwrap()
    }

    fn resolve_group_for_request(&self, ip: IpAddr, doh_client_id: Option<&str>) -> i64 {
        if let Some(cid) = doh_client_id {
            if let Some(gid) = self.doh_id_groups.read().unwrap().get(cid).copied() {
                return gid;
            }
        }
        self.resolve_group(ip)
    }

    fn is_doh_id_registered(&self, client_id: &str) -> bool {
        self.doh_id_groups.read().unwrap().contains_key(client_id)
    }

    fn check(
        &self,
        domain: &str,
        record_type: Option<ferrous_dns_domain::RecordType>,
        group_id: i64,
    ) -> FilterDecision {
        // A typed rule outranks every type-agnostic one, as in the engine.
        if let Some(record_type) = record_type {
            if let Some(mode) = self
                .typed_blocked
                .read()
                .unwrap()
                .get(&(domain.to_string(), record_type.to_u16()))
                .copied()
            {
                return FilterDecision::BlockRecordType(mode);
            }
        }
        if self
            .explicitly_allowed_domains
            .read()
            .unwrap()
            .contains(domain)
            || self
                .group_allowed_domains
                .read()
                .unwrap()
                .contains(&(domain.to_string(), group_id))
        {
            return FilterDecision::ExplicitAllow;
        }
        if self.cname_blocked_domains.read().unwrap().contains(domain) {
            return FilterDecision::Block(BlockSource::CnameCloaking);
        }
        if self.blocked_domains.read().unwrap().contains(domain) {
            return FilterDecision::Block(BlockSource::Blocklist);
        }
        FilterDecision::Allow
    }

    fn explain(&self, _domain: &str, _group_id: i64) -> ferrous_dns_domain::FilterExplanation {
        unimplemented!()
    }
    fn match_candidate(
        &self,
        _domains: &[String],
        _list_lines: &[String],
        _regexes: &[String],
    ) -> Result<Vec<bool>, DomainError> {
        unimplemented!()
    }
    fn store_cname_decision(&self, domain: &str, _group_id: i64, _ttl_secs: u64) {
        self.cname_blocked_domains
            .write()
            .unwrap()
            .insert(domain.to_string());
    }

    async fn reload(&self) -> Result<(), DomainError> {
        if *self.should_fail_reload.read().await {
            return Err(DomainError::DatabaseError("Mock reload failed".to_string()));
        }
        *self.reload_count.write().await += 1;
        Ok(())
    }

    async fn load_client_groups(&self) -> Result<(), DomainError> {
        *self.load_client_groups_count.write().await += 1;
        Ok(())
    }

    fn compiled_domain_count(&self) -> usize {
        0
    }

    fn is_blocking_enabled(&self) -> bool {
        true
    }

    fn set_blocking_enabled(&self, _enabled: bool) {}
}

use ferrous_dns_application::ports::TunnelingFlagStore;

pub struct MockTunnelingFlagStore {
    flagged: std::sync::RwLock<HashSet<String>>,
}

impl MockTunnelingFlagStore {
    pub fn new() -> Self {
        Self {
            flagged: std::sync::RwLock::new(HashSet::new()),
        }
    }

    pub fn flag_domain(&self, domain: &str) {
        self.flagged.write().unwrap().insert(domain.to_string());
    }
}

impl Default for MockTunnelingFlagStore {
    fn default() -> Self {
        Self::new()
    }
}

impl TunnelingFlagStore for MockTunnelingFlagStore {
    fn is_flagged(&self, domain: &str) -> bool {
        self.flagged.read().unwrap().contains(domain)
    }
}

use ferrous_dns_application::ports::NxdomainHijackIpStore;

pub struct MockNxdomainHijackIpStore {
    hijack_ips: std::sync::RwLock<HashSet<IpAddr>>,
}

impl MockNxdomainHijackIpStore {
    pub fn new() -> Self {
        Self {
            hijack_ips: std::sync::RwLock::new(HashSet::new()),
        }
    }

    pub fn add_hijack_ip(&self, ip: IpAddr) {
        self.hijack_ips.write().unwrap().insert(ip);
    }
}

impl Default for MockNxdomainHijackIpStore {
    fn default() -> Self {
        Self::new()
    }
}

impl NxdomainHijackIpStore for MockNxdomainHijackIpStore {
    fn is_hijack_ip(&self, ip: &IpAddr) -> bool {
        self.hijack_ips.read().unwrap().contains(ip)
    }
}

use ferrous_dns_application::ports::ResponseIpFilterStore;

pub struct MockResponseIpFilterStore {
    blocked_ips: std::sync::RwLock<HashSet<IpAddr>>,
}

impl MockResponseIpFilterStore {
    pub fn new() -> Self {
        Self {
            blocked_ips: std::sync::RwLock::new(HashSet::new()),
        }
    }

    pub fn add_blocked_ip(&self, ip: IpAddr) {
        self.blocked_ips.write().unwrap().insert(ip);
    }
}

impl Default for MockResponseIpFilterStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ResponseIpFilterStore for MockResponseIpFilterStore {
    fn is_blocked_ip(&self, ip: &IpAddr) -> bool {
        self.blocked_ips.read().unwrap().contains(ip)
    }
}

use ferrous_dns_application::ports::DgaFlagStore;

pub struct MockDgaFlagStore {
    flagged: std::sync::RwLock<HashSet<String>>,
}

impl MockDgaFlagStore {
    pub fn new() -> Self {
        Self {
            flagged: std::sync::RwLock::new(HashSet::new()),
        }
    }

    pub fn flag_domain(&self, domain: &str) {
        self.flagged.write().unwrap().insert(domain.to_string());
    }
}

impl Default for MockDgaFlagStore {
    fn default() -> Self {
        Self::new()
    }
}

impl DgaFlagStore for MockDgaFlagStore {
    fn is_flagged(&self, domain: &str) -> bool {
        self.flagged.read().unwrap().contains(domain)
    }
}

/// The groups the malware detectors skip, set by hand; `reload` only counts.
#[derive(Clone, Default)]
pub struct MockMalwareExemptions {
    exempt: Arc<std::sync::RwLock<HashSet<i64>>>,
    reloads: Arc<std::sync::atomic::AtomicUsize>,
    reload_fails: Arc<std::sync::atomic::AtomicBool>,
}

impl MockMalwareExemptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_exempt(&self, group_id: i64, exempt: bool) {
        let mut groups = self.exempt.write().unwrap();
        if exempt {
            groups.insert(group_id);
        } else {
            groups.remove(&group_id);
        }
    }

    pub fn reload_count(&self) -> usize {
        self.reloads.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Every later `reload` fails, as a locked database would make it.
    pub fn fail_reloads(&self) {
        self.reload_fails
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

#[async_trait]
impl MalwareExemptionPort for MockMalwareExemptions {
    fn is_exempt(&self, group_id: i64) -> bool {
        self.exempt.read().unwrap().contains(&group_id)
    }

    async fn reload(&self) -> Result<(), DomainError> {
        self.reloads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.reload_fails.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(DomainError::DatabaseError("database is locked".to_string()));
        }
        Ok(())
    }
}

use ferrous_dns_application::ports::DohIdRepository;
use ferrous_dns_domain::DohId;

#[derive(Clone)]
pub struct MockDohIdRepository {
    entries: Arc<RwLock<Vec<DohId>>>,
    next_id: Arc<RwLock<i64>>,
}

impl MockDohIdRepository {
    pub fn new() -> Self {
        Self {
            entries: Arc::new(RwLock::new(Vec::new())),
            next_id: Arc::new(RwLock::new(1)),
        }
    }
}

impl Default for MockDohIdRepository {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl DohIdRepository for MockDohIdRepository {
    async fn create(
        &self,
        name: String,
        client_id: String,
        group_id: i64,
        comment: Option<String>,
    ) -> Result<DohId, DomainError> {
        let mut entries = self.entries.write().await;

        if entries.iter().any(|e| e.name.as_ref() == name.as_str()) {
            return Err(DomainError::DohIdConflict(format!(
                "DoH ID name '{name}' already exists"
            )));
        }
        if entries
            .iter()
            .any(|e| e.client_id.as_ref() == client_id.as_str())
        {
            return Err(DomainError::DohIdConflict(format!(
                "DoH client ID '{client_id}' already exists"
            )));
        }

        let mut next_id = self.next_id.write().await;
        let id = *next_id;
        *next_id += 1;

        let entry = DohId {
            id: Some(id),
            name: Arc::from(name.as_str()),
            client_id: Arc::from(client_id.as_str()),
            group_id,
            comment: comment.as_deref().map(Arc::from),
            created_at: Some("2026-01-01 00:00:00".to_string()),
            updated_at: Some("2026-01-01 00:00:00".to_string()),
        };

        entries.push(entry.clone());
        Ok(entry)
    }

    async fn get_by_id(&self, id: i64) -> Result<Option<DohId>, DomainError> {
        let entries = self.entries.read().await;
        Ok(entries.iter().find(|e| e.id == Some(id)).cloned())
    }

    async fn get_by_client_id(&self, client_id: &str) -> Result<Option<DohId>, DomainError> {
        let entries = self.entries.read().await;
        Ok(entries
            .iter()
            .find(|e| e.client_id.as_ref() == client_id)
            .cloned())
    }

    async fn get_all(&self) -> Result<Vec<DohId>, DomainError> {
        Ok(self.entries.read().await.clone())
    }

    async fn update(
        &self,
        id: i64,
        name: String,
        client_id: Option<String>,
        group_id: i64,
        comment: Option<String>,
    ) -> Result<DohId, DomainError> {
        let mut entries = self.entries.write().await;

        if entries
            .iter()
            .any(|e| e.id != Some(id) && e.name.as_ref() == name.as_str())
        {
            return Err(DomainError::DohIdConflict(format!(
                "DoH ID name '{name}' already exists"
            )));
        }
        if let Some(ref cid) = client_id {
            if entries
                .iter()
                .any(|e| e.id != Some(id) && e.client_id.as_ref() == cid.as_str())
            {
                return Err(DomainError::DohIdConflict(format!(
                    "DoH client ID '{cid}' already exists"
                )));
            }
        }

        let entry = entries
            .iter_mut()
            .find(|e| e.id == Some(id))
            .ok_or(DomainError::DohIdNotFound(id))?;

        entry.name = Arc::from(name.as_str());
        if let Some(cid) = client_id {
            entry.client_id = Arc::from(cid.as_str());
        }
        entry.group_id = group_id;
        entry.comment = comment.as_deref().map(Arc::from);

        Ok(entry.clone())
    }

    async fn delete(&self, id: i64) -> Result<(), DomainError> {
        let mut entries = self.entries.write().await;
        let len_before = entries.len();
        entries.retain(|e| e.id != Some(id));
        if entries.len() == len_before {
            return Err(DomainError::DohIdNotFound(id));
        }
        Ok(())
    }
}
