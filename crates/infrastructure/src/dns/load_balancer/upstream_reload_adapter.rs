use super::PoolManager;
use crate::dns::cache::DnsCache;
use async_trait::async_trait;
use ferrous_dns_application::ports::UpstreamReloadPort;
use ferrous_dns_domain::{DomainError, UpstreamPool};
use std::sync::Arc;
use tracing::{info, warn};

/// Applies upstream pool changes to the live resolver(s) without a restart.
///
/// Holds every pool manager that forwards to upstreams — the main resolver, the
/// separate DNSSEC resolver, and the cache optimistic-refresh resolver — so all
/// of them are kept in sync when pools change.
pub struct UpstreamReloadAdapter {
    pool_managers: Vec<Arc<PoolManager>>,
    /// Cleared when a reload changes where a name is routed, so an answer
    /// cached under the old routing is not served after it.
    cache: Option<Arc<DnsCache>>,
}

impl UpstreamReloadAdapter {
    pub fn new(pool_managers: Vec<Arc<PoolManager>>) -> Self {
        Self {
            pool_managers,
            cache: None,
        }
    }

    pub fn with_cache(mut self, cache: Arc<DnsCache>) -> Self {
        self.cache = Some(cache);
        self
    }
}

#[async_trait]
impl UpstreamReloadPort for UpstreamReloadAdapter {
    async fn reload_pools(&self, pools: Vec<UpstreamPool>) -> Result<(), DomainError> {
        // Stage every rebuild before swapping any of them, so a failure on a later
        // manager can't leave the set serving different upstreams. If any prepare
        // fails, no live pool set is touched. The rebuilds are independent and each
        // resolves the same upstream hostnames, so run them concurrently instead of
        // serially — otherwise a slow hostname stacks one timeout per manager.
        let prepared = futures::future::try_join_all(
            self.pool_managers
                .iter()
                .map(|pm| pm.prepare(pools.clone())),
        )
        .await?;
        let routing_changed = self
            .pool_managers
            .first()
            .zip(prepared.first())
            .is_some_and(|(pm, p)| pm.routing_changes(p));
        for (pm, p) in self.pool_managers.iter().zip(prepared) {
            pm.apply(p);
        }
        if let (true, Some(cache)) = (routing_changed, &self.cache) {
            let cache = Arc::clone(cache);
            // One pass over the whole cache: kept off the async workers. The
            // pools are live by now, so a failed flush is logged, not returned.
            match tokio::task::spawn_blocking(move || cache.clear()).await {
                Ok(_) => info!("Conditional pool routing changed: DNS cache cleared"),
                Err(e) => {
                    warn!(error = %e, "Conditional pool routing changed; DNS cache flush failed")
                }
            }
        }
        Ok(())
    }
}
