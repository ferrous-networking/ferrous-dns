use super::service_rows;
use ferrous_dns_domain::DomainError;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tracing::instrument;

use crate::ports::{BlockedServiceRepository, ManagedDomainRepository, ServiceCatalogPort};

/// Brings the managed-domain rows of every blocked service in line with the
/// catalog. Blocking a service copies the rows its rules give at that moment,
/// so a catalog that an upgrade fixed or extended reaches existing blocks only
/// through this. It runs at startup, ahead of the block filter's first build.
pub struct SyncBlockedServicesUseCase {
    blocked_service_repo: Arc<dyn BlockedServiceRepository>,
    managed_domain_repo: Arc<dyn ManagedDomainRepository>,
    catalog: Arc<dyn ServiceCatalogPort>,
}

impl SyncBlockedServicesUseCase {
    pub fn new(
        blocked_service_repo: Arc<dyn BlockedServiceRepository>,
        managed_domain_repo: Arc<dyn ManagedDomainRepository>,
        catalog: Arc<dyn ServiceCatalogPort>,
    ) -> Self {
        Self {
            blocked_service_repo,
            managed_domain_repo,
            catalog,
        }
    }

    /// Rewrites the rows of each blocked service whose domains differ from
    /// what the catalog gives, leaving the rest (and their ids) alone, and
    /// returns how many service-and-group pairs it rewrote. A service the
    /// catalog no longer has keeps its rows.
    #[instrument(skip(self))]
    pub async fn execute(&self) -> Result<usize, DomainError> {
        let blocked = self.blocked_service_repo.get_all_blocked().await?;
        if blocked.is_empty() {
            return Ok(0);
        }

        let mut stored: HashMap<(Arc<str>, i64), HashSet<Arc<str>>> = HashMap::new();
        for row in self.managed_domain_repo.get_all().await? {
            if let Some(service_id) = row.service_id {
                stored
                    .entry((service_id, row.group_id))
                    .or_default()
                    .insert(row.domain);
            }
        }

        let mut rewritten = 0;
        for block in blocked {
            if self.catalog.get_by_id(&block.service_id).is_none() {
                continue;
            }
            let rows = service_rows(self.catalog.as_ref(), &block.service_id);
            let expected: HashSet<&str> = rows.iter().map(|(_, domain)| domain.as_str()).collect();
            let in_sync = stored
                .get(&(Arc::clone(&block.service_id), block.group_id))
                .map_or(expected.is_empty(), |current| {
                    current.len() == expected.len()
                        && current.iter().all(|domain| expected.contains(&**domain))
                });
            if in_sync {
                continue;
            }

            self.managed_domain_repo
                .delete_by_service(&block.service_id, block.group_id)
                .await?;
            self.managed_domain_repo
                .bulk_create_for_service(&block.service_id, block.group_id, rows)
                .await?;
            rewritten += 1;
        }
        Ok(rewritten)
    }
}
