use super::{rows_fingerprint, service_rows};
use ferrous_dns_domain::DomainError;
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

    /// Rewrites the rows of each block whose service the catalog now turns
    /// into other rows than it last wrote, and returns how many blocks it
    /// rewrote. A block whose rows are unchanged keeps them as the user left
    /// them in Managed Domains, and a service the catalog no longer has keeps
    /// its rows. The digest is recorded only once the rows are written, so a
    /// block left half-written is redone at the next start.
    #[instrument(skip(self))]
    pub async fn execute(&self) -> Result<usize, DomainError> {
        let mut rewritten = 0;
        for block in self.blocked_service_repo.get_all_blocked().await? {
            let Some(rows) = service_rows(self.catalog.as_ref(), &block.service_id) else {
                continue;
            };
            let fingerprint = rows_fingerprint(&rows);
            if block.rules_fingerprint.as_deref() == Some(fingerprint.as_str()) {
                continue;
            }

            self.managed_domain_repo
                .delete_by_service(&block.service_id, block.group_id)
                .await?;
            self.managed_domain_repo
                .bulk_create_for_service(&block.service_id, block.group_id, rows)
                .await?;
            self.blocked_service_repo
                .set_rules_fingerprint(&block.service_id, block.group_id, &fingerprint)
                .await?;
            rewritten += 1;
        }
        Ok(rewritten)
    }
}
