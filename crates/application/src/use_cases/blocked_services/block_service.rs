use super::{rows_fingerprint, service_rows};
use crate::use_cases::groups::require_group;
use ferrous_dns_domain::{BlockedService, DomainError};
use std::sync::Arc;
use tracing::{error, info, instrument};

use crate::ports::{
    BlockFilterEnginePort, BlockedServiceRepository, GroupRepository, ManagedDomainRepository,
    ServiceCatalogPort,
};

pub struct BlockServiceUseCase {
    blocked_service_repo: Arc<dyn BlockedServiceRepository>,
    managed_domain_repo: Arc<dyn ManagedDomainRepository>,
    group_repo: Arc<dyn GroupRepository>,
    block_filter_engine: Arc<dyn BlockFilterEnginePort>,
    catalog: Arc<dyn ServiceCatalogPort>,
}

impl BlockServiceUseCase {
    pub fn new(
        blocked_service_repo: Arc<dyn BlockedServiceRepository>,
        managed_domain_repo: Arc<dyn ManagedDomainRepository>,
        group_repo: Arc<dyn GroupRepository>,
        block_filter_engine: Arc<dyn BlockFilterEnginePort>,
        catalog: Arc<dyn ServiceCatalogPort>,
    ) -> Self {
        Self {
            blocked_service_repo,
            managed_domain_repo,
            group_repo,
            block_filter_engine,
            catalog,
        }
    }

    #[instrument(skip(self))]
    pub async fn execute(
        &self,
        service_id: &str,
        group_id: i64,
    ) -> Result<BlockedService, DomainError> {
        let rows = service_rows(self.catalog.as_ref(), service_id)
            .ok_or_else(|| DomainError::ServiceNotFoundInCatalog(service_id.to_string()))?;
        let fingerprint = rows_fingerprint(&rows);

        require_group(self.group_repo.as_ref(), group_id).await?;

        let blocked = self
            .blocked_service_repo
            .block_service(service_id, group_id)
            .await?;

        let count = self
            .managed_domain_repo
            .bulk_create_for_service(service_id, group_id, rows)
            .await?;
        self.blocked_service_repo
            .set_rules_fingerprint(service_id, group_id, &fingerprint)
            .await?;

        info!(
            service_id = %service_id,
            group_id = group_id,
            domains_created = count,
            "Service blocked"
        );

        if let Err(e) = self.block_filter_engine.reload().await {
            error!(error = %e, "Failed to reload block filter after blocking service");
        }

        Ok(blocked)
    }
}
