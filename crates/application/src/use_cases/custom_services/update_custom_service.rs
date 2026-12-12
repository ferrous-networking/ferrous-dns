use ferrous_dns_domain::{CustomService, DomainError};
use std::sync::Arc;
use tracing::{error, info, instrument};

use super::custom_to_definition;
use crate::ports::{
    BlockFilterEnginePort, BlockedServiceRepository, CustomServiceRepository,
    ManagedDomainRepository, ServiceCatalogPort,
};
use crate::use_cases::blocked_services::{rows_fingerprint, service_rows};

pub struct UpdateCustomServiceUseCase {
    custom_repo: Arc<dyn CustomServiceRepository>,
    catalog: Arc<dyn ServiceCatalogPort>,
    managed_domain_repo: Arc<dyn ManagedDomainRepository>,
    blocked_service_repo: Arc<dyn BlockedServiceRepository>,
    block_filter_engine: Arc<dyn BlockFilterEnginePort>,
}

impl UpdateCustomServiceUseCase {
    pub fn new(
        custom_repo: Arc<dyn CustomServiceRepository>,
        catalog: Arc<dyn ServiceCatalogPort>,
        managed_domain_repo: Arc<dyn ManagedDomainRepository>,
        blocked_service_repo: Arc<dyn BlockedServiceRepository>,
        block_filter_engine: Arc<dyn BlockFilterEnginePort>,
    ) -> Self {
        Self {
            custom_repo,
            catalog,
            managed_domain_repo,
            blocked_service_repo,
            block_filter_engine,
        }
    }

    #[instrument(skip(self))]
    pub async fn execute(
        &self,
        service_id: &str,
        name: Option<String>,
        category_name: Option<String>,
        domains: Option<Vec<String>>,
    ) -> Result<CustomService, DomainError> {
        if !service_id.starts_with("custom_") {
            return Err(DomainError::CustomServiceNotFound(service_id.to_string()));
        }

        let domains_changed = domains.is_some();

        let updated = self
            .custom_repo
            .update(service_id, name, category_name, domains)
            .await?;

        self.reload_catalog().await?;

        if domains_changed {
            self.rebuild_managed_domains(service_id).await?;
        }

        info!(service_id = %service_id, "Custom service updated");
        Ok(updated)
    }

    /// Runs after [`Self::reload_catalog`], so the rows come from the edit.
    async fn rebuild_managed_domains(&self, service_id: &str) -> Result<(), DomainError> {
        let rows = service_rows(self.catalog.as_ref(), service_id)
            .ok_or_else(|| DomainError::CustomServiceNotFound(service_id.to_string()))?;
        let fingerprint = rows_fingerprint(&rows);
        let blocked = self.blocked_service_repo.get_all_blocked().await?;
        let groups_with_service: Vec<i64> = blocked
            .into_iter()
            .filter(|b| b.service_id.as_ref() == service_id)
            .map(|b| b.group_id)
            .collect();

        for group_id in groups_with_service {
            self.managed_domain_repo
                .delete_by_service(service_id, group_id)
                .await?;

            self.managed_domain_repo
                .bulk_create_for_service(service_id, group_id, rows.clone())
                .await?;
            self.blocked_service_repo
                .set_rules_fingerprint(service_id, group_id, &fingerprint)
                .await?;
        }

        if let Err(e) = self.block_filter_engine.reload().await {
            error!(error = %e, "Failed to reload block filter after updating custom service");
        }

        Ok(())
    }

    async fn reload_catalog(&self) -> Result<(), DomainError> {
        let all = self.custom_repo.get_all().await?;
        let defs: Vec<_> = all.iter().map(custom_to_definition).collect();
        self.catalog.reload_custom(defs);
        Ok(())
    }
}
