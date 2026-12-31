use ferrous_dns_domain::DomainError;
use std::sync::Arc;
use tracing::{error, info, instrument};

use crate::ports::{BlockFilterEnginePort, ManagedDomainRepository};

pub struct DeleteManagedDomainGroupUseCase {
    repo: Arc<dyn ManagedDomainRepository>,
    block_filter_engine: Arc<dyn BlockFilterEnginePort>,
}

impl DeleteManagedDomainGroupUseCase {
    pub fn new(
        repo: Arc<dyn ManagedDomainRepository>,
        block_filter_engine: Arc<dyn BlockFilterEnginePort>,
    ) -> Self {
        Self {
            repo,
            block_filter_engine,
        }
    }

    /// Deletes every rule one name owns in one group, and returns how many.
    #[instrument(skip(self))]
    pub async fn execute(&self, name: &str, group_id: i64) -> Result<u64, DomainError> {
        let deleted = self.repo.delete_by_name_group(name, group_id).await?;

        info!(name, group_id, deleted, "Managed domain group deleted");

        if deleted > 0 {
            if let Err(e) = self.block_filter_engine.reload().await {
                error!(error = %e, "Failed to reload block filter after group delete");
            }
        }

        Ok(deleted)
    }
}
