use crate::use_cases::groups::require_group;
use ferrous_dns_domain::DomainError;
use std::sync::Arc;
use tracing::{error, info, instrument};

use crate::ports::{
    BlockFilterEnginePort, GroupRepository, ManagedDomainRepository, ManagedDomainUpdate,
};

/// The fields a group update may carry: every rule the name owns in the group
/// takes them, so a dashboard action reaches rules no single page showed.
#[derive(Debug, Clone, Default)]
pub struct ManagedDomainGroupUpdate {
    pub name: String,
    pub group_id: i64,
    /// Sets the enabled state of every rule of the group.
    pub enabled: Option<bool>,
    /// Moves every rule of the group to another group.
    pub target_group_id: Option<i64>,
}

pub struct UpdateManagedDomainGroupUseCase {
    repo: Arc<dyn ManagedDomainRepository>,
    group_repo: Arc<dyn GroupRepository>,
    block_filter_engine: Arc<dyn BlockFilterEnginePort>,
}

impl UpdateManagedDomainGroupUseCase {
    pub fn new(
        repo: Arc<dyn ManagedDomainRepository>,
        group_repo: Arc<dyn GroupRepository>,
        block_filter_engine: Arc<dyn BlockFilterEnginePort>,
    ) -> Self {
        Self {
            repo,
            group_repo,
            block_filter_engine,
        }
    }

    #[instrument(skip(self))]
    pub async fn execute(&self, update: ManagedDomainGroupUpdate) -> Result<u64, DomainError> {
        if update.enabled.is_none() && update.target_group_id.is_none() {
            return Err(DomainError::InvalidManagedDomain(
                "Nothing to update: send enabled or a target group".to_string(),
            ));
        }
        if let Some(target) = update.target_group_id {
            require_group(self.group_repo.as_ref(), target).await?;
            // Moving the name into a group that already owns it would merge two
            // rules that can no longer be told apart, and deleting the name
            // afterwards would remove both. Moving within the same group is a
            // no-op for the name, so it is not a clash.
            if target != update.group_id
                && !self
                    .repo
                    .list_by_name_group(&update.name, target)
                    .await?
                    .is_empty()
            {
                return Err(DomainError::AlreadyExists(format!(
                    "A rule named \"{}\" already exists in the target group",
                    update.name
                )));
            }
        }

        let changed = self
            .repo
            .update_by_name_group(
                &update.name,
                update.group_id,
                ManagedDomainUpdate {
                    enabled: update.enabled,
                    group_id: update.target_group_id,
                    ..Default::default()
                },
            )
            .await?;

        info!(
            name = %update.name,
            group_id = update.group_id,
            changed,
            "Managed domain group updated"
        );

        if changed > 0 {
            if let Err(e) = self.block_filter_engine.reload().await {
                error!(error = %e, "Failed to reload block filter after group update");
            }
        }

        Ok(changed)
    }
}
