use crate::use_cases::groups::require_group;
use ferrous_dns_domain::value_objects::validators::validate_comment;
use ferrous_dns_domain::{DomainError, ManagedDomain};
use std::sync::Arc;
use tracing::{error, info, instrument};

use crate::ports::{
    BlockFilterEnginePort, GroupRepository, ManagedDomainRepository, ManagedDomainUpdate,
};

pub struct UpdateManagedDomainUseCase {
    repo: Arc<dyn ManagedDomainRepository>,
    group_repo: Arc<dyn GroupRepository>,
    block_filter_engine: Arc<dyn BlockFilterEnginePort>,
}

impl UpdateManagedDomainUseCase {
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
    pub async fn execute(
        &self,
        id: i64,
        update: ManagedDomainUpdate,
    ) -> Result<ManagedDomain, DomainError> {
        let existing = self
            .repo
            .get_by_id(id)
            .await?
            .ok_or(DomainError::ManagedDomainNotFound(id))?;

        let mut update = update;
        // Domains are case-insensitive: normalise to lowercase on every write so
        // one name never ends up holding two rules that differ only in case.
        if let Some(domain) = update.domain.as_mut() {
            *domain = domain.trim().to_ascii_lowercase();
        }
        if let Some(ref n) = update.name {
            ManagedDomain::validate_name(n).map_err(DomainError::InvalidManagedDomain)?;
        }

        if let Some(ref d) = update.domain {
            ManagedDomain::validate_domain(d).map_err(DomainError::InvalidManagedDomain)?;
        }

        validate_comment(update.comment.as_ref().and_then(Option::as_deref))
            .map_err(DomainError::InvalidManagedDomain)?;

        // The record-type fields validate as a pair once the update is applied:
        // a block mode needs the record type to scope it to, whichever side
        // each comes from. A field the request carries — including an explicit
        // `null` that clears it — wins over the stored value, so clearing the
        // type beside a mode is the 400 it is, and a stale mode can never
        // outlive the type it belongs to. Unspecified fields keep the stored
        // value; clearing the scope without saying anything about the mode
        // clears the mode with it.
        if update.record_type == Some(None) && update.block_mode.is_none() {
            update.block_mode = Some(None);
        }
        let record_type = match update.record_type {
            Some(sent) => sent,
            None => existing.record_type,
        };
        let block_mode = match update.block_mode {
            Some(sent) => sent,
            None => existing.block_mode,
        };
        ManagedDomain::validate_rule_fields(record_type, block_mode)
            .map_err(DomainError::InvalidManagedDomain)?;

        if let Some(gid) = update.group_id {
            require_group(self.group_repo.as_ref(), gid).await?;
        }

        let updated = self.repo.update(id, update).await?;

        info!(
            domain_id = ?id,
            name = %updated.name,
            domain = %updated.domain,
            action = %updated.action.to_str(),
            enabled = %updated.enabled,
            "Managed domain updated successfully"
        );

        if let Err(e) = self.block_filter_engine.reload().await {
            error!(error = %e, "Failed to reload block filter after managed domain update");
        }

        Ok(updated)
    }
}
