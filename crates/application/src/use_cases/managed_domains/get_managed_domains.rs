use ferrous_dns_domain::{DomainError, ManagedDomain, ManagedDomainGroup};
use std::sync::Arc;
use tracing::instrument;

use crate::ports::ManagedDomainRepository;

pub struct GetManagedDomainsUseCase {
    repo: Arc<dyn ManagedDomainRepository>,
}

impl GetManagedDomainsUseCase {
    pub fn new(repo: Arc<dyn ManagedDomainRepository>) -> Self {
        Self { repo }
    }

    #[instrument(skip(self))]
    pub async fn get_all(&self) -> Result<Vec<ManagedDomain>, DomainError> {
        self.repo.get_all().await
    }

    #[instrument(skip(self))]
    pub async fn get_all_paged(
        &self,
        limit: u32,
        offset: u32,
        search: Option<&str>,
    ) -> Result<(Vec<ManagedDomain>, u64), DomainError> {
        self.repo.get_all_paged(limit, offset, search).await
    }

    /// One page of rule names: every rule a name owns in one group collapses
    /// into a single row, and `total` counts groups, not rules.
    #[instrument(skip(self))]
    pub async fn get_groups_paged(
        &self,
        limit: u32,
        offset: u32,
        search: Option<&str>,
    ) -> Result<(Vec<ManagedDomainGroup>, u64), DomainError> {
        self.repo.get_groups_paged(limit, offset, search).await
    }

    #[instrument(skip(self))]
    pub async fn get_by_id(&self, id: i64) -> Result<Option<ManagedDomain>, DomainError> {
        self.repo.get_by_id(id).await
    }
}
