use async_trait::async_trait;
use chrono::{DateTime, Utc};
use ferrous_dns_domain::{DomainError, ListSyncStatus};

/// Which kind of list source a sync record belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListSourceKind {
    Blocklist,
    Allowlist,
}

impl ListSourceKind {
    /// How logs name the kind.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blocklist => "blocklist",
            Self::Allowlist => "whitelist",
        }
    }
}

/// Where a block build records how each list download went.
#[async_trait]
pub trait ListSyncStatusStore: Send + Sync {
    /// Records `at` as the last successful sync of the sources `ids`.
    async fn mark_synced(
        &self,
        kind: ListSourceKind,
        ids: &[i64],
        at: DateTime<Utc>,
    ) -> Result<(), DomainError>;
    /// Records how the last download went for each `(source id, status)`.
    async fn record_status(
        &self,
        kind: ListSourceKind,
        statuses: &[(i64, ListSyncStatus)],
    ) -> Result<(), DomainError>;
}
