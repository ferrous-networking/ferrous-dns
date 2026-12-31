use async_trait::async_trait;
use ferrous_dns_domain::DomainError;
use jiff::Timestamp;

/// An enabled blocklist source, as a block build reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnabledListSource {
    pub id: i64,
    pub name: String,
    pub url: Option<String>,
}

/// One `(source, group)` assignment of a list source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListAssignment {
    pub source_id: i64,
    pub group_id: i64,
}

/// An enabled allowlist source with a URL, once per group it is assigned to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowlistAssignment {
    pub source_id: i64,
    pub group_id: i64,
    pub url: String,
    pub name: String,
}

/// An enabled managed-domain or regex rule. `value` is the domain or the pattern;
/// `action` is the stored text, so a build can skip a rule it cannot read.
/// `record_type` and `block_mode` are managed-domain-only and as stored: a
/// record type scopes a rule to one DNS record type, a block mode picks the
/// answer for a scoped deny. A build skips a rule whose text it cannot read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterRuleRecord {
    pub id: i64,
    pub name: String,
    pub value: String,
    pub action: String,
    pub group_id: i64,
    pub record_type: Option<String>,
    pub block_mode: Option<String>,
}

/// Everything a block-index build reads from storage.
#[async_trait]
pub trait BlockFilterRuleSource: Send + Sync {
    /// Enabled blocklist sources, in id order.
    async fn enabled_blocklist_sources(&self) -> Result<Vec<EnabledListSource>, DomainError>;
    /// Every group assignment of an enabled blocklist source.
    async fn blocklist_assignments(&self) -> Result<Vec<ListAssignment>, DomainError>;
    /// The id of every group.
    async fn group_ids(&self) -> Result<Vec<i64>, DomainError>;
    /// The domains of the manual blocklist.
    async fn manual_blocklist(&self) -> Result<Vec<String>, DomainError>;
    /// Enabled managed domains that have not expired at `now`.
    async fn active_managed_domains(
        &self,
        now: Timestamp,
    ) -> Result<Vec<FilterRuleRecord>, DomainError>;
    /// Enabled regex filters.
    async fn enabled_regex_filters(&self) -> Result<Vec<FilterRuleRecord>, DomainError>;
    /// The domains of the manual allowlist.
    async fn manual_allowlist(&self) -> Result<Vec<String>, DomainError>;
    /// Enabled allowlist sources with a URL, once per assigned group.
    async fn allowlist_assignments(&self) -> Result<Vec<AllowlistAssignment>, DomainError>;
}
