use async_trait::async_trait;
use ferrous_dns_domain::DomainError;

/// A client match (an IP address, a subnet or a DoH client ID) and the group it is
/// assigned to. `group_enabled` is `None` when the group no longer exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMatch {
    pub key: String,
    pub group_id: i64,
    pub group_enabled: Option<bool>,
}

/// The client-to-group assignments the block filter resolves queries with.
#[async_trait]
pub trait ClientGroupAssignments: Send + Sync {
    /// Clients assigned to a group, keyed by IP address.
    async fn client_ip_groups(&self) -> Result<Vec<GroupMatch>, DomainError>;
    /// Client subnets, keyed by CIDR.
    async fn subnet_groups(&self) -> Result<Vec<GroupMatch>, DomainError>;
    /// Registered DoH client IDs.
    async fn doh_id_groups(&self) -> Result<Vec<GroupMatch>, DomainError>;
}
