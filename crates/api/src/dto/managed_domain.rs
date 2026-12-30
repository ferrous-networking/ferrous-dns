use ferrous_dns_application::ports::CreateManyOutcome;
use ferrous_dns_application::use_cases::{BulkEntryResult, GroupSaveOutcome};
use ferrous_dns_domain::{
    DomainAction, DomainError, GroupDivergence, ManagedDomain, ManagedDomainGroup, RecordType,
    RecordTypeBlockMode,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

#[derive(Deserialize, Debug, IntoParams)]
pub struct ManagedDomainQuery {
    /// Domains per page, 1 to 1000; default 100.
    #[serde(default = "default_limit")]
    pub limit: u32,
    #[serde(default)]
    pub offset: u32,
    /// Keeps only the domains whose domain or name contains this text, ignoring
    /// ASCII case; `total` then counts the matches. Blank means no filter.
    #[serde(default)]
    pub search: Option<String>,
}

fn default_limit() -> u32 {
    100
}

#[derive(Serialize, Debug, ToSchema)]
pub struct PaginatedManagedDomains {
    pub data: Vec<ManagedDomainResponse>,
    /// Every managed domain, across all pages.
    pub total: u64,
    /// Page size applied: the requested `limit`, clamped to 1..=1000.
    pub limit: u32,
    pub offset: u32,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ManagedDomainResponse {
    pub id: i64,
    pub name: String,
    pub domain: String,
    #[schema(value_type = String)]
    pub action: &'static str,
    pub group_id: i64,
    pub comment: Option<String>,
    pub enabled: bool,
    pub service_id: Option<String>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    /// When the rule stops applying and is removed, in UTC; `null` for a rule
    /// that never expires.
    pub expires_at: Option<String>,
    /// The record type the rule is scoped to, as canonical text ("AAAA");
    /// `null` when the rule applies to every record type.
    pub record_type: Option<String>,
    /// The answer a record-type-scoped deny gives, "nodata" or "nxdomain";
    /// `null` defaults a scoped deny to "nodata".
    pub block_mode: Option<String>,
}

impl ManagedDomainResponse {
    pub fn from_domain(d: ManagedDomain) -> Self {
        Self {
            id: d.id.unwrap_or(0),
            name: d.name.to_string(),
            domain: d.domain.to_string(),
            action: d.action.to_str(),
            group_id: d.group_id,
            comment: d.comment.as_ref().map(|s| s.to_string()),
            enabled: d.enabled,
            service_id: d.service_id.as_ref().map(|s| s.to_string()),
            created_at: d.created_at,
            updated_at: d.updated_at,
            expires_at: d.expires_at,
            record_type: d.record_type.map(|t| t.as_str().to_string()),
            block_mode: d.block_mode.map(|m| m.to_str().to_string()),
        }
    }
}

/// Parses a request `action` field shared by managed domains and regex filters.
pub fn parse_action(value: &str) -> Result<DomainAction, DomainError> {
    value.parse()
}

/// Parses a request `record_type` field: canonical record-type text such as
/// "AAAA", ignoring ASCII case.
pub fn parse_record_type(value: &str) -> Result<RecordType, DomainError> {
    value.parse()
}

/// Parses a request `block_mode` field: "nxdomain" or "nodata".
pub fn parse_block_mode(value: &str) -> Result<RecordTypeBlockMode, DomainError> {
    value.parse()
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateManagedDomainRequest {
    pub name: String,
    pub domain: String,
    pub action: String,
    pub group_id: Option<i64>,
    pub comment: Option<String>,
    pub enabled: Option<bool>,
    /// Removes the rule this many seconds after it is created, 60 to 2592000
    /// (30 days). Absent keeps it until it is deleted.
    pub expires_in_secs: Option<u64>,
    /// Scopes the rule to one DNS record type, as canonical text ("AAAA");
    /// absent keeps it type-agnostic.
    pub record_type: Option<String>,
    /// The answer a record-type-scoped deny gives, "nodata" (the default)
    /// or "nxdomain". Requires `record_type`.
    pub block_mode: Option<String>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpdateManagedDomainRequest {
    pub name: Option<String>,
    pub domain: Option<String>,
    pub action: Option<String>,
    pub group_id: Option<i64>,
    /// Absent keeps the comment; `null` clears it.
    #[serde(default, deserialize_with = "crate::dto::source_common::double_option")]
    pub comment: Option<Option<String>>,
    pub enabled: Option<bool>,
    /// Absent keeps the record-type scope; `null` clears it, making the rule
    /// type-agnostic again.
    #[serde(default, deserialize_with = "crate::dto::source_common::double_option")]
    pub record_type: Option<Option<String>>,
    /// Absent keeps the mode; `null` clears it, leaving a scoped deny at its
    /// NODATA default.
    #[serde(default, deserialize_with = "crate::dto::source_common::double_option")]
    pub block_mode: Option<Option<String>>,
}

#[derive(Deserialize, Debug, IntoParams)]
pub struct ManagedDomainGroupQuery {
    /// Groups per page, 1 to 1000; default 100.
    #[serde(default = "default_limit")]
    pub limit: u32,
    #[serde(default)]
    pub offset: u32,
    /// Keeps only the groups whose name — or any of whose domains — contains
    /// this text, ignoring ASCII case; `total` then counts the matching
    /// groups. Blank means no filter.
    #[serde(default)]
    pub search: Option<String>,
}

#[derive(Serialize, Clone, Debug, ToSchema)]
pub struct GroupDivergenceResponse {
    /// `true` when the group's rules disagree on the field, so the value
    /// reported alongside it is `null` and no rule shares it. The dashboard
    /// leaves a divergent field alone when saving the group.
    pub action: bool,
    pub enabled: bool,
    pub comment: bool,
    pub record_type: bool,
    pub block_mode: bool,
    pub expires_at: bool,
}

impl From<GroupDivergence> for GroupDivergenceResponse {
    fn from(d: GroupDivergence) -> Self {
        Self {
            action: d.action,
            enabled: d.enabled,
            comment: d.comment,
            record_type: d.record_type,
            block_mode: d.block_mode,
            expires_at: d.expires_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ManagedDomainGroupResponse {
    /// The name every rule of the group shares.
    pub name: String,
    pub group_id: i64,
    /// How many rules the name owns in the group.
    pub rule_count: i64,
    /// Every domain the group's rules hold, sorted.
    pub domains: Vec<String>,
    /// What every rule shares; `null` when they disagree (see `divergence`),
    /// and the dashboard then offers no single value to edit.
    #[schema(value_type = Option<String>)]
    pub action: Option<&'static str>,
    pub enabled: Option<bool>,
    pub comment: Option<String>,
    pub record_type: Option<String>,
    pub block_mode: Option<String>,
    /// When the rules expire together; `null` when they disagree or never
    /// expire.
    pub expires_at: Option<String>,
    /// The service the group's rules block, when every rule shares one;
    /// `null` for hand-written rules.
    pub service_id: Option<String>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub divergence: GroupDivergenceResponse,
}

impl ManagedDomainGroupResponse {
    pub fn from_group(g: ManagedDomainGroup) -> Self {
        Self {
            name: g.name,
            group_id: g.group_id,
            rule_count: g.rule_count,
            domains: g.domains,
            action: g.action.map(|a| a.to_str()),
            enabled: g.enabled,
            comment: g.comment,
            record_type: g.record_type.map(|t| t.as_str().to_string()),
            block_mode: g.block_mode.map(|m| m.to_str().to_string()),
            expires_at: g.expires_at,
            service_id: g.service_id,
            created_at: g.created_at,
            updated_at: g.updated_at,
            divergence: g.divergence.into(),
        }
    }
}

#[derive(Serialize, Debug, ToSchema)]
pub struct PaginatedManagedDomainGroups {
    pub data: Vec<ManagedDomainGroupResponse>,
    /// Every group — one per name and group — across all pages.
    pub total: u64,
    /// Page size applied: the requested `limit`, clamped to 1..=1000.
    pub limit: u32,
    pub offset: u32,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpdateManagedDomainGroupRequest {
    /// The name whose rules the update reaches.
    pub name: String,
    /// The group the rules are in now.
    pub group_id: i64,
    /// Sets the enabled state of every rule of the group.
    pub enabled: Option<bool>,
    /// Moves every rule of the group to another group. At least one of
    /// `enabled` and `target_group_id` must be sent.
    pub target_group_id: Option<i64>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct SaveManagedDomainGroupRequest {
    /// The name the rules are saved under; creating it names every added rule
    /// after it.
    pub name: String,
    pub group_id: i64,
    /// The name's desired domain set. Domains already under the name are
    /// kept, the others are added, and the ones missing from the set are
    /// deleted.
    pub domains: Vec<String>,
    /// Applies to every domain of the set; absent leaves each rule's own.
    pub action: Option<String>,
    pub enabled: Option<bool>,
    /// Absent keeps the comment; `null` clears it on every rule.
    #[serde(default, deserialize_with = "crate::dto::source_common::double_option")]
    pub comment: Option<Option<String>>,
    /// Absent keeps the record-type scope; `null` clears it, making every
    /// rule type-agnostic again.
    #[serde(default, deserialize_with = "crate::dto::source_common::double_option")]
    pub record_type: Option<Option<String>>,
    /// Absent keeps the mode; `null` clears it, leaving a scoped deny at its
    /// NODATA default. Requires `record_type` when set.
    #[serde(default, deserialize_with = "crate::dto::source_common::double_option")]
    pub block_mode: Option<Option<String>>,
}

#[derive(Serialize, Debug, ToSchema)]
pub struct GroupSaveEntryResponse {
    /// The domain as stored: trimmed and lowercased.
    pub domain: String,
    /// What became of the domain: `kept` (it was already under the name),
    /// `added` (a rule for it was created), `conflict` (another rule in the
    /// group holds it) or `invalid` (the domain is not valid).
    #[schema(value_type = String)]
    pub status: &'static str,
    /// What the conflict or invalid domain means, when it is one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl GroupSaveEntryResponse {
    pub fn from_result((domain, outcome): (String, GroupSaveOutcome)) -> Self {
        let (status, error) = match outcome {
            GroupSaveOutcome::Kept => ("kept", None),
            GroupSaveOutcome::Added => ("added", None),
            GroupSaveOutcome::Conflict(message) => ("conflict", Some(message)),
            GroupSaveOutcome::Invalid(message) => ("invalid", Some(message)),
        };
        Self {
            domain,
            status,
            error,
        }
    }
}

#[derive(Serialize, Debug, ToSchema)]
pub struct SaveManagedDomainGroupResponse {
    /// One entry per domain the save asked for.
    pub results: Vec<GroupSaveEntryResponse>,
    /// The domains that left the set, deleted with it.
    pub removed: Vec<String>,
    /// How many kept rules the saved fields changed.
    pub updated: u64,
}

#[derive(Serialize, Debug, ToSchema)]
pub struct UpdateManagedDomainGroupResponse {
    /// How many rules of the group the update changed.
    pub changed: u64,
}

#[derive(Serialize, Debug, ToSchema)]
pub struct DeleteManagedDomainGroupResponse {
    /// How many rules of the group were deleted.
    pub deleted: u64,
}

#[derive(Deserialize, Debug, IntoParams)]
pub struct DeleteManagedDomainGroupQuery {
    /// The name whose rules to delete.
    pub name: String,
    /// The group the rules are in.
    pub group_id: i64,
}

/// Domains to add as permanent rules that share an action, a group, a
/// comment and an enabled state.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct BulkCreateManagedDomainsRequest {
    /// 1 to 10000 exact domains or `*.` wildcards. Each becomes a rule named
    /// after its domain, or `<domain> (<action>)` when the group already has
    /// a rule by that name.
    pub domains: Vec<String>,
    pub action: String,
    pub group_id: Option<i64>,
    pub comment: Option<String>,
    pub enabled: Option<bool>,
    /// Names every rule the same, making the domains one rule's domain set.
    /// Absent names each rule after its domain.
    pub name: Option<String>,
    /// Scopes every rule to one DNS record type, as canonical text ("AAAA");
    /// absent keeps them type-agnostic.
    pub record_type: Option<String>,
    /// The answer a record-type-scoped deny gives, "nodata" (the default)
    /// or "nxdomain". Requires `record_type`.
    pub block_mode: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum BulkEntryStatus {
    /// A rule was created.
    Added,
    /// The group already has a permanent rule for the domain with the same
    /// action, enabled state and record type, or another rule already holds
    /// the domain — the rule's name and domain, or the domain and record type,
    /// are taken. With an `error`, saying which names were tried.
    Existing,
    /// The domain is not valid; `error` says why.
    Invalid,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct BulkEntryResponse {
    /// The domain as stored: trimmed and lowercased.
    pub domain: String,
    pub status: BulkEntryStatus,
    /// Why the entry is `invalid`, or the name clash that kept it `existing`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl BulkEntryResponse {
    pub fn from_result(result: BulkEntryResult) -> Self {
        let (status, error) = match result.outcome {
            Ok(CreateManyOutcome::Created(_)) => (BulkEntryStatus::Added, None),
            Ok(CreateManyOutcome::AlreadyPresent) => (BulkEntryStatus::Existing, None),
            Ok(CreateManyOutcome::NameTaken(names)) => {
                let quoted: Vec<String> = names.iter().map(|n| format!("'{n}'")).collect();
                // A clash is the name key or the domain-and-record-type key,
                // so the message covers both.
                let message = match quoted.as_slice() {
                    [one] => format!(
                        "Another rule in this group already covers this domain or takes the name {one}"
                    ),
                    _ => format!(
                        "Other rules in this group already cover this domain or take the names {}",
                        quoted.join(" and ")
                    ),
                };
                (BulkEntryStatus::Existing, Some(message))
            }
            Err(e) => (BulkEntryStatus::Invalid, Some(e.to_string())),
        };
        Self {
            domain: result.domain,
            status,
            error,
        }
    }
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct BulkCreateManagedDomainsResponse {
    /// One result per requested domain, in request order.
    pub results: Vec<BulkEntryResponse>,
}
