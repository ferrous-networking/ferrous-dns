use crate::RecordType;
use crate::errors::domain_error::DomainError;
use crate::value_objects::validators::exceeds_chars;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;

/// Shortest expiry a temporary managed domain may carry.
pub const MIN_MANAGED_DOMAIN_EXPIRY: Duration = Duration::from_secs(60);
/// Longest expiry a temporary managed domain may carry: 30 days.
pub const MAX_MANAGED_DOMAIN_EXPIRY: Duration = Duration::from_secs(30 * 24 * 3600);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DomainAction {
    Allow,
    Deny,
}

impl DomainAction {
    pub fn to_str(&self) -> &'static str {
        match self {
            DomainAction::Allow => "allow",
            DomainAction::Deny => "deny",
        }
    }
}

impl std::str::FromStr for DomainAction {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "allow" => Ok(DomainAction::Allow),
            "deny" => Ok(DomainAction::Deny),
            other => Err(DomainError::InvalidInput(format!(
                "invalid action '{other}': expected 'allow' or 'deny'"
            ))),
        }
    }
}

/// The answer a record-type-scoped deny gives: `NOERROR` with an empty answer
/// section (`NODATA`), or `NXDOMAIN`. A type-agnostic deny keeps the global
/// `[blocking].block_mode` instead, and an allow never answers with one.
///
/// `NODATA` is the default: `NXDOMAIN` says the whole name does not exist, so
/// a cache in between could drop the sibling `A` answer too (RFC 2308 §5),
/// while `NODATA` only empties the answer section of the queried type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecordTypeBlockMode {
    #[default]
    NoData,
    Nxdomain,
}

impl RecordTypeBlockMode {
    pub fn to_str(&self) -> &'static str {
        match self {
            RecordTypeBlockMode::Nxdomain => "nxdomain",
            RecordTypeBlockMode::NoData => "nodata",
        }
    }

    /// The response code the query log records for a block answered with this
    /// mode.
    pub fn response_status(&self) -> &'static str {
        match self {
            RecordTypeBlockMode::Nxdomain => "NXDOMAIN",
            RecordTypeBlockMode::NoData => "NODATA",
        }
    }
}

impl std::str::FromStr for RecordTypeBlockMode {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "nxdomain" => Ok(RecordTypeBlockMode::Nxdomain),
            "nodata" => Ok(RecordTypeBlockMode::NoData),
            other => Err(DomainError::InvalidInput(format!(
                "invalid block mode '{other}': expected 'nxdomain' or 'nodata'"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedDomain {
    pub id: Option<i64>,
    pub name: Arc<str>,
    pub domain: Arc<str>,
    pub action: DomainAction,
    pub group_id: i64,
    pub comment: Option<Arc<str>>,
    pub enabled: bool,
    pub service_id: Option<Arc<str>>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    /// When the rule stops applying and is removed; `None` for a rule that
    /// never expires.
    pub expires_at: Option<String>,
    /// Restricts the rule to a single DNS record type: a deny matches only
    /// queries of this type, so a `*.example.com` deny on AAAA leaves A and
    /// every other type resolved. `None` keeps the rule type-agnostic.
    pub record_type: Option<RecordType>,
    /// The answer a record-type-scoped deny gives; `None` defaults to
    /// [`RecordTypeBlockMode::NoData`]. Only meaningful with `record_type`.
    pub block_mode: Option<RecordTypeBlockMode>,
}

impl ManagedDomain {
    pub fn validate_name(name: &str) -> Result<(), String> {
        if name.is_empty() {
            return Err("Managed domain name cannot be empty".to_string());
        }
        if exceeds_chars(name, 200) {
            return Err("Managed domain name cannot exceed 200 characters".to_string());
        }
        Ok(())
    }

    pub fn validate_domain(domain: &str) -> Result<(), String> {
        if domain.is_empty() {
            return Err("Domain cannot be empty".to_string());
        }
        if domain.len() > 253 {
            return Err("Domain cannot exceed 253 characters".to_string());
        }

        if domain.contains('*') && !domain.starts_with("*.") {
            return Err("Wildcard must be a prefix: use '*.example.com' format".to_string());
        }

        let check = domain.strip_prefix("*.").unwrap_or(domain);
        if check.is_empty() || check.starts_with('.') || check.contains("..") {
            return Err("Domain cannot contain an empty label".to_string());
        }

        let valid = check
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_');
        if !valid {
            return Err(
                "Domain contains invalid characters (only alphanumeric, hyphens, dots and underscores are allowed)".to_string(),
            );
        }
        Ok(())
    }

    pub fn validate_expiry(expires_in: Duration) -> Result<(), String> {
        if !(MIN_MANAGED_DOMAIN_EXPIRY..=MAX_MANAGED_DOMAIN_EXPIRY).contains(&expires_in) {
            return Err(format!(
                "Expiry must be between {} and {} seconds",
                MIN_MANAGED_DOMAIN_EXPIRY.as_secs(),
                MAX_MANAGED_DOMAIN_EXPIRY.as_secs()
            ));
        }
        Ok(())
    }

    /// The record-type fields as a whole: a block mode answers a deny scoped
    /// to one record type, so it needs a record type to scope it to. A
    /// type-agnostic deny keeps the global `[blocking].block_mode`.
    pub fn validate_rule_fields(
        record_type: Option<RecordType>,
        block_mode: Option<RecordTypeBlockMode>,
    ) -> Result<(), String> {
        if block_mode.is_some() && record_type.is_none() {
            return Err("Block mode requires a record type".to_string());
        }
        Ok(())
    }

    /// The name a rule takes when its domain is already a rule name in its
    /// group, as when the rule allows a domain that a rule named after it
    /// denies.
    pub fn fallback_name(domain: &str, action: DomainAction) -> String {
        format!("{domain} ({})", action.to_str())
    }
}

/// Which fields the rules one name owns in one group disagree on. A group is
/// uniform when every rule carries the same value — including the same
/// absence — and only a direct API write can make one diverge.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupDivergence {
    pub action: bool,
    pub enabled: bool,
    pub comment: bool,
    pub record_type: bool,
    pub block_mode: bool,
    pub expires_at: bool,
}

impl GroupDivergence {
    /// Any field of the group's rules differs from its siblings'.
    pub fn any(&self) -> bool {
        self.action
            || self.enabled
            || self.comment
            || self.record_type
            || self.block_mode
            || self.expires_at
    }
}

/// One name's rules in one group, as one row: however many domains the name
/// owns, the group answers for the whole set at once. A field every rule
/// shares carries its value; a field they disagree on is `None` and named in
/// [`Self::divergence`], so a save can leave it alone instead of flattening
/// it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedDomainGroup {
    pub name: String,
    pub group_id: i64,
    pub rule_count: i64,
    pub domains: Vec<String>,
    pub action: Option<DomainAction>,
    pub enabled: Option<bool>,
    pub comment: Option<String>,
    pub record_type: Option<RecordType>,
    pub block_mode: Option<RecordTypeBlockMode>,
    pub expires_at: Option<String>,
    /// The service the group's rules block, when every rule shares one;
    /// `null` for hand-written rules or a mixed group.
    pub service_id: Option<String>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub divergence: GroupDivergence,
}
