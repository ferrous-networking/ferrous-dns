//! What the blocklist and allowlist source stores share, whichever backend: the
//! tables each kind lives in and the record both read into.

use super::mappers::StoredTime;
use ferrous_dns_application::ports::ListSourceKind;
use ferrous_dns_domain::{BlocklistSource, DomainError, ListSyncStatus, WhitelistSource};
use std::sync::Arc;

pub(crate) struct SourceTables {
    pub sources: &'static str,
    pub groups: &'static str,
    /// Capitalized list kind used in user-facing messages.
    pub label: &'static str,
    pub not_found: fn(i64) -> DomainError,
}

pub(crate) static BLOCKLIST: SourceTables = SourceTables {
    sources: "blocklist_sources",
    groups: "blocklist_source_groups",
    label: "Blocklist",
    not_found: DomainError::BlocklistSourceNotFound,
};

pub(crate) static WHITELIST: SourceTables = SourceTables {
    sources: "whitelist_sources",
    groups: "whitelist_source_groups",
    label: "Whitelist",
    not_found: DomainError::WhitelistSourceNotFound,
};

/// The tables `kind` lives in.
pub(crate) fn tables(kind: ListSourceKind) -> &'static SourceTables {
    match kind {
        ListSourceKind::Blocklist => &BLOCKLIST,
        ListSourceKind::Allowlist => &WHITELIST,
    }
}

/// Field set shared by `BlocklistSource` and `WhitelistSource`.
pub(crate) struct SourceRecord {
    pub id: i64,
    pub name: Arc<str>,
    pub url: Option<Arc<str>>,
    pub group_ids: Vec<i64>,
    pub comment: Option<Arc<str>>,
    pub enabled: bool,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub last_synced_at: Option<String>,
    pub last_status: Option<ListSyncStatus>,
}

#[derive(sqlx::FromRow)]
pub(crate) struct SourceRow<T> {
    pub id: i64,
    pub name: String,
    pub url: Option<String>,
    pub comment: Option<String>,
    pub enabled: bool,
    pub created_at: Option<T>,
    pub updated_at: Option<T>,
    pub last_synced_at: Option<T>,
    pub last_status: Option<i64>,
}

pub(crate) const SOURCE_COLUMNS: &str =
    "id, name, url, comment, enabled, created_at, updated_at, last_synced_at, last_status";

pub(crate) fn record<T: StoredTime>(
    SourceRow {
        id,
        name,
        url,
        comment,
        enabled,
        created_at,
        updated_at,
        last_synced_at,
        last_status,
    }: SourceRow<T>,
    group_ids: Vec<i64>,
) -> SourceRecord {
    SourceRecord {
        id,
        name: Arc::from(name),
        url: url.map(Arc::from),
        group_ids,
        comment: comment.map(Arc::from),
        enabled,
        created_at: created_at.map(StoredTime::into_text),
        updated_at: updated_at.map(StoredTime::into_text),
        last_synced_at: last_synced_at.map(StoredTime::into_rfc3339),
        last_status: last_status.and_then(ListSyncStatus::from_code),
    }
}

/// Canonical order matches what reads return; duplicates would violate the pivot's primary key.
pub(crate) fn normalize(mut group_ids: Vec<i64>) -> Vec<i64> {
    group_ids.sort_unstable();
    group_ids.dedup();
    group_ids
}

impl From<SourceRecord> for BlocklistSource {
    fn from(r: SourceRecord) -> Self {
        Self {
            id: Some(r.id),
            name: r.name,
            url: r.url,
            group_ids: r.group_ids,
            comment: r.comment,
            enabled: r.enabled,
            created_at: r.created_at,
            updated_at: r.updated_at,
            last_synced_at: r.last_synced_at,
            last_status: r.last_status,
        }
    }
}

impl From<SourceRecord> for WhitelistSource {
    fn from(r: SourceRecord) -> Self {
        Self {
            id: Some(r.id),
            name: r.name,
            url: r.url,
            group_ids: r.group_ids,
            comment: r.comment,
            enabled: r.enabled,
            created_at: r.created_at,
            updated_at: r.updated_at,
            last_synced_at: r.last_synced_at,
            last_status: r.last_status,
        }
    }
}
