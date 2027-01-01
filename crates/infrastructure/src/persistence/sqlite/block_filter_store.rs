//! What the block filter reads and records, from SQLite.

use crate::persistence::shared::list_sources;
use crate::persistence::shared::mappers::{
    AllowlistAssignmentRow, ENABLED_LIST_SOURCE_COLUMNS, EnabledListSourceRow, FilterRuleRow,
    GroupMatchRow, ListAssignmentRow, MANAGED_DOMAIN_RULE_COLUMNS, ManagedFilterRuleRow,
    REGEX_FILTER_RULE_COLUMNS, row_to_allowlist_assignment, row_to_enabled_list_source,
    row_to_filter_rule, row_to_group_match, row_to_list_assignment, row_to_managed_filter_rule,
};
use crate::persistence::shared::{db_err, rfc3339, sql_ts};
use async_trait::async_trait;
use ferrous_dns_application::ports::{
    AllowlistAssignment, BlockFilterRuleSource, ClientGroupAssignments, EnabledListSource,
    FilterRuleRecord, GroupMatch, ListAssignment, ListSourceKind, ListSyncStatusStore,
};
use ferrous_dns_domain::{DomainError, ListSyncStatus};
use jiff::Timestamp;
use sqlx::{AssertSqlSafe, SqlitePool};

pub struct SqliteBlockFilterStore {
    pool: SqlitePool,
}

impl SqliteBlockFilterStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl BlockFilterRuleSource for SqliteBlockFilterStore {
    async fn enabled_blocklist_sources(&self) -> Result<Vec<EnabledListSource>, DomainError> {
        let rows: Vec<EnabledListSourceRow> = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT {ENABLED_LIST_SOURCE_COLUMNS} FROM blocklist_sources WHERE enabled = 1 ORDER BY id"
        )))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to load blocklist sources"))?;
        Ok(rows.into_iter().map(row_to_enabled_list_source).collect())
    }

    async fn blocklist_assignments(&self) -> Result<Vec<ListAssignment>, DomainError> {
        let rows: Vec<ListAssignmentRow> = sqlx::query_as(
            "SELECT bsg.source_id, bsg.group_id
             FROM blocklist_source_groups bsg
             JOIN blocklist_sources bs ON bs.id = bsg.source_id
             WHERE bs.enabled = 1",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to load blocklist source groups"))?;
        Ok(rows.into_iter().map(row_to_list_assignment).collect())
    }

    async fn group_ids(&self) -> Result<Vec<i64>, DomainError> {
        sqlx::query_scalar("SELECT id FROM groups")
            .fetch_all(&self.pool)
            .await
            .map_err(db_err("Failed to load group ids"))
    }

    async fn manual_blocklist(&self) -> Result<Vec<String>, DomainError> {
        sqlx::query_scalar("SELECT domain FROM blocklist")
            .fetch_all(&self.pool)
            .await
            .map_err(db_err("Failed to load the manual blocklist"))
    }

    async fn active_managed_domains(
        &self,
        now: Timestamp,
    ) -> Result<Vec<FilterRuleRecord>, DomainError> {
        let rows: Vec<ManagedFilterRuleRow> = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT {MANAGED_DOMAIN_RULE_COLUMNS} FROM managed_domains
             WHERE enabled = 1 AND (expires_at IS NULL OR expires_at > ?)"
        )))
        .bind(sql_ts(now))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to load managed domains"))?;
        Ok(rows.into_iter().map(row_to_managed_filter_rule).collect())
    }

    async fn enabled_regex_filters(&self) -> Result<Vec<FilterRuleRecord>, DomainError> {
        let rows: Vec<FilterRuleRow> = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT {REGEX_FILTER_RULE_COLUMNS} FROM regex_filters WHERE enabled = 1"
        )))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to load regex filters"))?;
        Ok(rows.into_iter().map(row_to_filter_rule).collect())
    }

    async fn manual_allowlist(&self) -> Result<Vec<String>, DomainError> {
        sqlx::query_scalar("SELECT domain FROM whitelist")
            .fetch_all(&self.pool)
            .await
            .map_err(db_err("Failed to load the manual allowlist"))
    }

    async fn allowlist_assignments(&self) -> Result<Vec<AllowlistAssignment>, DomainError> {
        let rows: Vec<AllowlistAssignmentRow> = sqlx::query_as(
            "SELECT wsg.source_id, wsg.group_id, ws.url, ws.name
             FROM whitelist_source_groups wsg
             JOIN whitelist_sources ws ON ws.id = wsg.source_id
             WHERE ws.enabled = 1 AND ws.url IS NOT NULL",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to load allowlist sources"))?;
        Ok(rows.into_iter().map(row_to_allowlist_assignment).collect())
    }
}

#[async_trait]
impl ListSyncStatusStore for SqliteBlockFilterStore {
    async fn mark_synced(
        &self,
        kind: ListSourceKind,
        ids: &[i64],
        at: Timestamp,
    ) -> Result<(), DomainError> {
        if ids.is_empty() {
            return Ok(());
        }

        let placeholders = vec!["?"; ids.len()].join(",");
        let sql = format!(
            "UPDATE {} SET last_synced_at = ? WHERE id IN ({placeholders})",
            list_sources::tables(kind).sources
        );

        let mut query = sqlx::query(AssertSqlSafe(sql)).bind(rfc3339(at));
        for id in ids {
            query = query.bind(id);
        }

        query
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to record list sync timestamps"))?;
        Ok(())
    }

    async fn record_status(
        &self,
        kind: ListSourceKind,
        statuses: &[(i64, ListSyncStatus)],
    ) -> Result<(), DomainError> {
        let sql = format!(
            "UPDATE {} SET last_status = ? WHERE id = ?",
            list_sources::tables(kind).sources
        );
        for (id, status) in statuses {
            sqlx::query(AssertSqlSafe(sql.as_str()))
                .bind(status.code())
                .bind(id)
                .execute(&self.pool)
                .await
                .map_err(db_err("Failed to record list download status"))?;
        }
        Ok(())
    }
}

#[async_trait]
impl ClientGroupAssignments for SqliteBlockFilterStore {
    async fn client_ip_groups(&self) -> Result<Vec<GroupMatch>, DomainError> {
        let rows: Vec<GroupMatchRow> = sqlx::query_as(
            "SELECT c.ip_address AS key, c.group_id, g.enabled AS group_enabled
             FROM clients c LEFT JOIN groups g ON g.id = c.group_id
             WHERE c.group_id IS NOT NULL",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to load client groups"))?;
        Ok(rows.into_iter().map(row_to_group_match).collect())
    }

    async fn subnet_groups(&self) -> Result<Vec<GroupMatch>, DomainError> {
        let rows: Vec<GroupMatchRow> = sqlx::query_as(
            "SELECT s.subnet_cidr AS key, s.group_id, g.enabled AS group_enabled
             FROM client_subnets s LEFT JOIN groups g ON g.id = s.group_id
             ORDER BY s.id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to load subnet groups"))?;
        Ok(rows.into_iter().map(row_to_group_match).collect())
    }

    async fn doh_id_groups(&self) -> Result<Vec<GroupMatch>, DomainError> {
        let rows: Vec<GroupMatchRow> = sqlx::query_as(
            "SELECT d.client_id AS key, d.group_id, g.enabled AS group_enabled
             FROM doh_ids d LEFT JOIN groups g ON g.id = d.group_id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to load DoH ID groups"))?;
        Ok(rows.into_iter().map(row_to_group_match).collect())
    }
}
