use crate::persistence::shared::{
    contains_pattern, db_err, is_fk_violation, is_unique_violation, parse_db_action, sql_now,
    sql_ts,
};
use async_trait::async_trait;
use chrono::Utc;
use ferrous_dns_application::ports::{
    BulkManagedDomain, CreateManyOutcome, ManagedDomainRepository, ManagedDomainUpdate,
    NewManagedDomain,
};
use ferrous_dns_domain::{DomainError, ManagedDomain};
use sqlx::{AssertSqlSafe, Sqlite, SqlitePool, Transaction};
use std::collections::{hash_map::Entry, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tracing::instrument;

type ManagedDomainRow = (
    i64,
    String,
    String,
    String,
    i64,
    Option<String>,
    bool,
    Option<String>,
    String,
    String,
    Option<String>,
);

const COLUMNS: &str =
    "id, name, domain, action, group_id, comment, enabled, service_id, created_at, updated_at, expires_at";

/// A permanent rule as `create_many` compares it: lowercased domain, action
/// and enabled state.
type HeldRule = (String, &'static str, bool);

pub struct SqliteManagedDomainRepository {
    pool: SqlitePool,
}

impl SqliteManagedDomainRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    fn row_to_domain(row: ManagedDomainRow) -> ManagedDomain {
        let (
            id,
            name,
            domain,
            action,
            group_id,
            comment,
            enabled,
            service_id,
            created_at,
            updated_at,
            expires_at,
        ) = row;
        ManagedDomain {
            id: Some(id),
            name: Arc::from(name.as_str()),
            domain: Arc::from(domain.as_str()),
            action: parse_db_action(&action),
            group_id,
            comment: comment.map(|s| Arc::from(s.as_str())),
            enabled,
            service_id: service_id.map(|s| Arc::from(s.as_str())),
            created_at: Some(created_at),
            updated_at: Some(updated_at),
            expires_at,
        }
    }
}

/// The stored expiry `expires_in` from now.
fn expiry_after(expires_in: Duration) -> Result<String, DomainError> {
    chrono::Duration::from_std(expires_in)
        .ok()
        .and_then(|d| Utc::now().checked_add_signed(d))
        .map(sql_ts)
        .ok_or_else(|| DomainError::InvalidManagedDomain("Expiry is out of range".to_string()))
}

/// The permanent rules written for `group_id` by hand. A temporary rule does
/// not stand in for a permanent one, and a blocked service's rule goes away
/// when the service is unblocked.
async fn held_rules(
    tx: &mut Transaction<'_, Sqlite>,
    group_id: i64,
) -> Result<HashSet<HeldRule>, DomainError> {
    let rows: Vec<(String, String, bool)> = sqlx::query_as(
        "SELECT domain, action, enabled FROM managed_domains
         WHERE group_id = ? AND expires_at IS NULL AND service_id IS NULL",
    )
    .bind(group_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err("Failed to read managed domains for bulk create"))?;
    Ok(rows
        .into_iter()
        .map(|(domain, action, enabled)| {
            (
                domain.to_ascii_lowercase(),
                parse_db_action(&action).to_str(),
                enabled,
            )
        })
        .collect())
}

/// Inserts `rule` under `name`, or returns `None` when the group already has
/// a rule by that name.
async fn insert_unless_named(
    tx: &mut Transaction<'_, Sqlite>,
    rule: &NewManagedDomain,
    name: &str,
    now: &str,
    expires_at: Option<&str>,
) -> Result<Option<ManagedDomainRow>, DomainError> {
    sqlx::query_as::<_, ManagedDomainRow>(AssertSqlSafe(format!(
        "INSERT INTO managed_domains (name, domain, action, group_id, comment, enabled, created_at, updated_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (name, group_id) DO NOTHING
         RETURNING {COLUMNS}"
    )))
    .bind(name)
    .bind(&rule.domain)
    .bind(rule.action.to_str())
    .bind(rule.group_id)
    .bind(&rule.comment)
    .bind(rule.enabled)
    .bind(now)
    .bind(now)
    .bind(expires_at)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| {
        if is_fk_violation(&e) {
            DomainError::GroupNotFound(rule.group_id)
        } else {
            db_err("Failed to bulk create managed domain")(e)
        }
    })
}

#[async_trait]
impl ManagedDomainRepository for SqliteManagedDomainRepository {
    #[instrument(skip(self))]
    async fn create(&self, new: NewManagedDomain) -> Result<ManagedDomain, DomainError> {
        let NewManagedDomain {
            name,
            domain,
            action,
            group_id,
            comment,
            enabled,
            expires_in,
        } = new;
        let now = sql_now();
        let expires_at = expires_in.map(expiry_after).transpose()?;

        let row = sqlx::query_as::<_, ManagedDomainRow>(AssertSqlSafe(format!(
            "INSERT INTO managed_domains (name, domain, action, group_id, comment, enabled, created_at, updated_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
             RETURNING {COLUMNS}"
        )))
        .bind(&name)
        .bind(&domain)
        .bind(action.to_str())
        .bind(group_id)
        .bind(&comment)
        .bind(enabled)
        .bind(&now)
        .bind(&now)
        .bind(&expires_at)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| {
            if is_unique_violation(&e) {
                DomainError::AlreadyExists(format!(
                    "Managed domain '{name}' already exists in group {group_id}"
                ))
            } else if is_fk_violation(&e) {
                DomainError::GroupNotFound(group_id)
            } else {
                db_err("Failed to create managed domain")(e)
            }
        })?;

        Ok(Self::row_to_domain(row))
    }

    #[instrument(skip(self, entries), fields(count = entries.len()))]
    async fn create_many(
        &self,
        entries: Vec<BulkManagedDomain>,
    ) -> Result<Vec<CreateManyOutcome>, DomainError> {
        let now = sql_now();
        // IMMEDIATE takes the write lock up front, waiting out the busy
        // timeout: a deferred transaction that reads first cannot wait for it
        // when its first write upgrades the lock.
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(db_err("Failed to begin transaction for bulk create"))?;

        let mut held: HashMap<i64, HashSet<HeldRule>> = HashMap::new();
        let mut outcomes = Vec::with_capacity(entries.len());
        for BulkManagedDomain {
            rule,
            fallback_name,
        } in &entries
        {
            let rules = match held.entry(rule.group_id) {
                Entry::Occupied(rules) => rules.into_mut(),
                Entry::Vacant(slot) => slot.insert(held_rules(&mut tx, rule.group_id).await?),
            };
            let key = (
                rule.domain.to_ascii_lowercase(),
                rule.action.to_str(),
                rule.enabled,
            );
            if rules.contains(&key) {
                outcomes.push(CreateManyOutcome::AlreadyPresent);
                continue;
            }

            let expires_at = rule.expires_in.map(expiry_after).transpose()?;
            let names: Vec<&str> = std::iter::once(rule.name.as_str())
                .chain(fallback_name.as_deref())
                .collect();
            let mut created = None;
            for name in &names {
                created =
                    insert_unless_named(&mut tx, rule, name, &now, expires_at.as_deref()).await?;
                if created.is_some() {
                    break;
                }
            }
            match created {
                Some(row) => {
                    if expires_at.is_none() {
                        rules.insert(key);
                    }
                    outcomes.push(CreateManyOutcome::Created(Self::row_to_domain(row)));
                }
                None => outcomes.push(CreateManyOutcome::NameTaken(
                    names.into_iter().map(String::from).collect(),
                )),
            }
        }

        tx.commit()
            .await
            .map_err(db_err("Failed to commit bulk create transaction"))?;

        Ok(outcomes)
    }

    #[instrument(skip(self))]
    async fn get_by_id(&self, id: i64) -> Result<Option<ManagedDomain>, DomainError> {
        let row = sqlx::query_as::<_, ManagedDomainRow>(AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM managed_domains WHERE id = ?"
        )))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err("Failed to query managed domain by id"))?;

        Ok(row.map(Self::row_to_domain))
    }

    #[instrument(skip(self))]
    async fn get_all(&self) -> Result<Vec<ManagedDomain>, DomainError> {
        let rows = sqlx::query_as::<_, ManagedDomainRow>(AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM managed_domains ORDER BY name ASC"
        )))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to query all managed domains"))?;

        Ok(rows.into_iter().map(Self::row_to_domain).collect())
    }

    #[instrument(skip(self))]
    async fn get_all_paged(
        &self,
        limit: u32,
        offset: u32,
        search: Option<&str>,
    ) -> Result<(Vec<ManagedDomain>, u64), DomainError> {
        let pattern = search.map(contains_pattern);
        // Static SQL either way; the search only ever reaches the query as a bind.
        let where_clause = if pattern.is_some() {
            " WHERE name LIKE ? ESCAPE '\\' OR domain LIKE ? ESCAPE '\\'"
        } else {
            ""
        };

        let count_sql = format!("SELECT COUNT(*) FROM managed_domains{where_clause}");
        let mut count_query = sqlx::query_as::<_, (i64,)>(AssertSqlSafe(count_sql));
        if let Some(pattern) = &pattern {
            count_query = count_query.bind(pattern).bind(pattern);
        }
        let count_row = count_query
            .fetch_one(&self.pool)
            .await
            .map_err(db_err("Failed to count managed domains"))?;
        let total = count_row.0 as u64;

        // A name is unique only within its group, so the group breaks ties and
        // every page boundary falls in the same place on every request.
        let page_sql = format!(
            "SELECT {COLUMNS}
             FROM managed_domains{where_clause} ORDER BY name ASC, group_id ASC LIMIT ? OFFSET ?"
        );
        let mut page_query = sqlx::query_as::<_, ManagedDomainRow>(AssertSqlSafe(page_sql));
        if let Some(pattern) = &pattern {
            page_query = page_query.bind(pattern).bind(pattern);
        }
        let rows = page_query
            .bind(i64::from(limit))
            .bind(i64::from(offset))
            .fetch_all(&self.pool)
            .await
            .map_err(db_err("Failed to query managed domains paged"))?;

        Ok((rows.into_iter().map(Self::row_to_domain).collect(), total))
    }

    #[instrument(skip(self))]
    async fn update(
        &self,
        id: i64,
        update: ManagedDomainUpdate,
    ) -> Result<ManagedDomain, DomainError> {
        let ManagedDomainUpdate {
            name,
            domain,
            action,
            group_id,
            comment,
            enabled,
        } = update;
        let replace_comment = comment.is_some();
        let comment = comment.flatten();
        let row = sqlx::query_as::<_, ManagedDomainRow>(AssertSqlSafe(format!(
            "UPDATE managed_domains
             SET name = COALESCE(?, name),
                 domain = COALESCE(?, domain),
                 action = COALESCE(?, action),
                 group_id = COALESCE(?, group_id),
                 comment = CASE WHEN ? THEN ? ELSE comment END,
                 enabled = COALESCE(?, enabled),
                 updated_at = ?
             WHERE id = ?
             RETURNING {COLUMNS}"
        )))
        .bind(&name)
        .bind(&domain)
        .bind(action.map(|a| a.to_str()))
        .bind(group_id)
        .bind(replace_comment)
        .bind(&comment)
        .bind(enabled)
        .bind(sql_now())
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| {
            if is_unique_violation(&e) {
                DomainError::AlreadyExists(format!(
                    "Managed domain '{}' already exists in the target group",
                    name.as_deref().unwrap_or_default()
                ))
            } else if let Some(gid) = group_id.filter(|_| is_fk_violation(&e)) {
                DomainError::GroupNotFound(gid)
            } else {
                db_err("Failed to update managed domain")(e)
            }
        })?;

        row.map(Self::row_to_domain)
            .ok_or(DomainError::ManagedDomainNotFound(id))
    }

    #[instrument(skip(self))]
    async fn delete(&self, id: i64) -> Result<(), DomainError> {
        let result = sqlx::query("DELETE FROM managed_domains WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to delete managed domain"))?;

        if result.rows_affected() == 0 {
            return Err(DomainError::ManagedDomainNotFound(id));
        }

        Ok(())
    }

    #[instrument(skip(self))]
    async fn delete_expired(&self) -> Result<u64, DomainError> {
        let result = sqlx::query("DELETE FROM managed_domains WHERE expires_at <= ?")
            .bind(sql_now())
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to delete expired managed domains"))?;

        Ok(result.rows_affected())
    }

    #[instrument(skip(self, domains))]
    async fn bulk_create_for_service(
        &self,
        service_id: &str,
        group_id: i64,
        domains: Vec<(String, String)>,
    ) -> Result<usize, DomainError> {
        let now = sql_now();
        let mut count = 0usize;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(db_err("Failed to begin transaction for bulk create"))?;

        for (name, domain) in &domains {
            let result = sqlx::query(
                "INSERT OR IGNORE INTO managed_domains
                 (name, domain, action, group_id, comment, enabled, service_id, created_at, updated_at)
                 VALUES (?, ?, 'deny', ?, NULL, 1, ?, ?, ?)",
            )
            .bind(name)
            .bind(domain)
            .bind(group_id)
            .bind(service_id)
            .bind(&now)
            .bind(&now)
            .execute(&mut *tx)
            .await
            .map_err(db_err("Failed to bulk create managed domain"))?;

            if result.rows_affected() > 0 {
                count += 1;
            }
        }

        tx.commit()
            .await
            .map_err(db_err("Failed to commit bulk create transaction"))?;

        Ok(count)
    }

    #[instrument(skip(self))]
    async fn delete_by_service(&self, service_id: &str, group_id: i64) -> Result<u64, DomainError> {
        let result =
            sqlx::query("DELETE FROM managed_domains WHERE service_id = ? AND group_id = ?")
                .bind(service_id)
                .bind(group_id)
                .execute(&self.pool)
                .await
                .map_err(db_err("Failed to delete managed domains by service"))?;

        Ok(result.rows_affected())
    }

    #[instrument(skip(self))]
    async fn delete_all_by_service(&self, service_id: &str) -> Result<u64, DomainError> {
        let result = sqlx::query("DELETE FROM managed_domains WHERE service_id = ?")
            .bind(service_id)
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to delete all managed domains by service"))?;

        Ok(result.rows_affected())
    }
}
