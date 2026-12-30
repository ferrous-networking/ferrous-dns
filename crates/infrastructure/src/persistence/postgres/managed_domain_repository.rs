use crate::persistence::shared::managed_domains::{self, expiry_after, BulkCreateStore};
use crate::persistence::shared::mappers::{
    self, row_to_managed_domain, row_to_managed_domain_group, MANAGED_DOMAIN_COLUMNS,
    MANAGED_DOMAIN_GROUP_AGGREGATES,
};
use crate::persistence::shared::write_errors;
use crate::persistence::shared::{contains_pattern, db_err};
use async_trait::async_trait;
use ferrous_dns_application::ports::{
    BulkManagedDomain, CreateManyOutcome, GroupSaveUpdate, GroupSaveWrites,
    ManagedDomainRepository, ManagedDomainUpdate, NewManagedDomain,
};
use ferrous_dns_domain::{DomainError, ManagedDomain, ManagedDomainGroup};
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::{AssertSqlSafe, PgExecutor, PgPool, Postgres, Transaction};
use tracing::instrument;

type ManagedDomainRow = mappers::ManagedDomainRow<jiff_sqlx::Timestamp>;
type ManagedDomainGroupRow = mappers::ManagedDomainGroupRow<jiff_sqlx::Timestamp>;

pub struct PostgresManagedDomainRepository {
    pool: PgPool,
}

impl PostgresManagedDomainRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

/// A bulk import's reads and writes, inside its transaction.
struct BulkCreate<'t> {
    tx: &'t mut Transaction<'static, Postgres>,
    now: Timestamp,
}

impl BulkCreateStore for BulkCreate<'_> {
    async fn held_rules(
        &mut self,
        group_id: i64,
    ) -> Result<Vec<(String, String, bool, Option<String>)>, sqlx::Error> {
        sqlx::query_as(
            "SELECT domain, action, enabled, record_type FROM managed_domains
             WHERE group_id = $1 AND expires_at IS NULL AND service_id IS NULL",
        )
        .bind(group_id)
        .fetch_all(&mut **self.tx)
        .await
    }

    async fn insert_unless_named(
        &mut self,
        rule: &NewManagedDomain,
        name: &str,
        expires_at: Option<Timestamp>,
    ) -> Result<Option<ManagedDomain>, sqlx::Error> {
        sqlx::query_as::<_, ManagedDomainRow>(AssertSqlSafe(format!(
            "INSERT INTO managed_domains (name, domain, action, group_id, comment, enabled, created_at, updated_at, expires_at, record_type, block_mode)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             ON CONFLICT DO NOTHING
             RETURNING {MANAGED_DOMAIN_COLUMNS}"
        )))
        .bind(name)
        .bind(&rule.domain)
        .bind(rule.action.to_str())
        .bind(rule.group_id)
        .bind(&rule.comment)
        .bind(rule.enabled)
        .bind(self.now.to_sqlx())
        .bind(self.now.to_sqlx())
        .bind(expires_at.map(|t| t.to_sqlx()))
        .bind(rule.record_type.map(|t| t.as_str().to_string()))
        .bind(rule.block_mode.map(|m| m.to_str().to_string()))
        .fetch_optional(&mut **self.tx)
        .await
        .map(|row| row.map(row_to_managed_domain))
    }
}

/// The UPDATE a direct group edit or a group save runs: every field the update
/// carries is applied to the rules the name owns in `group_id`, the rest keep
/// their value. One source for both, so the two cannot drift apart; the caller
/// maps the error. `exec` is the pool for a standalone edit and the transaction
/// for a save.
async fn update_group_fields<'e>(
    exec: impl PgExecutor<'e>,
    name: &str,
    group_id: i64,
    update: ManagedDomainUpdate,
) -> Result<u64, sqlx::Error> {
    let ManagedDomainUpdate {
        name: set_name,
        domain: set_domain,
        action,
        group_id: set_group_id,
        comment,
        enabled,
        record_type,
        block_mode,
    } = update;
    let replace_comment = comment.is_some();
    let comment = comment.flatten();
    let replace_record_type = record_type.is_some();
    let record_type = record_type.flatten();
    let replace_block_mode = block_mode.is_some();
    let block_mode = block_mode.flatten();
    let now = Timestamp::now();

    let result = sqlx::query(AssertSqlSafe(
        "UPDATE managed_domains
         SET name = COALESCE($1, name),
             domain = COALESCE($2, domain),
             action = COALESCE($3, action),
             group_id = COALESCE($4, group_id),
             comment = CASE WHEN $5 THEN $6 ELSE comment END,
             enabled = COALESCE($7, enabled),
             record_type = CASE WHEN $8 THEN $9 ELSE record_type END,
             block_mode = CASE WHEN $10 THEN $11 ELSE block_mode END,
             updated_at = $12
         WHERE name = $13 AND group_id = $14",
    ))
    .bind(&set_name)
    .bind(&set_domain)
    .bind(action.map(|a| a.to_str()))
    .bind(set_group_id)
    .bind(replace_comment)
    .bind(&comment)
    .bind(enabled)
    .bind(replace_record_type)
    .bind(record_type.map(|t| t.as_str().to_string()))
    .bind(replace_block_mode)
    .bind(block_mode.map(|m| m.to_str().to_string()))
    .bind(now.to_sqlx())
    .bind(name)
    .bind(group_id)
    .execute(exec)
    .await?;

    Ok(result.rows_affected())
}

#[async_trait]
impl ManagedDomainRepository for PostgresManagedDomainRepository {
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
            record_type,
            block_mode,
        } = new;
        let now = Timestamp::now();
        let expires_at = expires_in.map(expiry_after).transpose()?;

        let row = sqlx::query_as::<_, ManagedDomainRow>(AssertSqlSafe(format!(
            "INSERT INTO managed_domains (name, domain, action, group_id, comment, enabled, created_at, updated_at, expires_at, record_type, block_mode)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             RETURNING {MANAGED_DOMAIN_COLUMNS}"
        )))
        .bind(&name)
        .bind(&domain)
        .bind(action.to_str())
        .bind(group_id)
        .bind(&comment)
        .bind(enabled)
        .bind(now.to_sqlx())
        .bind(now.to_sqlx())
        .bind(expires_at.map(|t| t.to_sqlx()))
        .bind(record_type.map(|t| t.as_str().to_string()))
        .bind(block_mode.map(|m| m.to_str().to_string()))
        .fetch_one(&self.pool)
        .await
        .map_err(write_errors::new_managed_domain(
            "Failed to create managed domain",
            &name,
            &domain,
            group_id,
        ))?;

        Ok(row_to_managed_domain(row))
    }

    #[instrument(skip(self, entries), fields(count = entries.len()))]
    async fn create_many(
        &self,
        entries: Vec<BulkManagedDomain>,
    ) -> Result<Vec<CreateManyOutcome>, DomainError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(db_err("Failed to begin transaction for bulk create"))?;
        // Writers wait for this batch, so the rules read below stay the rules
        // the batch is compared against until it commits.
        sqlx::query("LOCK TABLE managed_domains IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await
            .map_err(db_err("Failed to lock managed domains for bulk create"))?;

        let outcomes = managed_domains::create_many(
            &mut BulkCreate {
                tx: &mut tx,
                now: Timestamp::now(),
            },
            &entries,
        )
        .await?;

        tx.commit()
            .await
            .map_err(db_err("Failed to commit bulk create transaction"))?;

        Ok(outcomes)
    }

    #[instrument(
        skip(self, writes),
        fields(remove = writes.remove_ids.len(), creates = writes.creates.len())
    )]
    async fn apply_group_save(&self, writes: GroupSaveWrites) -> Result<u64, DomainError> {
        let GroupSaveWrites {
            remove_ids,
            update,
            creates,
        } = writes;
        // The whole save in one transaction: the deletes, the carried-field
        // update and the adds land together or not at all, so a save that fails
        // part-way — a re-type that clashes with another name's rule, say —
        // leaves the group exactly as it was.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(db_err("Failed to begin group save transaction"))?;
        let now = Timestamp::now();

        for id in &remove_ids {
            sqlx::query("DELETE FROM managed_domains WHERE id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(db_err("Failed to delete managed domain in group save"))?;
        }

        let mut updated = 0u64;
        if let Some(GroupSaveUpdate {
            name,
            group_id,
            update,
        }) = update
        {
            updated = update_group_fields(&mut *tx, &name, group_id, update)
                .await
                .map_err(write_errors::managed_domain_update(
                    "Failed to update managed domain group in group save",
                    Some(&name),
                    Some(group_id),
                ))?;
        }

        for new in creates {
            let NewManagedDomain {
                name,
                domain,
                action,
                group_id,
                comment,
                enabled,
                expires_in,
                record_type,
                block_mode,
            } = new;
            let expires_at = expires_in.map(expiry_after).transpose()?;
            sqlx::query(AssertSqlSafe(
                "INSERT INTO managed_domains (name, domain, action, group_id, comment, enabled, created_at, updated_at, expires_at, record_type, block_mode)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
            ))
            .bind(&name)
            .bind(&domain)
            .bind(action.to_str())
            .bind(group_id)
            .bind(&comment)
            .bind(enabled)
            .bind(now.to_sqlx())
            .bind(now.to_sqlx())
            .bind(expires_at.map(|t| t.to_sqlx()))
            .bind(record_type.map(|t| t.as_str().to_string()))
            .bind(block_mode.map(|m| m.to_str().to_string()))
            .execute(&mut *tx)
            .await
            .map_err(write_errors::new_managed_domain(
                "Failed to create managed domain in group save",
                &name,
                &domain,
                group_id,
            ))?;
        }

        tx.commit()
            .await
            .map_err(db_err("Failed to commit group save transaction"))?;
        Ok(updated)
    }

    #[instrument(skip(self))]
    async fn get_by_id(&self, id: i64) -> Result<Option<ManagedDomain>, DomainError> {
        let row = sqlx::query_as::<_, ManagedDomainRow>(AssertSqlSafe(format!(
            "SELECT {MANAGED_DOMAIN_COLUMNS} FROM managed_domains WHERE id = $1"
        )))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err("Failed to query managed domain by id"))?;

        Ok(row.map(row_to_managed_domain))
    }

    #[instrument(skip(self))]
    async fn get_all(&self) -> Result<Vec<ManagedDomain>, DomainError> {
        let rows = sqlx::query_as::<_, ManagedDomainRow>(AssertSqlSafe(format!(
            "SELECT {MANAGED_DOMAIN_COLUMNS} FROM managed_domains ORDER BY name COLLATE \"C\" ASC, domain COLLATE \"C\" ASC"
        )))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to query all managed domains"))?;

        Ok(rows.into_iter().map(row_to_managed_domain).collect())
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
        // ILIKE matches SQLite's LIKE, which ignores ASCII case.
        let (where_clause, limit_at) = if pattern.is_some() {
            (
                " WHERE name ILIKE $1 ESCAPE '\\' OR domain ILIKE $2 ESCAPE '\\'",
                3,
            )
        } else {
            ("", 1)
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
            "SELECT {MANAGED_DOMAIN_COLUMNS}
             FROM managed_domains{where_clause}
             ORDER BY name COLLATE \"C\" ASC, group_id ASC, domain COLLATE \"C\" ASC LIMIT ${limit_at} OFFSET ${}",
            limit_at + 1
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

        Ok((rows.into_iter().map(row_to_managed_domain).collect(), total))
    }

    #[instrument(skip(self))]
    async fn get_groups_paged(
        &self,
        limit: u32,
        offset: u32,
        search: Option<&str>,
    ) -> Result<(Vec<ManagedDomainGroup>, u64), DomainError> {
        let pattern = search.map(contains_pattern);
        // Static SQL either way; the search only ever reaches the query as a bind.
        // ILIKE matches SQLite's LIKE, which ignores ASCII case.
        let (where_clause, limit_at) = if pattern.is_some() {
            (
                " WHERE name ILIKE $1 ESCAPE '\\' OR domain ILIKE $2 ESCAPE '\\'",
                3,
            )
        } else {
            ("", 1)
        };
        // The search picks which groups appear; a group that appears carries
        // every rule it owns, so the aggregates and the domain list are not
        // truncated to the rows the search matched.
        let page_where = if pattern.is_some() {
            " WHERE EXISTS (SELECT 1 FROM managed_domains AS matched WHERE matched.name = managed_domains.name AND matched.group_id = managed_domains.group_id AND (matched.name ILIKE $1 ESCAPE '\\' OR matched.domain ILIKE $2 ESCAPE '\\'))"
        } else {
            ""
        };

        // The page counts groups, not rules: one row per name and group.
        let count_sql = format!(
            "SELECT COUNT(*) FROM (SELECT 1 FROM managed_domains{where_clause} GROUP BY name, group_id) g"
        );
        let mut count_query = sqlx::query_as::<_, (i64,)>(AssertSqlSafe(count_sql));
        if let Some(pattern) = &pattern {
            count_query = count_query.bind(pattern).bind(pattern);
        }
        let count_row = count_query
            .fetch_one(&self.pool)
            .await
            .map_err(db_err("Failed to count managed domain groups"))?;
        let total = count_row.0 as u64;

        let page_sql = format!(
             "SELECT name, group_id, {MANAGED_DOMAIN_GROUP_AGGREGATES}, CASE WHEN COUNT(DISTINCT enabled) = 1 THEN BOOL_AND(enabled) END AS enabled, STRING_AGG(domain, ',' ORDER BY domain) AS domains
             FROM managed_domains{page_where}
             GROUP BY name, group_id
             ORDER BY name COLLATE \"C\" ASC, group_id ASC
             LIMIT ${limit_at} OFFSET ${}",
            limit_at + 1
        );
        let mut page_query = sqlx::query_as::<_, ManagedDomainGroupRow>(AssertSqlSafe(page_sql));
        if let Some(pattern) = &pattern {
            page_query = page_query.bind(pattern).bind(pattern);
        }
        let rows = page_query
            .bind(i64::from(limit))
            .bind(i64::from(offset))
            .fetch_all(&self.pool)
            .await
            .map_err(db_err("Failed to query managed domain groups"))?;

        Ok((
            rows.into_iter().map(row_to_managed_domain_group).collect(),
            total,
        ))
    }

    #[instrument(skip(self))]
    async fn list_by_name_group(
        &self,
        name: &str,
        group_id: i64,
    ) -> Result<Vec<ManagedDomain>, DomainError> {
        let rows = sqlx::query_as::<_, ManagedDomainRow>(AssertSqlSafe(format!(
            "SELECT {MANAGED_DOMAIN_COLUMNS}
             FROM managed_domains
             WHERE name = $1 AND group_id = $2
             ORDER BY domain COLLATE \"C\" ASC"
        )))
        .bind(name)
        .bind(group_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to query managed domains by name"))?;

        Ok(rows.into_iter().map(row_to_managed_domain).collect())
    }

    #[instrument(skip(self))]
    async fn find_holding(
        &self,
        group_id: i64,
        domains: &[String],
    ) -> Result<Vec<ManagedDomain>, DomainError> {
        if domains.is_empty() {
            return Ok(Vec::new());
        }
        // Static SQL shape either way; the domain list only ever reaches the
        // query as binds.
        let placeholders: Vec<String> = (2..domains.len() + 2)
            .map(|index| format!("${index}"))
            .collect();
        let sql = format!(
            "SELECT {MANAGED_DOMAIN_COLUMNS}
             FROM managed_domains
             WHERE group_id = $1 AND expires_at IS NULL AND service_id IS NULL
               AND domain IN ({})",
            placeholders.join(", ")
        );
        let mut query = sqlx::query_as::<_, ManagedDomainRow>(AssertSqlSafe(sql));
        query = query.bind(group_id);
        for domain in domains {
            query = query.bind(domain);
        }
        let rows = query
            .fetch_all(&self.pool)
            .await
            .map_err(db_err("Failed to query held managed domains"))?;

        Ok(rows.into_iter().map(row_to_managed_domain).collect())
    }

    #[instrument(skip(self))]
    async fn update_by_name_group(
        &self,
        name: &str,
        group_id: i64,
        update: ManagedDomainUpdate,
    ) -> Result<u64, DomainError> {
        update_group_fields(&self.pool, name, group_id, update)
            .await
            .map_err(write_errors::managed_domain_update(
                "Failed to update managed domain group",
                Some(name),
                Some(group_id),
            ))
    }

    #[instrument(skip(self))]
    async fn delete_by_name_group(&self, name: &str, group_id: i64) -> Result<u64, DomainError> {
        let result = sqlx::query("DELETE FROM managed_domains WHERE name = $1 AND group_id = $2")
            .bind(name)
            .bind(group_id)
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to delete managed domain group"))?;

        Ok(result.rows_affected())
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
            record_type,
            block_mode,
        } = update;
        let replace_comment = comment.is_some();
        let comment = comment.flatten();
        let replace_record_type = record_type.is_some();
        let record_type = record_type.flatten();
        let replace_block_mode = block_mode.is_some();
        let block_mode = block_mode.flatten();
        let row = sqlx::query_as::<_, ManagedDomainRow>(AssertSqlSafe(format!(
            "UPDATE managed_domains
             SET name = COALESCE($1, name),
                 domain = COALESCE($2, domain),
                 action = COALESCE($3, action),
                 group_id = COALESCE($4, group_id),
                 comment = CASE WHEN $5 THEN $6 ELSE comment END,
                 enabled = COALESCE($7, enabled),
                 record_type = CASE WHEN $8 THEN $9 ELSE record_type END,
                 block_mode = CASE WHEN $10 THEN $11 ELSE block_mode END,
                 updated_at = $12
             WHERE id = $13
             RETURNING {MANAGED_DOMAIN_COLUMNS}"
        )))
        .bind(&name)
        .bind(&domain)
        .bind(action.map(|a| a.to_str()))
        .bind(group_id)
        .bind(replace_comment)
        .bind(&comment)
        .bind(enabled)
        .bind(replace_record_type)
        .bind(record_type.map(|t| t.as_str().to_string()))
        .bind(replace_block_mode)
        .bind(block_mode.map(|m| m.to_str().to_string()))
        .bind(Timestamp::now().to_sqlx())
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(write_errors::managed_domain_update(
            "Failed to update managed domain",
            name.as_deref(),
            group_id,
        ))?;

        row.map(row_to_managed_domain)
            .ok_or(DomainError::ManagedDomainNotFound(id))
    }

    #[instrument(skip(self))]
    async fn delete(&self, id: i64) -> Result<(), DomainError> {
        let result = sqlx::query("DELETE FROM managed_domains WHERE id = $1")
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
        let result = sqlx::query("DELETE FROM managed_domains WHERE expires_at <= $1")
            .bind(Timestamp::now().to_sqlx())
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
        let now = Timestamp::now();
        let mut count = 0usize;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(db_err("Failed to begin transaction for bulk create"))?;

        for (name, domain) in &domains {
            let result = sqlx::query(
                "INSERT INTO managed_domains
                 (name, domain, action, group_id, comment, enabled, service_id, created_at, updated_at)
                 VALUES ($1, $2, 'deny', $3, NULL, TRUE, $4, $5, $6)
                 ON CONFLICT DO NOTHING",
            )
            .bind(name)
            .bind(domain)
            .bind(group_id)
            .bind(service_id)
            .bind(now.to_sqlx())
            .bind(now.to_sqlx())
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
            sqlx::query("DELETE FROM managed_domains WHERE service_id = $1 AND group_id = $2")
                .bind(service_id)
                .bind(group_id)
                .execute(&self.pool)
                .await
                .map_err(db_err("Failed to delete managed domains by service"))?;

        Ok(result.rows_affected())
    }

    #[instrument(skip(self))]
    async fn delete_all_by_service(&self, service_id: &str) -> Result<u64, DomainError> {
        let result = sqlx::query("DELETE FROM managed_domains WHERE service_id = $1")
            .bind(service_id)
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to delete all managed domains by service"))?;

        Ok(result.rows_affected())
    }
}
