//! Managed-domain rules both stores share: the stored expiry and the bulk import.

use super::{db_err, parse_db_action, write_errors};
use ferrous_dns_application::ports::{BulkManagedDomain, CreateManyOutcome, NewManagedDomain};
use ferrous_dns_domain::{DomainError, ManagedDomain};
use jiff::{SignedDuration, Timestamp};
use std::collections::{HashMap, HashSet, hash_map::Entry};
use std::time::Duration;

/// The stored expiry `expires_in` from now, to the second.
pub(crate) fn expiry_after(expires_in: Duration) -> Result<Timestamp, DomainError> {
    SignedDuration::try_from(expires_in)
        .ok()
        .and_then(|d| Timestamp::now().checked_add(d).ok())
        .map(|at| Timestamp::from_second(at.as_second()).unwrap_or(at))
        .ok_or_else(|| DomainError::InvalidManagedDomain("Expiry is out of range".to_string()))
}

/// A permanent rule as `create_many` compares it: lowercased domain, action,
/// enabled state and record-type scope as stored text.
type HeldRule = (String, &'static str, bool, Option<String>);

/// The reads and writes of a bulk import, in a store's SQL, inside one transaction
/// that keeps other writers out until it commits.
pub(crate) trait BulkCreateStore {
    /// `(domain, action, enabled, record_type)` of the permanent rules written
    /// for `group_id` by hand. A temporary rule does not stand in for a
    /// permanent one, and a blocked service's rule goes away when the service
    /// is unblocked.
    async fn held_rules(
        &mut self,
        group_id: i64,
    ) -> Result<Vec<(String, String, bool, Option<String>)>, sqlx::Error>;

    /// Inserts `rule` under `name`, or returns `None` when the group already
    /// holds a rule under that name for that domain, or a rule for the same
    /// domain, record type and action — either unique key ends the fallback
    /// chain.
    async fn insert_unless_named(
        &mut self,
        rule: &NewManagedDomain,
        name: &str,
        expires_at: Option<Timestamp>,
    ) -> Result<Option<ManagedDomain>, sqlx::Error>;
}

/// Adds every entry its group does not already hold as a permanent rule, under its
/// name or, when that is taken, its fallback name.
pub(crate) async fn create_many(
    store: &mut impl BulkCreateStore,
    entries: &[BulkManagedDomain],
) -> Result<Vec<CreateManyOutcome>, DomainError> {
    let mut held: HashMap<i64, HashSet<HeldRule>> = HashMap::new();
    let mut outcomes = Vec::with_capacity(entries.len());
    for BulkManagedDomain {
        rule,
        fallback_name,
    } in entries
    {
        let rules = match held.entry(rule.group_id) {
            Entry::Occupied(rules) => rules.into_mut(),
            Entry::Vacant(slot) => slot.insert(
                store
                    .held_rules(rule.group_id)
                    .await
                    .map_err(db_err("Failed to read managed domains for bulk create"))?
                    .into_iter()
                    .map(|(domain, action, enabled, record_type)| {
                        (
                            domain.to_ascii_lowercase(),
                            parse_db_action(&action).to_str(),
                            enabled,
                            record_type,
                        )
                    })
                    .collect(),
            ),
        };
        let key = (
            rule.domain.to_ascii_lowercase(),
            rule.action.to_str(),
            rule.enabled,
            rule.record_type.map(|t| t.as_str().to_string()),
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
            created = store
                .insert_unless_named(rule, name, expires_at)
                .await
                .map_err(write_errors::group_member(
                    "Failed to bulk create managed domain",
                    rule.group_id,
                ))?;
            if created.is_some() {
                break;
            }
        }
        match created {
            Some(domain) => {
                if expires_at.is_none() {
                    rules.insert(key);
                }
                outcomes.push(CreateManyOutcome::Created(domain));
            }
            None => outcomes.push(CreateManyOutcome::NameTaken(
                names.into_iter().map(String::from).collect(),
            )),
        }
    }
    Ok(outcomes)
}
