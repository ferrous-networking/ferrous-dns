use crate::ports::{
    BlockFilterEnginePort, GroupRepository, GroupSaveUpdate, GroupSaveWrites,
    ManagedDomainRepository, ManagedDomainUpdate, NewManagedDomain,
};
use crate::use_cases::groups::require_group;
use ferrous_dns_domain::{
    DomainAction, DomainError, ManagedDomain, RecordType, RecordTypeBlockMode,
};
use std::sync::Arc;
use tracing::{error, info, instrument};

/// What became of one domain a group save asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupSaveOutcome {
    /// The rule already belonged to the name; the saved fields, if any, now
    /// apply to it.
    Kept,
    /// The rule was created under the name.
    Added,
    /// Another rule in the group already holds the domain; the message says
    /// which.
    Conflict(String),
    /// The domain is not valid; the message says why.
    Invalid(String),
}

/// What a group save did: one outcome per requested domain, the domains that
/// left the set (deleted), and how many kept rules the saved fields changed.
#[derive(Debug, Clone)]
pub struct GroupSaveReport {
    pub results: Vec<(String, GroupSaveOutcome)>,
    pub removed: Vec<String>,
    pub updated: u64,
}

/// The fields a group save applies to the whole name: every domain of the set
/// is kept, added or removed under `name`, and the fields the save carries
/// apply to all of them. A field left `None` keeps whatever value its rule
/// already had — a group whose rules diverge on it (one rule's domains
/// carrying different record types, say) is preserved, not flattened.
#[derive(Debug, Clone, Default)]
pub struct SaveManagedDomainGroup {
    pub name: String,
    pub group_id: i64,
    /// The name's desired domain set.
    pub domains: Vec<String>,
    pub action: Option<DomainAction>,
    pub enabled: Option<bool>,
    /// `Some(None)` clears the comment on every rule; `None` keeps each rule's.
    pub comment: Option<Option<String>>,
    /// `Some(None)` makes every rule type-agnostic again.
    pub record_type: Option<Option<RecordType>>,
    pub block_mode: Option<Option<RecordTypeBlockMode>>,
}

pub struct SaveManagedDomainGroupUseCase {
    repo: Arc<dyn ManagedDomainRepository>,
    group_repo: Arc<dyn GroupRepository>,
    block_filter_engine: Arc<dyn BlockFilterEnginePort>,
}

impl SaveManagedDomainGroupUseCase {
    pub fn new(
        repo: Arc<dyn ManagedDomainRepository>,
        group_repo: Arc<dyn GroupRepository>,
        block_filter_engine: Arc<dyn BlockFilterEnginePort>,
    ) -> Self {
        Self {
            repo,
            group_repo,
            block_filter_engine,
        }
    }

    #[instrument(skip(self))]
    pub async fn execute(
        &self,
        save: SaveManagedDomainGroup,
    ) -> Result<GroupSaveReport, DomainError> {
        ManagedDomain::validate_name(&save.name).map_err(DomainError::InvalidManagedDomain)?;
        require_group(self.group_repo.as_ref(), save.group_id).await?;

        // The record-type fields validate as the pair the request carries:
        // clearing the scope explicitly clears the mode with it, and a mode
        // without a type is the 400 it is.
        let mut save = save;
        if save.record_type == Some(None) && save.block_mode.is_none() {
            save.block_mode = Some(None);
        }
        let record_type = save.record_type.as_ref().and_then(Option::as_ref).copied();
        let block_mode = save.block_mode.as_ref().and_then(Option::as_ref).copied();
        ManagedDomain::validate_rule_fields(record_type, block_mode)
            .map_err(DomainError::InvalidManagedDomain)?;

        // Trim, lowercase and validate the requested set; an invalid domain is
        // reported per domain, as a bulk add reports it.
        let mut requested: Vec<String> = Vec::new();
        let mut results: Vec<(String, GroupSaveOutcome)> = Vec::new();
        for raw in &save.domains {
            let domain = raw.trim().to_ascii_lowercase();
            if let Err(e) = ManagedDomain::validate_domain(&domain) {
                results.push((domain, GroupSaveOutcome::Invalid(e)));
                continue;
            }
            if !requested.contains(&domain) {
                requested.push(domain);
            }
        }
        if requested.is_empty() {
            return Err(DomainError::InvalidManagedDomain(
                "Add at least one domain".to_string(),
            ));
        }

        let existing = self
            .repo
            .list_by_name_group(&save.name, save.group_id)
            .await?;
        // Lowercased so the set comparison below still matches rules written
        // before domains were normalised. Existing rows are not backfilled to
        // lowercase — the comparison normalises instead, as the conflict scan
        // does — and the requested set is already lowercase.
        let existing_domains: Vec<String> = existing
            .iter()
            .map(|rule| rule.domain.to_string().to_ascii_lowercase())
            .collect();
        let kept: Vec<String> = requested
            .iter()
            .filter(|domain| existing_domains.contains(domain))
            .cloned()
            .collect();
        let to_add: Vec<String> = requested
            .iter()
            .filter(|domain| !existing_domains.contains(domain))
            .cloned()
            .collect();

        // The record type and mode the domains this save adds would carry. Each
        // is resolved on its own: what the save carries when it carries it, else
        // what the group's rules already share — adding a domain keeps the group
        // uniform. A mode is dropped when no type is there to scope it to, so
        // clearing the mode alone leaves added domains on the group's type, and
        // changing the type alone keeps their mode. Resolved before the conflict
        // check, which compares the type against the holders, so a domain another
        // name holds under a different type is not a clash — the database keys
        // uniqueness per type.
        let uniform_type: Option<RecordType> = if existing.is_empty() {
            None
        } else if existing
            .iter()
            .all(|rule| rule.record_type == existing[0].record_type)
        {
            existing[0].record_type
        } else {
            None
        };
        let uniform_mode: Option<RecordTypeBlockMode> = if existing.is_empty() {
            None
        } else if existing
            .iter()
            .all(|rule| rule.block_mode == existing[0].block_mode)
        {
            existing[0].block_mode
        } else {
            None
        };
        let create_type = match save.record_type {
            Some(sent) => sent,
            None => uniform_type,
        };
        let create_mode = match save.block_mode {
            Some(sent) => sent,
            None => uniform_mode,
        };
        let create_mode = if create_type.is_none() {
            None
        } else {
            create_mode
        };

        // Everything that can fail without writing is settled first, so a save
        // that turns out to be impossible leaves the group untouched.
        let holding = self.repo.find_holding(save.group_id, &to_add).await?;
        let mut conflicts: Vec<(String, String)> = Vec::new();
        let mut to_create: Vec<String> = Vec::new();
        // The scan matches on the record type, not the action: a domain another
        // rule already holds at the same type is a clash for this editor
        // whatever the action, and the action is resolved only once a domain
        // clears the scan. A different type is not a clash — the uniqueness key
        // is per type, so the two rules coexist.
        for domain in &to_add {
            match holding.iter().find(|rule| {
                rule.domain.eq_ignore_ascii_case(domain)
                    && rule.name.as_ref() != save.name.as_str()
                    && rule.record_type == create_type
            }) {
                Some(rule) => conflicts.push((
                    domain.clone(),
                    format!("already a rule under \"{}\" in this group", rule.name),
                )),
                None => to_create.push(domain.clone()),
            }
        }

        // What a created rule takes beyond its type: what the save carries,
        // else what every rule of the group already shares — adding a domain
        // to a group keeps it uniform — else the field's own default. Nothing
        // is resolved when every requested domain was kept or conflicted: no
        // rule is created then, and an action is not required.
        let (action, enabled, create_comment) = if to_create.is_empty() {
            (DomainAction::Deny, true, None)
        } else {
            let uniform_action = existing
                .first()
                .filter(|_| {
                    existing
                        .iter()
                        .all(|rule| rule.action == existing[0].action)
                })
                .map(|first| first.action);
            let uniform_enabled = existing
                .first()
                .filter(|_| {
                    existing
                        .iter()
                        .all(|rule| rule.enabled == existing[0].enabled)
                })
                .map(|first| first.enabled);
            let uniform_comment = existing
                .first()
                .filter(|_| {
                    existing
                        .iter()
                        .all(|rule| rule.comment == existing[0].comment)
                })
                .and_then(|first| first.comment.clone().map(|c| c.to_string()));
            let action = match save.action {
                Some(action) => action,
                None => match uniform_action {
                    Some(action) => action,
                    None => {
                        return Err(DomainError::InvalidManagedDomain(
                            "An action is required to add domains when the group's rules disagree"
                                .to_string(),
                        ));
                    }
                },
            };
            let enabled = save.enabled.or(uniform_enabled).unwrap_or(true);
            let create_comment = match save.comment.as_ref() {
                Some(comment) => comment.clone(),
                None => uniform_comment,
            };
            (action, enabled, create_comment)
        };

        // The domains that left the set are deleted, the kept rules take the
        // carried fields and the new domains are added — all in one
        // transaction, so a save that fails part-way (a re-type that clashes
        // with another name's rule, say) leaves the group exactly as it was.
        let mut remove_ids: Vec<i64> = Vec::new();
        let mut removed: Vec<String> = Vec::new();
        for rule in &existing {
            if requested
                .iter()
                .any(|kept_domain| kept_domain.eq_ignore_ascii_case(&rule.domain))
            {
                continue;
            }
            if let Some(id) = rule.id {
                remove_ids.push(id);
                removed.push(rule.domain.to_string());
            }
        }

        // The fields the save carries apply to every kept rule; fields it
        // omits keep each rule's own value, so a divergent group is preserved.
        let carries_fields = save.action.is_some()
            || save.enabled.is_some()
            || save.comment.is_some()
            || save.record_type.is_some()
            || save.block_mode.is_some();
        let update = if carries_fields && !kept.is_empty() {
            Some(GroupSaveUpdate {
                name: save.name.clone(),
                group_id: save.group_id,
                update: ManagedDomainUpdate {
                    action: save.action,
                    enabled: save.enabled,
                    comment: save.comment,
                    record_type: save.record_type,
                    block_mode: save.block_mode,
                    ..Default::default()
                },
            })
        } else {
            None
        };

        let creates: Vec<NewManagedDomain> = to_create
            .iter()
            .map(|domain| NewManagedDomain {
                name: save.name.clone(),
                domain: domain.clone(),
                action,
                group_id: save.group_id,
                comment: create_comment.clone(),
                enabled,
                expires_in: None,
                record_type: create_type,
                block_mode: create_mode,
            })
            .collect();

        let updated = self
            .repo
            .apply_group_save(GroupSaveWrites {
                remove_ids,
                update,
                creates,
            })
            .await?;
        // The adds are pre-checked above and land atomically with the deletes
        // and the update, so every domain this save meant to add was added.
        let created: Vec<String> = to_create;

        for domain in &requested {
            let outcome = if existing_domains.contains(domain) {
                GroupSaveOutcome::Kept
            } else if let Some((_, message)) =
                conflicts.iter().find(|(clashed, _)| clashed == domain)
            {
                GroupSaveOutcome::Conflict(message.clone())
            } else if created.contains(domain) {
                GroupSaveOutcome::Added
            } else {
                GroupSaveOutcome::Invalid("not processed".to_string())
            };
            results.push((domain.clone(), outcome));
        }

        if updated > 0 || !removed.is_empty() || !created.is_empty() {
            if let Err(e) = self.block_filter_engine.reload().await {
                error!(error = %e, "Failed to reload block filter after group save");
            }
        }

        info!(
            name = %save.name,
            group_id = save.group_id,
            kept = kept.len(),
            created = created.len(),
            removed = removed.len(),
            updated,
            "Managed domain group saved"
        );

        Ok(GroupSaveReport {
            results,
            removed,
            updated,
        })
    }
}
