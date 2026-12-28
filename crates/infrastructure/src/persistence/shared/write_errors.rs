//! What a failed write tells the caller, written once for both stores: a duplicate key
//! or a missing parent row becomes the entity's own error, anything else a logged
//! database error. Each function is a `map_err` adapter; `ctx` names the write in the
//! log.

use super::{db_err, is_fk_violation, is_unique_violation};
use ferrous_dns_domain::DomainError;

fn on_conflict<'a>(
    ctx: &'static str,
    duplicate: impl FnOnce(&sqlx::Error) -> Option<DomainError> + 'a,
    missing_parent: Option<DomainError>,
) -> impl FnOnce(sqlx::Error) -> DomainError + 'a {
    move |e| {
        let expected = if is_unique_violation(&e) {
            duplicate(&e)
        } else if is_fk_violation(&e) {
            missing_parent
        } else {
            None
        };
        expected.unwrap_or_else(|| db_err(ctx)(e))
    }
}

/// A write whose only parent row is the group `group_id`.
pub(crate) fn group_member(
    ctx: &'static str,
    group_id: i64,
) -> impl FnOnce(sqlx::Error) -> DomainError {
    on_conflict(ctx, |_| None, Some(DomainError::GroupNotFound(group_id)))
}

/// A time slot, whose parent row is its schedule profile.
pub(crate) fn time_slot(
    ctx: &'static str,
    profile_id: i64,
) -> impl FnOnce(sqlx::Error) -> DomainError {
    on_conflict(
        ctx,
        |_| None,
        Some(DomainError::ScheduleProfileNotFound(profile_id)),
    )
}

pub(crate) fn api_token<'a>(
    ctx: &'static str,
    name: &'a str,
) -> impl FnOnce(sqlx::Error) -> DomainError + 'a {
    on_conflict(
        ctx,
        move |_| Some(DomainError::DuplicateApiTokenName(name.to_string())),
        None,
    )
}

pub(crate) fn blocked_service<'a>(
    ctx: &'static str,
    service_id: &'a str,
    group_id: i64,
) -> impl FnOnce(sqlx::Error) -> DomainError + 'a {
    on_conflict(
        ctx,
        move |_| {
            Some(DomainError::BlockedServiceAlreadyExists(format!(
                "{service_id} for group {group_id}"
            )))
        },
        Some(DomainError::GroupNotFound(group_id)),
    )
}

/// `group_id` is the group the write moves the subnet to, if it moves it.
pub(crate) fn client_subnet<'a>(
    ctx: &'static str,
    subnet_cidr: Option<&'a str>,
    group_id: Option<i64>,
) -> impl FnOnce(sqlx::Error) -> DomainError + 'a {
    on_conflict(
        ctx,
        move |_| {
            subnet_cidr
                .map(|cidr| DomainError::SubnetConflict(format!("Subnet '{cidr}' already exists")))
        },
        group_id.map(DomainError::GroupNotFound),
    )
}

pub(crate) fn custom_service<'a>(
    ctx: &'static str,
    service_id: &'a str,
) -> impl FnOnce(sqlx::Error) -> DomainError + 'a {
    on_conflict(
        ctx,
        move |_| {
            Some(DomainError::CustomServiceAlreadyExists(
                service_id.to_string(),
            ))
        },
        None,
    )
}

/// `client_id_taken` tells, in the store's terms, whether the duplicate key is the
/// client ID rather than the name.
pub(crate) fn doh_id<'a>(
    ctx: &'static str,
    name: &'a str,
    client_id: Option<&'a str>,
    group_id: Option<i64>,
    client_id_taken: fn(&sqlx::Error) -> bool,
) -> impl FnOnce(sqlx::Error) -> DomainError + 'a {
    on_conflict(
        ctx,
        move |e| {
            Some(DomainError::DohIdConflict(
                match (client_id_taken(e), client_id) {
                    (true, Some(cid)) => format!("DoH client ID '{cid}' already exists"),
                    (true, None) => "DoH client ID already exists".to_string(),
                    (false, _) => format!("DoH ID name '{name}' already exists"),
                },
            ))
        },
        group_id.map(DomainError::GroupNotFound),
    )
}

pub(crate) fn group<'a>(
    ctx: &'static str,
    name: &'a str,
) -> impl FnOnce(sqlx::Error) -> DomainError + 'a {
    on_conflict(
        ctx,
        move |_| {
            Some(DomainError::AlreadyExists(format!(
                "Group '{name}' already exists"
            )))
        },
        None,
    )
}

/// `label` is the list kind as users see it.
pub(crate) fn list_source<'a>(
    ctx: &'static str,
    label: &'static str,
    name: Option<&'a str>,
) -> impl FnOnce(sqlx::Error) -> DomainError + 'a {
    on_conflict(
        ctx,
        move |_| {
            name.map(|name| {
                DomainError::AlreadyExists(format!("{label} source '{name}' already exists"))
            })
        },
        None,
    )
}

/// A new managed domain, in `group_id`. The uniqueness key is the rule's name
/// and domain together, so the message names both.
pub(crate) fn new_managed_domain<'a>(
    ctx: &'static str,
    name: &'a str,
    domain: &'a str,
    group_id: i64,
) -> impl FnOnce(sqlx::Error) -> DomainError + 'a {
    on_conflict(
        ctx,
        move |_| {
            Some(DomainError::AlreadyExists(format!(
                "Managed domain '{name}' for '{domain}' already exists in group {group_id}"
            )))
        },
        Some(DomainError::GroupNotFound(group_id)),
    )
}

/// A changed managed domain; `group_id` is the group it moves to, if it moves.
/// The conflict can be the rule's name and domain, or its domain and record
/// type, so the message stays generic about which.
pub(crate) fn managed_domain_update<'a>(
    ctx: &'static str,
    name: Option<&'a str>,
    group_id: Option<i64>,
) -> impl FnOnce(sqlx::Error) -> DomainError + 'a {
    on_conflict(
        ctx,
        move |_| {
            Some(DomainError::AlreadyExists(match name {
                Some(name) => format!(
                    "Managed domain '{name}' or its domain already exists in the target group"
                ),
                None => "A managed domain rule already exists in the target group".to_string(),
            }))
        },
        group_id.map(DomainError::GroupNotFound),
    )
}

/// `group_id` is the group the filter is written to, if the write sets it.
pub(crate) fn regex_filter<'a>(
    ctx: &'static str,
    name: Option<&'a str>,
    group_id: Option<i64>,
) -> impl FnOnce(sqlx::Error) -> DomainError + 'a {
    on_conflict(
        ctx,
        move |_| {
            Some(DomainError::AlreadyExists(format!(
                "Regex filter '{}' already exists",
                name.unwrap_or_default()
            )))
        },
        group_id.map(DomainError::GroupNotFound),
    )
}

pub(crate) fn schedule_profile<'a>(
    ctx: &'static str,
    name: Option<&'a str>,
) -> impl FnOnce(sqlx::Error) -> DomainError + 'a {
    on_conflict(
        ctx,
        move |_| {
            Some(DomainError::DuplicateScheduleProfileName(
                name.unwrap_or_default().to_string(),
            ))
        },
        None,
    )
}

pub(crate) fn user<'a>(
    ctx: &'static str,
    username: &'a str,
) -> impl FnOnce(sqlx::Error) -> DomainError + 'a {
    on_conflict(
        ctx,
        move |_| Some(DomainError::DuplicateUsername(username.to_string())),
        None,
    )
}
