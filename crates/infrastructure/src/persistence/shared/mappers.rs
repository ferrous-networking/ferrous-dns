//! Row → entity mappers both stores share. Each store decodes a row, by column name,
//! into the struct here with its own timestamp type, selecting the columns listed
//! beside it; [`StoredTime`] turns either timestamp into the text the API returns, and
//! every other rule of the mapping lives once.

use super::{parse_db_action, rfc3339, sql_ts};
use ferrous_dns_application::ports::{
    AllowlistAssignment, EnabledListSource, FilterRuleRecord, GroupMatch, ListAssignment,
};
use ferrous_dns_domain::{
    ApiToken, AuthSession, BlockedService, Client, ClientSubnet, CustomService, DohId,
    DomainAction, DomainError, Group, GroupDivergence, ManagedDomain, ManagedDomainGroup,
    MfaChallenge, MfaMethod, RecordType, RecordTypeBlockMode, RecoveryCode, RegexFilter,
    SafeSearchConfig, SafeSearchEngine, ScheduleAction, ScheduleProfile, TimeSlot, User, UserMfa,
    UserRole, UserSource, WebauthnCredential, YouTubeMode,
};
use jiff::tz::TimeZone;
use std::str::FromStr;
use std::sync::Arc;
use tracing::{error, warn};

/// A timestamp column as a store decodes it: SQLite's text, already in the shape the
/// API returns, or PostgreSQL's `timestamptz`.
pub(crate) trait StoredTime {
    /// `YYYY-MM-DD HH:MM:SS`, the shape of most columns.
    fn into_text(self) -> String;
    /// RFC 3339, for the columns in `copy::RFC3339_COLUMNS`.
    fn into_rfc3339(self) -> String;
}

impl StoredTime for String {
    fn into_text(self) -> String {
        self
    }

    fn into_rfc3339(self) -> String {
        self
    }
}

impl StoredTime for jiff_sqlx::Timestamp {
    fn into_text(self) -> String {
        sql_ts(self.to_jiff())
    }

    fn into_rfc3339(self) -> String {
        rfc3339(self.to_jiff())
    }
}

fn arc(text: String) -> Arc<str> {
    Arc::from(text)
}

pub(crate) const TOKEN_COLUMNS: &str = "id, name, key_prefix, key_hash, created_at, last_used_at";

#[derive(sqlx::FromRow)]
pub(crate) struct TokenRow<T> {
    pub id: i64,
    pub name: String,
    pub key_prefix: String,
    pub key_hash: String,
    pub created_at: T,
    pub last_used_at: Option<T>,
}

pub(crate) fn row_to_token<T: StoredTime>(row: TokenRow<T>) -> ApiToken {
    ApiToken {
        id: Some(row.id),
        name: arc(row.name),
        key_prefix: arc(row.key_prefix),
        key_hash: arc(row.key_hash),
        created_at: Some(row.created_at.into_text()),
        last_used_at: row.last_used_at.map(StoredTime::into_text),
    }
}

#[derive(sqlx::FromRow)]
pub(crate) struct BlockedServiceRow<T> {
    pub id: i64,
    pub service_id: String,
    pub group_id: i64,
    pub created_at: T,
    pub rules_fingerprint: Option<String>,
}

pub(crate) const BLOCKED_SERVICE_COLUMNS: &str =
    "id, service_id, group_id, created_at, rules_fingerprint";

pub(crate) fn row_to_blocked_service<T: StoredTime>(
    BlockedServiceRow {
        id,
        service_id,
        group_id,
        created_at,
        rules_fingerprint,
    }: BlockedServiceRow<T>,
) -> BlockedService {
    BlockedService {
        id: Some(id),
        service_id: arc(service_id),
        group_id,
        created_at: Some(created_at.into_text()),
        rules_fingerprint: rules_fingerprint.map(arc),
    }
}

#[derive(sqlx::FromRow)]
pub(crate) struct ClientRow<T> {
    pub id: i64,
    pub ip_address: String,
    pub mac_address: Option<String>,
    pub hostname: Option<String>,
    pub first_seen: T,
    pub last_seen: T,
    pub query_count: i64,
    pub last_mac_update: Option<i64>,
    pub last_hostname_update: Option<i64>,
    pub group_id: Option<i64>,
    pub comment: Option<String>,
}

/// A row whose address no longer parses is skipped.
pub(crate) fn row_to_client<T: StoredTime>(
    ClientRow {
        id,
        ip_address: ip,
        mac_address: mac,
        hostname,
        first_seen,
        last_seen,
        query_count,
        last_mac_update,
        last_hostname_update,
        group_id,
        comment,
    }: ClientRow<T>,
) -> Option<Client> {
    Some(Client {
        id: Some(id),
        ip_address: ip.parse().ok()?,
        mac_address: mac.map(arc),
        hostname: hostname.map(arc),
        first_seen: Some(first_seen.into_text()),
        last_seen: Some(last_seen.into_text()),
        query_count: query_count as u64,
        last_mac_update,
        last_hostname_update,
        group_id,
        comment: comment.map(arc),
    })
}

#[derive(sqlx::FromRow)]
pub(crate) struct ClientSubnetRow<T> {
    pub id: i64,
    pub subnet_cidr: String,
    pub group_id: i64,
    pub comment: Option<String>,
    pub created_at: T,
    pub updated_at: T,
}

pub(crate) const CLIENT_SUBNET_COLUMNS: &str =
    "id, subnet_cidr, group_id, comment, created_at, updated_at";

pub(crate) fn row_to_client_subnet<T: StoredTime>(
    ClientSubnetRow {
        id,
        subnet_cidr,
        group_id,
        comment,
        created_at,
        updated_at,
    }: ClientSubnetRow<T>,
) -> ClientSubnet {
    ClientSubnet {
        id: Some(id),
        subnet_cidr: arc(subnet_cidr),
        group_id,
        comment: comment.map(arc),
        created_at: Some(created_at.into_text()),
        updated_at: Some(updated_at.into_text()),
    }
}

#[derive(sqlx::FromRow)]
pub(crate) struct CustomServiceRow<T> {
    pub id: i64,
    pub service_id: String,
    pub name: String,
    pub category_name: String,
    pub domains: String,
    pub created_at: T,
    pub updated_at: T,
}

pub(crate) const CUSTOM_SERVICE_COLUMNS: &str =
    "id, service_id, name, category_name, domains, created_at, updated_at";

pub(crate) fn row_to_custom_service<T: StoredTime>(
    CustomServiceRow {
        id,
        service_id,
        name,
        category_name,
        domains: domains_json,
        created_at,
        updated_at,
    }: CustomServiceRow<T>,
) -> CustomService {
    let domains = match serde_json::from_str::<Vec<String>>(&domains_json) {
        Ok(raw) => raw.into_iter().map(arc).collect(),
        Err(e) => {
            warn!(error = %e, service_id, "Corrupt custom service domains JSON in DB, reading as empty");
            Vec::new()
        }
    };
    CustomService {
        id: Some(id),
        service_id: arc(service_id),
        name: arc(name),
        category_name: arc(category_name),
        domains,
        created_at: Some(created_at.into_text()),
        updated_at: Some(updated_at.into_text()),
    }
}

/// The `domains` column as [`row_to_custom_service`] reads it back.
pub(crate) fn domains_to_json(domains: &[String]) -> Result<String, DomainError> {
    serde_json::to_string(domains).map_err(|e| DomainError::DatabaseError(e.to_string()))
}

#[derive(sqlx::FromRow)]
pub(crate) struct DohIdRow<T> {
    pub id: i64,
    pub name: String,
    pub client_id: String,
    pub group_id: i64,
    pub comment: Option<String>,
    pub created_at: T,
    pub updated_at: T,
}

pub(crate) const DOH_ID_COLUMNS: &str =
    "id, name, client_id, group_id, comment, created_at, updated_at";

pub(crate) fn row_to_doh_id<T: StoredTime>(
    DohIdRow {
        id,
        name,
        client_id,
        group_id,
        comment,
        created_at,
        updated_at,
    }: DohIdRow<T>,
) -> DohId {
    DohId {
        id: Some(id),
        name: arc(name),
        client_id: arc(client_id),
        group_id,
        comment: comment.map(arc),
        created_at: Some(created_at.into_text()),
        updated_at: Some(updated_at.into_text()),
    }
}

#[derive(sqlx::FromRow)]
pub(crate) struct GroupRow<T> {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    pub comment: Option<String>,
    pub is_default: bool,
    pub malware_detection_enabled: bool,
    pub created_at: Option<T>,
    pub updated_at: Option<T>,
}

pub(crate) const GROUP_COLUMNS: &str =
    "id, name, enabled, comment, is_default, malware_detection_enabled, created_at, updated_at";

/// A group and how many clients it holds.
#[derive(sqlx::FromRow)]
pub(crate) struct GroupWithClientsRow<T> {
    #[sqlx(flatten)]
    pub group: GroupRow<T>,
    pub client_count: i64,
}

pub(crate) fn row_to_group<T: StoredTime>(
    GroupRow {
        id,
        name,
        enabled,
        comment,
        is_default,
        malware_detection_enabled,
        created_at,
        updated_at,
    }: GroupRow<T>,
) -> Group {
    Group {
        id: Some(id),
        name: arc(name),
        enabled,
        comment: comment.map(arc),
        is_default,
        malware_detection_enabled,
        created_at: created_at.map(StoredTime::into_text),
        updated_at: updated_at.map(StoredTime::into_text),
    }
}

#[derive(sqlx::FromRow)]
pub(crate) struct ManagedDomainRow<T> {
    pub id: i64,
    pub name: String,
    pub domain: String,
    pub action: String,
    pub group_id: i64,
    pub comment: Option<String>,
    pub enabled: bool,
    pub service_id: Option<String>,
    pub created_at: T,
    pub updated_at: T,
    pub expires_at: Option<T>,
    pub record_type: Option<String>,
    pub block_mode: Option<String>,
}

pub(crate) const MANAGED_DOMAIN_COLUMNS: &str = "id, name, domain, action, group_id, comment, enabled, service_id, created_at, updated_at, expires_at, record_type, block_mode";

pub(crate) fn row_to_managed_domain<T: StoredTime>(
    ManagedDomainRow {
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
        record_type,
        block_mode,
    }: ManagedDomainRow<T>,
) -> ManagedDomain {
    ManagedDomain {
        id: Some(id),
        name: arc(name),
        domain: arc(domain),
        action: parse_db_action(&action),
        group_id,
        comment: comment.map(arc),
        enabled,
        service_id: service_id.map(arc),
        created_at: Some(created_at.into_text()),
        updated_at: Some(updated_at.into_text()),
        expires_at: expires_at.map(StoredTime::into_text),
        // Text the API validated on the way in; anything else reads as unset
        // rather than failing a whole page of rules.
        record_type: record_type
            .as_deref()
            .and_then(|s| RecordType::from_str(s).ok()),
        block_mode: block_mode
            .as_deref()
            .and_then(|s| RecordTypeBlockMode::from_str(s).ok()),
    }
}

/// The per-group aggregates of the grouped list: one column per field the
/// rules of a name may share or diverge on, plus the rule count and the
/// group's first and last write. A field every rule agrees on — including on
/// being empty — carries its value; a field they disagree on reads as NULL and
/// its `*_diverges` flag says so. SQLite and PostgreSQL share every expression
/// here; the domain aggregation and the `enabled` value differ — Postgres has
/// no `MIN(boolean)` — so each repository supplies those two (see the two
/// repositories).
pub(crate) const MANAGED_DOMAIN_GROUP_AGGREGATES: &str = "
       COUNT(*) AS rule_count,
       CASE WHEN COUNT(DISTINCT action) = 1 THEN MIN(action) END AS action,
       CASE WHEN COUNT(DISTINCT action) > 1 THEN 1 ELSE 0 END AS action_diverges,
       CASE WHEN COUNT(DISTINCT enabled) > 1 THEN 1 ELSE 0 END AS enabled_diverges,
       CASE WHEN COUNT(DISTINCT comment) = 1 AND (COUNT(comment) = COUNT(*) OR COUNT(comment) = 0) THEN MIN(comment) END AS comment,
       CASE WHEN COUNT(DISTINCT comment) > 1 OR (COUNT(comment) < COUNT(*) AND COUNT(comment) > 0) THEN 1 ELSE 0 END AS comment_diverges,
       CASE WHEN COUNT(DISTINCT record_type) = 1 AND (COUNT(record_type) = COUNT(*) OR COUNT(record_type) = 0) THEN MIN(record_type) END AS record_type,
       CASE WHEN COUNT(DISTINCT record_type) > 1 OR (COUNT(record_type) < COUNT(*) AND COUNT(record_type) > 0) THEN 1 ELSE 0 END AS record_type_diverges,
       CASE WHEN COUNT(DISTINCT block_mode) = 1 AND (COUNT(block_mode) = COUNT(*) OR COUNT(block_mode) = 0) THEN MIN(block_mode) END AS block_mode,
       CASE WHEN COUNT(DISTINCT block_mode) > 1 OR (COUNT(block_mode) < COUNT(*) AND COUNT(block_mode) > 0) THEN 1 ELSE 0 END AS block_mode_diverges,
       CASE WHEN COUNT(DISTINCT expires_at) = 1 AND (COUNT(expires_at) = COUNT(*) OR COUNT(expires_at) = 0) THEN MIN(expires_at) END AS expires_at,
       CASE WHEN COUNT(DISTINCT expires_at) > 1 OR (COUNT(expires_at) < COUNT(*) AND COUNT(expires_at) > 0) THEN 1 ELSE 0 END AS expires_diverges,
       CASE WHEN COUNT(DISTINCT COALESCE(service_id, '')) = 1 THEN MIN(service_id) END AS service_id,
       MIN(created_at) AS created_at,
       MAX(updated_at) AS updated_at";

#[derive(sqlx::FromRow)]
pub(crate) struct ManagedDomainGroupRow<T> {
    pub name: String,
    pub group_id: i64,
    pub rule_count: i64,
    pub domains: String,
    pub action: Option<String>,
    pub action_diverges: i32,
    pub enabled: Option<bool>,
    pub enabled_diverges: i32,
    pub comment: Option<String>,
    pub comment_diverges: i32,
    pub record_type: Option<String>,
    pub record_type_diverges: i32,
    pub block_mode: Option<String>,
    pub block_mode_diverges: i32,
    pub expires_at: Option<T>,
    pub expires_diverges: i32,
    pub service_id: Option<String>,
    pub created_at: T,
    pub updated_at: T,
}

pub(crate) fn row_to_managed_domain_group<T: StoredTime>(
    row: ManagedDomainGroupRow<T>,
) -> ManagedDomainGroup {
    let ManagedDomainGroupRow {
        name,
        group_id,
        rule_count,
        domains,
        action,
        action_diverges,
        enabled,
        enabled_diverges,
        comment,
        comment_diverges,
        record_type,
        record_type_diverges,
        block_mode,
        block_mode_diverges,
        expires_at,
        expires_diverges,
        service_id,
        created_at,
        updated_at,
    } = row;
    let mut domains: Vec<String> = domains
        .split(',')
        .filter(|domain| !domain.is_empty())
        .map(str::to_string)
        .collect();
    domains.sort_unstable();
    ManagedDomainGroup {
        name,
        group_id,
        rule_count,
        domains,
        // Text the API validated on the way in; anything else reads as unset
        // rather than failing a whole page of groups.
        action: action
            .as_deref()
            .and_then(|text| DomainAction::from_str(text).ok()),
        enabled,
        comment,
        record_type: record_type
            .as_deref()
            .and_then(|text| RecordType::from_str(text).ok()),
        block_mode: block_mode
            .as_deref()
            .and_then(|text| RecordTypeBlockMode::from_str(text).ok()),
        expires_at: expires_at.map(StoredTime::into_text),
        service_id,
        created_at: Some(created_at.into_text()),
        updated_at: Some(updated_at.into_text()),
        divergence: GroupDivergence {
            action: action_diverges != 0,
            enabled: enabled_diverges != 0,
            comment: comment_diverges != 0,
            record_type: record_type_diverges != 0,
            block_mode: block_mode_diverges != 0,
            expires_at: expires_diverges != 0,
        },
    }
}

#[derive(sqlx::FromRow)]
pub(crate) struct UserMfaRow<T> {
    pub username: String,
    pub totp_secret: String,
    pub totp_enabled: bool,
    pub created_at: T,
    pub confirmed_at: Option<T>,
}

pub(crate) const USER_MFA_COLUMNS: &str =
    "username, totp_secret, totp_enabled, created_at, confirmed_at";

pub(crate) fn row_to_user_mfa<T: StoredTime>(
    UserMfaRow {
        username,
        totp_secret,
        totp_enabled,
        created_at,
        confirmed_at,
    }: UserMfaRow<T>,
) -> UserMfa {
    UserMfa {
        username: arc(username),
        totp_secret: arc(totp_secret),
        totp_enabled,
        created_at: Some(created_at.into_text()),
        confirmed_at: confirmed_at.map(StoredTime::into_text),
    }
}

#[derive(sqlx::FromRow)]
pub(crate) struct RecoveryCodeRow<T> {
    pub id: i64,
    pub username: String,
    pub code_hash: String,
    pub used_at: Option<T>,
}

pub(crate) const RECOVERY_CODE_COLUMNS: &str = "id, username, code_hash, used_at";

pub(crate) fn row_to_recovery_code<T: StoredTime>(
    RecoveryCodeRow {
        id,
        username,
        code_hash,
        used_at,
    }: RecoveryCodeRow<T>,
) -> RecoveryCode {
    RecoveryCode {
        id,
        username: arc(username),
        code_hash: arc(code_hash),
        used_at: used_at.map(StoredTime::into_text),
    }
}

#[derive(sqlx::FromRow)]
pub(crate) struct ChallengeRow<T> {
    pub token: String,
    pub username: String,
    pub remember_me: bool,
    pub kind: String,
    pub state: Option<String>,
    pub expires_at: T,
}

pub(crate) const CHALLENGE_COLUMNS: &str = "token, username, remember_me, kind, state, expires_at";

/// A challenge whose kind is unreadable is unusable; dropping it fails the login closed.
pub(crate) fn row_to_challenge<T: StoredTime>(
    ChallengeRow {
        token,
        username,
        remember_me,
        kind,
        state,
        expires_at,
    }: ChallengeRow<T>,
) -> Option<MfaChallenge> {
    let kind = match kind.parse::<MfaMethod>() {
        Ok(kind) => kind,
        Err(e) => {
            warn!(error = %e, "Invalid MFA challenge kind in DB, ignoring challenge");
            return None;
        }
    };
    Some(MfaChallenge {
        token: arc(token),
        username: arc(username),
        remember_me,
        kind,
        state,
        expires_at: expires_at.into_text(),
    })
}

#[derive(sqlx::FromRow)]
pub(crate) struct CredentialRow<T> {
    pub id: i64,
    pub username: String,
    pub credential_id: String,
    pub label: Option<String>,
    pub passkey: String,
    pub sign_count: i64,
    pub created_at: T,
    pub last_used_at: Option<T>,
}

pub(crate) const CREDENTIAL_COLUMNS: &str =
    "id, username, credential_id, label, passkey, sign_count, created_at, last_used_at";

pub(crate) fn row_to_credential<T: StoredTime>(
    CredentialRow {
        id,
        username,
        credential_id,
        label,
        passkey,
        sign_count,
        created_at,
        last_used_at,
    }: CredentialRow<T>,
) -> WebauthnCredential {
    WebauthnCredential {
        id: Some(id),
        username: arc(username),
        credential_id: arc(credential_id),
        label: label.map(arc),
        passkey,
        sign_count,
        created_at: Some(created_at.into_text()),
        last_used_at: last_used_at.map(StoredTime::into_text),
    }
}

#[derive(sqlx::FromRow)]
pub(crate) struct RegexFilterRow<T> {
    pub id: i64,
    pub name: String,
    pub pattern: String,
    pub action: String,
    pub group_id: i64,
    pub comment: Option<String>,
    pub enabled: bool,
    pub created_at: T,
    pub updated_at: T,
}

pub(crate) const REGEX_FILTER_COLUMNS: &str =
    "id, name, pattern, action, group_id, comment, enabled, created_at, updated_at";

pub(crate) fn row_to_regex_filter<T: StoredTime>(
    RegexFilterRow {
        id,
        name,
        pattern,
        action,
        group_id,
        comment,
        enabled,
        created_at,
        updated_at,
    }: RegexFilterRow<T>,
) -> RegexFilter {
    RegexFilter {
        id: Some(id),
        name: arc(name),
        pattern: arc(pattern),
        action: parse_db_action(&action),
        group_id,
        comment: comment.map(arc),
        enabled,
        created_at: Some(created_at.into_text()),
        updated_at: Some(updated_at.into_text()),
    }
}

#[derive(sqlx::FromRow)]
pub(crate) struct SafeSearchConfigRow<T> {
    pub id: i64,
    pub group_id: i64,
    pub engine: String,
    pub enabled: bool,
    pub youtube_mode: String,
    pub created_at: T,
    pub updated_at: T,
}

pub(crate) const SAFE_SEARCH_CONFIG_COLUMNS: &str =
    "id, group_id, engine, enabled, youtube_mode, created_at, updated_at";

/// A row with an engine this release does not know is skipped; an unknown YouTube
/// mode reads as the strict default.
pub(crate) fn row_to_safe_search_config<T: StoredTime>(
    SafeSearchConfigRow {
        id,
        group_id,
        engine: engine_str,
        enabled,
        youtube_mode: youtube_mode_str,
        created_at,
        updated_at,
    }: SafeSearchConfigRow<T>,
) -> Option<SafeSearchConfig> {
    let engine = engine_str
        .parse::<SafeSearchEngine>()
        .map_err(|_| {
            warn!(engine = %engine_str, "Unrecognised Safe Search engine in database, skipping row");
        })
        .ok()?;
    let youtube_mode = youtube_mode_str.parse::<YouTubeMode>().unwrap_or_else(|_| {
        warn!(
            youtube_mode = %youtube_mode_str,
            "Unrecognised youtube_mode in database, defaulting to strict"
        );
        YouTubeMode::default()
    });
    Some(SafeSearchConfig {
        id: Some(id),
        group_id,
        engine,
        enabled,
        youtube_mode,
        created_at: Some(created_at.into_rfc3339()),
        updated_at: Some(updated_at.into_rfc3339()),
    })
}

#[derive(sqlx::FromRow)]
pub(crate) struct ScheduleProfileRow<T> {
    pub id: i64,
    pub name: String,
    pub timezone: String,
    pub comment: Option<String>,
    pub created_at: T,
    pub updated_at: T,
}

pub(crate) const SCHEDULE_PROFILE_COLUMNS: &str =
    "id, name, timezone, comment, created_at, updated_at";

pub(crate) fn row_to_schedule_profile<T: StoredTime>(
    ScheduleProfileRow {
        id,
        name,
        timezone,
        comment,
        created_at,
        updated_at,
    }: ScheduleProfileRow<T>,
) -> ScheduleProfile {
    // An unparsable stored name falls back to UTC so the profile stays readable and enforced.
    let timezone = ScheduleProfile::parse_timezone(&timezone).unwrap_or_else(|e| {
        warn!(profile_id = id, error = %e, "Invalid schedule profile timezone in database, using UTC");
        TimeZone::UTC
    });
    ScheduleProfile {
        id: Some(id),
        name: arc(name),
        timezone,
        comment: comment.map(arc),
        created_at: Some(arc(created_at.into_rfc3339())),
        updated_at: Some(arc(updated_at.into_rfc3339())),
    }
}

#[derive(sqlx::FromRow)]
pub(crate) struct TimeSlotRow<T> {
    pub id: i64,
    pub profile_id: i64,
    pub days: i64,
    pub start_time: String,
    pub end_time: String,
    pub action: String,
    pub created_at: T,
}

pub(crate) const TIME_SLOT_COLUMNS: &str =
    "id, profile_id, days, start_time, end_time, action, created_at";

/// A slot with an unknown action or an unreadable time is skipped.
pub(crate) fn row_to_time_slot<T: StoredTime>(
    TimeSlotRow {
        id,
        profile_id,
        days,
        start_time,
        end_time,
        action: action_str,
        created_at,
    }: TimeSlotRow<T>,
) -> Option<TimeSlot> {
    let action = action_str
        .parse::<ScheduleAction>()
        .map_err(|_| {
            warn!(action = %action_str, slot_id = id, "Unknown schedule action in database, skipping slot");
        })
        .ok()?;
    let parse_time = |time: &str| {
        TimeSlot::parse_time(time)
            .map_err(|e| {
                warn!(slot_id = id, error = %e, "Invalid time slot time in database, skipping slot");
            })
            .ok()
    };
    Some(TimeSlot {
        id: Some(id),
        profile_id,
        // The column's CHECK constraint keeps days within 1..=127.
        days: days as u8,
        start_time: parse_time(&start_time)?,
        end_time: parse_time(&end_time)?,
        action,
        created_at: Some(arc(created_at.into_rfc3339())),
    })
}

#[derive(sqlx::FromRow)]
pub(crate) struct SessionRow<T> {
    pub id: String,
    pub username: String,
    pub role: String,
    pub ip_address: String,
    pub user_agent: String,
    pub remember_me: bool,
    pub created_at: T,
    pub last_seen_at: T,
    pub expires_at: T,
}

pub(crate) const SESSION_COLUMNS: &str =
    "id, username, role, ip_address, user_agent, remember_me, created_at, last_seen_at, expires_at";

pub(crate) fn row_to_session<T: StoredTime>(
    SessionRow {
        id,
        username,
        role,
        ip_address,
        user_agent,
        remember_me,
        created_at,
        last_seen_at,
        expires_at,
    }: SessionRow<T>,
) -> AuthSession {
    let role = role.parse::<UserRole>().unwrap_or_else(|e| {
        error!(error = %e, "Invalid session role in database, defaulting to Viewer");
        UserRole::Viewer
    });
    AuthSession {
        id: arc(id),
        username: arc(username),
        role,
        ip_address: arc(ip_address),
        user_agent: arc(user_agent),
        remember_me,
        created_at: created_at.into_text(),
        last_seen_at: last_seen_at.into_text(),
        expires_at: expires_at.into_text(),
    }
}

#[derive(sqlx::FromRow)]
pub(crate) struct UserRow<T> {
    pub id: i64,
    pub username: String,
    pub display_name: Option<String>,
    pub password_hash: String,
    pub role: String,
    pub enabled: bool,
    pub created_at: T,
    pub updated_at: T,
}

pub(crate) const USER_COLUMNS: &str =
    "id, username, display_name, password_hash, role, enabled, created_at, updated_at";

pub(crate) fn row_to_user<T: StoredTime>(
    UserRow {
        id,
        username,
        display_name,
        password_hash,
        role,
        enabled,
        created_at,
        updated_at,
    }: UserRow<T>,
) -> User {
    let role = role.parse::<UserRole>().unwrap_or_else(|e| {
        error!(error = %e, "Invalid user role in database, defaulting to Viewer");
        UserRole::Viewer
    });
    User {
        id: Some(id),
        username: arc(username),
        display_name: display_name.map(arc),
        password_hash: arc(password_hash),
        role,
        source: UserSource::Database,
        enabled,
        created_at: Some(created_at.into_text()),
        updated_at: Some(updated_at.into_text()),
    }
}

#[derive(sqlx::FromRow)]
pub(crate) struct EnabledListSourceRow {
    pub id: i64,
    pub name: String,
    pub url: Option<String>,
}

pub(crate) const ENABLED_LIST_SOURCE_COLUMNS: &str = "id, name, url";

pub(crate) fn row_to_enabled_list_source(
    EnabledListSourceRow { id, name, url }: EnabledListSourceRow,
) -> EnabledListSource {
    EnabledListSource { id, name, url }
}

#[derive(sqlx::FromRow)]
pub(crate) struct ListAssignmentRow {
    pub source_id: i64,
    pub group_id: i64,
}

pub(crate) fn row_to_list_assignment(
    ListAssignmentRow {
        source_id,
        group_id,
    }: ListAssignmentRow,
) -> ListAssignment {
    ListAssignment {
        source_id,
        group_id,
    }
}

#[derive(sqlx::FromRow)]
pub(crate) struct AllowlistAssignmentRow {
    pub source_id: i64,
    pub group_id: i64,
    pub url: String,
    pub name: String,
}

pub(crate) fn row_to_allowlist_assignment(
    AllowlistAssignmentRow {
        source_id,
        group_id,
        url,
        name,
    }: AllowlistAssignmentRow,
) -> AllowlistAssignment {
    AllowlistAssignment {
        source_id,
        group_id,
        url,
        name,
    }
}

/// A managed domain or a regex filter as a block build reads it; `value` is the
/// domain or the pattern.
#[derive(sqlx::FromRow)]
pub(crate) struct FilterRuleRow {
    pub id: i64,
    pub name: String,
    pub value: String,
    pub action: String,
    pub group_id: i64,
}

/// A managed domain as a block build reads it: the rule fields plus the
/// record-type scope and block mode, as stored text.
#[derive(sqlx::FromRow)]
pub(crate) struct ManagedFilterRuleRow {
    pub id: i64,
    pub name: String,
    pub value: String,
    pub action: String,
    pub group_id: i64,
    pub record_type: Option<String>,
    pub block_mode: Option<String>,
}

pub(crate) const MANAGED_DOMAIN_RULE_COLUMNS: &str =
    "id, name, domain AS value, action, group_id, record_type, block_mode";
pub(crate) const REGEX_FILTER_RULE_COLUMNS: &str = "id, name, pattern AS value, action, group_id";

pub(crate) fn row_to_filter_rule(
    FilterRuleRow {
        id,
        name,
        value,
        action,
        group_id,
    }: FilterRuleRow,
) -> FilterRuleRecord {
    FilterRuleRecord {
        id,
        name,
        value,
        action,
        group_id,
        record_type: None,
        block_mode: None,
    }
}

pub(crate) fn row_to_managed_filter_rule(
    ManagedFilterRuleRow {
        id,
        name,
        value,
        action,
        group_id,
        record_type,
        block_mode,
    }: ManagedFilterRuleRow,
) -> FilterRuleRecord {
    FilterRuleRecord {
        id,
        name,
        value,
        action,
        group_id,
        record_type,
        block_mode,
    }
}

/// A client IP, subnet or DoH ID (`key`) and its group; `group_enabled` is `NULL`
/// when the group is gone.
#[derive(sqlx::FromRow)]
pub(crate) struct GroupMatchRow {
    pub key: String,
    pub group_id: i64,
    pub group_enabled: Option<bool>,
}

pub(crate) fn row_to_group_match(
    GroupMatchRow {
        key,
        group_id,
        group_enabled,
    }: GroupMatchRow,
) -> GroupMatch {
    GroupMatch {
        key,
        group_id,
        group_enabled,
    }
}
