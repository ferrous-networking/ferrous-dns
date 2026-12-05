pub(crate) mod clients;
pub(crate) mod list_sources;
pub(crate) mod managed_domains;
pub(crate) mod mappers;
pub mod query_log;
pub(crate) mod write_errors;

use chrono::{DateTime, Utc};
use ferrous_dns_domain::{DomainAction, DomainError};
use std::borrow::Cow;
use tracing::{error, warn};

/// Column format every repository writes timestamps in; SQLite's `datetime()` emits the same shape.
const SQL_TS_FORMAT: &str = "%Y-%m-%d %H:%M:%S";

pub(crate) fn sql_ts(t: DateTime<Utc>) -> String {
    t.format(SQL_TS_FORMAT).to_string()
}

/// A value for one placeholder of SQL written for both stores; each store binds it
/// in its own column type.
#[derive(Debug, Clone, PartialEq)]
pub enum Bind<'a> {
    Text(Cow<'a, str>),
    Int(i64),
    Time(DateTime<Utc>),
}

/// Reads a timestamp in either text form the stores write: [`SQL_TS_FORMAT`] in UTC,
/// or RFC 3339.
pub fn parse_ts(text: &str) -> Option<DateTime<Utc>> {
    chrono::NaiveDateTime::parse_from_str(text, SQL_TS_FORMAT)
        .map(|naive| naive.and_utc())
        .ok()
        .or_else(|| {
            DateTime::parse_from_rfc3339(text)
                .ok()
                .map(|at| at.with_timezone(&Utc))
        })
}

/// [`parse_ts`] for a value a caller handed in, so a malformed one is refused.
pub(crate) fn parse_input_ts(text: &str) -> Result<DateTime<Utc>, DomainError> {
    parse_ts(text).ok_or_else(|| DomainError::InvalidInput(format!("invalid timestamp '{text}'")))
}

/// The instant `ms` before now; a window reaching past chrono's range saturates to
/// "everything" because windows come from unvalidated API floats (`?from=1e30`).
pub(crate) fn ms_ago(ms: i64) -> DateTime<Utc> {
    chrono::Duration::try_milliseconds(ms)
        .and_then(|d| Utc::now().checked_sub_signed(d))
        .unwrap_or(DateTime::<Utc>::MIN_UTC)
}

pub(crate) fn hours_ago(hours: f32) -> DateTime<Utc> {
    ms_ago((hours * 3_600_000.0) as i64)
}

/// `map_err` adapter: logs `ctx` with the sqlx error and yields `DomainError::DatabaseError`.
pub(crate) fn db_err(ctx: &'static str) -> impl FnOnce(sqlx::Error) -> DomainError {
    move |e| {
        error!(error = %e, "{ctx}");
        DomainError::DatabaseError(e.to_string())
    }
}

/// `%needle%` for `LIKE ? ESCAPE '\'`, so `%`, `_` and `\` in user input match literally.
pub(crate) fn contains_pattern(needle: &str) -> String {
    let mut pattern = String::with_capacity(needle.len() + 2);
    pattern.push('%');
    for ch in needle.chars() {
        if matches!(ch, '%' | '_' | '\\') {
            pattern.push('\\');
        }
        pattern.push(ch);
    }
    pattern.push('%');
    pattern
}

pub(crate) fn is_unique_violation(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(db) if db.is_unique_violation())
}

/// For both stores, since [`write_errors`] reads it for both. The message is SQLite's:
/// `ON DELETE RESTRICT` fails there with SQLITE_CONSTRAINT_TRIGGER (1811), which sqlx
/// does not classify as a foreign key; PostgreSQL never words an error that way.
pub(crate) fn is_fk_violation(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(db)
        if db.is_foreign_key_violation() || db.message() == "FOREIGN KEY constraint failed")
}

/// Reads a stored `action` column; an unknown value falls back to `Deny` so a corrupt row fails closed.
pub(crate) fn parse_db_action(action: &str) -> DomainAction {
    action.parse().unwrap_or_else(|_| {
        warn!(action, "Invalid domain action in DB, defaulting to Deny");
        DomainAction::Deny
    })
}
