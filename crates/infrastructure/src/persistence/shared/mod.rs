pub(crate) mod clients;
pub(crate) mod list_sources;
pub(crate) mod managed_domains;
pub(crate) mod mappers;
pub mod query_log;
pub(crate) mod write_errors;

use ferrous_dns_domain::{DomainAction, DomainError};
use jiff::{
    fmt::strtime::BrokenDownTime, fmt::temporal::DateTimeParser, tz::Offset, SignedDuration,
    Timestamp,
};
use std::borrow::Cow;
use tracing::{error, warn};

/// Column format every repository writes timestamps in; SQLite's `datetime()` emits the same shape.
const SQL_TS_FORMAT: &str = "%Y-%m-%d %H:%M:%S";

pub(crate) fn sql_ts(t: Timestamp) -> String {
    t.strftime(SQL_TS_FORMAT).to_string()
}

/// `t` as the RFC 3339 UTC text (`...Z`, trimmed fraction) the RFC-3339 columns hold.
/// Rows written earlier end in `+00:00`; [`parse_ts`] reads both.
pub(crate) fn rfc3339(t: Timestamp) -> String {
    t.to_string()
}

/// A value for one placeholder of SQL written for both stores; each store binds it
/// in its own column type.
#[derive(Debug, Clone, PartialEq)]
pub enum Bind<'a> {
    Text(Cow<'a, str>),
    Int(i64),
    Time(Timestamp),
}

/// Reads a timestamp in either text form the stores write: [`SQL_TS_FORMAT`] in UTC,
/// or RFC 3339.
pub fn parse_ts(text: &str) -> Option<Timestamp> {
    BrokenDownTime::parse(SQL_TS_FORMAT, text)
        .ok()
        .and_then(|t| t.to_datetime().ok())
        .and_then(|dt| Offset::UTC.to_timestamp(dt).ok())
        .or_else(|| DateTimeParser::new().parse_timestamp(text).ok())
}

/// [`parse_ts`] for a value a caller handed in, so a malformed one is refused.
pub(crate) fn parse_input_ts(text: &str) -> Result<Timestamp, DomainError> {
    parse_ts(text).ok_or_else(|| DomainError::InvalidInput(format!("invalid timestamp '{text}'")))
}

/// The instant `ms` before now; a window reaching past jiff's range saturates to
/// "everything" because windows come from unvalidated API floats (`?from=1e30`).
pub(crate) fn ms_ago(ms: i64) -> Timestamp {
    Timestamp::now()
        .checked_sub(SignedDuration::from_millis(ms))
        .unwrap_or(Timestamp::MIN)
}

pub(crate) fn hours_ago(hours: f32) -> Timestamp {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ts_reads_either_column_shape() {
        let whole = Timestamp::from_second(1_790_000_000).unwrap();
        assert_eq!(parse_ts(&sql_ts(whole)), Some(whole));
        assert_eq!(parse_ts(&rfc3339(whole)), Some(whole));
        // The SQL shape keeps seconds only; the RFC 3339 shape keeps auto-sized
        // fractional seconds and a `Z` offset.
        // Rows written before the `Z` shape end in `+00:00` and still parse.
        let legacy = "2026-09-06T18:25:19.5+00:00";
        assert_eq!(parse_ts(legacy), parse_ts("2026-09-06T18:25:19.5Z"));
        let with_frac = whole + SignedDuration::from_nanos(55_969_220);
        assert_eq!(parse_ts(&sql_ts(with_frac)), Some(whole));
        assert_eq!(parse_ts(&rfc3339(with_frac)), Some(with_frac));
        assert_eq!(parse_ts("not a timestamp"), None);
        assert_eq!(parse_ts(""), None);
    }
}
