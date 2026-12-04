//! One column value on its way between the engines: read in the source's types (by
//! the source's `CopyEnd`), converted here to the target column's, bound in the
//! target's.

use super::catalog::ColumnKind;
use crate::persistence::shared::{parse_ts, sql_ts};
use chrono::{DateTime, Utc};
use ferrous_dns_domain::DomainError;

/// The SQLite text columns the stores fill with RFC 3339, not `YYYY-MM-DD HH:MM:SS`.
/// A PostgreSQL `timestamptz` copied into one of them keeps that shape.
pub const RFC3339_COLUMNS: [(&str, &str); 7] = [
    ("blocklist_sources", "last_synced_at"),
    ("whitelist_sources", "last_synced_at"),
    ("safe_search_configs", "created_at"),
    ("safe_search_configs", "updated_at"),
    ("schedule_profiles", "created_at"),
    ("schedule_profiles", "updated_at"),
    ("time_slots", "created_at"),
];

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    Null,
    Int(i64),
    Real(f64),
    Bool(bool),
    Text(String),
    Time(DateTime<Utc>),
}

pub(crate) fn read_err(table: &str, column: &str, e: impl std::fmt::Display) -> DomainError {
    DomainError::DatabaseError(format!("Failed to read {table}.{column}: {e}"))
}

fn convert_err(table: &str, column: &str, id: &Value, value: &Value, why: &str) -> DomainError {
    let id = match id {
        Value::Int(id) => format!(" (id {id})"),
        _ => String::new(),
    };
    DomainError::DatabaseError(format!(
        "{table}.{column}{id}: {why}: {value:?}; fix or delete the row and copy again"
    ))
}

/// `value` as the target column `kind` holds it. `id` names the row in an error.
pub(super) fn convert(
    value: Value,
    kind: ColumnKind,
    table: &str,
    column: &str,
    id: &Value,
) -> Result<Value, DomainError> {
    let fail = |value: &Value, why: &str| Err(convert_err(table, column, id, value, why));
    Ok(match (kind, value) {
        (_, Value::Null) => Value::Null,
        (ColumnKind::Int, Value::Int(v)) => Value::Int(v),
        (ColumnKind::Int, Value::Bool(v)) => Value::Int(v.into()),
        (ColumnKind::Int, Value::Text(text)) => match text.trim().parse() {
            Ok(v) => Value::Int(v),
            Err(_) => return fail(&Value::Text(text), "not an integer"),
        },
        (ColumnKind::Real, Value::Real(v)) => Value::Real(v),
        (ColumnKind::Real, Value::Int(v)) => Value::Real(v as f64),
        (ColumnKind::Bool, Value::Bool(v)) => Value::Bool(v),
        (ColumnKind::Bool, Value::Int(v)) => Value::Bool(v != 0),
        (ColumnKind::Bool, Value::Text(text)) => match text.trim() {
            "1" | "true" | "TRUE" => Value::Bool(true),
            "0" | "false" | "FALSE" => Value::Bool(false),
            _ => return fail(&Value::Text(text), "not a boolean"),
        },
        (ColumnKind::Time, Value::Time(at)) => Value::Time(at),
        (ColumnKind::Time, Value::Text(text)) => match parse_ts(text.trim()) {
            Some(at) => Value::Time(at),
            None => return fail(&Value::Text(text), "not a timestamp"),
        },
        (ColumnKind::Time, Value::Int(secs)) => match DateTime::from_timestamp(secs, 0) {
            Some(at) => Value::Time(at),
            None => return fail(&Value::Int(secs), "not a timestamp"),
        },
        (ColumnKind::Text, Value::Text(text)) => Value::Text(text),
        // A SQLite target keeps timestamps as text, in the shape its stores write.
        (ColumnKind::Text, Value::Time(at)) => {
            if RFC3339_COLUMNS.contains(&(table, column)) {
                Value::Text(at.to_rfc3339())
            } else {
                Value::Text(sql_ts(at))
            }
        }
        (ColumnKind::Text, Value::Int(v)) => Value::Text(v.to_string()),
        (ColumnKind::Text, Value::Real(v)) => Value::Text(v.to_string()),
        (_, value) => return fail(&value, "does not fit the column's type"),
    })
}
