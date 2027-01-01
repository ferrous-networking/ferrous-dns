//! A SQLite file as one end of `copy-database`.

use super::database::{MIGRATOR, create_write_pool, is_busy};
use super::database_url;
use crate::persistence::copy::{ColumnKind, CopyEnd, Table, Value, fingerprint_sql, read_err};
use crate::persistence::shared::sql_ts;
use ferrous_dns_domain::DomainError;
use ferrous_dns_domain::config::DatabaseConfig;
use futures::StreamExt;
use futures::stream::BoxStream;
use sqlx::query::Query;
use sqlx::sqlite::{
    Sqlite, SqliteArguments, SqliteConnectOptions, SqliteConnection, SqliteLockingMode, SqliteRow,
};
use sqlx::{AssertSqlSafe, Column, ConnectOptions, Connection, Row, TypeInfo, ValueRef};
use std::collections::BTreeSet;
use std::str::FromStr;
use std::time::Duration;

/// How long the copy waits for a running server to let go of a SQLite source.
const BUSY_TIMEOUT: Duration = Duration::from_secs(2);

fn open_err(what: &'static str) -> impl FnOnce(sqlx::Error) -> DomainError {
    move |e| DomainError::DatabaseError(format!("{what}: {e}"))
}

pub(crate) struct SqliteCopyEnd {
    conn: SqliteConnection,
}

impl SqliteCopyEnd {
    /// The source, locked first, so a running server is caught instead of writing
    /// under the copy.
    pub(crate) async fn open_source(path: &str) -> Result<Self, DomainError> {
        let options = SqliteConnectOptions::from_str(&database_url(path))
            .map_err(open_err("Invalid SQLite source"))?
            .create_if_missing(false)
            .locking_mode(SqliteLockingMode::Exclusive)
            .busy_timeout(BUSY_TIMEOUT)
            .disable_statement_logging();
        let mut conn = SqliteConnection::connect_with(&options)
            .await
            .map_err(open_err("Failed to open the SQLite source"))?;
        // In exclusive locking mode the first write lock stays until the connection
        // closes; the server cannot write under the copy.
        for statement in ["BEGIN EXCLUSIVE", "COMMIT"] {
            sqlx::query(statement)
                .execute(&mut conn)
                .await
                .map_err(|e| {
                    if is_busy(&e) {
                        DomainError::DatabaseError(
                            "the SQLite source is in use; stop the server before copying it"
                                .to_string(),
                        )
                    } else {
                        open_err("Failed to lock the SQLite source")(e)
                    }
                })?;
        }
        Ok(Self { conn })
    }

    /// The target, migrated to this release's schema with the file settings the
    /// server needs.
    pub(crate) async fn open_target(path: &str) -> Result<Self, DomainError> {
        let url = database_url(path);
        create_write_pool(&url, &DatabaseConfig::default())
            .await
            .map_err(open_err("Failed to create the SQLite target"))?
            .close()
            .await;
        let options = SqliteConnectOptions::from_str(&url)
            .map_err(open_err("Invalid SQLite target"))?
            .foreign_keys(true)
            .busy_timeout(BUSY_TIMEOUT)
            .disable_statement_logging();
        let conn = SqliteConnection::connect_with(&options)
            .await
            .map_err(open_err("Failed to open the SQLite target"))?;
        Ok(Self { conn })
    }
}

/// Column `i` of a row, in the storage class the value has: SQLite types values, not
/// columns.
fn read_value(row: &SqliteRow, i: usize, table: &str) -> Result<Value, DomainError> {
    let column = row.column(i).name();
    let raw = row.try_get_raw(i).map_err(|e| read_err(table, column, e))?;
    if raw.is_null() {
        return Ok(Value::Null);
    }
    let class = raw.type_info().name().to_string();
    let value = match class.as_str() {
        "INTEGER" | "BOOLEAN" => {
            Value::Int(row.try_get(i).map_err(|e| read_err(table, column, e))?)
        }
        "REAL" => Value::Real(row.try_get(i).map_err(|e| read_err(table, column, e))?),
        "TEXT" | "DATETIME" | "DATE" | "TIME" => {
            Value::Text(row.try_get(i).map_err(|e| read_err(table, column, e))?)
        }
        other => {
            return Err(read_err(
                table,
                column,
                format!("unsupported value type {other}"),
            ));
        }
    };
    Ok(value)
}

fn bind_value<'q>(
    query: Query<'q, Sqlite, SqliteArguments>,
    value: Value,
) -> Query<'q, Sqlite, SqliteArguments> {
    match value {
        Value::Null => query.bind(Option::<String>::None),
        Value::Int(v) => query.bind(v),
        Value::Real(v) => query.bind(v),
        Value::Bool(v) => query.bind(i64::from(v)),
        Value::Text(v) => query.bind(v),
        Value::Time(at) => query.bind(sql_ts(at)),
    }
}

/// SQLite's affinity rules, as far as this schema uses them. A timestamp column is
/// text here; the value's own type decides how it is written.
fn column_kind(declared: &str) -> ColumnKind {
    let declared = declared.to_ascii_uppercase();
    if declared.contains("INT") {
        ColumnKind::Int
    } else if declared.contains("BOOL") {
        ColumnKind::Bool
    } else if declared.contains("REAL") || declared.contains("FLOA") || declared.contains("DOUB") {
        ColumnKind::Real
    } else {
        ColumnKind::Text
    }
}

impl CopyEnd for SqliteCopyEnd {
    const BIND_LIMIT: usize = 999;

    fn shipped_migrations() -> BTreeSet<i64> {
        MIGRATOR.iter().map(|m| m.version).collect()
    }

    async fn applied_migrations(&mut self) -> Result<Vec<i64>, sqlx::Error> {
        match sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE success")
            .fetch_all(&mut self.conn)
            .await
        {
            Err(sqlx::Error::Database(e)) if e.message().contains("no such table") => {
                Ok(Vec::new())
            }
            applied => applied,
        }
    }

    async fn tables_and_references(
        &mut self,
    ) -> Result<(Vec<String>, Vec<(String, String)>), sqlx::Error> {
        let names: Vec<String> =
            sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table'")
                .fetch_all(&mut self.conn)
                .await?;
        let mut references = Vec::new();
        for name in &names {
            let parents: Vec<String> = sqlx::query_scalar(AssertSqlSafe(format!(
                "SELECT \"table\" FROM pragma_foreign_key_list('{name}')"
            )))
            .fetch_all(&mut self.conn)
            .await?;
            references.extend(parents.into_iter().map(|parent| (name.clone(), parent)));
        }
        Ok((names, references))
    }

    async fn columns(&mut self, table: &str) -> Result<Vec<(String, ColumnKind)>, DomainError> {
        let rows = sqlx::query(AssertSqlSafe(format!(
            "SELECT name, type FROM pragma_table_info('{table}') ORDER BY cid"
        )))
        .fetch_all(&mut self.conn)
        .await
        .map_err(open_err("Failed to read the target's schema"))?;
        Ok(rows
            .iter()
            .map(|row| {
                let declared: String = row.get("type");
                (row.get("name"), column_kind(&declared))
            })
            .collect())
    }

    /// IMMEDIATE takes the write lock up front.
    async fn begin(&mut self) -> Result<(), sqlx::Error> {
        self.execute("BEGIN IMMEDIATE").await
    }

    async fn execute(&mut self, sql: &str) -> Result<(), sqlx::Error> {
        sqlx::query(AssertSqlSafe(sql.to_string()))
            .execute(&mut self.conn)
            .await
            .map(drop)
    }

    async fn fingerprint(
        &mut self,
        table: &str,
        has_id: bool,
    ) -> Result<(i64, i64, i64), sqlx::Error> {
        sqlx::query_as(AssertSqlSafe(fingerprint_sql(table, has_id)))
            .fetch_one(&mut self.conn)
            .await
    }

    fn rows<'a>(
        &'a mut self,
        select: String,
        table: &'a str,
        columns: usize,
    ) -> BoxStream<'a, Result<Vec<Value>, DomainError>> {
        sqlx::query(AssertSqlSafe(select))
            .fetch(&mut self.conn)
            .map(move |row| {
                let row = row.map_err(open_err("Failed to read the source"))?;
                (0..columns).map(|i| read_value(&row, i, table)).collect()
            })
            .boxed()
    }

    async fn insert(&mut self, table: &Table, rows: Vec<Vec<Value>>) -> Result<u64, sqlx::Error> {
        let column_list = table
            .columns
            .iter()
            .map(|(name, _)| format!("\"{name}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let row = format!("({})", vec!["?"; table.columns.len()].join(", "));
        let sql = format!(
            "INSERT INTO {} ({column_list}) VALUES {}",
            table.name,
            vec![row; rows.len()].join(", ")
        );
        let mut query = sqlx::query(AssertSqlSafe(sql));
        for value in rows.into_iter().flatten() {
            query = bind_value(query, value);
        }
        Ok(query.execute(&mut self.conn).await?.rows_affected())
    }

    /// AUTOINCREMENT already hands out ids after the highest one written.
    async fn continue_ids(&mut self) -> Result<(), sqlx::Error> {
        Ok(())
    }

    /// The server seeds the statistics and runs `PRAGMA optimize` when it opens the
    /// file.
    async fn analyze(&mut self, _tables: &[String]) -> Result<(), sqlx::Error> {
        Ok(())
    }

    async fn close(self) -> Result<(), sqlx::Error> {
        self.conn.close().await
    }
}
