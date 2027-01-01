//! A PostgreSQL database as one end of `copy-database`.

use super::pg_text;
use super::pools::{MIGRATOR, connect_options, migrate};
use crate::persistence::copy::{ColumnKind, CopyEnd, Table, Value, fingerprint_sql, read_err};
use ferrous_dns_domain::DomainError;
use futures::StreamExt;
use futures::stream::BoxStream;
use jiff_sqlx::ToSqlx;
use sqlx::postgres::{PgArguments, PgConnection, PgRow, Postgres};
use sqlx::query::Query;
use sqlx::{AssertSqlSafe, Column, ConnectOptions, Connection, Row, TypeInfo};
use std::collections::BTreeSet;

fn open_err(what: &'static str) -> impl FnOnce(sqlx::Error) -> DomainError {
    move |e| DomainError::DatabaseError(format!("{what}: {e}"))
}

pub(crate) struct PostgresCopyEnd {
    conn: PgConnection,
}

impl PostgresCopyEnd {
    /// The source, read in one snapshot.
    pub(crate) async fn open_source(
        url: &str,
        password: Option<&str>,
    ) -> Result<Self, DomainError> {
        let mut conn = connect_options(url, password)
            .map_err(open_err("Invalid PostgreSQL source"))?
            .disable_statement_logging()
            .connect()
            .await
            .map_err(open_err("Failed to connect to the PostgreSQL source"))?;
        sqlx::query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut conn)
            .await
            .map_err(open_err(
                "Failed to open a snapshot of the PostgreSQL source",
            ))?;
        Ok(Self { conn })
    }

    /// The target, migrated to this release's schema.
    pub(crate) async fn open_target(
        url: &str,
        password: Option<&str>,
    ) -> Result<Self, DomainError> {
        let options = connect_options(url, password)
            .map_err(open_err("Invalid PostgreSQL target"))?
            .disable_statement_logging();
        migrate(&options)
            .await
            .map_err(open_err("Failed to migrate the PostgreSQL target"))?;
        let conn = options
            .connect()
            .await
            .map_err(open_err("Failed to connect to the PostgreSQL target"))?;
        Ok(Self { conn })
    }
}

/// Column `i` of a row, in its column's type.
fn read_value(row: &PgRow, i: usize, table: &str) -> Result<Value, DomainError> {
    let column = row.column(i);
    let name = column.name();
    let err = |e: sqlx::Error| read_err(table, name, e);
    let value = match column.type_info().name() {
        "INT8" => row
            .try_get::<Option<i64>, _>(i)
            .map_err(err)?
            .map(Value::Int),
        "INT4" => row
            .try_get::<Option<i32>, _>(i)
            .map_err(err)?
            .map(|v| Value::Int(v.into())),
        "INT2" => row
            .try_get::<Option<i16>, _>(i)
            .map_err(err)?
            .map(|v| Value::Int(v.into())),
        "FLOAT8" => row
            .try_get::<Option<f64>, _>(i)
            .map_err(err)?
            .map(Value::Real),
        "FLOAT4" => row
            .try_get::<Option<f32>, _>(i)
            .map_err(err)?
            .map(|v| Value::Real(v.into())),
        "BOOL" => row
            .try_get::<Option<bool>, _>(i)
            .map_err(err)?
            .map(Value::Bool),
        "TEXT" | "VARCHAR" | "NAME" => row
            .try_get::<Option<String>, _>(i)
            .map_err(err)?
            .map(Value::Text),
        "TIMESTAMPTZ" => row
            .try_get::<Option<jiff_sqlx::Timestamp>, _>(i)
            .map_err(err)?
            .map(|at| Value::Time(at.to_jiff())),
        other => {
            return Err(read_err(
                table,
                name,
                format!("unsupported column type {other}"),
            ));
        }
    };
    Ok(value.unwrap_or(Value::Null))
}

/// PostgreSQL types every parameter, so a NULL carries its column's type.
fn bind_value<'q>(
    query: Query<'q, Postgres, PgArguments>,
    value: Value,
    kind: ColumnKind,
) -> Query<'q, Postgres, PgArguments> {
    match (value, kind) {
        (Value::Null, ColumnKind::Int) => query.bind(Option::<i64>::None),
        (Value::Null, ColumnKind::Real) => query.bind(Option::<f64>::None),
        (Value::Null, ColumnKind::Bool) => query.bind(Option::<bool>::None),
        (Value::Null, ColumnKind::Text) => query.bind(Option::<String>::None),
        (Value::Null, ColumnKind::Time) => query.bind(Option::<jiff_sqlx::Timestamp>::None),
        (Value::Int(v), _) => query.bind(v),
        (Value::Real(v), _) => query.bind(v),
        (Value::Bool(v), _) => query.bind(v),
        // PostgreSQL text cannot hold U+0000; the server's writer stores U+FFFD too.
        (Value::Text(v), _) => query.bind(pg_text(&v).into_owned()),
        (Value::Time(at), _) => query.bind(at.to_sqlx()),
    }
}

fn column_kind(data_type: &str) -> Option<ColumnKind> {
    Some(match data_type {
        "bigint" | "integer" | "smallint" => ColumnKind::Int,
        "double precision" | "real" => ColumnKind::Real,
        "boolean" => ColumnKind::Bool,
        "text" | "character varying" => ColumnKind::Text,
        "timestamp with time zone" => ColumnKind::Time,
        _ => return None,
    })
}

impl CopyEnd for PostgresCopyEnd {
    const BIND_LIMIT: usize = 65_535;

    fn shipped_migrations() -> BTreeSet<i64> {
        MIGRATOR.iter().map(|m| m.version).collect()
    }

    async fn applied_migrations(&mut self) -> Result<Vec<i64>, sqlx::Error> {
        // 42P01: no such table.
        match sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE success")
            .fetch_all(&mut self.conn)
            .await
        {
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42P01") => Ok(Vec::new()),
            applied => applied,
        }
    }

    /// In the schema the migrations created their tables in: the first of the
    /// `search_path`, `public` unless the database or the user says otherwise.
    async fn tables_and_references(
        &mut self,
    ) -> Result<(Vec<String>, Vec<(String, String)>), sqlx::Error> {
        let names: Vec<String> = sqlx::query_scalar(
            "SELECT table_name::TEXT FROM information_schema.tables
             WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'",
        )
        .fetch_all(&mut self.conn)
        .await?;
        let references: Vec<(String, String)> = sqlx::query_as(
            "SELECT child.relname::TEXT, parent.relname::TEXT
             FROM pg_constraint c
             JOIN pg_class child ON child.oid = c.conrelid
             JOIN pg_class parent ON parent.oid = c.confrelid
             JOIN pg_namespace n ON n.oid = child.relnamespace
             WHERE c.contype = 'f' AND n.nspname = current_schema()",
        )
        .fetch_all(&mut self.conn)
        .await?;
        Ok((names, references))
    }

    async fn columns(&mut self, table: &str) -> Result<Vec<(String, ColumnKind)>, DomainError> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT column_name::TEXT, data_type::TEXT FROM information_schema.columns
             WHERE table_schema = current_schema() AND table_name = $1
             ORDER BY ordinal_position",
        )
        .bind(table)
        .fetch_all(&mut self.conn)
        .await
        .map_err(open_err("Failed to read the target's schema"))?;
        rows.into_iter()
            .map(|(name, data_type)| {
                let kind = column_kind(&data_type).ok_or_else(|| {
                    DomainError::DatabaseError(format!(
                        "{table}.{name} has type {data_type}, which the copy does not handle"
                    ))
                })?;
                Ok((name, kind))
            })
            .collect()
    }

    async fn begin(&mut self) -> Result<(), sqlx::Error> {
        self.execute("BEGIN").await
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

    /// The copied ids go in as they are, past the identity columns' own.
    async fn insert(&mut self, table: &Table, rows: Vec<Vec<Value>>) -> Result<u64, sqlx::Error> {
        let columns = table.columns.len();
        let column_list = table
            .columns
            .iter()
            .map(|(name, _)| format!("\"{name}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let placeholders = (0..rows.len())
            .map(|r| {
                let row = (1..=columns)
                    .map(|c| format!("${}", r * columns + c))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("({row})")
            })
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "INSERT INTO {} ({column_list}) OVERRIDING SYSTEM VALUE VALUES {placeholders}",
            table.name
        );
        let mut query = sqlx::query(AssertSqlSafe(sql));
        for row in rows {
            for (value, (_, kind)) in row.into_iter().zip(&table.columns) {
                query = bind_value(query, value, *kind);
            }
        }
        Ok(query.execute(&mut self.conn).await?.rows_affected())
    }

    /// Identity columns hand out ids after the copied ones, as AUTOINCREMENT does.
    async fn continue_ids(&mut self) -> Result<(), sqlx::Error> {
        let identities: Vec<String> = sqlx::query_scalar(
            "SELECT table_name::TEXT FROM information_schema.columns
             WHERE table_schema = current_schema() AND column_name = 'id' AND is_identity = 'YES'",
        )
        .fetch_all(&mut self.conn)
        .await?;
        for table in identities {
            sqlx::query(AssertSqlSafe(format!(
                "SELECT setval(pg_get_serial_sequence('{table}', 'id'),
                               COALESCE((SELECT MAX(id) FROM {table}), 0) + 1, false)"
            )))
            .execute(&mut self.conn)
            .await?;
        }
        Ok(())
    }

    /// The copied tables only: a bare ANALYZE also visits the system catalogs, which
    /// a database owner may not analyze.
    async fn analyze(&mut self, tables: &[String]) -> Result<(), sqlx::Error> {
        if tables.is_empty() {
            return Ok(());
        }
        let tables: Vec<String> = tables.iter().map(|table| format!("\"{table}\"")).collect();
        sqlx::query(AssertSqlSafe(format!("ANALYZE {}", tables.join(", "))))
            .execute(&mut self.conn)
            .await
            .map(drop)
    }

    async fn close(self) -> Result<(), sqlx::Error> {
        self.conn.close().await
    }
}
