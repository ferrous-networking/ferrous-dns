//! `copy-database`: moves every row from one backend to the other, SQLite to
//! PostgreSQL or back. The target is migrated first and must be empty; the tables,
//! their columns and their order come from its catalog, so the copy follows the
//! schema without a hand-kept list. One target transaction holds the whole copy:
//! a failure leaves the target migrated and empty, and a rerun starts over. The
//! order and the checks live here; each backend's [`CopyEnd`] speaks its own SQL.

mod catalog;
mod values;

use super::{postgres, sqlite, Endpoint};
use ferrous_dns_domain::DomainError;
use futures::stream::BoxStream;
use futures::TryStreamExt;
use std::collections::BTreeSet;
use tracing::{info, warn};

pub(crate) use catalog::{ColumnKind, Table};
pub use values::RFC3339_COLUMNS;
pub(crate) use values::{read_err, Value};

/// Rows per INSERT, at most; fewer when the columns would pass the bind limit.
const MAX_BATCH_ROWS: usize = 1_000;

pub struct CopyOptions<'a> {
    /// Leaves the query log and its rollups behind.
    pub without_query_log: bool,
    /// The PostgreSQL password, for whichever end has none in its URL.
    pub password: Option<&'a str>,
}

/// Rows copied, per table, in copy order.
#[derive(Debug, Default)]
pub struct CopyReport {
    pub tables: Vec<(String, u64)>,
}

/// One end of a copy, in its engine's SQL: the source is read in one snapshot, the
/// target written in one transaction.
pub(crate) trait CopyEnd: Sized {
    /// Most binds one statement takes.
    const BIND_LIMIT: usize;

    /// The migration versions this release ships for the engine.
    fn shipped_migrations() -> BTreeSet<i64>;

    /// The migration versions the database recorded; none when it never ran them.
    async fn applied_migrations(&mut self) -> Result<Vec<i64>, sqlx::Error>;

    /// Every table, and every foreign key as `(child, parent)`.
    async fn tables_and_references(
        &mut self,
    ) -> Result<(Vec<String>, Vec<(String, String)>), sqlx::Error>;

    /// What each column of `table` holds, in column order.
    async fn columns(&mut self, table: &str) -> Result<Vec<(String, ColumnKind)>, DomainError>;

    /// Starts the transaction that holds the whole copy.
    async fn begin(&mut self) -> Result<(), sqlx::Error>;

    async fn execute(&mut self, sql: &str) -> Result<(), sqlx::Error>;

    /// The rows of `table` as count, sum of ids and highest id (both 0 unless
    /// `has_id`: an integer `id` column).
    async fn fingerprint(
        &mut self,
        table: &str,
        has_id: bool,
    ) -> Result<(i64, i64, i64), sqlx::Error>;

    /// The rows `select` reads from `table`, each as its `columns` values.
    fn rows<'a>(
        &'a mut self,
        select: String,
        table: &'a str,
        columns: usize,
    ) -> BoxStream<'a, Result<Vec<Value>, DomainError>>;

    /// Writes `rows` into `table` as given, ids included.
    async fn insert(&mut self, table: &Table, rows: Vec<Vec<Value>>) -> Result<u64, sqlx::Error>;

    /// Inside the copy, once every row is in: new rows get ids after the copied ones.
    async fn continue_ids(&mut self) -> Result<(), sqlx::Error>;

    /// After the copy committed: fresh planner statistics for `tables`.
    async fn analyze(&mut self, tables: &[String]) -> Result<(), sqlx::Error>;

    async fn close(self) -> Result<(), sqlx::Error>;
}

/// The copy is a command: its errors go back to the caller, which prints them, so
/// unlike `shared::db_err` this does not log them too.
fn db_err(what: &str) -> impl Fn(sqlx::Error) -> DomainError + '_ {
    move |e| DomainError::DatabaseError(format!("{what}: {e}"))
}

/// Whether `table` belongs to the query log: the raw rows, their rollups and the
/// rollups' coverage.
fn is_query_log_table(table: &str) -> bool {
    table == "query_log" || table.starts_with("query_log_")
}

/// The rows a freshly migrated database already holds, which the copy replaces.
const SEED_ROWS: [(&str, i64); 2] = [("groups", 1), ("query_log_rollup_state", 1)];

/// Copies every row of `from` into `to`, which must be the other backend.
pub async fn copy_database(
    from: &Endpoint,
    to: &Endpoint,
    options: &CopyOptions<'_>,
) -> Result<CopyReport, DomainError> {
    let password = options.password;
    let without_query_log = options.without_query_log;
    match (from, to) {
        (Endpoint::Sqlite(from), Endpoint::Postgres(to)) => {
            let source = checked(sqlite::SqliteCopyEnd::open_source(from).await?).await?;
            let target = postgres::PostgresCopyEnd::open_target(to, password).await?;
            run(source, target, without_query_log).await
        }
        (Endpoint::Postgres(from), Endpoint::Sqlite(to)) => {
            let source =
                checked(postgres::PostgresCopyEnd::open_source(from, password).await?).await?;
            let target = sqlite::SqliteCopyEnd::open_target(to).await?;
            run(source, target, without_query_log).await
        }
        _ => Err(DomainError::InvalidInput(
            "copy-database moves data between SQLite and PostgreSQL; to copy a database \
             to the same engine use --backup-database (SQLite) or pg_dump (PostgreSQL)"
                .to_string(),
        )),
    }
}

/// The source, once it is at this release's schema.
async fn checked<S: CopyEnd>(mut source: S) -> Result<S, DomainError> {
    let applied: BTreeSet<i64> = source
        .applied_migrations()
        .await
        .map_err(db_err("Failed to read the source's migrations"))?
        .into_iter()
        .collect();
    if applied != S::shipped_migrations() {
        close(source, "source").await;
        return Err(DomainError::DatabaseError(
            "the source's schema is not this release's: run `ferrous-dns migrate-database \
             --url <source>` on it first"
                .to_string(),
        ));
    }
    Ok(source)
}

async fn close(end: impl CopyEnd, which: &str) {
    if let Err(e) = end.close().await {
        warn!(error = %e, "Failed to close the copy's {which}");
    }
}

async fn run<S: CopyEnd, T: CopyEnd>(
    mut source: S,
    mut target: T,
    without_query_log: bool,
) -> Result<CopyReport, DomainError> {
    let result = copy_rows(&mut source, &mut target, without_query_log).await;
    // The source's snapshot ends with its connection.
    close(source, "source").await;
    if let Ok(report) = &result {
        // The copy is committed by now; the statistics only speed the first reads up.
        let tables: Vec<String> = report.tables.iter().map(|(t, _)| t.clone()).collect();
        if let Err(e) = target.analyze(&tables).await {
            warn!(error = %e, "Failed to analyze the copied tables; autovacuum will");
        }
    }
    close(target, "target").await;
    result
}

async fn copy_rows<S: CopyEnd, T: CopyEnd>(
    source: &mut S,
    target: &mut T,
    without_query_log: bool,
) -> Result<CopyReport, DomainError> {
    let tables = catalog::tables(target).await?;
    // A copy without the query log still refuses a target that has one: clearing
    // the seed groups would strip its rows of their group.
    check_empty(target, &tables).await?;
    let tables: Vec<Table> = tables
        .into_iter()
        .filter(|t| !(without_query_log && is_query_log_table(&t.name)))
        .collect();

    target
        .begin()
        .await
        .map_err(db_err("Failed to start the copy"))?;
    // The check runs inside the transaction: a mismatch leaves the target as it was.
    let copied = match copy_tables(source, target, &tables).await {
        Ok(report) => verify(source, target, &tables, &report)
            .await
            .map(|()| report),
        Err(e) => Err(e),
    };
    match copied {
        Ok(report) => target
            .execute("COMMIT")
            .await
            .map(|()| report)
            .map_err(db_err("Failed to commit the copy")),
        Err(e) => {
            if let Err(rollback) = target.execute("ROLLBACK").await {
                warn!(error = %rollback, "Failed to roll the copy back; closing the target discards it");
            }
            Err(e)
        }
    }
}

/// A target with rows beyond its seed is someone's data: the copy never mixes.
async fn check_empty(target: &mut impl CopyEnd, tables: &[Table]) -> Result<(), DomainError> {
    for table in tables {
        let seeded = SEED_ROWS
            .iter()
            .find(|(name, _)| *name == table.name)
            .map_or(0, |(_, rows)| *rows);
        let (rows, _, _) = target
            .fingerprint(&table.name, false)
            .await
            .map_err(db_err("Failed to inspect the target"))?;
        if rows > seeded {
            return Err(DomainError::DatabaseError(format!(
                "the target already holds data ({} has {rows} rows); copy into a new, \
                 empty database",
                table.name
            )));
        }
    }
    Ok(())
}

async fn copy_tables<S: CopyEnd, T: CopyEnd>(
    source: &mut S,
    target: &mut T,
    tables: &[Table],
) -> Result<CopyReport, DomainError> {
    // The seed rows go first, children before parents, so the source's take their place.
    for table in tables.iter().rev() {
        if SEED_ROWS.iter().any(|(name, _)| *name == table.name) {
            target
                .execute(&format!("DELETE FROM {}", table.name))
                .await
                .map_err(db_err("Failed to clear the target's seed rows"))?;
        }
    }

    let mut report = CopyReport::default();
    for table in tables {
        let rows = copy_table(source, target, table).await?;
        info!(table = %table.name, rows, "Copied");
        report.tables.push((table.name.clone(), rows));
    }
    target.continue_ids().await.map_err(db_err(
        "Failed to move the id generators past the copied ids",
    ))?;
    Ok(report)
}

async fn copy_table<S: CopyEnd, T: CopyEnd>(
    source: &mut S,
    target: &mut T,
    table: &Table,
) -> Result<u64, DomainError> {
    let column_list = table
        .columns
        .iter()
        .map(|(name, _)| format!("\"{name}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let select = format!("SELECT {column_list} FROM {}", table.name);
    let id_column = table.columns.iter().position(|(name, _)| name == "id");
    let batch_rows = (T::BIND_LIMIT / table.columns.len().max(1)).clamp(1, MAX_BATCH_ROWS);

    let mut rows = source.rows(select, &table.name, table.columns.len());
    let mut batch: Vec<Vec<Value>> = Vec::with_capacity(batch_rows);
    let mut copied = 0u64;
    while let Some(values) = rows.try_next().await? {
        batch.push(convert_row(values, table, id_column)?);
        if batch.len() == batch_rows {
            copied += insert(target, table, std::mem::take(&mut batch)).await?;
        }
    }
    if !batch.is_empty() {
        copied += insert(target, table, batch).await?;
    }
    Ok(copied)
}

fn convert_row(
    values: Vec<Value>,
    table: &Table,
    id_column: Option<usize>,
) -> Result<Vec<Value>, DomainError> {
    let id = id_column.map_or(Value::Null, |i| values[i].clone());
    values
        .into_iter()
        .zip(&table.columns)
        .map(|(value, (column, kind))| values::convert(value, *kind, &table.name, column, &id))
        .collect()
}

async fn insert(
    target: &mut impl CopyEnd,
    table: &Table,
    rows: Vec<Vec<Value>>,
) -> Result<u64, DomainError> {
    target
        .insert(table, rows)
        .await
        .map_err(|e| DomainError::DatabaseError(format!("Failed to write {}: {e}", table.name)))
}

/// Each table holds the same rows on both ends: as many, under the same ids. A
/// mismatch fails the run.
async fn verify<S: CopyEnd, T: CopyEnd>(
    source: &mut S,
    target: &mut T,
    tables: &[Table],
    report: &CopyReport,
) -> Result<(), DomainError> {
    for table in tables {
        let copied = report
            .tables
            .iter()
            .find(|(name, _)| *name == table.name)
            .map_or(0, |(_, rows)| *rows);
        // Text ids (sessions) are checked by count alone.
        let has_id = table
            .columns
            .iter()
            .any(|(name, kind)| name == "id" && *kind == ColumnKind::Int);
        let in_source = source
            .fingerprint(&table.name, has_id)
            .await
            .map_err(db_err("Failed to check the source's rows"))?;
        let in_target = target
            .fingerprint(&table.name, has_id)
            .await
            .map_err(db_err("Failed to check the target's rows"))?;
        if in_source != in_target || in_target.0 as u64 != copied {
            return Err(DomainError::DatabaseError(format!(
                "{}: the source has {} rows (ids summing to {}, up to {}) and the target {} \
                 (ids summing to {}, up to {})",
                table.name,
                in_source.0,
                in_source.1,
                in_source.2,
                in_target.0,
                in_target.1,
                in_target.2
            )));
        }
    }
    Ok(())
}

/// The SQL both engines run for [`CopyEnd::fingerprint`].
pub(crate) fn fingerprint_sql(table: &str, has_id: bool) -> String {
    let ids = if has_id {
        "CAST(COALESCE(SUM(id), 0) AS BIGINT), CAST(COALESCE(MAX(id), 0) AS BIGINT)"
    } else {
        "CAST(0 AS BIGINT), CAST(0 AS BIGINT)"
    };
    format!("SELECT COUNT(*), {ids} FROM {table}")
}
