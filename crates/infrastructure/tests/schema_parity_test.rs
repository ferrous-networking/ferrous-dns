//! Every schema change ships a SQLite and a PostgreSQL migration. These compare the
//! two schemas the migrations build: the same tables and columns, compatible column
//! types and nullability, the same keys, foreign keys and their `ON DELETE`, and the
//! same indexes over the same columns. Defaults and CHECK constraints are not
//! compared: their expressions differ by dialect. Needs `FERROUS_TEST_POSTGRES_URL`,
//! like the `postgres::` tests.

#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use backend::TestDb;
use std::collections::{BTreeMap, BTreeSet};

/// Tables only one engine keeps for itself.
const ENGINE_TABLES: [&str; 4] = [
    "_sqlx_migrations",
    "sqlite_sequence",
    "sqlite_stat1",
    "sqlite_stat4",
];

async fn sqlite_tables(db: &TestDb) -> BTreeSet<String> {
    db.pairs(
        "SELECT name, 0 FROM sqlite_master WHERE type = 'table'",
        args![],
    )
    .await
    .into_iter()
    .map(|(name, _)| name)
    .filter(|name| !ENGINE_TABLES.contains(&name.as_str()))
    .collect()
}

async fn postgres_tables(db: &TestDb) -> BTreeSet<String> {
    db.pairs(
        "SELECT table_name::TEXT, 0::BIGINT FROM information_schema.tables
         WHERE table_schema = 'public' AND table_type = 'BASE TABLE'",
        args![],
    )
    .await
    .into_iter()
    .map(|(name, _)| name)
    .filter(|name| !ENGINE_TABLES.contains(&name.as_str()))
    .collect()
}

/// `table.column` for every column.
async fn sqlite_columns(db: &TestDb, tables: &BTreeSet<String>) -> BTreeSet<String> {
    let mut columns = BTreeSet::new();
    for table in tables {
        let rows = db
            .pairs(
                &format!("SELECT name, 0 FROM pragma_table_info('{table}')"),
                args![],
            )
            .await;
        columns.extend(
            rows.into_iter()
                .map(|(column, _)| format!("{table}.{column}")),
        );
    }
    columns
}

async fn postgres_columns(db: &TestDb) -> BTreeSet<String> {
    db.pairs(
        "SELECT table_name || '.' || column_name, 0::BIGINT FROM information_schema.columns
         WHERE table_schema = 'public' AND table_name <> '_sqlx_migrations'",
        args![],
    )
    .await
    .into_iter()
    .map(|(name, _)| name)
    .collect()
}

/// Indexes a migration names; the ones behind a primary key or a UNIQUE column
/// are each engine's own business.
async fn sqlite_indexes(db: &TestDb) -> BTreeSet<String> {
    db.pairs(
        "SELECT name, 0 FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL",
        args![],
    )
    .await
    .into_iter()
    .map(|(name, _)| name)
    .collect()
}

async fn postgres_indexes(db: &TestDb) -> BTreeSet<String> {
    db.pairs(
        "SELECT indexname::TEXT, 0::BIGINT FROM pg_indexes
         WHERE schemaname = 'public'
           AND indexname NOT IN (SELECT conname FROM pg_constraint)",
        args![],
    )
    .await
    .into_iter()
    .map(|(name, _)| name)
    .collect()
}

/// Both migrated databases, or `None` without a PostgreSQL server.
async fn both() -> Option<(TestDb, TestDb)> {
    let postgres = TestDb::postgres().await?;
    Some((TestDb::sqlite().await, postgres))
}

fn assert_same(what: &str, sqlite: &BTreeSet<String>, postgres: &BTreeSet<String>) {
    let only_sqlite: Vec<_> = sqlite.difference(postgres).collect();
    let only_postgres: Vec<_> = postgres.difference(sqlite).collect();
    assert!(
        only_sqlite.is_empty() && only_postgres.is_empty(),
        "{what} differ; only in SQLite: {only_sqlite:?}; only in PostgreSQL: {only_postgres:?}"
    );
}

#[tokio::test]
async fn test_schemas_have_same_tables_and_columns() {
    let Some((sqlite, postgres)) = both().await else {
        return;
    };
    let tables = sqlite_tables(&sqlite).await;
    assert_same("tables", &tables, &postgres_tables(&postgres).await);
    assert_same(
        "columns",
        &sqlite_columns(&sqlite, &tables).await,
        &postgres_columns(&postgres).await,
    );
}

#[tokio::test]
async fn test_schemas_have_same_indexes() {
    let Some((sqlite, postgres)) = both().await else {
        return;
    };
    assert_same(
        "indexes",
        &sqlite_indexes(&sqlite).await,
        &postgres_indexes(&postgres).await,
    );
}

/// Rows of `sql`'s first column, a fact per row.
async fn facts(db: &TestDb, sql: &str) -> BTreeSet<String> {
    db.pairs(sql, args![])
        .await
        .into_iter()
        .map(|(fact, _)| fact)
        .collect()
}

/// Whether a SQLite declared type and a PostgreSQL type can hold the same column:
/// PostgreSQL's native types stand for SQLite's integers-as-flags and text-as-time.
fn compatible(sqlite_type: &str, postgres_type: &str) -> bool {
    let sqlite_type = sqlite_type.to_ascii_uppercase();
    let accepted: &[&str] = if sqlite_type.contains("BOOL") {
        &["boolean"]
    } else if sqlite_type.contains("INT") {
        &["bigint", "integer", "smallint", "boolean"]
    } else if sqlite_type.contains("DATE") || sqlite_type.contains("TIME") {
        &["timestamp with time zone"]
    } else if sqlite_type.contains("CHAR") || sqlite_type.contains("TEXT") {
        &["text", "timestamp with time zone"]
    } else if sqlite_type.contains("REAL") || sqlite_type.contains("DOUB") {
        &["double precision", "real"]
    } else {
        &[]
    };
    accepted.contains(&postgres_type)
}

/// `table.column` → (type, nullable), a primary key column counting as NOT NULL.
async fn sqlite_column_types(
    db: &TestDb,
    tables: &BTreeSet<String>,
) -> BTreeMap<String, (String, bool)> {
    let mut columns = BTreeMap::new();
    for table in tables {
        for fact in facts(
            db,
            &format!(
                "SELECT name || '|' || type || '|' || (\"notnull\" = 1 OR pk > 0), 0
                 FROM pragma_table_info('{table}')"
            ),
        )
        .await
        {
            let mut parts = fact.splitn(3, '|');
            let (name, kind, not_null) = (parts.next(), parts.next(), parts.next());
            columns.insert(
                format!("{table}.{}", name.unwrap_or_default()),
                (kind.unwrap_or_default().to_string(), not_null != Some("1")),
            );
        }
    }
    columns
}

async fn postgres_column_types(db: &TestDb) -> BTreeMap<String, (String, bool)> {
    facts(
        db,
        "SELECT table_name || '.' || column_name || '|' || data_type || '|' || is_nullable,
                0::BIGINT
         FROM information_schema.columns
         WHERE table_schema = 'public' AND table_name <> '_sqlx_migrations'",
    )
    .await
    .into_iter()
    .map(|fact| {
        let mut parts = fact.splitn(3, '|');
        let (name, kind, nullable) = (parts.next(), parts.next(), parts.next());
        (
            name.unwrap_or_default().to_string(),
            (
                kind.unwrap_or_default().to_string(),
                nullable == Some("YES"),
            ),
        )
    })
    .collect()
}

/// Primary keys, UNIQUE constraints and foreign keys with their `ON DELETE`, as
/// `table pk(columns)`, `table unique(columns)` and `table.column > parent.column ACTION`.
async fn sqlite_keys(db: &TestDb, tables: &BTreeSet<String>) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for table in tables {
        keys.extend(
            facts(
                db,
                &format!(
                    "SELECT '{table} pk(' || group_concat(name, ',') || ')', 0
                     FROM (SELECT name FROM pragma_table_info('{table}') WHERE pk > 0 ORDER BY pk)
                     HAVING COUNT(*) > 0"
                ),
            )
            .await,
        );
        let uniques = facts(
            db,
            &format!("SELECT name, 0 FROM pragma_index_list('{table}') WHERE origin = 'u'"),
        )
        .await;
        for index in uniques {
            keys.extend(
                facts(
                    db,
                    &format!(
                        "SELECT '{table} unique(' || group_concat(name, ',') || ')', 0
                         FROM (SELECT name FROM pragma_index_info('{index}') ORDER BY seqno)"
                    ),
                )
                .await,
            );
        }
        keys.extend(
            facts(
                db,
                &format!(
                    "SELECT '{table}.' || \"from\" || ' > ' || \"table\" || '.'
                            || COALESCE(\"to\", 'id') || ' ' || upper(on_delete), 0
                     FROM pragma_foreign_key_list('{table}')"
                ),
            )
            .await,
        );
    }
    keys
}

/// The columns of a constraint or index key, in order.
const PG_KEY_COLUMNS: &str = "(SELECT string_agg(a.attname, ',' ORDER BY k.ord)
       FROM unnest(KEYS) WITH ORDINALITY k(attnum, ord)
       JOIN pg_attribute a ON a.attrelid = REL AND a.attnum = k.attnum)";

async fn postgres_keys(db: &TestDb) -> BTreeSet<String> {
    let key_columns = PG_KEY_COLUMNS
        .replace("KEYS", "c.conkey")
        .replace("REL", "c.conrelid");
    let mut keys = facts(
        db,
        &format!(
            "SELECT t.relname || CASE c.contype WHEN 'p' THEN ' pk(' ELSE ' unique(' END
                    || {key_columns} || ')', 0::BIGINT
             FROM pg_constraint c
             JOIN pg_class t ON t.oid = c.conrelid
             JOIN pg_namespace n ON n.oid = t.relnamespace
             WHERE n.nspname = 'public' AND c.contype IN ('p', 'u')
               AND t.relname <> '_sqlx_migrations'"
        ),
    )
    .await;
    keys.extend(
        facts(
            db,
            "SELECT child.relname || '.' || ca.attname || ' > ' || parent.relname || '.'
                    || pa.attname || ' ' || CASE c.confdeltype
                        WHEN 'a' THEN 'NO ACTION' WHEN 'r' THEN 'RESTRICT'
                        WHEN 'c' THEN 'CASCADE' WHEN 'n' THEN 'SET NULL'
                        WHEN 'd' THEN 'SET DEFAULT' END, 0::BIGINT
             FROM pg_constraint c
             JOIN pg_class child ON child.oid = c.conrelid
             JOIN pg_class parent ON parent.oid = c.confrelid
             JOIN pg_attribute ca ON ca.attrelid = c.conrelid AND ca.attnum = c.conkey[1]
             JOIN pg_attribute pa ON pa.attrelid = c.confrelid AND pa.attnum = c.confkey[1]
             JOIN pg_namespace n ON n.oid = child.relnamespace
             WHERE c.contype = 'f' AND n.nspname = 'public'",
        )
        .await,
    );
    keys
}

/// Named indexes as `name table(columns) unique=0|1 partial=0|1`.
async fn sqlite_index_shapes(db: &TestDb, tables: &BTreeSet<String>) -> BTreeSet<String> {
    let mut shapes = BTreeSet::new();
    for table in tables {
        let indexes = db
            .pairs(
                &format!(
                    "SELECT name || '|' || \"unique\" || '|' || partial, 0
                     FROM pragma_index_list('{table}') WHERE origin = 'c'"
                ),
                args![],
            )
            .await;
        for (index, _) in indexes {
            let mut parts = index.splitn(3, '|');
            let (name, unique, partial) = (parts.next(), parts.next(), parts.next());
            let name = name.unwrap_or_default();
            let columns = db
                .opt_text(
                    &format!(
                        "SELECT group_concat(name, ',')
                         FROM (SELECT name FROM pragma_index_info('{name}') ORDER BY seqno)"
                    ),
                    args![],
                )
                .await
                .unwrap_or_default();
            shapes.insert(format!(
                "{name} {table}({columns}) unique={} partial={}",
                unique.unwrap_or_default(),
                partial.unwrap_or_default()
            ));
        }
    }
    shapes
}

async fn postgres_index_shapes(db: &TestDb) -> BTreeSet<String> {
    let key_columns = PG_KEY_COLUMNS
        .replace("KEYS", "ix.indkey::int2[]")
        .replace("REL", "ix.indrelid");
    facts(
        db,
        &format!(
            "SELECT i.relname || ' ' || t.relname || '(' || {key_columns} || ') unique='
                    || CASE WHEN ix.indisunique THEN 1 ELSE 0 END || ' partial='
                    || CASE WHEN ix.indpred IS NULL THEN 0 ELSE 1 END, 0::BIGINT
             FROM pg_index ix
             JOIN pg_class i ON i.oid = ix.indexrelid
             JOIN pg_class t ON t.oid = ix.indrelid
             JOIN pg_namespace n ON n.oid = t.relnamespace
             WHERE n.nspname = 'public'
               AND NOT EXISTS (SELECT 1 FROM pg_constraint c WHERE c.conindid = ix.indexrelid)"
        ),
    )
    .await
}

#[tokio::test]
async fn test_schemas_have_compatible_column_types_and_nullability() {
    let Some((sqlite, postgres)) = both().await else {
        return;
    };
    let tables = sqlite_tables(&sqlite).await;
    let sqlite_columns = sqlite_column_types(&sqlite, &tables).await;
    let postgres_columns = postgres_column_types(&postgres).await;
    let mut differences = Vec::new();
    for (column, (sqlite_type, sqlite_nullable)) in &sqlite_columns {
        let Some((postgres_type, postgres_nullable)) = postgres_columns.get(column) else {
            continue;
        };
        if !compatible(sqlite_type, postgres_type) {
            differences.push(format!("{column}: {sqlite_type} vs {postgres_type}"));
        }
        if sqlite_nullable != postgres_nullable {
            differences.push(format!(
                "{column}: nullable {sqlite_nullable} vs {postgres_nullable}"
            ));
        }
    }
    assert!(differences.is_empty(), "{differences:#?}");
}

#[tokio::test]
async fn test_schemas_have_same_keys_and_foreign_key_actions() {
    let Some((sqlite, postgres)) = both().await else {
        return;
    };
    let tables = sqlite_tables(&sqlite).await;
    assert_same(
        "keys",
        &sqlite_keys(&sqlite, &tables).await,
        &postgres_keys(&postgres).await,
    );
}

#[tokio::test]
async fn test_indexes_cover_the_same_columns() {
    let Some((sqlite, postgres)) = both().await else {
        return;
    };
    let tables = sqlite_tables(&sqlite).await;
    assert_same(
        "index shapes",
        &sqlite_index_shapes(&sqlite, &tables).await,
        &postgres_index_shapes(&postgres).await,
    );
}
