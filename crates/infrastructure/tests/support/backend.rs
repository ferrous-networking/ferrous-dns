//! Runs one test body on both database backends. `backend_tests!` turns each
//! `async fn name(db: TestDb)` into `sqlite::name` and `postgres::name`.
//!
//! The PostgreSQL variants need `FERROUS_TEST_POSTGRES_URL` (a database the test
//! user can create databases from); without it they print a note and pass, so
//! `make ci` stays SQLite-only. `make test-postgres` and the CI job set it, along
//! with `FERROUS_TEST_POSTGRES_REQUIRED=1`, which turns a missing URL into a failure.
//! Each PostgreSQL test gets a fresh database cloned from a migrated template, dropped
//! when its `TestDb` goes, whether the test passed or panicked.
#![allow(dead_code)]

use ferrous_dns_domain::config::DatabaseConfig;
use ferrous_dns_infrastructure::persistence::postgres::{self, numbered, PostgresPools};
use ferrous_dns_infrastructure::persistence::sqlite::{self, SqlitePools};
use ferrous_dns_infrastructure::persistence::Stores;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::sqlite::SqlitePoolOptions;
use sqlx::{AssertSqlSafe, ConnectOptions, Connection, PgPool, Row, SqlitePool};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::OnceCell;

pub const POSTGRES_URL_ENV: &str = "FERROUS_TEST_POSTGRES_URL";
pub const POSTGRES_REQUIRED_ENV: &str = "FERROUS_TEST_POSTGRES_REQUIRED";

/// A value bound to a `?` placeholder, typed so PostgreSQL accepts it.
#[derive(Debug, Clone)]
pub enum Arg {
    Int(i64),
    OptInt(Option<i64>),
    Text(String),
    OptText(Option<String>),
    Bool(bool),
    /// Bound as SQLite's `YYYY-MM-DD HH:MM:SS` text, or as a PostgreSQL `timestamptz`.
    Time(Timestamp),
    OptTime(Option<Timestamp>),
}

impl From<i64> for Arg {
    fn from(v: i64) -> Self {
        Arg::Int(v)
    }
}
impl From<&str> for Arg {
    fn from(v: &str) -> Self {
        Arg::Text(v.to_string())
    }
}
impl From<&&str> for Arg {
    fn from(v: &&str) -> Self {
        Arg::Text(v.to_string())
    }
}
impl From<&String> for Arg {
    fn from(v: &String) -> Self {
        Arg::Text(v.clone())
    }
}
impl From<String> for Arg {
    fn from(v: String) -> Self {
        Arg::Text(v)
    }
}
impl From<bool> for Arg {
    fn from(v: bool) -> Self {
        Arg::Bool(v)
    }
}
impl From<Timestamp> for Arg {
    fn from(v: Timestamp) -> Self {
        Arg::Time(v)
    }
}
impl From<Option<Timestamp>> for Arg {
    fn from(v: Option<Timestamp>) -> Self {
        Arg::OptTime(v)
    }
}
impl From<Option<i64>> for Arg {
    fn from(v: Option<i64>) -> Self {
        Arg::OptInt(v)
    }
}
impl From<Option<&str>> for Arg {
    fn from(v: Option<&str>) -> Self {
        Arg::OptText(v.map(str::to_string))
    }
}

/// `[a, b, c]` of anything that converts into an [`Arg`].
#[macro_export]
macro_rules! args {
    ($($arg:expr),* $(,)?) => {
        vec![$($crate::backend::Arg::from($arg)),*]
    };
}

/// A migrated database on one backend.
pub enum TestDb {
    Sqlite(SqlitePool),
    Postgres { pool: PgPool, name: String },
}

impl TestDb {
    pub async fn sqlite() -> Self {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("connect in-memory sqlite");
        sqlx::migrate!("../../migrations/sqlite")
            .run(&pool)
            .await
            .expect("run sqlite migrations");
        TestDb::Sqlite(pool)
    }

    /// `None` when no PostgreSQL server is configured for the tests.
    pub async fn postgres() -> Option<Self> {
        let admin = Self::admin_options()?;
        let template = template_database(&admin).await;
        Some(Self::create_postgres(&admin, &format!("TEMPLATE {template}")).await)
    }

    /// A PostgreSQL database with no schema at all; `None` when no server is
    /// configured for the tests.
    pub async fn empty_postgres() -> Option<Self> {
        let admin = Self::admin_options()?;
        Some(Self::create_postgres(&admin, "").await)
    }

    fn admin_options() -> Option<PgConnectOptions> {
        test_server_url()
            .map(|url| PgConnectOptions::from_str(&url).expect("parse test PostgreSQL URL"))
    }

    async fn create_postgres(admin: &PgConnectOptions, options: &str) -> Self {
        let name = format!("ferrous_t_{}_{}", std::process::id(), next_id());
        let mut conn = admin.connect().await.expect("connect to test PostgreSQL");
        sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {name} {options}")))
            .execute(&mut conn)
            .await
            .expect("create test database");
        conn.close().await.ok();
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(admin.clone().database(&name))
            .await
            .expect("connect to test database");
        TestDb::Postgres { pool, name }
    }

    /// A PostgreSQL test database whose sessions run in `timezone`. sqlx pins every
    /// session to UTC when it connects, so the zone is set afterwards, as a later
    /// `SET TIME ZONE` in the code would.
    pub async fn postgres_in_timezone(timezone: &str) -> Option<Self> {
        let mut db = Self::postgres().await?;
        let TestDb::Postgres { pool, name } = &mut db else {
            unreachable!()
        };
        pool.close().await;
        let url = std::env::var(POSTGRES_URL_ENV).expect("test PostgreSQL URL");
        let options = PgConnectOptions::from_str(&url)
            .expect("parse test PostgreSQL URL")
            .database(name);
        let set_zone = format!("SET TIME ZONE '{}'", timezone.replace('\'', "''"));
        *pool = PgPoolOptions::new()
            .max_connections(4)
            .after_connect(move |conn, _| {
                let set_zone = set_zone.clone();
                Box::pin(async move {
                    sqlx::query(AssertSqlSafe(set_zone)).execute(conn).await?;
                    Ok(())
                })
            })
            .connect_with(options)
            .await
            .expect("connect to test database");
        Some(db)
    }

    /// The connection URL of a PostgreSQL test database, password included.
    pub fn postgres_url(&self) -> String {
        let TestDb::Postgres { name, .. } = self else {
            panic!("not a PostgreSQL database")
        };
        let url = std::env::var(POSTGRES_URL_ENV).expect("test PostgreSQL URL");
        let (server, _) = url.rsplit_once('/').expect("a URL with a database");
        format!("{server}/{name}")
    }

    pub fn is_postgres(&self) -> bool {
        matches!(self, TestDb::Postgres { .. })
    }

    pub fn sqlite_pool(&self) -> &SqlitePool {
        match self {
            TestDb::Sqlite(pool) => pool,
            TestDb::Postgres { .. } => panic!("not a SQLite database"),
        }
    }

    pub fn pg_pool(&self) -> &PgPool {
        match self {
            TestDb::Postgres { pool, .. } => pool,
            TestDb::Sqlite(_) => panic!("not a PostgreSQL database"),
        }
    }

    /// Every store over this database, as the server wires them.
    pub fn stores(&self) -> Stores {
        self.stores_with(&DatabaseConfig::default())
    }

    pub fn stores_with(&self, cfg: &DatabaseConfig) -> Stores {
        match self {
            TestDb::Sqlite(pool) => sqlite::stores(
                &SqlitePools {
                    write: pool.clone(),
                    query_log: pool.clone(),
                    read: pool.clone(),
                },
                cfg,
                Default::default(),
            ),
            TestDb::Postgres { pool, .. } => postgres::stores(
                &PostgresPools {
                    write: pool.clone(),
                    query_log: pool.clone(),
                    read: pool.clone(),
                },
                cfg,
                Default::default(),
            ),
        }
    }

    /// Runs `sql`, written with `?` placeholders, and returns the rows it touched.
    pub async fn exec(&self, sql: &str, args: Vec<Arg>) -> u64 {
        match self {
            TestDb::Sqlite(pool) => {
                let mut q = sqlx::query(AssertSqlSafe(sql.to_string()));
                for arg in args {
                    q = bind_sqlite(q, arg);
                }
                q.execute(pool).await.expect(sql).rows_affected()
            }
            TestDb::Postgres { pool, .. } => {
                let sql = numbered(sql);
                let mut q = sqlx::query(AssertSqlSafe(sql.clone()));
                for arg in args {
                    q = bind_pg(q, arg);
                }
                let affected = q.execute(pool).await.expect(&sql).rows_affected();
                sync_identity(pool, &sql).await;
                affected
            }
        }
    }

    /// The first column of the first row of `sql`, as an integer. A boolean reads as 0/1.
    pub async fn scalar_i64(&self, sql: &str, args: Vec<Arg>) -> i64 {
        self.opt_i64(sql, args).await.expect("a non-NULL value")
    }

    pub async fn opt_i64(&self, sql: &str, args: Vec<Arg>) -> Option<i64> {
        match self {
            TestDb::Sqlite(pool) => {
                let mut q = sqlx::query(AssertSqlSafe(sql.to_string()));
                for arg in args {
                    q = bind_sqlite(q, arg);
                }
                let row = q.fetch_one(pool).await.expect(sql);
                row.try_get::<Option<i64>, _>(0).expect(sql)
            }
            TestDb::Postgres { pool, .. } => {
                let sql = numbered(sql);
                let mut q = sqlx::query(AssertSqlSafe(sql.clone()));
                for arg in args {
                    q = bind_pg(q, arg);
                }
                let row = q.fetch_one(pool).await.expect(&sql);
                row.try_get::<Option<i64>, _>(0)
                    .or_else(|_| row.try_get::<Option<bool>, _>(0).map(|b| b.map(i64::from)))
                    .or_else(|_| row.try_get::<Option<i32>, _>(0).map(|v| v.map(i64::from)))
                    .expect(&sql)
            }
        }
    }

    /// The first column of the first row of `sql`, as text; `None` for NULL or no row.
    /// A timestamp reads in SQLite's `YYYY-MM-DD HH:MM:SS` form.
    pub async fn opt_text(&self, sql: &str, args: Vec<Arg>) -> Option<String> {
        match self {
            TestDb::Sqlite(pool) => {
                let mut q = sqlx::query(AssertSqlSafe(sql.to_string()));
                for arg in args {
                    q = bind_sqlite(q, arg);
                }
                let row = q.fetch_optional(pool).await.expect(sql)?;
                row.try_get::<Option<String>, _>(0).expect(sql)
            }
            TestDb::Postgres { pool, .. } => {
                let sql = numbered(sql);
                let mut q = sqlx::query(AssertSqlSafe(sql.clone()));
                for arg in args {
                    q = bind_pg(q, arg);
                }
                let row = q.fetch_optional(pool).await.expect(&sql)?;
                row.try_get::<Option<String>, _>(0)
                    .or_else(|_| {
                        row.try_get::<Option<jiff_sqlx::Timestamp>, _>(0).map(|t| {
                            t.map(|t| t.to_jiff().strftime("%Y-%m-%d %H:%M:%S").to_string())
                        })
                    })
                    .expect(&sql)
            }
        }
    }

    /// Every row of `sql` as `(text, integer)`: a key and its count.
    pub async fn pairs(&self, sql: &str, args: Vec<Arg>) -> Vec<(String, i64)> {
        match self {
            TestDb::Sqlite(pool) => {
                let mut q = sqlx::query(AssertSqlSafe(sql.to_string()));
                for arg in args {
                    q = bind_sqlite(q, arg);
                }
                let rows = q.fetch_all(pool).await.expect(sql);
                rows.iter().map(|row| (row.get(0), row.get(1))).collect()
            }
            TestDb::Postgres { pool, .. } => {
                let sql = numbered(sql);
                let mut q = sqlx::query(AssertSqlSafe(sql.clone()));
                for arg in args {
                    q = bind_pg(q, arg);
                }
                let rows = q.fetch_all(pool).await.expect(&sql);
                rows.iter().map(|row| (row.get(0), row.get(1))).collect()
            }
        }
    }

    /// Polls until `table` holds `expected` rows, for at most 30 s since a busy machine
    /// can hold the batched writer up, and returns how many it holds then.
    pub async fn wait_for_rows(&self, table: &str, expected: i64) -> i64 {
        let count = format!("SELECT COUNT(*) FROM {table}");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let rows = self.scalar_i64(&count, vec![]).await;
            if rows >= expected || std::time::Instant::now() >= deadline {
                return rows;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    /// `column` holds a set flag (`true`) or a clear one, in this backend's SQL.
    pub fn flag(&self, column: &str, set: bool) -> String {
        match (self.is_postgres(), set) {
            (false, true) => format!("{column} = 1"),
            (false, false) => format!("{column} = 0"),
            (true, true) => column.to_string(),
            (true, false) => format!("NOT {column}"),
        }
    }

    /// The Unix time of `expr`, a timestamp column or aggregate, in this backend's SQL.
    pub fn epoch(&self, expr: &str) -> String {
        if self.is_postgres() {
            format!("floor(extract(epoch FROM {expr}))::BIGINT")
        } else {
            format!("CAST(strftime('%s', {expr}) AS INTEGER)")
        }
    }

    /// Clears every query-log rollup, refills it from the raw rows with the backend's
    /// reference SQL, and marks every minute and every past hour held.
    pub async fn rebuild_rollups(&self) {
        match self {
            TestDb::Sqlite(pool) => {
                sqlx::raw_sql(REBUILD_ROLLUPS_SQLITE)
                    .execute(pool)
                    .await
                    .expect("rebuild the SQLite rollups");
            }
            TestDb::Postgres { pool, .. } => {
                sqlx::raw_sql(include_str!("rebuild_rollups_postgres.sql"))
                    .execute(pool)
                    .await
                    .expect("rebuild the PostgreSQL rollups");
            }
        }
    }

    /// One column of `query_log_rollup_state`.
    pub async fn rollup_state(&self, column: &str) -> i64 {
        self.scalar_i64(
            &format!("SELECT {column} FROM query_log_rollup_state"),
            vec![],
        )
        .await
    }

    pub async fn set_rollup_state(&self, column: &str, value: i64) {
        self.exec(
            &format!("UPDATE query_log_rollup_state SET {column} = ?"),
            vec![Arg::Int(value)],
        )
        .await;
    }
}

/// A PostgreSQL test database goes with its `TestDb`, whether the test passed or
/// panicked; a SQLite one goes with its pool.
impl Drop for TestDb {
    fn drop(&mut self) {
        if let TestDb::Postgres { name, .. } = self {
            drop_on_server(format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"));
        }
    }
}

/// A login role for a test, dropped when it goes. Declare it before the databases it
/// owns objects in, so they go first.
pub struct TestRole {
    pub name: String,
    pub password: String,
}

impl TestRole {
    pub async fn create() -> Option<Self> {
        let admin = TestDb::admin_options()?;
        let role = TestRole {
            name: format!("ferrous_role_{}_{}", std::process::id(), next_id()),
            password: "test-role-pw".to_string(),
        };
        let mut conn = admin.connect().await.expect("connect to test PostgreSQL");
        sqlx::query(AssertSqlSafe(format!(
            "CREATE ROLE {} LOGIN PASSWORD '{}'",
            role.name, role.password
        )))
        .execute(&mut conn)
        .await
        .expect("create the test role");
        conn.close().await.ok();
        Some(role)
    }
}

impl Drop for TestRole {
    fn drop(&mut self) {
        drop_on_server(format!("DROP ROLE IF EXISTS {}", self.name));
    }
}

/// The test server's URL; `None`, with a note, when no server is configured and none
/// is required.
pub fn test_server_url() -> Option<String> {
    let Ok(url) = std::env::var(POSTGRES_URL_ENV) else {
        assert!(
            std::env::var_os(POSTGRES_REQUIRED_ENV).is_none(),
            "{POSTGRES_REQUIRED_ENV} is set but {POSTGRES_URL_ENV} is not"
        );
        eprintln!("skipped: {POSTGRES_URL_ENV} is not set");
        return None;
    };
    Some(url)
}

/// Runs `statement` on the test server from `Drop`. The test's runtime cannot block on
/// a future there, so a thread with a runtime of its own does it; errors are ignored,
/// since a panic in `drop` would abort the run.
fn drop_on_server(statement: String) {
    let Ok(url) = std::env::var(POSTGRES_URL_ENV) else {
        return;
    };
    let dropped = std::thread::spawn(move || {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        runtime.block_on(async {
            let Ok(admin) = PgConnectOptions::from_str(&url) else {
                return;
            };
            if let Ok(mut conn) = admin.connect().await {
                let _ = sqlx::query(AssertSqlSafe(statement))
                    .execute(&mut conn)
                    .await;
                let _ = conn.close().await;
            }
        });
    });
    let _ = dropped.join();
}

fn bind_sqlite<'q>(
    q: sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments>,
    arg: Arg,
) -> sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments> {
    match arg {
        Arg::Int(v) => q.bind(v),
        Arg::OptInt(v) => q.bind(v),
        Arg::Text(v) => q.bind(v),
        Arg::OptText(v) => q.bind(v),
        Arg::Bool(v) => q.bind(v),
        Arg::Time(v) => q.bind(v.strftime("%Y-%m-%d %H:%M:%S").to_string()),
        Arg::OptTime(v) => q.bind(v.map(|v| v.strftime("%Y-%m-%d %H:%M:%S").to_string())),
    }
}

fn bind_pg<'q>(
    q: sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>,
    arg: Arg,
) -> sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments> {
    match arg {
        Arg::Int(v) => q.bind(v),
        Arg::OptInt(v) => q.bind(v),
        Arg::Text(v) => q.bind(v),
        Arg::OptText(v) => q.bind(v),
        Arg::Bool(v) => q.bind(v),
        Arg::Time(v) => q.bind(v.to_sqlx()),
        Arg::OptTime(v) => q.bind(v.map(|v| v.to_sqlx())),
    }
}

/// The client repository of either backend, with the flush tests wait on: it is
/// not on the port, since the server never waits for the tracker.
pub enum ClientRepo {
    Sqlite(ferrous_dns_infrastructure::persistence::sqlite::SqliteClientRepository),
    Postgres(ferrous_dns_infrastructure::persistence::postgres::PostgresClientRepository),
}

impl ClientRepo {
    pub fn new(db: &TestDb) -> Self {
        let cfg = DatabaseConfig::default();
        match db {
            TestDb::Sqlite(pool) => ClientRepo::Sqlite(
                ferrous_dns_infrastructure::persistence::sqlite::SqliteClientRepository::new(
                    pool.clone(),
                    &cfg,
                ),
            ),
            TestDb::Postgres { pool, .. } => ClientRepo::Postgres(
                ferrous_dns_infrastructure::persistence::postgres::PostgresClientRepository::new(
                    pool.clone(),
                    &cfg,
                ),
            ),
        }
    }

    /// Waits until every `update_last_seen` sent so far is written.
    pub async fn flush_writes(&self) {
        match self {
            ClientRepo::Sqlite(repo) => repo.flush_writes().await,
            ClientRepo::Postgres(repo) => repo.flush_writes().await,
        }
    }
}

impl std::ops::Deref for ClientRepo {
    type Target = dyn ferrous_dns_application::ports::ClientRepository;

    fn deref(&self) -> &Self::Target {
        match self {
            ClientRepo::Sqlite(repo) => repo,
            ClientRepo::Postgres(repo) => repo,
        }
    }
}

/// The SQLite rebuild: the production backfill, its upstream-time correction and the
/// hourly reference, then every minute and every past hour marked held.
const REBUILD_ROLLUPS_SQLITE: &str = concat!(
    include_str!("clear_rollups.sql"),
    include_str!("../../../../migrations/sqlite/20260923000002_backfill_query_log_rollups.sql"),
    include_str!(
        "../../../../migrations/sqlite/20261126000001_upstream_time_counts_answers_only.sql"
    ),
    include_str!("hour_rollups.sql"),
    include_str!("hold_rollups.sql"),
);

/// An `INSERT` that names the `id` column leaves the identity sequence behind, as
/// SQLite's AUTOINCREMENT never is; moves it past the highest id.
async fn sync_identity(pool: &PgPool, sql: &str) {
    let lower = sql.trim_start().to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("insert into ") else {
        return;
    };
    let Some((table, columns)) = rest.split_once('(') else {
        return;
    };
    let table = table.trim();
    let columns = columns.split(')').next().unwrap_or_default();
    if !columns.split(',').any(|c| c.trim() == "id") {
        return;
    }
    sqlx::query(AssertSqlSafe(format!(
        "SELECT setval(pg_get_serial_sequence('{table}', 'id'), (SELECT MAX(id) FROM {table}))"
    )))
    .execute(pool)
    .await
    .expect("sync the identity sequence");
}

fn next_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// The migrated template every test database is cloned from, named after the
/// migrations' checksums so a schema change builds a new one. Built once per
/// process; an advisory lock keeps two test binaries from building it together.
async fn template_database(admin: &PgConnectOptions) -> String {
    static TEMPLATE: OnceCell<String> = OnceCell::const_new();
    TEMPLATE
        .get_or_init(|| async {
            let migrator = sqlx::migrate!("../../migrations/postgres");
            let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
            for migration in migrator.iter() {
                for byte in migration.checksum.iter() {
                    hash ^= u64::from(*byte);
                    hash = hash.wrapping_mul(0x0100_0000_01b3);
                }
            }
            let name = format!("ferrous_tpl_{hash:016x}");

            let mut conn = admin.connect().await.expect("connect to test PostgreSQL");
            sqlx::query("SELECT pg_advisory_lock(31102026)")
                .execute(&mut conn)
                .await
                .expect("lock the template");
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)")
                    .bind(&name)
                    .fetch_one(&mut conn)
                    .await
                    .expect("look up the template");
            if !exists {
                // Built under another name and renamed once migrated, so a run that
                // fails half-way never leaves a template the next run would trust.
                let building = format!("{name}_building");
                for statement in [
                    format!("DROP DATABASE IF EXISTS {building} WITH (FORCE)"),
                    format!("CREATE DATABASE {building}"),
                ] {
                    sqlx::query(AssertSqlSafe(statement))
                        .execute(&mut conn)
                        .await
                        .expect("create the template");
                }
                let mut tpl = admin
                    .clone()
                    .database(&building)
                    .connect()
                    .await
                    .expect("connect to the template");
                migrator.run(&mut tpl).await.expect("migrate the template");
                tpl.close().await.ok();
                sqlx::query(AssertSqlSafe(format!(
                    "ALTER DATABASE {building} RENAME TO {name}"
                )))
                .execute(&mut conn)
                .await
                .expect("name the template");
            }
            sqlx::query("SELECT pg_advisory_unlock(31102026)")
                .execute(&mut conn)
                .await
                .expect("unlock the template");
            conn.close().await.ok();
            name
        })
        .await
        .clone()
}

/// Wraps each `async fn name(db: TestDb) { … }` into `sqlite::name` and
/// `postgres::name` tests. The test module must declare `mod backend;` and
/// `use backend::TestDb;`.
#[macro_export]
macro_rules! backend_tests {
    ($(
        $(#[$meta:meta])*
        async fn $name:ident($db:ident : TestDb $(,)?) $body:block
    )*) => {
        $(
            $(#[$meta])*
            async fn $name($db: TestDb) $body
        )*

        mod sqlite {
            $(
                #[tokio::test]
                async fn $name() {
                    let db = $crate::backend::TestDb::sqlite().await;
                    super::$name(db).await;
                }
            )*
        }

        mod postgres {
            $(
                #[tokio::test]
                async fn $name() {
                    let Some(db) = $crate::backend::TestDb::postgres().await else {
                        return;
                    };
                    super::$name(db).await;
                }
            )*
        }
    };
}
