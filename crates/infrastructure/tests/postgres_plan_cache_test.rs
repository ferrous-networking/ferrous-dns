//! `migrate`, run at every start, makes the database plan every statement for its own
//! parameters. A generic plan, which PostgreSQL switches a prepared statement to after
//! five runs, cannot tell a 24-hour window from a 30-day one: the Pi-hole Query Log
//! count then scanned the whole log by id (19 ms on SQLite, 85 ms on PostgreSQL
//! before the setting, 16 ms after). A user that does not own the database still
//! migrates, without the setting.

#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use backend::{TestDb, TestRole};
use ferrous_dns_infrastructure::persistence::postgres::{connect_options, migrate};
use sqlx::postgres::PgConnectOptions;
use sqlx::{ConnectOptions, Connection};
use std::str::FromStr;

fn options(db: &TestDb) -> PgConnectOptions {
    PgConnectOptions::from_str(&db.postgres_url()).expect("parse the test database URL")
}

/// `plan_cache_mode` as a new session on `options` sees it.
async fn plan_cache_mode(options: &PgConnectOptions) -> String {
    let mut conn = options.connect().await.expect("connect");
    let mode: String = sqlx::query_scalar("SHOW plan_cache_mode")
        .fetch_one(&mut conn)
        .await
        .expect("read plan_cache_mode");
    conn.close().await.ok();
    mode
}

#[tokio::test]
async fn test_migrations_make_new_sessions_plan_for_their_parameters() {
    let Some(db) = TestDb::empty_postgres().await else {
        return;
    };
    let options = options(&db);
    assert_eq!(plan_cache_mode(&options).await, "auto");
    migrate(&options).await.expect("migrate");

    assert_eq!(plan_cache_mode(&options).await, "force_custom_plan");
}

#[tokio::test]
async fn test_a_user_that_does_not_own_the_database_still_migrates() {
    // The role goes after the database, which holds the objects it created.
    let Some(role) = TestRole::create().await else {
        return;
    };
    let Some(db) = TestDb::empty_postgres().await else {
        return;
    };
    db.exec(
        &format!("GRANT ALL ON SCHEMA public TO {}", role.name),
        args![],
    )
    .await;
    let admin = options(&db);
    let url = format!(
        "postgres://{}@{}:{}/{}",
        role.name,
        admin.get_host(),
        admin.get_port(),
        admin.get_database().expect("a database name")
    );

    let options = connect_options(&url, Some(&role.password)).expect("parse URL");
    migrate(&options)
        .await
        .expect("a user without ownership must still migrate");
    assert_eq!(plan_cache_mode(&options).await, "auto");
}

/// The setting can go missing after the migrations ran: a `pg_dump` restore without
/// `--create`, or ownership given to the server's user later. Every start puts it back.
#[tokio::test]
async fn test_every_migrate_puts_a_missing_setting_back() {
    let Some(db) = TestDb::empty_postgres().await else {
        return;
    };
    let options = options(&db);
    migrate(&options).await.expect("migrate");

    let name = options.get_database().expect("a database name");
    db.exec(
        &format!("ALTER DATABASE {name} RESET plan_cache_mode"),
        args![],
    )
    .await;
    assert_eq!(plan_cache_mode(&options).await, "auto");
    migrate(&options).await.expect("migrate again");

    assert_eq!(plan_cache_mode(&options).await, "force_custom_plan");
}
