//! The hourly rollup job against a live writer and a clock that steps backwards.

use ferrous_dns_application::ports::QueryLogRollupRepository;
use ferrous_dns_domain::config::DatabaseConfig;
use ferrous_dns_infrastructure::persistence::sqlite::database::{
    create_query_log_pool, create_read_pool, create_write_pool,
};
use ferrous_dns_infrastructure::persistence::sqlite::query_log_repository::SqliteQueryLogRepository;
use jiff::{SignedDuration, Timestamp};
use sqlx::SqlitePool;

#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use backend::TestDb;

const HOUR: i64 = 3_600;

fn this_hour() -> i64 {
    let now = Timestamp::now().as_second();
    now - now.rem_euclid(HOUR)
}

async fn insert_client_row(pool: &SqlitePool, domain: &str, created_at: &str) {
    sqlx::query(
        "INSERT INTO query_log (domain, record_type, client_ip, blocked, query_source, created_at)
         VALUES (?, 'A', '10.0.0.1', 0, 'client', ?)",
    )
    .bind(domain)
    .bind(created_at)
    .execute(pool)
    .await
    .unwrap();
}

async fn insert_row_now(db: &TestDb, domain: &str) {
    db.exec(
        "INSERT INTO query_log (domain, record_type, client_ip, blocked, query_source, created_at)
         VALUES (?, 'A', '10.0.0.1', ?, 'client', ?)",
        args![domain, false, Timestamp::now()],
    )
    .await;
}

#[tokio::test]
async fn test_roll_up_waits_for_the_query_log_writer_instead_of_failing_busy() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}", dir.path().join("test.db").display());
    let cfg = DatabaseConfig::default();
    let write = create_write_pool(&url, &cfg).await.unwrap();
    let query_log = create_query_log_pool(&url, &cfg).await.unwrap();
    let read = create_read_pool(&url, &cfg).await.unwrap();
    // A client row an hour ago: the job's next hour is the one before `hour_since`.
    let an_hour_ago = (Timestamp::now() - SignedDuration::from_secs(3_600))
        .strftime("%Y-%m-%d %H:%M:%S")
        .to_string();
    insert_client_row(&write, "a.example", &an_hour_ago).await;
    let repo = SqliteQueryLogRepository::new(
        write.clone(),
        query_log.clone(),
        read.clone(),
        &cfg,
        Default::default(),
    );

    // The query-log writer holds the write lock for a second, as a flush does.
    let mut writer = query_log.acquire().await.unwrap();
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *writer)
        .await
        .unwrap();
    let release = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        sqlx::query("COMMIT").execute(&mut *writer).await.unwrap();
    });

    let result = repo.roll_up_hours(1).await;
    release.await.unwrap();
    assert!(
        matches!(result, Ok(1)),
        "the job must wait out the writer's lock (busy timeout 30 s), got {result:?}"
    );
}

/// What the job leaves after running on a clock two hours fast: hours the real clock
/// has not reached yet are held.
async fn held_by_a_fast_clock(db: &TestDb) {
    db.set_rollup_state("hour_since", this_hour() - 2 * HOUR)
        .await;
    db.set_rollup_state("hour_until", this_hour() + 2 * HOUR)
        .await;
    for hour in [this_hour(), this_hour() + HOUR] {
        db.exec(
            "INSERT INTO query_log_hour_domain (bucket, domain, blocked, count)
             VALUES (?, 'ahead.example', ?, 1)",
            args![hour, false],
        )
        .await;
    }
}

backend_tests! {
    async fn test_rows_logged_after_the_clock_steps_back_into_a_held_hour_are_counted(db: TestDb) {
        held_by_a_fast_clock(&db).await;

        // The clock is corrected; the writer logs a query now.
        insert_row_now(&db, "late.example").await;

        let repo = db.stores().query_log;
        assert_eq!(
            repo.get_top_allowed_domains(10, 24.0).await.unwrap(),
            vec![("late.example".to_string(), 1)],
            "top allowed domains"
        );
        assert_eq!(repo.count_distinct_domains(24.0).await.unwrap(), 1);
        assert_eq!(repo.get_top_clients(10, 24.0).await.unwrap().len(), 1);
    }

    async fn test_roll_up_gives_back_the_hours_the_clock_has_not_closed(db: TestDb) {
        held_by_a_fast_clock(&db).await;

        db.stores().query_log.roll_up_hours(1).await.unwrap();

        let until = db.rollup_state("hour_until").await;
        assert!(
            until == this_hour() || until == this_hour() - HOUR,
            "hour_until {until} still holds hours the clock has not closed"
        );
        let ahead = db
            .scalar_i64(
                "SELECT COUNT(*) FROM query_log_hour_domain WHERE bucket >= ?",
                args![until],
            )
            .await;
        assert_eq!(ahead, 0, "buckets past hour_until were left behind");
    }
}
