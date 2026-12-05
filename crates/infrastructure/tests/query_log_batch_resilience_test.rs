//! One bad query must cost the query log one row, not the batch it was flushed with.
//! A client controls the domain it asks for, and a name decoded from the wire can
//! carry a NUL, which PostgreSQL text cannot hold; a group deleted while its
//! queries wait in the channel fails the foreign key.

#[path = "support/backend.rs"]
#[macro_use]
mod backend;
#[path = "support/query_logs.rs"]
mod query_logs;

use backend::TestDb;
use ferrous_dns_domain::QueryLog;
use query_logs::client_query;
use std::time::Duration;

/// Polls until `expected` rows are stored, then a little longer to catch extras.
async fn stored_rows(db: &TestDb, expected: i64) -> i64 {
    db.wait_for_rows("query_log", expected).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    db.scalar_i64("SELECT COUNT(*) FROM query_log", args![])
        .await
}

/// The minute rollups count exactly the rows that landed.
async fn rolled_up(db: &TestDb) -> i64 {
    db.scalar_i64(
        "SELECT CAST(COALESCE(SUM(total), 0) AS BIGINT) FROM query_log_minute",
        args![],
    )
    .await
}

backend_tests! {
    async fn test_a_nul_in_one_domain_keeps_the_rest_of_the_batch(db: TestDb) {
        let repo = db.stores().query_log;
        for i in 0..5 {
            repo.log_query(&client_query(&format!("before{i}.example.com")))
                .await
                .unwrap();
        }
        repo.log_query(&client_query("a\0b.example.com"))
            .await
            .unwrap();
        for i in 0..5 {
            repo.log_query(&client_query(&format!("after{i}.example.com")))
                .await
                .unwrap();
        }

        assert_eq!(stored_rows(&db, 11).await, 11);
        assert_eq!(rolled_up(&db).await, 11);
        let honest = db
        .scalar_i64(
            "SELECT COUNT(*) FROM query_log WHERE domain LIKE '%.example.com' AND domain NOT LIKE 'a%b.example.com'",
            args![],
        )
        .await;
        assert_eq!(honest, 10);
    }

    async fn test_a_query_for_a_deleted_group_costs_only_its_own_row(db: TestDb) {
        let repo = db.stores().query_log;
        for i in 0..99 {
            repo.log_query(&QueryLog {
                group_id: Some(1),
                ..client_query(&format!("q{i}.example.com"))
            })
            .await
            .unwrap();
        }
        repo.log_query(&QueryLog {
            group_id: Some(999),
            ..client_query("orphan.example.com")
        })
        .await
        .unwrap();

        assert_eq!(stored_rows(&db, 99).await, 99);
        assert_eq!(rolled_up(&db).await, 99);
    }
}
