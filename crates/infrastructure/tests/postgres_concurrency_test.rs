//! What another connection may do while a read or a bulk write is under way. SQLite
//! serialises its writers and runs these on one connection; PostgreSQL runs them
//! side by side, which is what these exercise.

#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use backend::TestDb;
use ferrous_dns_application::ports::{BulkManagedDomain, CreateManyOutcome, NewManagedDomain};
use ferrous_dns_domain::{DomainAction, ManagedDomain};
use jiff::Timestamp;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

const HOUR: i64 = 3_600;

fn bulk_batch() -> Vec<BulkManagedDomain> {
    (0..100)
        .map(|i| {
            let domain = format!("bulk{i}.example");
            BulkManagedDomain {
                rule: NewManagedDomain {
                    name: domain.clone(),
                    domain: domain.clone(),
                    action: DomainAction::Deny,
                    group_id: 1,
                    comment: None,
                    enabled: true,
                    expires_in: None,
                    record_type: None,
                    block_mode: None,
                },
                fallback_name: Some(ManagedDomain::fallback_name(&domain, DomainAction::Deny)),
            }
        })
        .collect()
}

backend_tests! {
    /// Two bulk adds of the same rules at once: one creates them, the other finds them,
    /// and no rule lands twice under its fallback name.
    async fn test_concurrent_bulk_adds_create_each_rule_once(db: TestDb) {
        let (first, second) = (db.stores().managed_domain, db.stores().managed_domain);
        let (a, b) = tokio::join!(
            first.create_many(bulk_batch()),
            second.create_many(bulk_batch())
        );
        let outcomes: Vec<CreateManyOutcome> = a.unwrap().into_iter().chain(b.unwrap()).collect();

        let created = outcomes
            .iter()
            .filter(|o| matches!(o, CreateManyOutcome::Created(_)))
            .count();
        let present = outcomes
            .iter()
            .filter(|o| matches!(o, CreateManyOutcome::AlreadyPresent))
            .count();
        assert_eq!((created, present), (100, 100));
        assert_eq!(
            db.scalar_i64("SELECT COUNT(*) FROM managed_domains", args![])
                .await,
            100
        );
    }
}

/// A top list reads the hourly coverage, then the hours and raw rows it splits. A
/// writer moving the coverage between the two statements must not change the answer:
/// the read sees one snapshot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_top_lists_see_one_coverage_while_it_moves() {
    let Some(db) = TestDb::postgres().await else {
        return;
    };
    let now = Timestamp::now().as_second();
    let this_hour = now - now.rem_euclid(HOUR);
    let oldest = this_hour - 3 * HOUR;
    for hour in 0..3 {
        for i in 0..30 {
            db.exec(
                "INSERT INTO query_log (domain, record_type, client_ip, blocked, query_source, created_at)
                 VALUES (?, 'A', '10.0.0.1', ?, 'client', ?)",
                args![
                    format!("d{}.example", i % 7),
                    false,
                    Timestamp::from_second(oldest + hour * HOUR + 60 + i).unwrap()
                ],
            )
            .await;
        }
    }
    db.rebuild_rollups().await;
    for table in ["query_log_hour_domain", "query_log_hour_client"] {
        db.exec(
            &format!("CREATE TABLE saved_{table} AS SELECT * FROM {table} WHERE bucket = ?"),
            args![oldest],
        )
        .await;
    }
    let repo = db.stores().query_log;
    let sorted = |mut list: Vec<(String, u64)>| {
        list.sort();
        list
    };
    let expected = sorted(repo.get_top_allowed_domains(100, 24.0).await.unwrap());
    assert_eq!(expected.iter().map(|(_, n)| n).sum::<u64>(), 90);

    // Two states that answer alike: the oldest hour held in the hourly rollups, or
    // left to the raw rows.
    let done = Arc::new(AtomicBool::new(false));
    let flips = Arc::new(AtomicU32::new(0));
    let writer = {
        let done = done.clone();
        let flips = flips.clone();
        let pool = db.pg_pool().clone();
        tokio::spawn(async move {
            while !done.load(Ordering::Relaxed) {
                let mut tx = pool.begin().await.unwrap();
                let (since, change) = if flips.load(Ordering::Relaxed).is_multiple_of(2) {
                    (oldest + HOUR, "DELETE FROM TABLE WHERE bucket = $1")
                } else {
                    (
                        0,
                        "INSERT INTO TABLE SELECT * FROM saved_TABLE WHERE bucket = $1",
                    )
                };
                sqlx::query("UPDATE query_log_rollup_state SET hour_since = $1")
                    .bind(since)
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                for table in ["query_log_hour_domain", "query_log_hour_client"] {
                    sqlx::query(sqlx::AssertSqlSafe(change.replace("TABLE", table)))
                        .bind(oldest)
                        .execute(&mut *tx)
                        .await
                        .unwrap();
                }
                tx.commit().await.unwrap();
                flips.fetch_add(1, Ordering::Relaxed);
            }
        })
    };

    // Reads until the coverage moved often enough, however busy the machine is.
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut reads = 0;
    let mut differing = 0;
    while (reads < 400 || flips.load(Ordering::Relaxed) < 100) && Instant::now() < deadline {
        if sorted(repo.get_top_allowed_domains(100, 24.0).await.unwrap()) != expected {
            differing += 1;
        }
        reads += 1;
    }
    done.store(true, Ordering::Relaxed);
    writer.await.unwrap();
    let flips = flips.load(Ordering::Relaxed);

    assert!(
        flips >= 100,
        "the writer moved the coverage only {flips} times"
    );
    assert_eq!(differing, 0, "reads that saw the coverage move under them");
}
