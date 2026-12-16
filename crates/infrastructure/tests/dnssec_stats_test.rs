//! Tests for DNSSEC aggregation (`get_dnssec_stats`) and the `dnssec_status`
//! filter on the paginated query log reader.

use ferrous_dns_application::ports::PageAt;
use ferrous_dns_domain::{DnssecStatus, DnssecStatusFilter, QueryLogFilter};
use jiff::Timestamp;

#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use backend::TestDb;

async fn insert(db: &TestDb, dnssec_status: Option<&str>, query_source: &str) {
    db.exec(
        "INSERT INTO query_log (domain, record_type, client_ip, response_time_ms, dnssec_status, query_source, created_at)
         VALUES ('example.com', 'A', '192.168.1.1', 100, ?, ?, ?)",
        args![dnssec_status, query_source, Timestamp::now()],
    )
    .await;

    // Aggregates come from the rollups; rebuild them with the reference SQL.
    db.rebuild_rollups().await;
}

async fn seed(db: &TestDb) {
    for _ in 0..3 {
        insert(db, Some("Secure"), "client").await;
    }
    for _ in 0..2 {
        insert(db, Some("Insecure"), "client").await;
    }
    insert(db, Some("Bogus"), "client").await;
    insert(db, Some("Indeterminate"), "client").await;
    insert(db, None, "client").await;
    insert(db, None, "client").await;
    // The validator's own lookups must never count towards client stats.
    insert(db, Some("Bogus"), "dnssec_validation").await;
}

async fn count_with_filter(db: &TestDb, status: Option<DnssecStatusFilter>) -> u64 {
    let filter = QueryLogFilter {
        dnssec_status: status,
        ..Default::default()
    };
    db.stores()
        .query_log
        .get_recent_paged(100, PageAt::Offset(0), 24.0, &filter)
        .await
        .unwrap()
        .records_filtered
}

backend_tests! {
    async fn dnssec_stats_counts_by_status_excluding_validator_lookups(db: TestDb) {
        seed(&db).await;

        let stats = db.stores().query_log.get_dnssec_stats(24.0).await.unwrap();

        assert_eq!(
            stats.total, 9,
            "client rows only (dnssec_validation excluded)"
        );
        assert_eq!(stats.validated, 7, "non-null status among client rows");
        assert_eq!(stats.secure, 3);
        assert_eq!(stats.insecure, 2);
        assert_eq!(
            stats.bogus, 1,
            "the dnssec_validation Bogus row is excluded"
        );
        assert_eq!(stats.indeterminate, 1);
    }

    async fn dnssec_stats_empty_is_all_zero(db: TestDb) {
        let stats = db.stores().query_log.get_dnssec_stats(24.0).await.unwrap();
        assert_eq!(stats.total, 0);
        assert_eq!(stats.validated, 0);
        assert_eq!(stats.secure, 0);
    }

    async fn dnssec_status_filter_any_matches_validated_rows(db: TestDb) {
        seed(&db).await;
        // "any" → every client row with a non-null status.
        assert_eq!(
            count_with_filter(&db, Some(DnssecStatusFilter::Any)).await,
            7
        );
    }

    async fn dnssec_status_filter_exact_matches_one_status(db: TestDb) {
        seed(&db).await;
        let exact = |status| Some(DnssecStatusFilter::Is(status));
        assert_eq!(count_with_filter(&db, exact(DnssecStatus::Secure)).await, 3);
        assert_eq!(count_with_filter(&db, exact(DnssecStatus::Bogus)).await, 1);
        // No filter → all client rows (validated or not).
        assert_eq!(count_with_filter(&db, None).await, 9);
    }

    async fn dnssec_status_filter_not_validated_matches_rows_without_a_status(db: TestDb) {
        seed(&db).await;
        assert_eq!(
            count_with_filter(&db, Some(DnssecStatusFilter::NotValidated)).await,
            2
        );
    }
}
