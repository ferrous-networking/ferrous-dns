//! What SQLite does implicitly and PostgreSQL must do on purpose: case-insensitive
//! search, timestamps in the shape the API returns, windows that start on a whole
//! second, and buckets that do not move with the session's time zone.

#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use backend::TestDb;
use ferrous_dns_application::ports::{PageAt, TimeGranularity};
use ferrous_dns_domain::{DomainAction, QueryLogFilter};
use jiff::{
    SignedDuration, Timestamp,
    civil::{Date, DateTime},
    tz::TimeZone,
};

/// `YYYY-MM-DD HH:MM:SS`, as SQLite's `datetime()` writes it.
fn is_sql_timestamp(text: &str) -> bool {
    DateTime::strptime("%Y-%m-%d %H:%M:%S", text).is_ok()
}

async fn log_row(db: &TestDb, domain: &str, client_ip: &str) {
    db.exec(
        "INSERT INTO query_log (domain, record_type, client_ip, blocked, cache_hit, query_source, created_at)
         VALUES (?, 'A', ?, ?, ?, 'client', ?)",
        args![domain, client_ip, false, false, Timestamp::now()],
    )
    .await;
}

/// Runs `read` right after `row_at(now)` is logged, early in a second, and returns
/// what it counted; retries if the read slipped into the next second.
async fn count_in_one_second<F, Fut>(
    db: &TestDb,
    row_at: impl Fn(Timestamp) -> Timestamp,
    read: F,
) -> u64
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = u64>,
{
    for _ in 0..5 {
        let into_second = Timestamp::now().subsec_millisecond();
        let delay =
            u64::try_from(1_050 - into_second.min(1_000)).expect("the delay stays positive");
        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
        let now = Timestamp::now();
        db.exec("DELETE FROM query_log", args![]).await;
        db.exec(
            "INSERT INTO query_log (domain, record_type, client_ip, blocked, cache_hit, query_source, created_at)
             VALUES ('edge.example', 'A', '192.0.2.5', ?, ?, 'client', ?)",
            args![false, false, row_at(now)],
        )
        .await;
        let counted = read().await;
        if Timestamp::now().as_second() == now.as_second() {
            return counted;
        }
    }
    panic!("no read finished within the second it started");
}

/// The second `now - delta` falls in, whole: where SQLite's text cutoff starts.
fn cutoff_second(now: Timestamp, delta: SignedDuration) -> Timestamp {
    Timestamp::from_second((now - delta).as_second()).unwrap()
}

backend_tests! {
    /// SQLite compares `YYYY-MM-DD HH:MM:SS` text, so a window includes every row of the
    /// second it starts in. PostgreSQL must too, or the totals of the two backends differ
    /// by the rows of that one second.
    async fn test_a_window_includes_the_whole_second_it_starts_in(db: TestDb) {
        let repo = db.stores().query_log;
        let since = count_in_one_second(
            &db,
            |now| cutoff_second(now, SignedDuration::from_secs(600)),
            || async { repo.count_queries_since(600).await.unwrap() },
        )
        .await;
        assert_eq!(since, 1, "count_queries_since");

        let filter = QueryLogFilter {
            domain: Some("edge".to_string()),
            ..Default::default()
        };
        let paged = count_in_one_second(
            &db,
            |now| cutoff_second(now, SignedDuration::from_secs(3_600)),
            || async {
                repo.get_recent_paged(10, PageAt::Offset(0), 1.0, &filter)
                    .await
                    .unwrap()
                    .records_filtered
            },
        )
        .await;
        assert_eq!(paged, 1, "a one-hour Query Log page");
    }

    async fn test_query_log_search_ignores_ascii_case(db: TestDb) {
        log_row(&db, "Mail.Example.COM", "192.0.2.1").await;
        db.exec(
            "INSERT INTO clients (ip_address, hostname) VALUES ('192.0.2.1', 'Kitchen-Tablet')",
            args![],
        )
        .await;

        let repo = db.stores().query_log;
        for filter in [
            QueryLogFilter {
                domain: Some("mail.example".to_string()),
                ..Default::default()
            },
            QueryLogFilter {
                client: Some("kitchen".to_string()),
                ..Default::default()
            },
        ] {
            let page = repo
                .get_recent_paged(10, PageAt::Offset(0), 24.0, &filter)
                .await
                .unwrap();
            assert_eq!(page.queries.len(), 1, "{filter:?}");
        }
    }

    async fn test_managed_domain_search_ignores_ascii_case(db: TestDb) {
        let repo = db.stores().managed_domain;
        repo.create(ferrous_dns_application::ports::NewManagedDomain {
            name: "Ads Rule".to_string(),
            domain: "Ads.Example.com".to_string(),
            action: DomainAction::Deny,
            group_id: 1,
            comment: None,
            enabled: true,
            expires_in: None,
            record_type: None,
            block_mode: None,
        })
        .await
        .unwrap();

        for search in ["ads rule", "ADS.EXAMPLE"] {
            let (page, total) = repo.get_all_paged(10, 0, Some(search)).await.unwrap();
            assert_eq!((page.len(), total), (1, 1), "{search}");
        }
    }

    async fn test_timestamps_read_back_in_the_sqlite_shape(db: TestDb) {
        let stores = db.stores();
        let group = stores
            .group
            .create("Stamped".to_string(), None, true, true)
            .await
            .unwrap();
        let token = stores
            .api_token
            .create("stamped", "fdns_ab", "hash")
            .await
            .unwrap();
        log_row(&db, "stamped.example", "192.0.2.9").await;
        let logged = stores.query_log.get_recent(1, 24.0).await.unwrap();

        for (what, stamp) in [
            ("group created_at", group.created_at.unwrap()),
            ("group updated_at", group.updated_at.unwrap()),
            ("API token created_at", token.created_at.unwrap()),
            ("query log timestamp", logged[0].timestamp.clone().unwrap()),
        ] {
            assert!(is_sql_timestamp(&stamp), "{what}: {stamp}");
        }
    }
}

/// Kiritimati is UTC+14: a bucket computed in the session's zone instead of UTC
/// would land 14 hours away.
#[tokio::test]
async fn test_hour_buckets_ignore_the_session_timezone() {
    let Some(db) = TestDb::postgres_in_timezone("Pacific/Kiritimati").await else {
        return;
    };
    let repo = db.stores().query_log;
    log_row(&db, "tz.example", "192.0.2.7").await;
    db.rebuild_rollups().await;
    // The hour the row was stamped in, so a run across an hour boundary still expects
    // the row's own hour.
    let logged_at = db
        .scalar_i64(
            &format!("SELECT {} FROM query_log", db.epoch("created_at")),
            args![],
        )
        .await;

    let buckets = repo
        .get_timeline(24.0, TimeGranularity::Hour)
        .await
        .unwrap();
    let this_hour = Timestamp::from_second(logged_at - logged_at.rem_euclid(3_600))
        .unwrap()
        .strftime("%Y-%m-%d %H:%M:%S")
        .to_string();
    assert_eq!(
        buckets
            .iter()
            .map(|b| b.timestamp.as_str())
            .collect::<Vec<_>>(),
        vec![this_hour.as_str()]
    );
    let page = repo
        .get_recent_paged(10, PageAt::Offset(0), 1.0, &QueryLogFilter::default())
        .await
        .unwrap();
    assert_eq!(page.records_total, 1, "the row is inside the last hour");
    assert_eq!(
        page.queries[0].timestamp.as_deref().map(|t| &t[..13]),
        Some(&this_hour[..13]),
        "the timestamp reads back in UTC"
    );
}

/// A session time zone whose daylight saving time began an hour ago: a day back from
/// now in it is 23 hours. Standard time is UTC, so the rule needs only today's date.
fn zone_whose_dst_began_an_hour_ago() -> String {
    let start =
        (Timestamp::now() - SignedDuration::from_secs(3_600)).to_zoned_datetime(TimeZone::UTC);
    // POSIX `n` counts days from 0 and counts 29 February. DST ends two days later,
    // in the next year when that passes 31 December, which POSIX reads as a season
    // spanning the new year.
    let days_in_year = if Date::new(start.date().year(), 2, 29).is_ok() {
        366
    } else {
        365
    };
    let day = i32::from(start.date().day_of_year()) - 1;
    format!(
        "XST0XDT-1,{day}/{hour},{}/{hour}",
        (day + 2) % days_in_year,
        hour = start.hour(),
    )
}

/// "Active in the last 24 hours" means 24 hours, whatever the session's zone does with
/// a day: a client seen 23.5 hours ago is active even the day the clocks change.
#[tokio::test]
async fn test_active_clients_window_ignores_daylight_saving() {
    let Some(db) = TestDb::postgres_in_timezone(&zone_whose_dst_began_an_hour_ago()).await else {
        return;
    };
    let shift = db
        .scalar_i64(
            "SELECT CAST(extract(epoch FROM now() - (now() - interval '1 day')) AS BIGINT)",
            args![],
        )
        .await;
    assert_eq!(shift, 23 * 3_600, "the zone makes a day 23 hours long");
    db.exec(
        "INSERT INTO clients (ip_address, last_seen) VALUES ('192.0.2.30', ?)",
        args![Timestamp::now() - SignedDuration::from_secs((23 * 60 + 30) * 60)],
    )
    .await;

    let stats = db.stores().client.get_stats().await.unwrap();

    assert_eq!(stats.active_24h, 1);
}
