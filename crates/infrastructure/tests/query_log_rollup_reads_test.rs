//! Differential test for the rollup-backed reads: top domains, distinct domains,
//! top clients, the Query Log total and the storage counts must equal the same
//! questions asked of the raw log, wherever the rollup coverage and the window edges
//! fall, whether the reference SQL or the hourly job filled the rollups, and after
//! retention cuts into a bucket.

use ferrous_dns_application::ports::PageAt;
use ferrous_dns_domain::QueryLogFilter;
use jiff::{tz::TimeZone, SignedDuration, Timestamp};

#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use backend::TestDb;

const DOMAINS: usize = 25;
const CLIENTS: u8 = 6;
const HOUR: i64 = 3_600;

fn this_hour() -> i64 {
    let now = Timestamp::now().as_second();
    now - now.rem_euclid(HOUR)
}

/// Raw rows spread over the last `hours`, at second 30 of a minute or on the hour,
/// where reads switch between raw rows and buckets. A window edge follows the clock
/// and never lands on a row; see `steady_clock`.
async fn seed(db: &TestDb, rows: usize, hours: i64, rng: &mut fastrand::Rng) {
    let now = Timestamp::now();
    for _ in 0..rows {
        let minute = now - SignedDuration::from_secs(rng.i64(1..hours * 60) * 60);
        let at = if rng.u8(..10) == 0 {
            // On the hour: the minute and second of that hour, zeroed.
            let s = minute.as_second();
            Timestamp::from_second(s - s.rem_euclid(3_600)).unwrap()
        } else {
            // Second 30 of that minute.
            let s = minute.as_second();
            Timestamp::from_second(s - s.rem_euclid(60) + 30).unwrap()
        };
        let source = if rng.u8(..5) == 0 {
            "internal"
        } else {
            "client"
        };
        db.exec(
            "INSERT INTO query_log (domain, record_type, client_ip, blocked, query_source, created_at)
             VALUES (?, 'A', ?, ?, ?, ?)",
            args![
                format!("d{}.example", rng.usize(..DOMAINS)),
                format!("192.168.1.{}", rng.u8(1..=CLIENTS)),
                rng.u8(..4) == 0,
                source,
                at,
            ],
        )
        .await;
    }
}

/// Sets the coverage and poisons every bucket outside it: a read that used one of
/// them would be off by a thousand.
async fn set_coverage(db: &TestDb, hour_since: i64, hour_until: i64, minute_since: i64) {
    db.set_rollup_state("hour_since", hour_since).await;
    db.set_rollup_state("hour_until", hour_until).await;
    db.set_rollup_state("minute_since", minute_since).await;
    for table in ["query_log_hour_domain", "query_log_hour_client"] {
        db.exec(
            &format!("UPDATE {table} SET count = count + 1000 WHERE bucket < ? OR bucket >= ?"),
            args![hour_since, hour_until],
        )
        .await;
    }
    db.exec(
        "UPDATE query_log_minute SET total = total + 1000 WHERE bucket < ?",
        args![minute_since],
    )
    .await;
}

/// Waits out the seconds around :30 and :00, so the raw reference and the repository
/// read the same cutoff second relative to the rows.
async fn steady_clock() {
    while matches!(
        Timestamp::now().to_zoned_datetime(TimeZone::UTC).second(),
        25..=35 | 55..=59 | 0..=5
    ) {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// The repository's cutoff, saturating to the start of the calendar both backends
/// hold, as it does; no row is older.
fn cutoff(hours: f32) -> Timestamp {
    let earliest = Timestamp::from_second(-62_135_596_800).unwrap();
    let window = SignedDuration::from_millis((hours * 3_600_000.0) as i64);
    Timestamp::now()
        .checked_sub(window)
        .unwrap_or(earliest)
        .max(earliest)
}

/// `verdict`: `Some(true)` for blocked rows only, `Some(false)` for allowed ones.
async fn raw_counts(
    db: &TestDb,
    column: &str,
    hours: f32,
    verdict: Option<bool>,
) -> Vec<(String, u64)> {
    let verdict = verdict
        .map(|blocked| format!(" AND {}", db.flag("blocked", blocked)))
        .unwrap_or_default();
    let rows = db
        .pairs(
            &format!(
                "SELECT {column}, COUNT(*) FROM query_log
                 WHERE query_source = 'client' AND created_at >= ?{verdict}
                 GROUP BY {column}"
            ),
            args![cutoff(hours)],
        )
        .await;
    sorted(rows.into_iter().map(|(k, n)| (k, n as u64)).collect())
}

async fn raw_scalar(db: &TestDb, sql: &'static str, hours: f32) -> u64 {
    db.scalar_i64(sql, args![cutoff(hours)]).await as u64
}

fn sorted(mut counts: Vec<(String, u64)>) -> Vec<(String, u64)> {
    counts.sort();
    counts
}

fn assert_ranked(list: &[(String, u64)], what: &str) {
    assert!(
        list.windows(2).all(|w| w[0].1 >= w[1].1),
        "{what} is not ranked by count: {list:?}"
    );
}

async fn assert_reads_match_raw(db: &TestDb, hours: f32, label: &str) {
    steady_clock().await;
    let repo = db.stores().query_log;
    let all = 1_000;

    for (verdict, sql_verdict, list) in [
        (
            "blocked",
            Some(true),
            repo.get_top_blocked_domains(all, hours).await,
        ),
        (
            "allowed",
            Some(false),
            repo.get_top_allowed_domains(all, hours).await,
        ),
        (
            "any",
            None,
            repo.get_distinct_recent_domains(all, hours).await,
        ),
    ] {
        let list = list.unwrap();
        assert_ranked(&list, verdict);
        assert_eq!(
            sorted(list),
            raw_counts(db, "domain", hours, sql_verdict).await,
            "{label}: top {verdict} domains over {hours} h"
        );
    }

    assert_eq!(
        repo.count_distinct_domains(hours).await.unwrap(),
        raw_scalar(
            db,
            "SELECT COUNT(DISTINCT domain) FROM query_log
             WHERE query_source = 'client' AND created_at >= ?",
            hours
        )
        .await,
        "{label}: distinct domains over {hours} h"
    );

    for (blocked_only, sql_verdict, list) in [
        (false, None, repo.get_top_clients(all, hours).await),
        (
            true,
            Some(true),
            repo.get_top_blocked_clients(all, hours).await,
        ),
    ] {
        let list: Vec<(String, u64)> = list
            .unwrap()
            .into_iter()
            .map(|(ip, _, n)| (ip, n))
            .collect();
        assert_ranked(&list, "top clients");
        assert_eq!(
            sorted(list),
            raw_counts(db, "client_ip", hours, sql_verdict).await,
            "{label}: top clients (blocked only: {blocked_only}) over {hours} h"
        );
    }

    let window_total = raw_scalar(
        db,
        "SELECT COUNT(*) FROM query_log WHERE query_source = 'client' AND created_at >= ?",
        hours,
    )
    .await;
    let page = repo
        .get_recent_paged(1, PageAt::Offset(0), hours, &QueryLogFilter::default())
        .await
        .unwrap();
    assert_eq!(
        page.records_total, window_total,
        "{label}: Query Log total over {hours} h"
    );
    assert_eq!(
        page.records_filtered, window_total,
        "{label}: unfiltered count over {hours} h"
    );

    let storage = repo.get_storage(hours).await.unwrap();
    assert_eq!(
        storage.recent_queries, window_total,
        "{label}: recent queries over {hours} h"
    );
    let stored = db
        .scalar_i64(
            "SELECT COUNT(*) FROM query_log WHERE query_source = 'client'",
            args![],
        )
        .await;
    assert_eq!(
        storage.stored_queries, stored as u64,
        "{label}: stored queries"
    );
}

/// The last one reaches past the calendar's start, where the cutoff saturates.
const WINDOWS: [f32; 7] = [0.25, 1.0, 5.5, 24.0, 47.9, 720.0, 1e12];

backend_tests! {
    async fn test_rollup_reads_equal_raw_reads_wherever_the_coverage_falls(db: TestDb) {
        let mut rng = fastrand::Rng::with_seed(0x5eed_2027);
        seed(&db, 3_000, 72, &mut rng).await;

        let hour = this_hour();
        let minute = Timestamp::now().as_second() / 60 * 60;
        for (label, hour_since, hour_until, minute_since) in [
            ("every past hour held", 0, hour, 0),
            ("hours held through the next one", 0, hour + HOUR, 0),
            (
                "a middle stretch held",
                hour - 30 * HOUR,
                hour - 2 * HOUR,
                0,
            ),
            ("no hour held", hour, hour, minute - 90 * 60),
            ("minutes held from the next one", 0, hour, minute + 60),
        ] {
            db.rebuild_rollups().await;
            set_coverage(&db, hour_since, hour_until, minute_since).await;
            for hours in WINDOWS {
                assert_reads_match_raw(&db, hours, label).await;
            }
        }
    }

    async fn test_the_hourly_job_fills_closed_hours_and_the_history_and_reads_stay_exact(
        db: TestDb,
    ) {
        let mut rng = fastrand::Rng::with_seed(0x5eed_2029);
        seed(&db, 3_000, 72, &mut rng).await;
        db.rebuild_rollups().await;
        db.exec("DELETE FROM query_log_hour_domain", args![]).await;
        db.exec("DELETE FROM query_log_hour_client", args![]).await;
        // Where the migration leaves a log with history: nothing held, five hours ago as
        // the job's starting point, so it has both closed hours ahead and history behind.
        let start = this_hour() - 5 * HOUR;
        db.set_rollup_state("hour_since", start).await;
        db.set_rollup_state("hour_until", start).await;

        let repo = db.stores().query_log;
        let mut stored = 0;
        loop {
            let hours = repo.roll_up_hours(24).await.unwrap();
            if hours == 0 {
                break;
            }
            stored += hours;
        }

        // The last closed hour, unless it closed less than the job's lag ago.
        let until = db.rollup_state("hour_until").await;
        assert!(
            until == this_hour() || until == this_hour() - HOUR,
            "hour_until {until} stopped short of the last closed hour"
        );
        let oldest = db
            .scalar_i64(
                &format!(
                    "SELECT {} / 3600 * 3600 FROM query_log WHERE query_source = 'client'",
                    db.epoch("MIN(created_at)")
                ),
                args![],
            )
            .await;
        assert_eq!(
            db.rollup_state("hour_since").await,
            oldest,
            "history not filled"
        );
        assert_eq!(stored as i64, (until - oldest) / HOUR);

        for hours in WINDOWS {
            assert_reads_match_raw(&db, hours, "filled by the job").await;
        }
    }

    async fn test_rollup_reads_stay_exact_after_retention_cuts_into_a_bucket(db: TestDb) {
        let mut rng = fastrand::Rng::with_seed(0x5eed_2028);
        // Ten days of rows; retention keeps three, so the oldest kept hour and minute are
        // cut in two and their rollup buckets go whole.
        seed(&db, 3_000, 240, &mut rng).await;
        db.rebuild_rollups().await;
        set_coverage(&db, 0, this_hour(), 0).await;

        steady_clock().await;
        let repo = db.stores().query_log;
        repo.delete_older_than(3).await.unwrap();
        for hours in [1.0, 24.0, 71.9, 72.0, 72.1, 240.0] {
            assert_reads_match_raw(&db, hours, "after retention").await;
        }

        // The job must not fill the hour retention cut into, nor anything before it.
        let floor = db.rollup_state("hour_floor").await;
        let since_before = db.rollup_state("hour_since").await;
        assert_eq!(since_before, floor);
        while repo.roll_up_hours(24).await.unwrap() > 0 {}
        assert_eq!(db.rollup_state("hour_since").await, floor);
        for hours in [72.0, 240.0] {
            assert_reads_match_raw(&db, hours, "after retention and the job").await;
        }
    }
}
