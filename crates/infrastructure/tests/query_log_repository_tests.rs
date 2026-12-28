#[path = "support/backend.rs"]
#[macro_use]
mod backend;
#[path = "support/query_logs.rs"]
mod query_logs;

use backend::TestDb;
use ferrous_dns_application::ports::{PageAt, TimeGranularity};
use ferrous_dns_domain::{
    BlockResponseMode, ClientProtocol, CoalescedRole, CookieFilter, CookieStatus, DnssecStatus,
    DnssecStatusFilter, DomainError, QueryCategory, QueryLog, QueryLogFilter, QueryLogOrder,
    QueryLogSort, QuerySource, RecordType, ReplyFilter, ReplyKind,
};
use jiff::{civil::DateTime, tz::TimeZone, SignedDuration, Timestamp};
use query_logs::client_query;
use sqlx::SqlitePool;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// One raw `query_log` row; `created_at: None` stamps it with the current time.
#[derive(Clone, Copy)]
struct Row<'a> {
    domain: &'a str,
    client_ip: &'a str,
    record_type: &'a str,
    blocked: bool,
    cache_hit: bool,
    block_source: Option<&'a str>,
    response_status: Option<&'a str>,
    upstream_server: Option<&'a str>,
    upstream_pool: Option<&'a str>,
    query_source: &'a str,
    dns64_synthesized: bool,
    answers: Option<&'a str>,
    protocol: Option<&'a str>,
    dnssec_status: Option<&'a str>,
    created_at: Option<&'a str>,
}

impl Default for Row<'_> {
    fn default() -> Self {
        Self {
            domain: "example.com",
            client_ip: "192.168.1.1",
            record_type: "A",
            blocked: false,
            cache_hit: false,
            block_source: None,
            response_status: None,
            upstream_server: None,
            upstream_pool: None,
            query_source: "client",
            dns64_synthesized: false,
            answers: None,
            protocol: None,
            dnssec_status: None,
            created_at: None,
        }
    }
}

/// Inserts a raw row and rebuilds the rollups, as the writer keeps them in step.
async fn insert(db: &TestDb, row: Row<'_>) {
    insert_raw(db, row).await;
    db.rebuild_rollups().await;
}

/// `created_at` as the column holds it: `YYYY-MM-DD HH:MM:SS` in UTC.
fn at(created_at: &str) -> Timestamp {
    DateTime::strptime("%Y-%m-%d %H:%M:%S", created_at)
        .expect("a YYYY-MM-DD HH:MM:SS timestamp")
        .to_zoned_datetime(TimeZone::UTC)
        .unwrap()
        .timestamp()
}

/// Inserts a raw row only, for rows the writer could never have produced. A row
/// without `created_at` is stamped now, to the second as the writer stamps it.
async fn insert_raw(db: &TestDb, row: Row<'_>) {
    let now = if db.is_postgres() {
        "date_trunc('second', now())"
    } else {
        "datetime('now')"
    };
    db.exec(
        &format!(
            "INSERT INTO query_log (domain, record_type, client_ip, blocked, response_time_ms, cache_hit,
                                    block_source, response_status, upstream_server, upstream_pool,
                                    query_source, dns64_synthesized, answers, protocol, dnssec_status,
                                    created_at)
             VALUES (?, ?, ?, ?, 100, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, COALESCE(?, {now}))"
        ),
        args![
            row.domain,
            row.record_type,
            row.client_ip,
            row.blocked,
            row.cache_hit,
            row.block_source,
            row.response_status,
            row.upstream_server,
            row.upstream_pool,
            row.query_source,
            row.dns64_synthesized,
            row.answers,
            row.protocol,
            row.dnssec_status,
            row.created_at.map(at),
        ],
    )
    .await;
}

/// Inserts a row whose `created_at` is not a timestamp at all; only SQLite can hold one.
async fn insert_unparseable(pool: &SqlitePool, domain: &str, created_at: &str) {
    sqlx::query(
        "INSERT INTO query_log (domain, record_type, client_ip, blocked, response_time_ms, cache_hit,
                                query_source, created_at)
         VALUES (?, 'A', '192.168.1.1', 0, 100, 0, 'client', ?)",
    )
    .bind(domain)
    .bind(created_at)
    .execute(pool)
    .await
    .unwrap();
}

/// Inserts a row for the rollup-backed stats; upstream-answered rows carry `pool1:dns.google`.
async fn insert_log(
    db: &TestDb,
    cache_hit: bool,
    blocked: bool,
    block_source: Option<&str>,
    query_source: &str,
    created_at: Option<&str>,
) {
    let upstream_answered = !cache_hit && !blocked;
    insert(
        db,
        Row {
            cache_hit,
            blocked,
            block_source,
            query_source,
            created_at,
            upstream_server: upstream_answered.then_some("dns.google"),
            upstream_pool: upstream_answered.then_some("pool1"),
            ..Row::default()
        },
    )
    .await;
}

async fn insert_client(db: &TestDb, ip: &str, hostname: &str) {
    db.exec(
        "INSERT INTO clients (ip_address, hostname) VALUES (?, ?)",
        args![ip, hostname],
    )
    .await;
}

async fn page(db: &TestDb, limit: u32, filter: &QueryLogFilter) -> Vec<QueryLog> {
    db.stores()
        .query_log
        .get_recent_paged(limit, PageAt::Offset(0), 24.0, filter)
        .await
        .unwrap()
        .queries
}

fn domains(queries: &[QueryLog]) -> BTreeSet<&str> {
    queries.iter().map(|q| q.domain.as_ref()).collect()
}

fn no_filter() -> QueryLogFilter {
    QueryLogFilter::default()
}

fn category_filter(category: QueryCategory) -> QueryLogFilter {
    QueryLogFilter {
        category: Some(category),
        ..Default::default()
    }
}

/// Three cache hits, one upstream answer, and four queries the cache never
/// saw: two blocklist blocks, a rate-limited one and a non-FQDN refusal.
async fn seed_hits_misses_and_blocks(db: &TestDb) {
    for _ in 0..3 {
        insert_log(db, true, false, None, "client", None).await;
    }
    insert_log(db, false, false, None, "client", None).await;
    insert_log(db, false, true, Some("blocklist"), "client", None).await;
    insert_log(db, false, true, Some("blocklist"), "client", None).await;
    insert(
        db,
        Row {
            blocked: true,
            block_source: Some("rate_limit"),
            response_status: Some("RATE_LIMITED"),
            ..Row::default()
        },
    )
    .await;
    insert_log(db, false, true, Some("non_fqdn"), "client", None).await;
}

async fn insert_query(
    db: &TestDb,
    domain: &str,
    blocked: bool,
    cache_hit: bool,
    block_source: Option<&str>,
    response_status: Option<&str>,
) {
    insert(
        db,
        Row {
            domain,
            blocked,
            cache_hit,
            block_source,
            response_status,
            ..Row::default()
        },
    )
    .await;
}

async fn seed_mixed_queries(db: &TestDb) {
    // 2 allowed (not blocked, not cache)
    insert_query(db, "google.com", false, false, None, None).await;
    insert_query(db, "github.com", false, false, None, None).await;
    // 2 blocked
    insert_query(db, "ads.example.com", true, false, Some("blocklist"), None).await;
    insert_query(
        db,
        "tracker.example.com",
        true,
        false,
        Some("managed_domain"),
        None,
    )
    .await;
    // 2 cache hits
    insert_query(db, "cached.example.com", false, true, None, None).await;
    insert_query(db, "cached2.example.com", false, true, None, None).await;
    // 1 rate limited
    insert_query(
        db,
        "rate.example.com",
        false,
        false,
        None,
        Some("RATE_LIMITED"),
    )
    .await;
    // 1 malware (tunneling)
    insert_query(
        db,
        "tunnel.example.com",
        true,
        false,
        Some("dns_tunneling"),
        None,
    )
    .await;
    // 1 malware (dga)
    insert_query(
        db,
        "xjk4f9a2h.com",
        true,
        false,
        Some("dga_detection"),
        None,
    )
    .await;
    // 1 local DNS
    insert_query(db, "local.home", false, false, None, Some("LOCAL_DNS")).await;
}

#[tokio::test]
async fn test_unparseable_created_at_reads_back_without_timestamp() {
    let db = TestDb::sqlite().await;
    insert_unparseable(db.sqlite_pool(), "corrupt.example.com", "not-a-date").await;

    let recent = db.stores().query_log.get_recent(10, 24.0).await.unwrap();

    assert_eq!(recent.len(), 1);
    assert_eq!(recent[0].domain.as_ref(), "corrupt.example.com");
    assert_eq!(recent[0].timestamp, None);
}

/// `created_at` of a row `minutes` before now, in the column's format.
fn minutes_ago(minutes: i64) -> String {
    (Timestamp::now() - SignedDuration::from_secs((minutes) * 60))
        .strftime("%Y-%m-%d %H:%M:%S")
        .to_string()
}

/// Inserts `count` rows of `query_source` logged at `at`, named `{prefix}-{i}.example`,
/// a few hundred per statement.
async fn insert_many(db: &TestDb, query_source: &str, prefix: &str, count: usize, at: Timestamp) {
    let numbers: Vec<usize> = (0..count).collect();
    for chunk in numbers.chunks(500) {
        let values: Vec<String> = chunk
            .iter()
            .map(|i| format!("('{prefix}-{i}.example', 'A', '10.0.0.1', '{query_source}', ?)"))
            .collect();
        db.exec(
            &format!(
                "INSERT INTO query_log (domain, record_type, client_ip, query_source, created_at)
                 VALUES {}",
                values.join(", ")
            ),
            chunk.iter().map(|_| backend::Arg::Time(at)).collect(),
        )
        .await;
    }
}

backend_tests! {
    async fn test_get_stats_empty(db: TestDb) {
        let stats = db.stores().query_log.get_stats(24.0).await.unwrap();

        assert_eq!(stats.queries_total, 0);
        assert_eq!(stats.queries_blocked, 0);
        assert_eq!(stats.source_stats.get("cache"), Some(&0));
        assert_eq!(stats.source_stats.get("pool1:dns.google"), None);
        assert_eq!(stats.source_stats.get("local_dns"), Some(&0));
        assert_eq!(stats.source_stats.get("blocklist"), None);
        assert_eq!(stats.source_stats.get("managed_domain"), None);
        assert_eq!(stats.source_stats.get("regex_filter"), None);
        assert_eq!(stats.source_stats.get("cname_cloaking"), None);
    }

    async fn test_stats_name_upstreams_and_rate_refreshes_against_hits(db: TestDb) {
        let repo = db.stores().query_log;
        let logged = [
            QueryLog {
                upstream_pool: Some(Arc::from("pool1")),
                upstream_server: Some(Arc::from("dns.google")),
                ..client_query("named.example")
            },
            // A timeout names no upstream.
            client_query("unnamed.example"),
            QueryLog {
                cache_hit: true,
                ..client_query("hit1.example")
            },
            QueryLog {
                cache_hit: true,
                ..client_query("hit2.example")
            },
            QueryLog {
                cache_refresh: true,
                query_source: QuerySource::Internal,
                ..client_query("refresh.example")
            },
        ];
        for query in &logged {
            repo.log_query(query).await.unwrap();
        }
        assert_eq!(db.wait_for_rows("query_log", 5).await, 5);

        let stats = repo.get_stats(24.0).await.unwrap();
        assert_eq!(stats.source_stats.get("pool1:dns.google"), Some(&1));
        assert_eq!(stats.source_stats.get("unknown:unknown"), Some(&1));
        assert_eq!(stats.source_stats.get("cache"), Some(&2));

        let cache = repo.get_cache_stats(24.0).await.unwrap();
        assert_eq!(
            (cache.total_hits, cache.total_misses, cache.total_refreshes),
            (2, 2, 1)
        );
        assert_eq!(cache.hit_rate, 50.0);
        assert_eq!(cache.refresh_rate, 50.0);
    }

    async fn test_get_stats_uptime_counts_from_repository_creation(db: TestDb) {
        // The repository is built at startup, so the clock must already be
        // running when the first stats request arrives.
        let started = db.stores().query_log;
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let stats = started.get_stats(24.0).await.unwrap();
        assert!(
            stats.uptime_seconds >= 1,
            "uptime must count from startup, not from the first stats request; got {}",
            stats.uptime_seconds
        );

        // A fresh instance stands for a restarted process: it starts from zero.
        let stats = db.stores().query_log.get_stats(24.0).await.unwrap();
        assert_eq!(
            stats.uptime_seconds, 0,
            "a restarted server must not inherit the previous uptime"
        );
    }

    async fn test_get_stats_cache_hits_count(db: TestDb) {
        for _ in 0..3 {
            insert_log(&db, true, false, None, "client", None).await;
        }
        for _ in 0..2 {
            insert_log(&db, false, false, None, "client", None).await;
        }

        let stats = db.stores().query_log.get_stats(24.0).await.unwrap();

        assert_eq!(stats.queries_total, 5);
        assert_eq!(stats.source_stats.get("cache"), Some(&3));
        assert_eq!(stats.source_stats.get("pool1:dns.google"), Some(&2));
        assert_eq!(stats.queries_blocked, 0);
    }

    async fn test_get_cache_stats_hit_rate_leaves_blocked_queries_out(db: TestDb) {
        seed_hits_misses_and_blocks(&db).await;

        let stats = db.stores().query_log.get_cache_stats(24.0).await.unwrap();

        assert_eq!(stats.total_hits, 3);
        assert_eq!(stats.total_misses, 1);
        assert_eq!(
            stats.hit_rate, 75.0,
            "hit rate must be hits / (hits + misses); a blocked query never reached the cache"
        );
    }

    async fn test_get_stats_cache_hit_rate_matches_cache_stats(db: TestDb) {
        seed_hits_misses_and_blocks(&db).await;
        let repo = db.stores().query_log;

        let stats = repo.get_stats(24.0).await.unwrap();
        let cache_stats = repo.get_cache_stats(24.0).await.unwrap();

        assert_eq!(stats.queries_total, 8);
        assert_eq!(
            stats.cache_hit_rate, cache_stats.hit_rate,
            "/stats and /cache/stats must report the same hit rate"
        );
        assert_eq!(stats.cache_hit_rate, 75.0);
    }

    /// During an outage every query that found no upstream is logged with its whole
    /// wait; those waits are not the time upstreams take to answer.
    async fn test_get_stats_upstream_time_averages_upstream_answers_only(db: TestDb) {
        let repository = db.stores().query_log;
        let queries = [
            QueryLog {
                response_time_us: Some(20_000),
                upstream_server: Some(Arc::from("dns.google")),
                upstream_pool: Some(Arc::from("pool1")),
                protocol: Some(ClientProtocol::Udp),
                ..client_query("answered.example.com")
            },
            QueryLog {
                response_time_us: Some(9_000_000),
                response_status: Some("TIMEOUT"),
                protocol: Some(ClientProtocol::Udp),
                ..client_query("timeout.example.com")
            },
            QueryLog {
                response_time_us: Some(6_000_000),
                response_status: Some("SERVFAIL"),
                protocol: Some(ClientProtocol::Udp),
                ..client_query("servfail.example.com")
            },
            QueryLog {
                response_time_us: Some(50),
                cache_hit: true,
                protocol: Some(ClientProtocol::Udp),
                ..client_query("cached.example.com")
            },
        ];
        for query in &queries {
            repository.log_query(query).await.unwrap();
        }
        assert_eq!(
            db.wait_for_rows("query_log", 4).await,
            4,
            "the batched writes never reached the database"
        );

        let stats = repository.get_stats(24.0).await.unwrap();

        assert_eq!(
            stats.avg_upstream_time_ms, 20.0,
            "a timeout or SERVFAIL got no upstream answer to time"
        );
        assert_eq!(
            stats.avg_query_time_ms,
            (20_000 + 9_000_000 + 6_000_000 + 50) as f64 / 4.0 / 1000.0,
            "the end-to-end mean still counts what every client waited"
        );
    }

    async fn test_get_stats_blocklist_breakdown(db: TestDb) {
        insert_log(&db, false, true, Some("blocklist"), "client", None).await;
        insert_log(&db, false, true, Some("blocklist"), "client", None).await;
        insert_log(&db, false, true, Some("managed_domain"), "client", None).await;
        for _ in 0..3 {
            insert_log(&db, false, true, Some("regex_filter"), "client", None).await;
        }

        let stats = db.stores().query_log.get_stats(24.0).await.unwrap();

        assert_eq!(stats.queries_blocked, 6);
        assert_eq!(stats.source_stats.get("blocklist"), Some(&2));
        assert_eq!(stats.source_stats.get("managed_domain"), Some(&1));
        assert_eq!(stats.source_stats.get("regex_filter"), Some(&3));
        assert_eq!(stats.source_stats.get("cname_cloaking"), None);
    }

    async fn test_get_stats_cname_cloaking_breakdown(db: TestDb) {
        insert_log(&db, false, true, Some("cname_cloaking"), "client", None).await;
        insert_log(&db, false, true, Some("cname_cloaking"), "client", None).await;
        insert_log(&db, false, true, Some("blocklist"), "client", None).await;

        let stats = db.stores().query_log.get_stats(24.0).await.unwrap();

        assert_eq!(stats.queries_blocked, 3);
        assert_eq!(stats.source_stats.get("cname_cloaking"), Some(&2));
        assert_eq!(stats.source_stats.get("blocklist"), Some(&1));
    }

    async fn test_get_stats_excludes_internal_query_source(db: TestDb) {
        insert_log(&db, false, false, None, "client", None).await;
        insert_log(&db, false, false, None, "internal", None).await;
        insert_log(&db, true, false, None, "dnssec_validation", None).await;

        let stats = db.stores().query_log.get_stats(24.0).await.unwrap();

        assert_eq!(stats.queries_total, 1);
        assert_eq!(stats.source_stats.get("pool1:dns.google"), Some(&1));
        assert_eq!(stats.source_stats.get("cache"), Some(&0));
    }

    async fn test_get_stats_period_filter(db: TestDb) {
        insert_log(&db, false, false, None, "client", None).await;
        insert_log(
            &db,
            false,
            false,
            None,
            "client",
            Some("2000-01-01 00:00:00"),
        )
        .await;

        let stats = db.stores().query_log.get_stats(1.0).await.unwrap();

        assert_eq!(stats.queries_total, 1);
        assert_eq!(stats.source_stats.get("pool1:dns.google"), Some(&1));
    }

    async fn test_unbounded_period_covers_all_history_instead_of_panicking(db: TestDb) {
        insert_log(&db, false, false, None, "client", None).await;
        insert_log(
            &db,
            false,
            true,
            Some("blocklist"),
            "client",
            Some("2000-01-01 00:00:00"),
        )
        .await;

        // The Pi-hole API forwards `?from=` floats unclamped.
        let repo = db.stores().query_log;
        assert_eq!(repo.get_stats(f32::MAX).await.unwrap().queries_total, 2);
        assert_eq!(
            repo.get_top_blocked_domains(10, f32::MAX).await.unwrap(),
            vec![("example.com".to_string(), 1)]
        );
    }

    async fn test_get_timeline_returns_buckets(db: TestDb) {
        insert_log(&db, false, false, None, "client", None).await;
        insert_log(&db, false, true, Some("blocklist"), "client", None).await;
        insert_log(&db, true, false, None, "internal", None).await;

        let buckets = db
            .stores()
            .query_log
            .get_timeline(24.0, TimeGranularity::Hour)
            .await
            .unwrap();

        assert_eq!(buckets.len(), 1);
        assert_eq!(buckets[0].total, 2);
        assert_eq!(buckets[0].blocked, 1);
        assert_eq!(buckets[0].unblocked, 1);
    }

    async fn test_timeline_and_stats_agree_on_malware(db: TestDb) {
        insert_log(&db, false, true, Some("dns_rebinding"), "client", None).await;
        insert_log(&db, false, true, Some("dga_detection"), "client", None).await;
        insert_log(&db, false, true, Some("blocklist"), "client", None).await;

        let repo = db.stores().query_log;
        let stats = repo.get_stats(24.0).await.unwrap();
        let timeline = repo.get_timeline(24.0, TimeGranularity::Day).await.unwrap();

        assert_eq!(stats.queries_malware_detected, 2);
        assert_eq!(
            timeline.iter().map(|b| b.malware_detected).sum::<u64>(),
            2,
            "the chart must count the same threat verdicts as the summary"
        );
    }

    async fn test_top_domains_split_by_verdict(db: TestDb) {
        let blocked = |domain| Row {
            domain,
            blocked: true,
            block_source: Some("blocklist"),
            ..Row::default()
        };
        for _ in 0..3 {
            insert(&db, blocked("ads.example.com")).await;
        }
        for _ in 0..5 {
            insert(&db, blocked("tracker.example.com")).await;
        }
        for _ in 0..4 {
            insert(
                &db,
                Row {
                    domain: "safe.example.com",
                    ..Row::default()
                },
            )
            .await;
        }
        insert(
            &db,
            Row {
                domain: "internal.example.com",
                query_source: "internal",
                ..Row::default()
            },
        )
        .await;

        let repo = db.stores().query_log;
        let owned = |pairs: &[(&str, u64)]| -> Vec<(String, u64)> {
            pairs.iter().map(|(d, n)| (d.to_string(), *n)).collect()
        };

        assert_eq!(
            repo.get_top_blocked_domains(15, 24.0).await.unwrap(),
            owned(&[("tracker.example.com", 5), ("ads.example.com", 3)])
        );
        assert_eq!(
            repo.get_top_allowed_domains(15, 24.0).await.unwrap(),
            owned(&[("safe.example.com", 4)])
        );
        assert_eq!(
            repo.get_distinct_recent_domains(2, 24.0).await.unwrap(),
            owned(&[("tracker.example.com", 5), ("safe.example.com", 4)])
        );
        assert_eq!(
            repo.count_distinct_domains(24.0).await.unwrap(),
            3,
            "client domains of either verdict; the internal lookup is left out"
        );
    }

    async fn test_get_top_clients_returns_sorted_with_hostname(db: TestDb) {
        insert_client(&db, "192.168.1.10", "desktop-pc").await;
        let from = |client_ip, query_source| Row {
            client_ip,
            query_source,
            ..Row::default()
        };
        for _ in 0..4 {
            insert(&db, from("192.168.1.10", "client")).await;
        }
        for _ in 0..2 {
            insert(&db, from("192.168.1.20", "client")).await;
        }
        insert(&db, from("192.168.1.20", "internal")).await;

        let result = db
            .stores()
            .query_log
            .get_top_clients(15, 24.0)
            .await
            .unwrap();

        assert_eq!(
            result,
            vec![
                (
                    "192.168.1.10".to_string(),
                    Some("desktop-pc".to_string()),
                    4
                ),
                ("192.168.1.20".to_string(), None, 2),
            ]
        );
    }

    async fn test_category_filter_all_returns_everything(db: TestDb) {
        seed_mixed_queries(&db).await;

        let result = db
            .stores()
            .query_log
            .get_recent_paged(100, PageAt::Offset(0), 24.0, &no_filter())
            .await
            .unwrap();
        assert_eq!(result.records_filtered, 10);
        assert_eq!(result.records_total, 10);
        assert_eq!(result.queries.len(), 10);
    }

    async fn test_category_filter_allowed(db: TestDb) {
        seed_mixed_queries(&db).await;

        let result = db
            .stores()
            .query_log
            .get_recent_paged(
                100,
                PageAt::Offset(0),
                24.0,
                &category_filter(QueryCategory::Allowed),
            )
            .await
            .unwrap();
        // allowed = not blocked: google, github, cached, cached2, rate, local = 6
        assert_eq!(result.records_filtered, 6);
        assert_eq!(result.queries.len(), 6);
        assert!(result.queries.iter().all(|q| !q.blocked));
    }

    async fn test_category_filter_blocked(db: TestDb) {
        seed_mixed_queries(&db).await;

        let result = db
            .stores()
            .query_log
            .get_recent_paged(
                100,
                PageAt::Offset(0),
                24.0,
                &category_filter(QueryCategory::Blocked),
            )
            .await
            .unwrap();
        // blocked: ads, tracker, tunnel, dga = 4
        assert_eq!(result.records_filtered, 4);
        assert_eq!(result.queries.len(), 4);
        assert!(result.queries.iter().all(|q| q.blocked));
    }

    async fn test_category_filter_cache(db: TestDb) {
        seed_mixed_queries(&db).await;

        let result = db
            .stores()
            .query_log
            .get_recent_paged(
                100,
                PageAt::Offset(0),
                24.0,
                &category_filter(QueryCategory::Cache),
            )
            .await
            .unwrap();
        assert_eq!(result.records_filtered, 2);
        assert_eq!(result.queries.len(), 2);
        assert!(result.queries.iter().all(|q| q.cache_hit));
    }

    async fn test_category_filter_upstream(db: TestDb) {
        seed_mixed_queries(&db).await;

        let result = db
            .stores()
            .query_log
            .get_recent_paged(
                100,
                PageAt::Offset(0),
                24.0,
                &category_filter(QueryCategory::Upstream),
            )
            .await
            .unwrap();
        // upstream = not blocked, not cache, not rate_limited, not local_dns: google, github = 2
        assert_eq!(result.records_filtered, 2);
        assert_eq!(result.queries.len(), 2);
        assert!(result.queries.iter().all(|q| !q.blocked && !q.cache_hit));
    }

    async fn test_category_filter_rate_limited(db: TestDb) {
        seed_mixed_queries(&db).await;

        let result = db
            .stores()
            .query_log
            .get_recent_paged(
                100,
                PageAt::Offset(0),
                24.0,
                &category_filter(QueryCategory::RateLimited),
            )
            .await
            .unwrap();
        assert_eq!(result.records_filtered, 1);
        assert_eq!(result.queries.len(), 1);
    }

    async fn test_category_filter_malware(db: TestDb) {
        seed_mixed_queries(&db).await;

        let result = db
            .stores()
            .query_log
            .get_recent_paged(
                100,
                PageAt::Offset(0),
                24.0,
                &category_filter(QueryCategory::Malware),
            )
            .await
            .unwrap();
        // malware: tunnel + dga = 2
        assert_eq!(result.records_filtered, 2);
        assert_eq!(result.queries.len(), 2);
    }

    async fn test_category_filter_combined_with_domain_search(db: TestDb) {
        seed_mixed_queries(&db).await;

        let filter = QueryLogFilter {
            domain: Some("example".to_string()),
            category: Some(QueryCategory::Blocked),
            ..Default::default()
        };
        let result = db
            .stores()
            .query_log
            .get_recent_paged(100, PageAt::Offset(0), 24.0, &filter)
            .await
            .unwrap();
        // blocked + "example": ads.example.com, tracker.example.com, tunnel.example.com = 3
        assert_eq!(result.records_filtered, 3);
        assert_eq!(result.queries.len(), 3);
        assert!(result.queries.iter().all(|q| q.blocked));
    }

    async fn test_category_filter_respects_pagination(db: TestDb) {
        seed_mixed_queries(&db).await;

        let repo = db.stores().query_log;
        let blocked_filter = category_filter(QueryCategory::Blocked);

        let page1 = repo
            .get_recent_paged(2, PageAt::Offset(0), 24.0, &blocked_filter)
            .await
            .unwrap();
        assert_eq!(page1.records_filtered, 4);
        assert_eq!(page1.queries.len(), 2);
        assert!(page1.queries.iter().all(|q| q.blocked));

        let page2 = repo
            .get_recent_paged(2, PageAt::Offset(2), 24.0, &blocked_filter)
            .await
            .unwrap();
        assert_eq!(page2.records_filtered, 4);
        assert_eq!(page2.queries.len(), 2);
        assert!(page2.queries.iter().all(|q| q.blocked));

        let ids1: Vec<_> = page1.queries.iter().filter_map(|q| q.id).collect();
        let ids2: Vec<_> = page2.queries.iter().filter_map(|q| q.id).collect();
        assert!(
            ids1.iter().all(|id| !ids2.contains(id)),
            "Pages should not overlap"
        );
    }

    /// Rows of one writer flush share `created_at`; the index orders such ties by
    /// `blocked` before `id`, so paging must not rely on the scan order.
    async fn test_offset_then_cursor_pages_cover_same_second_rows_once(db: TestDb) {
        for (domain, blocked) in [
            ("q1.com", false),
            ("q2.com", true),
            ("q3.com", false),
            ("q4.com", false),
        ] {
            insert(
                &db,
                Row {
                    domain,
                    blocked,
                    ..Row::default()
                },
            )
            .await;
        }
        db.exec(
            "UPDATE query_log SET created_at = (SELECT MAX(created_at) FROM query_log)",
            args![],
        )
        .await;

        let repo = db.stores().query_log;
        let first = repo
            .get_recent_paged(2, PageAt::Offset(0), 24.0, &no_filter())
            .await
            .unwrap();
        let mut seen: Vec<&str> = first.queries.iter().map(|q| q.domain.as_ref()).collect();
        assert_eq!(seen, ["q4.com", "q3.com"], "newest first");

        let mut cursor = first.next_cursor;
        let mut rest = Vec::new();
        while let Some(c) = cursor {
            let page = repo
                .get_recent_paged(2, PageAt::Cursor(c), 24.0, &no_filter())
                .await
                .unwrap();
            cursor = page.next_cursor;
            rest.extend(page.queries);
        }
        seen.extend(rest.iter().map(|q| q.domain.as_ref()));
        assert_eq!(seen, ["q4.com", "q3.com", "q2.com", "q1.com"]);
    }

    /// A snapshot page reads the log as it stood at `newest_id`: rows logged
    /// later neither appear nor shift the offset, and the count stays within it.
    async fn test_snapshot_page_ignores_rows_logged_after_it(db: TestDb) {
        for domain in ["s1.com", "s2.com", "s3.com", "s4.com"] {
            insert(
                &db,
                Row {
                    domain,
                    ..Row::default()
                },
            )
            .await;
        }
        let repo = db.stores().query_log;
        let newest_id = repo.get_storage(24.0).await.unwrap().newest_id;
        insert(
            &db,
            Row {
                domain: "late.com",
                ..Row::default()
            },
        )
        .await;

        let page = repo
            .get_recent_paged(
                2,
                PageAt::Snapshot {
                    newest_id,
                    offset: 1,
                },
                24.0,
                &no_filter(),
            )
            .await
            .unwrap();

        let seen: Vec<&str> = page.queries.iter().map(|q| q.domain.as_ref()).collect();
        assert_eq!(seen, ["s3.com", "s2.com"]);
        assert_eq!(
            page.records_filtered, 4,
            "the late row is past the snapshot"
        );
        assert_eq!(page.records_total, 5);
    }

    async fn test_client_ip_filter(db: TestDb) {
        for (domain, client_ip) in [
            ("a.com", "10.0.0.1"),
            ("b.com", "10.0.0.1"),
            ("c.com", "10.0.0.2"),
        ] {
            insert(
                &db,
                Row {
                    domain,
                    client_ip,
                    ..Row::default()
                },
            )
            .await;
        }

        let filter = QueryLogFilter {
            client: Some("10.0.0.1".to_string()),
            ..Default::default()
        };
        let result = db
            .stores()
            .query_log
            .get_recent_paged(100, PageAt::Offset(0), 24.0, &filter)
            .await
            .unwrap();

        assert_eq!(result.records_filtered, 2);
        assert_eq!(result.queries.len(), 2);
        assert!(result
            .queries
            .iter()
            .all(|q| q.client_ip.to_string() == "10.0.0.1"));
    }

    async fn test_client_filter_exact_ip_excludes_longer_addresses(db: TestDb) {
        for (domain, client_ip) in [
            ("a.com", "192.168.0.1"),
            ("b.com", "192.168.0.11"),
            ("c.com", "192.168.0.127"),
            ("d.com", "192.168.0.2"),
        ] {
            insert(
                &db,
                Row {
                    domain,
                    client_ip,
                    ..Row::default()
                },
            )
            .await;
        }

        let filter = QueryLogFilter {
            client: Some("192.168.0.1".to_string()),
            ..Default::default()
        };
        let result = db
            .stores()
            .query_log
            .get_recent_paged(100, PageAt::Offset(0), 24.0, &filter)
            .await
            .unwrap();

        assert_eq!(result.records_filtered, 1);
        assert_eq!(result.queries.len(), 1);
        assert_eq!(result.queries[0].client_ip.to_string(), "192.168.0.1");
    }

    async fn test_client_filter_ipv6_prefix_matches_the_prefix(db: TestDb) {
        for (domain, client_ip) in [
            ("a.com", "fe80::1"),
            ("b.com", "fe80::2"),
            ("c.com", "2001:db8::1"),
        ] {
            insert(
                &db,
                Row {
                    domain,
                    client_ip,
                    ..Row::default()
                },
            )
            .await;
        }

        let filter = QueryLogFilter {
            client: Some("fe80::".to_string()),
            ..Default::default()
        };
        let result = db
            .stores()
            .query_log
            .get_recent_paged(100, PageAt::Offset(0), 24.0, &filter)
            .await
            .unwrap();

        assert_eq!(result.records_filtered, 2);
        assert!(result
            .queries
            .iter()
            .all(|q| q.client_ip.to_string().starts_with("fe80::")));
    }

    async fn test_client_filter_partial_ip(db: TestDb) {
        for (domain, client_ip) in [
            ("a.com", "10.0.0.1"),
            ("b.com", "10.0.0.2"),
            ("c.com", "10.0.10.5"),
        ] {
            insert(
                &db,
                Row {
                    domain,
                    client_ip,
                    ..Row::default()
                },
            )
            .await;
        }

        // Substring "10.0.0." matches the two 10.0.0.x clients but not 10.0.10.5.
        let filter = QueryLogFilter {
            client: Some("10.0.0.".to_string()),
            ..Default::default()
        };
        let result = db
            .stores()
            .query_log
            .get_recent_paged(100, PageAt::Offset(0), 24.0, &filter)
            .await
            .unwrap();

        assert_eq!(result.records_filtered, 2);
        assert_eq!(result.queries.len(), 2);
        assert!(result
            .queries
            .iter()
            .all(|q| q.client_ip.to_string().starts_with("10.0.0.")));
    }

    async fn test_client_filter_hostname(db: TestDb) {
        for (domain, client_ip) in [("a.com", "10.0.10.1"), ("b.com", "10.0.10.2")] {
            insert(
                &db,
                Row {
                    domain,
                    client_ip,
                    ..Row::default()
                },
            )
            .await;
        }
        // 10.0.10.2 has no clients row.
        insert_client(&db, "10.0.10.1", "Win_viudes.lan.").await;

        // Case-insensitive substring match on the joined hostname.
        let filter = QueryLogFilter {
            client: Some("win_viudes".to_string()),
            ..Default::default()
        };
        let result = db
            .stores()
            .query_log
            .get_recent_paged(100, PageAt::Offset(0), 24.0, &filter)
            .await
            .unwrap();

        assert_eq!(result.records_filtered, 1);
        assert_eq!(result.queries.len(), 1);
        assert_eq!(result.queries[0].client_ip.to_string(), "10.0.10.1");
        assert_eq!(
            result.queries[0].client_hostname.as_deref(),
            Some("Win_viudes.lan.")
        );
    }

    async fn test_search_filters_match_like_wildcards_literally(db: TestDb) {
        for (domain, client_ip) in [
            ("a_c.example", "10.0.0.1"),
            ("abc.example", "10.0.0.2"),
            ("100%.example", "10.0.0.3"),
        ] {
            insert(
                &db,
                Row {
                    domain,
                    client_ip,
                    ..Row::default()
                },
            )
            .await;
        }
        insert_client(&db, "10.0.0.1", "nas_box").await;
        insert_client(&db, "10.0.0.2", "nasXbox").await;

        let by_domain = |d: &str| QueryLogFilter {
            domain: Some(d.to_string()),
            ..Default::default()
        };
        assert_eq!(
            domains(&page(&db, 100, &by_domain("a_c")).await),
            BTreeSet::from(["a_c.example"])
        );
        assert_eq!(
            domains(&page(&db, 100, &by_domain("0%")).await),
            BTreeSet::from(["100%.example"])
        );

        let by_client = QueryLogFilter {
            client: Some("nas_box".to_string()),
            ..Default::default()
        };
        assert_eq!(
            domains(&page(&db, 100, &by_client).await),
            BTreeSet::from(["a_c.example"])
        );
    }

    async fn test_record_type_filter(db: TestDb) {
        for (domain, record_type) in [
            ("a.com", "A"),
            ("b.com", "AAAA"),
            ("c.com", "AAAA"),
            ("d.com", "MX"),
        ] {
            insert(
                &db,
                Row {
                    domain,
                    record_type,
                    ..Row::default()
                },
            )
            .await;
        }

        let filter = QueryLogFilter {
            record_type: Some(RecordType::AAAA),
            ..Default::default()
        };
        let result = db
            .stores()
            .query_log
            .get_recent_paged(100, PageAt::Offset(0), 24.0, &filter)
            .await
            .unwrap();

        assert_eq!(result.records_filtered, 2);
        assert_eq!(result.queries.len(), 2);
        assert!(result
            .queries
            .iter()
            .all(|q| q.record_type == RecordType::AAAA));
    }

    async fn test_dns64_synthesized_filter(db: TestDb) {
        for (domain, record_type, dns64_synthesized) in [
            ("synth.example.com", "AAAA", true),
            ("real.example.com", "AAAA", false),
            ("plain.example.com", "A", false),
        ] {
            insert(
                &db,
                Row {
                    domain,
                    record_type,
                    dns64_synthesized,
                    response_status: Some("NOERROR"),
                    ..Row::default()
                },
            )
            .await;
        }

        let repo = db.stores().query_log;
        let with_dns64 = |dns64_synthesized| QueryLogFilter {
            dns64_synthesized,
            ..Default::default()
        };

        // dns64=Some(true): only the synthesized row, and the flag round-trips from SQLite.
        let only_synth = repo
            .get_recent_paged(100, PageAt::Offset(0), 24.0, &with_dns64(Some(true)))
            .await
            .unwrap();
        assert_eq!(only_synth.records_filtered, 1);
        assert_eq!(only_synth.queries.len(), 1);
        assert_eq!(&*only_synth.queries[0].domain, "synth.example.com");
        assert!(only_synth.queries[0].dns64_synthesized);

        let non_synth = repo
            .get_recent_paged(100, PageAt::Offset(0), 24.0, &with_dns64(Some(false)))
            .await
            .unwrap();
        assert_eq!(non_synth.records_filtered, 2);
        assert!(non_synth.queries.iter().all(|q| !q.dns64_synthesized));

        let all = repo
            .get_recent_paged(100, PageAt::Offset(0), 24.0, &with_dns64(None))
            .await
            .unwrap();
        assert_eq!(all.records_filtered, 3);
    }

    async fn test_upstream_filter(db: TestDb) {
        for (domain, upstream) in [
            ("a.com", "8.8.8.8"),
            ("b.com", "8.8.8.8"),
            ("c.com", "1.1.1.1"),
        ] {
            insert(
                &db,
                Row {
                    domain,
                    upstream_server: Some(upstream),
                    ..Row::default()
                },
            )
            .await;
        }

        let filter = QueryLogFilter {
            upstream: Some("8.8.8.8".to_string()),
            ..Default::default()
        };
        let result = db
            .stores()
            .query_log
            .get_recent_paged(100, PageAt::Offset(0), 24.0, &filter)
            .await
            .unwrap();

        assert_eq!(result.records_filtered, 2);
        assert_eq!(result.queries.len(), 2);
    }

    async fn test_records_total_vs_filtered(db: TestDb) {
        seed_mixed_queries(&db).await;

        let result = db
            .stores()
            .query_log
            .get_recent_paged(
                100,
                PageAt::Offset(0),
                24.0,
                &category_filter(QueryCategory::Blocked),
            )
            .await
            .unwrap();

        assert_eq!(result.records_total, 10);
        assert_eq!(result.records_filtered, 4);
    }

    async fn test_combined_client_and_category(db: TestDb) {
        for (domain, client_ip, blocked) in [
            ("a.com", "10.0.0.1", true),
            ("b.com", "10.0.0.1", false),
            ("c.com", "10.0.0.2", true),
        ] {
            insert(
                &db,
                Row {
                    domain,
                    client_ip,
                    blocked,
                    block_source: blocked.then_some("blocklist"),
                    ..Row::default()
                },
            )
            .await;
        }

        let filter = QueryLogFilter {
            category: Some(QueryCategory::Blocked),
            client: Some("10.0.0.1".to_string()),
            ..Default::default()
        };
        let result = db
            .stores()
            .query_log
            .get_recent_paged(100, PageAt::Offset(0), 24.0, &filter)
            .await
            .unwrap();

        assert_eq!(result.records_filtered, 1);
        assert_eq!(result.queries.len(), 1);
        assert!(result.queries[0].blocked);
        assert_eq!(result.queries[0].client_ip.to_string(), "10.0.0.1");
    }

    async fn test_combined_all_filters(db: TestDb) {
        let matching = Row {
            domain: "match.example.com",
            client_ip: "10.0.0.1",
            record_type: "AAAA",
            blocked: true,
            block_source: Some("blocklist"),
            upstream_server: Some("8.8.8.8"),
            ..Row::default()
        };
        let inserts = [
            matching,
            Row {
                client_ip: "10.0.0.2",
                ..matching
            },
            Row {
                record_type: "A",
                ..matching
            },
            Row {
                upstream_server: Some("1.1.1.1"),
                ..matching
            },
            Row {
                blocked: false,
                block_source: None,
                ..matching
            },
            Row {
                domain: "other.com",
                ..matching
            },
        ];
        for row in inserts {
            insert(&db, row).await;
        }

        let filter = QueryLogFilter {
            domain: Some("example".to_string()),
            category: Some(QueryCategory::Blocked),
            client: Some("10.0.0.1".to_string()),
            record_type: Some(RecordType::AAAA),
            upstream: Some("8.8.8.8".to_string()),
            dnssec_status: None,
            dns64_synthesized: None,
            protocol: None,
            cookie: None,
            until: None,
            excluded_record_types: Vec::new(),
            reply: None,
            min_response_time_us: None,
            sort: Default::default(),
            order: Default::default(),
        };
        let result = db
            .stores()
            .query_log
            .get_recent_paged(100, PageAt::Offset(0), 24.0, &filter)
            .await
            .unwrap();

        assert_eq!(result.records_filtered, 1);
        assert_eq!(result.queries.len(), 1);
        assert_eq!(result.records_total, inserts.len() as u64);
    }

    async fn test_cursor_pagination_with_client_filter(db: TestDb) {
        for i in 0..5 {
            let domain = format!("q{i}.com");
            insert(
                &db,
                Row {
                    domain: &domain,
                    client_ip: "10.0.0.1",
                    ..Row::default()
                },
            )
            .await;
        }
        for i in 0..2 {
            let domain = format!("other{i}.com");
            insert(
                &db,
                Row {
                    domain: &domain,
                    client_ip: "10.0.0.2",
                    ..Row::default()
                },
            )
            .await;
        }

        let repo = db.stores().query_log;
        let filter = QueryLogFilter {
            client: Some("10.0.0.1".to_string()),
            ..Default::default()
        };

        let page1 = repo
            .get_recent_paged(3, PageAt::Offset(0), 24.0, &filter)
            .await
            .unwrap();
        assert_eq!(page1.queries.len(), 3);
        assert_eq!(page1.records_filtered, 5);
        assert!(page1.next_cursor.is_some());

        let page2 = repo
            .get_recent_paged(3, PageAt::Cursor(page1.next_cursor.unwrap()), 24.0, &filter)
            .await
            .unwrap();
        assert_eq!(page2.queries.len(), 2);
        assert!(page2.next_cursor.is_none());

        assert!(page1
            .queries
            .iter()
            .chain(page2.queries.iter())
            .all(|q| q.client_ip.to_string() == "10.0.0.1"));

        let ids1: Vec<_> = page1.queries.iter().filter_map(|q| q.id).collect();
        let ids2: Vec<_> = page2.queries.iter().filter_map(|q| q.id).collect();
        assert!(ids1.iter().all(|id| !ids2.contains(id)));
    }

    async fn test_answers_round_trip_from_sqlite(db: TestDb) {
        for (domain, answers) in [
            (
                "multi.example.com",
                Some("93.184.216.34,2606:2800:220:1:248:1893:25c8:1946"),
            ),
            ("none.example.com", None),
            ("garbage.example.com", Some("not-an-ip")),
        ] {
            insert(
                &db,
                Row {
                    domain,
                    answers,
                    client_ip: "10.0.0.1",
                    response_status: Some("NOERROR"),
                    ..Row::default()
                },
            )
            .await;
        }

        let queries = page(&db, 100, &no_filter()).await;
        let row = |domain: &str| {
            queries
                .iter()
                .find(|q| &*q.domain == domain)
                .unwrap_or_else(|| panic!("{domain} missing from the page"))
        };

        let answers = row("multi.example.com")
            .answers
            .as_ref()
            .expect("stored addresses must round-trip");
        assert_eq!(answers.len(), 2);
        assert_eq!(answers[0].to_string(), "93.184.216.34");
        assert_eq!(answers[1].to_string(), "2606:2800:220:1:248:1893:25c8:1946");

        assert!(row("none.example.com").answers.is_none());
        // Unparseable text is dropped rather than surfacing a bogus address.
        assert!(row("garbage.example.com").answers.is_none());
    }

    async fn test_logged_answers_are_capped(db: TestDb) {
        let repo = db.stores().query_log;

        let addresses: Vec<IpAddr> = (1..=6u8).map(|n| IpAddr::from([192, 0, 2, n])).collect();
        repo.log_query(&QueryLog {
            answers: Some(Arc::new(addresses)),
            protocol: Some(ClientProtocol::Udp),
            ..client_query("cdn.example.com")
        })
        .await
        .unwrap();

        assert_eq!(
            db.wait_for_rows("query_log", 1).await,
            1,
            "the batched write never reached the database"
        );
        let stored = db.opt_text("SELECT answers FROM query_log", args![]).await;
        assert_eq!(
            stored.as_deref(),
            Some("192.0.2.1,192.0.2.2,192.0.2.3,192.0.2.4"),
            "only the first four addresses are persisted"
        );
    }

    async fn test_protocol_reads_back_and_is_none_for_pre_migration_rows(db: TestDb) {
        for (domain, protocol) in [
            ("udp.example.com", Some("udp")),
            ("dot.example.com", Some("dot")),
            // A row written before the column existed reads back as NULL.
            ("legacy.example.com", None),
        ] {
            insert(
                &db,
                Row {
                    domain,
                    protocol,
                    ..Row::default()
                },
            )
            .await;
        }

        let queries = page(&db, 100, &no_filter()).await;
        assert_eq!(queries.len(), 3);

        let protocol_of = |domain: &str| {
            queries
                .iter()
                .find(|q| q.domain.as_ref() == domain)
                .unwrap_or_else(|| panic!("{domain} must be in the page"))
                .protocol
        };
        assert_eq!(protocol_of("udp.example.com"), Some(ClientProtocol::Udp));
        assert_eq!(protocol_of("dot.example.com"), Some(ClientProtocol::Dot));
        assert_eq!(protocol_of("legacy.example.com"), None);
    }

    async fn test_protocol_filter_keeps_only_matching_rows(db: TestDb) {
        for (domain, protocol) in [
            ("udp.example.com", Some("udp")),
            ("dot.example.com", Some("dot")),
            ("legacy.example.com", None),
        ] {
            insert(
                &db,
                Row {
                    domain,
                    protocol,
                    ..Row::default()
                },
            )
            .await;
        }

        let filter = QueryLogFilter {
            protocol: Some(ClientProtocol::Dot),
            ..Default::default()
        };
        let page = db
            .stores()
            .query_log
            .get_recent_paged(100, PageAt::Offset(0), 24.0, &filter)
            .await
            .unwrap();

        assert_eq!(page.queries.len(), 1);
        assert_eq!(page.queries[0].domain.as_ref(), "dot.example.com");
        assert_eq!(page.records_filtered, 1);
        // The unfiltered total is unaffected by the protocol filter.
        assert_eq!(page.records_total, 3);
    }

    async fn test_get_recent_paged_until_and_excluded_types_narrow_the_page(db: TestDb) {
        let an_hour_ago = Timestamp::now().as_second() - 3_600;
        for (domain, record_type, created_at) in [
            (
                "old-a.example.com",
                "A",
                Some(Timestamp::now() - SignedDuration::from_secs(2 * 3_600)),
            ),
            (
                "old-caa.example.com",
                "CAA",
                Some(Timestamp::now() - SignedDuration::from_secs(2 * 3_600)),
            ),
            ("new-a.example.com", "A", None),
        ] {
            insert(
                &db,
                Row {
                    domain,
                    record_type,
                    ..Row::default()
                },
            )
            .await;
            if let Some(created_at) = created_at {
                db.exec(
                    "UPDATE query_log SET created_at = ? WHERE domain = ?",
                    args![created_at, domain],
                )
                .await;
            }
        }
        let repo = db.stores().query_log;
        let page = |filter: QueryLogFilter| {
            let repo = repo.clone();
            async move {
                repo.get_recent_paged(100, PageAt::Offset(0), 24.0, &filter)
                    .await
                    .unwrap()
            }
        };

        let before = page(QueryLogFilter {
            until: Some(an_hour_ago),
            ..Default::default()
        })
        .await;
        let not_a = page(QueryLogFilter {
            excluded_record_types: vec![RecordType::A],
            ..Default::default()
        })
        .await;

        let names = |p: &ferrous_dns_application::ports::PagedQueryResult| {
            p.queries
                .iter()
                .map(|q| q.domain.to_string())
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(
            names(&before),
            BTreeSet::from([
                "old-a.example.com".to_string(),
                "old-caa.example.com".to_string()
            ])
        );
        assert_eq!(before.records_filtered, 2);
        assert_eq!(
            names(&not_a),
            BTreeSet::from(["old-caa.example.com".to_string()])
        );
        assert_eq!(not_a.records_total, 3, "the total ignores the filters");
    }

    async fn test_logged_protocol_is_persisted(db: TestDb) {
        db.stores()
            .query_log
            .log_query(&QueryLog {
                protocol: Some(ClientProtocol::Doq),
                ..client_query("quic.example.com")
            })
            .await
            .unwrap();

        assert_eq!(
            db.wait_for_rows("query_log", 1).await,
            1,
            "the batched write never reached the database"
        );
        let stored = db.opt_text("SELECT protocol FROM query_log", args![]).await;
        assert_eq!(stored.as_deref(), Some("doq"));
    }

    async fn test_coalesced_role_round_trips(db: TestDb) {
        let repository = db.stores().query_log;
        for (domain, coalesced) in [
            ("leader.example.com", Some(CoalescedRole::Leader)),
            ("follower.example.com", Some(CoalescedRole::Follower)),
            ("alone.example.com", None),
        ] {
            repository
                .log_query(&QueryLog {
                    coalesced,
                    protocol: Some(ClientProtocol::Udp),
                    ..client_query(domain)
                })
                .await
                .unwrap();
        }
        let mut rows = Vec::new();
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            rows = repository
                .get_recent_paged(10, PageAt::Offset(0), 24.0, &no_filter())
                .await
                .unwrap()
                .queries;
            if rows.len() == 3 {
                break;
            }
        }
        let role = |domain: &str| {
            rows.iter()
                .find(|q| &*q.domain == domain)
                .unwrap_or_else(|| panic!("{domain} not read back"))
                .coalesced
        };
        assert_eq!(role("leader.example.com"), Some(CoalescedRole::Leader));
        assert_eq!(role("follower.example.com"), Some(CoalescedRole::Follower));
        assert_eq!(role("alone.example.com"), None);
    }

    /// A strict DNS Cookie refusal answered BADCOOKIE reads back with that rcode.
    async fn test_badcookie_status_reads_back(db: TestDb) {
        insert(
            &db,
            Row {
                domain: "refused.example.com",
                blocked: true,
                block_source: Some("dns_cookie"),
                response_status: Some("BADCOOKIE"),
                ..Row::default()
            },
        )
        .await;

        let queries = page(&db, 10, &no_filter()).await;

        assert_eq!(queries.len(), 1);
        assert_eq!(queries[0].response_status, Some("BADCOOKIE"));
    }

    /// An ordinary block replies as the block mode says; every other row as its own
    /// status, whatever the mode.
    async fn test_reply_filter_follows_the_block_mode(db: TestDb) {
        for row in [
            Row {
                domain: "blocked-a.example",
                blocked: true,
                block_source: Some("blocklist"),
                ..Row::default()
            },
            Row {
                domain: "blocked-txt.example",
                record_type: "TXT",
                blocked: true,
                block_source: Some("blocklist"),
                ..Row::default()
            },
            Row {
                domain: "answered.example",
                response_status: Some("NOERROR"),
                answers: Some("192.0.2.1"),
                ..Row::default()
            },
            Row {
                domain: "nodata.example",
                response_status: Some("NOERROR"),
                ..Row::default()
            },
            Row {
                domain: "nxdomain.example",
                response_status: Some("NXDOMAIN"),
                ..Row::default()
            },
            Row {
                domain: "refused.example",
                response_status: Some("REFUSED"),
                ..Row::default()
            },
        ] {
            insert_raw(&db, row).await;
        }

        for (block_mode, expected) in [
            (
                BlockResponseMode::NullIp,
                [
                    (ReplyKind::Ip, vec!["blocked-a.example", "answered.example"]),
                    (
                        ReplyKind::NoData,
                        vec!["blocked-txt.example", "nodata.example"],
                    ),
                    (ReplyKind::NxDomain, vec!["nxdomain.example"]),
                    (ReplyKind::Refused, vec!["refused.example"]),
                ],
            ),
            (
                BlockResponseMode::NoData,
                [
                    (ReplyKind::Ip, vec!["answered.example"]),
                    (
                        ReplyKind::NoData,
                        vec!["blocked-a.example", "blocked-txt.example", "nodata.example"],
                    ),
                    (ReplyKind::NxDomain, vec!["nxdomain.example"]),
                    (ReplyKind::Refused, vec!["refused.example"]),
                ],
            ),
            (
                BlockResponseMode::NxDomain,
                [
                    (ReplyKind::Ip, vec!["answered.example"]),
                    (ReplyKind::NoData, vec!["nodata.example"]),
                    (
                        ReplyKind::NxDomain,
                        vec![
                            "blocked-a.example",
                            "blocked-txt.example",
                            "nxdomain.example",
                        ],
                    ),
                    (ReplyKind::Refused, vec!["refused.example"]),
                ],
            ),
            (
                BlockResponseMode::Refused,
                [
                    (ReplyKind::Ip, vec!["answered.example"]),
                    (ReplyKind::NoData, vec!["nodata.example"]),
                    (ReplyKind::NxDomain, vec!["nxdomain.example"]),
                    (
                        ReplyKind::Refused,
                        vec![
                            "blocked-a.example",
                            "blocked-txt.example",
                            "refused.example",
                        ],
                    ),
                ],
            ),
        ] {
            for (kind, domains_of_kind) in expected {
                let filter = QueryLogFilter {
                    reply: Some(ReplyFilter { kind, block_mode }),
                    ..Default::default()
                };
                let queries = page(&db, 50, &filter).await;
                assert_eq!(
                    domains(&queries),
                    domains_of_kind.into_iter().collect(),
                    "{block_mode:?} {kind:?}"
                );
            }
        }
    }

    async fn test_dnssec_status_filter_reads_null_as_not_validated(db: TestDb) {
        for (domain, dnssec_status) in [
            ("secure.example", Some("Secure")),
            ("bogus.example", Some("Bogus")),
            ("unvalidated.example", None),
        ] {
            insert_raw(
                &db,
                Row {
                    domain,
                    dnssec_status,
                    ..Row::default()
                },
            )
            .await;
        }

        for (dnssec_status, expected) in [
            (
                DnssecStatusFilter::Any,
                vec!["secure.example", "bogus.example"],
            ),
            (
                DnssecStatusFilter::NotValidated,
                vec!["unvalidated.example"],
            ),
            (
                DnssecStatusFilter::Is(DnssecStatus::Secure),
                vec!["secure.example"],
            ),
            (
                DnssecStatusFilter::Is(DnssecStatus::Bogus),
                vec!["bogus.example"],
            ),
        ] {
            let filter = QueryLogFilter {
                dnssec_status: Some(dnssec_status),
                ..Default::default()
            };
            let queries = page(&db, 50, &filter).await;
            assert_eq!(
                domains(&queries),
                expected.into_iter().collect(),
                "{dnssec_status:?}"
            );
        }
    }

    async fn test_cookie_status_round_trips_and_filters_the_page(db: TestDb) {
        let repository = db.stores().query_log;
        for (domain, cookie) in [
            ("valid.example.com", Some(CookieStatus::Valid)),
            ("client.example.com", Some(CookieStatus::ClientOnly)),
            ("invalid.example.com", Some(CookieStatus::Invalid)),
            ("none.example.com", None),
        ] {
            repository
                .log_query(&QueryLog {
                    cookie,
                    protocol: Some(ClientProtocol::Udp),
                    ..client_query(domain)
                })
                .await
                .unwrap();
        }
        let page = |cookie: Option<CookieFilter>| {
            let repository = &repository;
            async move {
                repository
                    .get_recent_paged(
                        10,
                        PageAt::Offset(0),
                        24.0,
                        &QueryLogFilter {
                            cookie,
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap()
            }
        };
        let mut rows = Vec::new();
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            rows = page(None).await.queries;
            if rows.len() == 4 {
                break;
            }
        }
        let status = |domain: &str| {
            rows.iter()
                .find(|q| &*q.domain == domain)
                .unwrap_or_else(|| panic!("{domain} not read back"))
                .cookie
        };
        assert_eq!(status("valid.example.com"), Some(CookieStatus::Valid));
        assert_eq!(status("client.example.com"), Some(CookieStatus::ClientOnly));
        assert_eq!(status("invalid.example.com"), Some(CookieStatus::Invalid));
        assert_eq!(status("none.example.com"), None);

        for (filter, expected) in [
            (
                CookieFilter::Any,
                &[
                    "client.example.com",
                    "invalid.example.com",
                    "valid.example.com",
                ][..],
            ),
            (
                CookieFilter::Status(CookieStatus::Valid),
                &["valid.example.com"][..],
            ),
            (
                CookieFilter::Status(CookieStatus::ClientOnly),
                &["client.example.com"][..],
            ),
            (
                CookieFilter::Status(CookieStatus::Invalid),
                &["invalid.example.com"][..],
            ),
            (CookieFilter::Without, &["none.example.com"][..]),
        ] {
            let result = page(Some(filter)).await;
            let names: BTreeSet<&str> = result.queries.iter().map(|q| &*q.domain).collect();
            assert_eq!(names, expected.iter().copied().collect(), "{filter:?}");
            assert_eq!(result.records_filtered, expected.len() as u64, "{filter:?}");
            assert_eq!(result.records_total, 4, "{filter:?}");
        }
    }

    async fn test_delete_older_than_drops_old_rows_and_their_rollups(db: TestDb) {
        insert_log(&db, false, false, None, "client", None).await;
        insert_log(
            &db,
            false,
            false,
            None,
            "client",
            Some("2000-01-01 00:00:00"),
        )
        .await;
        let repo = db.stores().query_log;
        let all_time = 24.0 * 365.0 * 100.0;
        assert_eq!(repo.get_stats(all_time).await.unwrap().queries_total, 2);

        assert_eq!(repo.delete_older_than(30).await.unwrap(), 1);

        assert_eq!(page(&db, 100, &no_filter()).await.len(), 1);
        assert_eq!(repo.get_stats(all_time).await.unwrap().queries_total, 1);
    }

    /// Retention walks each `query_source` on its own; a value this release does not
    /// write still ages out.
    async fn test_delete_older_than_drops_old_rows_of_every_source(db: TestDb) {
        for source in ["client", "internal", "legacy"] {
            insert_log(&db, false, false, None, source, Some("2000-01-01 00:00:00")).await;
            insert_log(&db, false, false, None, source, None).await;
        }

        assert_eq!(
            db.stores().query_log.delete_older_than(30).await.unwrap(),
            3
        );

        let left = db
            .pairs(
                "SELECT query_source, COUNT(*) FROM query_log GROUP BY query_source ORDER BY 1",
                args![],
            )
            .await;
        assert_eq!(
            left,
            [("client", 1), ("internal", 1), ("legacy", 1)]
                .map(|(source, n)| (source.to_string(), n))
        );
    }

    /// More old rows than one delete takes (`RETENTION_BATCH_ROWS`, 1000) in every
    /// source: retention keeps deleting until none is left.
    async fn test_delete_older_than_deletes_past_one_batch(db: TestDb) {
        let now = Timestamp::now();
        let old = now - SignedDuration::from_secs(40 * 86_400);
        let recent = now - SignedDuration::from_secs(3_600);
        for source in ["client", "internal"] {
            insert_many(&db, source, &format!("old-{source}"), 1_100, old).await;
            insert_many(&db, source, &format!("recent-{source}"), 3, recent).await;
        }

        let deleted = db.stores().query_log.delete_older_than(30).await.unwrap();

        let left = db
            .pairs(
                "SELECT domain, COUNT(*) FROM query_log GROUP BY domain ORDER BY 1",
                args![],
            )
            .await;
        let expected: Vec<(String, i64)> = ["client", "internal"]
            .iter()
            .flat_map(|source| (0..3).map(move |i| (format!("recent-{source}-{i}.example"), 1)))
            .collect();
        assert_eq!(left, expected);
        assert_eq!(deleted, 2_200);
    }

    async fn test_delete_older_than_beyond_calendar_range_keeps_everything(db: TestDb) {
        insert_log(
            &db,
            false,
            false,
            None,
            "client",
            Some("2000-01-01 00:00:00"),
        )
        .await;

        assert_eq!(
            db.stores()
                .query_log
                .delete_older_than(u32::MAX)
                .await
                .unwrap(),
            0
        );

        let rows = db
            .scalar_i64("SELECT COUNT(*) FROM query_log", args![])
            .await;
        assert_eq!(rows, 1);
    }

    /// A backwards clock step gives a newer row (higher id) an older timestamp.
    /// Pages follow the first page's `(created_at, id)` order, so paging from a
    /// cursor visits every row exactly once, in the same order offsets would.
    async fn cursor_pages_do_not_skip_rows_written_after_a_clock_step(db: TestDb) {
        let (now, earlier) = (minutes_ago(1), minutes_ago(5));
        for (domain, created_at) in [("a.com", &now), ("b.com", &now), ("stepped.com", &earlier)] {
            insert(
                &db,
                Row {
                    domain,
                    created_at: Some(created_at),
                    ..Row::default()
                },
            )
            .await;
        }
        let repo = db.stores().query_log;

        let by_offset = repo
            .get_recent_paged(10, PageAt::Offset(0), 24.0, &no_filter())
            .await
            .unwrap();
        let expected: Vec<_> = by_offset.queries.iter().map(|q| q.domain.clone()).collect();
        assert_eq!(expected.len(), 3);

        let mut page = repo
            .get_recent_paged(1, PageAt::Offset(0), 24.0, &no_filter())
            .await
            .unwrap();
        let mut seen: Vec<_> = page.queries.iter().map(|q| q.domain.clone()).collect();
        while let Some(cursor) = page.next_cursor {
            page = repo
                .get_recent_paged(1, PageAt::Cursor(cursor), 24.0, &no_filter())
                .await
                .unwrap();
            seen.extend(page.queries.iter().map(|q| q.domain.clone()));
        }
        assert_eq!(seen, expected);
    }

    /// Retention can delete the row a client's cursor points at; the next page
    /// must continue below that id instead of coming back empty.
    async fn a_cursor_whose_row_was_deleted_continues_below_its_id(db: TestDb) {
        for (domain, minutes) in [("old.com", 30), ("cursor.com", 20), ("new.com", 10)] {
            insert(
                &db,
                Row {
                    domain,
                    created_at: Some(&minutes_ago(minutes)),
                    ..Row::default()
                },
            )
            .await;
        }
        let repo = db.stores().query_log;
        let first = repo
            .get_recent_paged(2, PageAt::Offset(0), 24.0, &no_filter())
            .await
            .unwrap();
        let cursor = first.next_cursor.unwrap();
        assert_eq!(
            domains(&first.queries),
            BTreeSet::from(["new.com", "cursor.com"])
        );

        db.exec("DELETE FROM query_log WHERE id = ?", args![cursor])
            .await;
        let next = repo
            .get_recent_paged(2, PageAt::Cursor(cursor), 24.0, &no_filter())
            .await
            .unwrap();

        assert_eq!(domains(&next.queries), BTreeSet::from(["old.com"]));
        assert_eq!(next.next_cursor, None);
    }

    /// A window shorter than an hour is not rounded down to nothing.
    async fn timeline_honours_a_sub_hour_period(db: TestDb) {
        insert_log(&db, false, false, None, "client", Some(&minutes_ago(10))).await;
        insert_log(&db, false, false, None, "client", Some(&minutes_ago(50))).await;

        let buckets = db
            .stores()
            .query_log
            .get_timeline(0.5, TimeGranularity::Minute)
            .await
            .unwrap();
        assert_eq!(buckets.iter().map(|b| b.total).sum::<u64>(), 1);
    }

    async fn timeline_with_an_unbounded_period_covers_all_history(db: TestDb) {
        insert_log(&db, false, false, None, "client", None).await;
        insert_log(
            &db,
            false,
            false,
            None,
            "client",
            Some("2000-01-01 00:00:00"),
        )
        .await;

        let buckets = db
            .stores()
            .query_log
            .get_timeline(f32::MAX, TimeGranularity::Day)
            .await
            .unwrap();
        assert_eq!(buckets.iter().map(|b| b.total).sum::<u64>(), 2);
    }

    async fn doh_client_id_attributes_queries_and_top_clients(db: TestDb) {
        db.exec(
        "INSERT INTO doh_ids (name, client_id, group_id) VALUES ('Alice Phone', 'alice-phone', 1)",
        args![],
    )
    .await;

        let repo = db.stores().query_log;
        repo.log_query(&QueryLog {
            doh_client_id: Some(Arc::from("alice-phone")),
            protocol: Some(ClientProtocol::Doh),
            ..client_query("registered.example")
        })
        .await
        .unwrap();
        repo.log_query(&QueryLog {
            doh_client_id: Some(Arc::from("roaming-ipad")),
            protocol: Some(ClientProtocol::Doh),
            ..client_query("unregistered.example")
        })
        .await
        .unwrap();

        let mut paged = repo
            .get_recent_paged(10, PageAt::Offset(0), 24.0, &no_filter())
            .await
            .unwrap();
        for _ in 0..40 {
            if paged.queries.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            paged = repo
                .get_recent_paged(10, PageAt::Offset(0), 24.0, &no_filter())
                .await
                .unwrap();
        }
        assert_eq!(paged.queries.len(), 2);

        let by_name = repo
            .get_recent_paged(
                10,
                PageAt::Offset(0),
                24.0,
                &QueryLogFilter {
                    client: Some("Alice Phone".to_string()),
                    ..no_filter()
                },
            )
            .await
            .unwrap();
        assert_eq!(by_name.queries.len(), 1);
        assert_eq!(
            by_name.queries[0].doh_client_id.as_deref(),
            Some("alice-phone")
        );
        assert_eq!(
            by_name.queries[0].client_hostname.as_deref(),
            Some("Alice Phone")
        );

        let by_id = repo
            .get_recent_paged(
                10,
                PageAt::Offset(0),
                24.0,
                &QueryLogFilter {
                    client: Some("roaming-ipad".to_string()),
                    ..no_filter()
                },
            )
            .await
            .unwrap();
        assert_eq!(by_id.queries.len(), 1);
        assert_eq!(
            by_id.queries[0].client_hostname.as_deref(),
            Some("roaming-ipad")
        );

        let top = repo.get_top_clients(10, 24.0).await.unwrap();
        assert_eq!(top.len(), 2);
        assert!(top.iter().any(|(id, name, n)| id == "alice-phone"
            && name.as_deref() == Some("Alice Phone")
            && *n == 1));
        assert!(top
            .iter()
            .any(|(id, name, n)| id == "roaming-ipad" && name.is_none() && *n == 1));
    }

    async fn response_time_sort_and_filter_keep_stable_order_and_nulls_last(db: TestDb) {
        for (domain, rt_us) in [
            ("tie-first.example", Some(50_000_i64)),
            ("fast.example", Some(1_000_i64)),
            ("null-first.example", None),
            ("tie-second.example", Some(50_000_i64)),
            ("slow.example", Some(120_000_i64)),
            ("null-second.example", None),
        ] {
            db.exec(
            "INSERT INTO query_log (domain, record_type, client_ip, blocked, response_time_ms, cache_hit, query_source, created_at)
             VALUES (?, 'A', '192.0.2.10', ?, ?, ?, 'client', ?)",
            args![domain, false, rt_us, false, Timestamp::now()],
        )
        .await;
        }
        db.rebuild_rollups().await;
        let r = db.stores().query_log;

        let desc = r
            .get_recent_paged(
                10,
                PageAt::Offset(0),
                24.0,
                &QueryLogFilter {
                    sort: QueryLogSort::ResponseTime,
                    order: QueryLogOrder::Desc,
                    ..no_filter()
                },
            )
            .await
            .unwrap();
        let desc_domains: Vec<&str> = desc.queries.iter().map(|q| q.domain.as_ref()).collect();
        assert_eq!(
            desc_domains,
            [
                "slow.example",
                "tie-second.example",
                "tie-first.example",
                "fast.example",
                "null-second.example",
                "null-first.example",
            ]
        );
        assert_eq!(desc.next_cursor, None);

        let asc = r
            .get_recent_paged(
                10,
                PageAt::Offset(0),
                24.0,
                &QueryLogFilter {
                    sort: QueryLogSort::ResponseTime,
                    order: QueryLogOrder::Asc,
                    ..no_filter()
                },
            )
            .await
            .unwrap();
        let asc_domains: Vec<&str> = asc.queries.iter().map(|q| q.domain.as_ref()).collect();
        assert_eq!(
            asc_domains,
            [
                "fast.example",
                "tie-first.example",
                "tie-second.example",
                "slow.example",
                "null-first.example",
                "null-second.example",
            ]
        );
        assert_eq!(asc.next_cursor, None);

        // Filtered ASC + offset pagination
        let filtered_filter = QueryLogFilter {
            min_response_time_us: Some(50_000),
            sort: QueryLogSort::ResponseTime,
            order: QueryLogOrder::Asc,
            ..no_filter()
        };
        let page1 = r
            .get_recent_paged(2, PageAt::Offset(0), 24.0, &filtered_filter)
            .await
            .unwrap();
        let page2 = r
            .get_recent_paged(2, PageAt::Offset(2), 24.0, &filtered_filter)
            .await
            .unwrap();
        assert_eq!(page1.records_filtered, 3);
        assert_eq!(page1.records_total, 6);
        assert_eq!(page1.next_cursor, None);
        let combined: Vec<&str> = page1
            .queries
            .iter()
            .chain(page2.queries.iter())
            .map(|q| q.domain.as_ref())
            .collect();
        assert_eq!(
            combined,
            ["tie-first.example", "tie-second.example", "slow.example"]
        );

        // Invalid combinations rejected at repository boundary
        let cursor_err = r
            .get_recent_paged(
                10,
                PageAt::Cursor(1),
                24.0,
                &QueryLogFilter {
                    sort: QueryLogSort::ResponseTime,
                    order: QueryLogOrder::Desc,
                    ..no_filter()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(cursor_err, DomainError::InvalidInput(_)));

        let time_asc_err = r
            .get_recent_paged(
                10,
                PageAt::Offset(0),
                24.0,
                &QueryLogFilter {
                    sort: QueryLogSort::Time,
                    order: QueryLogOrder::Asc,
                    ..no_filter()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(time_asc_err, DomainError::InvalidInput(_)));
    }
}
