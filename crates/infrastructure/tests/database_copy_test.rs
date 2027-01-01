//! `copy-database` between SQLite and PostgreSQL. A SQLite database written through
//! the stores goes to PostgreSQL and back, and must come back as it left: every
//! table, every row, both timestamp shapes, NULLs, unicode and flags. Needs
//! `FERROUS_TEST_POSTGRES_URL`, like the `postgres::` tests.

#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use backend::TestDb;
use fancy_regex::{Captures, Regex};
use ferrous_dns_application::ports::{ListSourceKind, NewManagedDomain};
use ferrous_dns_domain::config::DatabaseConfig;
use ferrous_dns_domain::{
    AuthSession, BlockSource, ClientProtocol, CoalescedRole, CookieStatus, DnssecStatus,
    DomainAction, DomainError, HostnameSource, ListSyncStatus, MfaChallenge, MfaMethod, QueryLog,
    QuerySource, RecordType, RecordTypeBlockMode, SafeSearchEngine, ScheduleAction, UserRole,
    WebauthnCredential, YouTubeMode,
};
use ferrous_dns_infrastructure::persistence::Endpoint;
use ferrous_dns_infrastructure::persistence::copy::{CopyOptions, RFC3339_COLUMNS, copy_database};
use ferrous_dns_infrastructure::persistence::sqlite::database::create_write_pool;
use jiff::{SignedDuration, Timestamp, civil::Time, tz::TimeZone};
use sqlx::{Row, SqlitePool, TypeInfo, ValueRef};
use std::collections::BTreeMap;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

fn sqlite_url(path: &Path) -> String {
    format!("sqlite:{}", path.display())
}

async fn file_db(path: &Path) -> TestDb {
    TestDb::Sqlite(
        create_write_pool(&sqlite_url(path), &DatabaseConfig::default())
            .await
            .unwrap(),
    )
}

async fn copy(
    from: &str,
    to: &str,
    without_query_log: bool,
) -> Result<Vec<(String, u64)>, DomainError> {
    copy_database(
        &Endpoint::parse(from)?,
        &Endpoint::parse(to)?,
        &CopyOptions {
            without_query_log,
            password: None,
        },
    )
    .await
    .map(|report| report.tables)
}

/// Rows of every table through the stores: each kind of value the schema holds.
async fn seed(db: &TestDb) {
    let stores = db.stores();
    let kids = stores
        .group
        .create(
            "Crianças 👧".to_string(),
            Some("ünïcode".to_string()),
            false,
            false,
        )
        .await
        .unwrap()
        .id
        .unwrap();
    stores
        .client
        .get_or_create("192.0.2.10".parse().unwrap())
        .await
        .unwrap();
    let client = stores
        .client
        .get_or_create("2001:db8::1".parse().unwrap())
        .await
        .unwrap();
    stores
        .client
        .assign_group(client.id.unwrap(), kids)
        .await
        .unwrap();
    let tablet: std::net::IpAddr = "192.0.2.10".parse().unwrap();
    stores
        .client
        .update_mac_address(tablet, "aa:bb:cc:dd:ee:ff".to_string())
        .await
        .unwrap();
    stores
        .client
        .update_hostname(tablet, "tablet".to_string(), HostnameSource::Mdns)
        .await
        .unwrap();
    stores
        .client
        .set_comment(client.id.unwrap(), Some("kid's laptop".to_string()))
        .await
        .unwrap();
    stores
        .client_subnet
        .create(
            "10.0.0.0/24".parse().unwrap(),
            kids,
            Some("vlan".to_string()),
        )
        .await
        .unwrap();
    stores
        .doh_id
        .create(
            "Tablet".to_string(),
            "kids-tablet".to_string(),
            kids,
            Some("auto".to_string()),
        )
        .await
        .unwrap();
    for (name, expires_in, record_type, block_mode) in [
        (
            "permanent",
            None,
            Some(RecordType::AAAA),
            Some(RecordTypeBlockMode::NoData),
        ),
        ("for an hour", Some(Duration::from_secs(3_600)), None, None),
    ] {
        stores
            .managed_domain
            .create(NewManagedDomain {
                name: name.to_string(),
                domain: format!("{}.example", name.replace(' ', "-")),
                action: DomainAction::Deny,
                group_id: kids,
                comment: Some(format!("{name} rule")),
                enabled: true,
                expires_in,
                record_type,
                block_mode,
            })
            .await
            .unwrap();
    }
    stores
        .regex_filter
        .create(
            "ads".to_string(),
            r"^ads\.".to_string(),
            DomainAction::Deny,
            1,
            Some("ads".to_string()),
            false,
        )
        .await
        .unwrap();
    let source = stores
        .blocklist_source
        .create(
            "list".to_string(),
            Some("https://example.test/list.txt".to_string()),
            vec![1, kids],
            Some("main list".to_string()),
            true,
        )
        .await
        .unwrap();
    stores
        .whitelist_source
        .create(
            "allow".to_string(),
            None,
            vec![kids],
            Some("c".to_string()),
            false,
        )
        .await
        .unwrap();
    let allow = stores
        .whitelist_source
        .create(
            "allow list".to_string(),
            Some("https://example.test/allow.txt".to_string()),
            vec![1],
            None,
            true,
        )
        .await
        .unwrap();
    let sync_status = &stores.block_filter.sync_status;
    // Sync times on a whole millisecond and a whole second, with nanoseconds below:
    // PostgreSQL keeps microseconds and prints them back as 3 and 0 digits.
    let synced_at = |nanos: i64| Timestamp::now() + SignedDuration::from_nanos(nanos);
    for (kind, id, status, at) in [
        (
            ListSourceKind::Blocklist,
            source.id.unwrap(),
            ListSyncStatus::Updated,
            synced_at(166_000_123),
        ),
        (
            ListSourceKind::Allowlist,
            allow.id.unwrap(),
            ListSyncStatus::FailedKeptCopy,
            synced_at(456),
        ),
    ] {
        sync_status.mark_synced(kind, &[id], at).await.unwrap();
        sync_status
            .record_status(kind, &[(id, status)])
            .await
            .unwrap();
    }
    db.exec(
        "INSERT INTO blocklist (domain) VALUES ('manual.example')",
        args![],
    )
    .await;
    // Rules a blocked service expands into carry its id.
    db.exec(
        "UPDATE managed_domains SET service_id = 'youtube' WHERE name = 'permanent'",
        args![],
    )
    .await;
    db.exec(
        "INSERT INTO whitelist (domain) VALUES ('allowed.example')",
        args![],
    )
    .await;
    stores
        .blocked_service
        .block_service("youtube", kids)
        .await
        .unwrap();
    stores
        .blocked_service
        .set_rules_fingerprint("youtube", kids, "0123456789abcdef")
        .await
        .unwrap();
    stores
        .custom_service
        .create("svc", "Service", "Custom", &["a.example".to_string()])
        .await
        .unwrap();
    stores
        .safe_search_config
        .upsert(kids, SafeSearchEngine::Google, true, YouTubeMode::Strict)
        .await
        .unwrap();
    let profile = stores
        .schedule_profile
        .create(
            "Bedtime".to_string(),
            TimeZone::get("Europe/Lisbon").expect("Europe/Lisbon is a valid IANA zone"),
            Some("school nights".to_string()),
        )
        .await
        .unwrap()
        .id
        .unwrap();
    stores
        .schedule_profile
        .add_slot(
            profile,
            31,
            Time::new(21, 0, 0, 0).unwrap(),
            Time::new(7, 0, 0, 0).unwrap(),
            ScheduleAction::BlockAll,
        )
        .await
        .unwrap();
    stores
        .schedule_profile
        .assign_to_group(kids, profile)
        .await
        .unwrap();
    stores
        .user
        .create("ana", Some("Ana"), "hash", UserRole::Viewer)
        .await
        .unwrap();
    let token = stores
        .api_token
        .create("ci", "fdns_ab", "token-hash")
        .await
        .unwrap();
    stores
        .api_token
        .update_last_used(token.id.unwrap())
        .await
        .unwrap();
    stores.mfa.upsert_secret("ana", "SECRET").await.unwrap();
    stores.mfa.enable("ana").await.unwrap();
    stores
        .mfa
        .advance_totp_step("ana", 59_000_000)
        .await
        .unwrap();
    stores
        .mfa
        .replace_recovery_codes("ana", &["code-hash".to_string(), "spent-hash".to_string()])
        .await
        .unwrap();
    let spent = stores.mfa.list_unused_recovery_codes("ana").await.unwrap()[1].id;
    stores.mfa.mark_recovery_code_used(spent).await.unwrap();
    let in_a_day = (Timestamp::now() + SignedDuration::from_secs(86_400))
        .strftime("%Y-%m-%d %H:%M:%S")
        .to_string();
    stores
        .mfa
        .create_challenge(&MfaChallenge {
            token: Arc::from("challenge-token"),
            username: Arc::from("ana"),
            remember_me: true,
            kind: MfaMethod::Webauthn,
            state: Some("{\"challenge\":\"x\"}".to_string()),
            expires_at: in_a_day.clone(),
        })
        .await
        .unwrap();
    stores
        .mfa
        .add_credential(&WebauthnCredential {
            id: None,
            username: Arc::from("ana"),
            credential_id: Arc::from("cred-1"),
            label: Some(Arc::from("YubiKey")),
            passkey: "{\"cred\":1}".to_string(),
            sign_count: 1,
            created_at: None,
            last_used_at: None,
        })
        .await
        .unwrap();
    stores
        .mfa
        .update_credential("cred-1", 2, "{\"cred\":2}")
        .await
        .unwrap();
    stores
        .session
        .create(&AuthSession {
            id: Arc::from("session-handle"),
            username: Arc::from("ana"),
            role: UserRole::Viewer,
            ip_address: Arc::from("192.0.2.10"),
            user_agent: Arc::from("Firefox"),
            remember_me: true,
            created_at: in_a_day.clone(),
            last_seen_at: in_a_day.clone(),
            expires_at: in_a_day,
        })
        .await
        .unwrap();

    for (domain, blocked, source) in [
        ("Ünïcode.example", false, QuerySource::Client),
        ("ads.example", true, QuerySource::Client),
        ("internal.example", false, QuerySource::Internal),
    ] {
        let answered = !blocked;
        stores
            .query_log
            .log_query(&QueryLog {
                id: None,
                domain: Arc::from(domain),
                record_type: RecordType::A,
                client_ip: "192.0.2.10".parse().unwrap(),
                client_hostname: None,
                blocked,
                response_time_us: answered.then_some(1_500),
                cache_hit: false,
                cache_refresh: false,
                dnssec_status: answered.then_some(DnssecStatus::Secure),
                dns64_synthesized: false,
                answers: answered.then(|| Arc::new(vec!["192.0.2.1".parse().unwrap()])),
                upstream_server: answered.then(|| Arc::from("udp://9.9.9.9:53")),
                upstream_pool: answered.then(|| Arc::from("default")),
                response_status: Some(if blocked { "BLOCKED" } else { "NOERROR" }),
                timestamp: None,
                query_source: source,
                protocol: Some(ClientProtocol::Doh),
                group_id: Some(kids),
                block_source: blocked.then_some(BlockSource::Blocklist),
                coalesced: answered.then_some(CoalescedRole::Leader),
                cookie: Some(CookieStatus::Valid),
                doh_client_id: Some(Arc::from("kids-tablet")),
            })
            .await
            .unwrap();
    }
    // The writer flushes on its own clock; a row landing after the reads below would
    // reach the copy only.
    assert_eq!(
        db.wait_for_rows("query_log", 3).await,
        3,
        "the query log writer never flushed the seed rows"
    );
    // A row from two hours ago, so the hourly rollups hold a closed hour too.
    db.exec(
        "UPDATE query_log SET created_at = ? WHERE domain = 'ads.example'",
        args![Timestamp::now() - SignedDuration::from_secs(2 * 3_600)],
    )
    .await;
    db.rebuild_rollups().await;
}

/// A cell as text, timestamps at microsecond precision: PostgreSQL keeps no more.
fn normalize(cell: Option<String>) -> Option<String> {
    cell.map(|text| match Timestamp::from_str(&text) {
        Ok(at) => at.strftime("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
        Err(_) => text,
    })
}

/// Every user table of a SQLite database, as sorted rows of text cells.
async fn dump(pool: &SqlitePool) -> BTreeMap<String, Vec<Vec<Option<String>>>> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table'
         AND name NOT LIKE 'sqlite_%' AND name <> '_sqlx_migrations'",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut out = BTreeMap::new();
    for table in tables {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT * FROM {table}")))
            .fetch_all(pool)
            .await
            .unwrap();
        let mut cells: Vec<Vec<Option<String>>> = rows
            .iter()
            .map(|row| {
                (0..row.len())
                    .map(|i| {
                        let raw = row.try_get_raw(i).unwrap();
                        if raw.is_null() {
                            return None;
                        }
                        normalize(Some(match raw.type_info().name() {
                            "INTEGER" => row.get::<i64, _>(i).to_string(),
                            "REAL" => row.get::<f64, _>(i).to_string(),
                            _ => row.get::<String, _>(i),
                        }))
                    })
                    .collect()
            })
            .collect();
        cells.sort();
        out.insert(table, cells);
    }
    out
}

/// `text` with every RFC 3339 timestamp at six fractional-second digits: PostgreSQL
/// keeps microseconds and jiff prints them back as 0, 3 or 6 digits, while SQLite's
/// text keeps the nine jiff wrote.
fn to_micros(text: &str) -> String {
    let timestamp =
        Regex::new(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?([+-]\d{2}:\d{2}|Z)").unwrap();
    timestamp
        .replace_all(text, |caps: &Captures<'_, str>| {
            normalize(Some(caps[0].to_string())).unwrap()
        })
        .into_owned()
}

/// What the server reads back through the ports: the adapters' own decoding, which a
/// symmetric conversion bug in the copy would get past a raw round trip.
async fn read_through_ports(db: &TestDb) -> Vec<String> {
    let s = db.stores();
    let mut seen = vec![
        format!("{:?}", s.group.get_all().await.unwrap()),
        format!("{:?}", s.client.get_all(100, 0).await.unwrap()),
        format!("{:?}", s.client_subnet.get_all().await.unwrap()),
        format!("{:?}", s.doh_id.get_all().await.unwrap()),
        format!("{:?}", s.managed_domain.get_all().await.unwrap()),
        format!("{:?}", s.regex_filter.get_all().await.unwrap()),
        format!("{:?}", s.blocklist_source.get_all().await.unwrap()),
        format!("{:?}", s.whitelist_source.get_all().await.unwrap()),
        format!(
            "{:?}",
            s.custom_service
                .get_all()
                .await
                .unwrap()
                .iter()
                .map(|c| (
                    c.id,
                    &c.service_id,
                    &c.name,
                    &c.category_name,
                    &c.domains,
                    &c.created_at,
                    &c.updated_at
                ))
                .collect::<Vec<_>>()
        ),
        format!(
            "{:?}",
            s.blocked_service
                .get_all_blocked()
                .await
                .unwrap()
                .iter()
                .map(|b| {
                    (
                        b.id,
                        &b.service_id,
                        b.group_id,
                        &b.created_at,
                        &b.rules_fingerprint,
                    )
                })
                .collect::<Vec<_>>()
        ),
        format!("{:?}", s.safe_search_config.get_all().await.unwrap()),
        format!("{:?}", s.schedule_profile.get_all().await.unwrap()),
        format!(
            "{:?}",
            s.schedule_profile
                .get_all_group_assignments()
                .await
                .unwrap()
        ),
        format!("{:?}", s.user.get_all().await.unwrap()),
        format!("{:?}", s.api_token.get_all().await.unwrap()),
        format!("{:?}", s.session.get_by_id("session-handle").await.unwrap()),
        format!("{:?}", s.mfa.get("ana").await.unwrap()),
        format!(
            "{:?}",
            s.mfa.get_challenge("challenge-token").await.unwrap()
        ),
        format!("{:?}", s.mfa.list_credentials("ana").await.unwrap()),
        format!(
            "{:?}",
            s.mfa.list_unused_recovery_codes("ana").await.unwrap()
        ),
        format!("{:?}", s.query_log.get_recent(100, 24.0).await.unwrap()),
    ];
    for profile in s.schedule_profile.get_all().await.unwrap() {
        seen.push(format!(
            "{:?}",
            s.schedule_profile
                .get_slots(profile.id.unwrap())
                .await
                .unwrap()
        ));
    }
    seen.iter().map(|text| to_micros(text)).collect()
}

/// Every column of every table that `seed` leaves NULL in all its rows: a value the
/// round trip never carries is a conversion it never checks.
async fn columns_never_filled(pool: &SqlitePool) -> Vec<String> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table'
         AND name NOT LIKE 'sqlite_%' AND name <> '_sqlx_migrations'",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut empty = Vec::new();
    for table in tables {
        let columns: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT name FROM pragma_table_info('{table}')"
        )))
        .fetch_all(pool)
        .await
        .unwrap();
        for column in columns {
            let filled: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT COUNT(\"{column}\") FROM {table}"
            )))
            .fetch_one(pool)
            .await
            .unwrap();
            if filled == 0 {
                empty.push(format!("{table}.{column}"));
            }
        }
    }
    empty
}

/// The round trip below is only as wide as its seed: a new table or column fails
/// here until `seed` fills it.
#[tokio::test]
async fn test_seed_fills_every_column() {
    let dir = tempfile::tempdir().unwrap();
    let db = file_db(&dir.path().join("seeded.db")).await;
    seed(&db).await;
    assert_eq!(
        columns_never_filled(db.sqlite_pool()).await,
        Vec::<String>::new()
    );
}

#[tokio::test]
async fn test_copy_sqlite_to_postgres_and_back_round_trips() {
    let Some(postgres) = TestDb::postgres().await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let original = dir.path().join("original.db");
    let returned = dir.path().join("returned.db");
    let source = file_db(&original).await;
    seed(&source).await;
    let before = dump(source.sqlite_pool()).await;
    let read_before = read_through_ports(&source).await;
    source.sqlite_pool().close().await;

    let there = copy(&sqlite_url(&original), &postgres.postgres_url(), false)
        .await
        .unwrap();
    let read_on_postgres = read_through_ports(&postgres).await;
    for (sqlite, postgres) in read_before.iter().zip(&read_on_postgres) {
        assert_eq!(
            sqlite, postgres,
            "the PostgreSQL copy reads back differently"
        );
    }
    let back = copy(&postgres.postgres_url(), &sqlite_url(&returned), false)
        .await
        .unwrap();
    assert_eq!(there, back, "both legs copy the same rows");
    for table in [
        "groups",
        "query_log",
        "query_log_minute",
        "query_log_hour_domain",
    ] {
        assert!(
            there.iter().any(|(name, rows)| name == table && *rows > 0),
            "{table} was copied: {there:?}"
        );
    }

    let returned = file_db(&returned).await;
    let after = dump(returned.sqlite_pool()).await;
    assert_eq!(
        before.keys().collect::<Vec<_>>(),
        after.keys().collect::<Vec<_>>()
    );
    for (table, rows) in &before {
        assert_eq!(rows, &after[table], "{table} came back changed");
    }
}

#[tokio::test]
async fn test_ids_continue_after_copy() {
    let Some(postgres) = TestDb::postgres().await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ids.db");
    let source = file_db(&path).await;
    seed(&source).await;
    let highest = source
        .scalar_i64("SELECT MAX(id) FROM groups", args![])
        .await;
    source.sqlite_pool().close().await;

    copy(&sqlite_url(&path), &postgres.postgres_url(), false)
        .await
        .unwrap();

    let next = postgres
        .stores()
        .group
        .create("After the copy".to_string(), None, true, true)
        .await
        .unwrap();
    assert_eq!(next.id, Some(highest + 1));
}

/// A database whose tables live outside `public`, as with a schema named after the
/// user: the migrations follow the `search_path`, and so must the copy.
#[tokio::test]
async fn test_copy_into_a_schema_other_than_public() {
    let Some(postgres) = TestDb::empty_postgres().await else {
        return;
    };
    let TestDb::Postgres { name, .. } = &postgres else {
        unreachable!()
    };
    postgres.exec("CREATE SCHEMA app", args![]).await;
    postgres
        .exec(
            &format!("ALTER DATABASE {name} SET search_path = app"),
            args![],
        )
        .await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("schema.db");
    let source = file_db(&path).await;
    seed(&source).await;
    let groups = source
        .scalar_i64("SELECT COUNT(*) FROM groups", args![])
        .await;
    source.sqlite_pool().close().await;

    let copied = copy(&sqlite_url(&path), &postgres.postgres_url(), false)
        .await
        .unwrap();

    assert!(
        copied
            .iter()
            .any(|(table, rows)| table == "groups" && *rows as i64 == groups),
        "{copied:?}"
    );
    assert_eq!(
        postgres
            .scalar_i64("SELECT COUNT(*) FROM app.groups", args![])
            .await,
        groups
    );
}

#[tokio::test]
async fn test_copy_without_query_log_skips_log_and_rollups() {
    let Some(postgres) = TestDb::postgres().await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("no-log.db");
    let source = file_db(&path).await;
    seed(&source).await;
    source.sqlite_pool().close().await;

    let copied = copy(&sqlite_url(&path), &postgres.postgres_url(), true)
        .await
        .unwrap();

    assert!(
        copied
            .iter()
            .all(|(table, _)| !table.starts_with("query_log"))
    );
    for table in ["query_log", "query_log_minute", "query_log_hour_domain"] {
        assert_eq!(
            postgres
                .scalar_i64(&format!("SELECT COUNT(*) FROM {table}"), args![])
                .await,
            0,
            "{table}"
        );
    }
    assert_eq!(
        postgres
            .scalar_i64("SELECT COUNT(*) FROM query_log_rollup_state", args![])
            .await,
        1,
        "the target keeps its own coverage row"
    );
    assert!(
        postgres
            .scalar_i64("SELECT COUNT(*) FROM users", args![])
            .await
            > 0
    );
}

#[tokio::test]
async fn test_copy_refuses_target_with_data() {
    let Some(postgres) = TestDb::postgres().await else {
        return;
    };
    postgres
        .exec(
            "INSERT INTO groups (name) VALUES ('Someone''s data')",
            args![],
        )
        .await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("source.db");
    file_db(&path).await.sqlite_pool().close().await;

    let result = copy(&sqlite_url(&path), &postgres.postgres_url(), false).await;

    let Err(DomainError::DatabaseError(message)) = result else {
        panic!("expected a refusal, got {result:?}");
    };
    assert!(message.contains("already holds data (groups"), "{message}");
    assert_eq!(
        postgres
            .scalar_i64("SELECT COUNT(*) FROM groups", args![])
            .await,
        2,
        "nothing was touched"
    );
}

#[tokio::test]
async fn test_copy_without_query_log_refuses_target_with_a_query_log() {
    let Some(postgres) = TestDb::postgres().await else {
        return;
    };
    postgres
        .exec(
            "INSERT INTO query_log (domain, record_type, client_ip, group_id) \
             VALUES ('someones.example', 'A', '10.0.0.9', 1)",
            args![],
        )
        .await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("source.db");
    file_db(&path).await.sqlite_pool().close().await;

    let result = copy(&sqlite_url(&path), &postgres.postgres_url(), true).await;

    let Err(DomainError::DatabaseError(message)) = result else {
        panic!("expected a refusal, got {result:?}");
    };
    assert!(
        message.contains("already holds data (query_log"),
        "{message}"
    );
    assert_eq!(
        postgres
            .opt_i64(
                "SELECT group_id FROM query_log WHERE domain = 'someones.example'",
                args![]
            )
            .await,
        Some(1),
        "the target's own log keeps its group"
    );
}

#[tokio::test]
async fn test_copy_refuses_sqlite_source_in_use() {
    let Some(postgres) = TestDb::postgres().await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("busy.db");
    let source = file_db(&path).await;
    // A running server's writer, holding the write lock.
    let mut writer = source.sqlite_pool().acquire().await.unwrap();
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *writer)
        .await
        .unwrap();

    let result = copy(&sqlite_url(&path), &postgres.postgres_url(), false).await;

    let Err(DomainError::DatabaseError(message)) = result else {
        panic!("expected a refusal, got {result:?}");
    };
    assert!(message.contains("in use"), "{message}");
    sqlx::query("ROLLBACK").execute(&mut *writer).await.unwrap();
}

/// A group of the source's own, so a copy that ran would leave two in the target.
async fn add_source_group(source: &TestDb) {
    source
        .exec("INSERT INTO groups (name) VALUES ('Source only')", args![])
        .await;
}

/// Drops the source's record of its latest migration, as a database one release
/// behind (or ahead) of this one would read.
async fn forget_latest_migration(source: &TestDb) {
    source
        .exec(
            "DELETE FROM _sqlx_migrations
             WHERE version = (SELECT MAX(version) FROM _sqlx_migrations)",
            args![],
        )
        .await;
}

fn assert_refused_schema(result: &Result<Vec<(String, u64)>, DomainError>) {
    let Err(DomainError::DatabaseError(message)) = result else {
        panic!("expected a refusal, got {result:?}");
    };
    assert!(
        message.contains("the source's schema is not this release's"),
        "{message}"
    );
}

#[tokio::test]
async fn test_copy_refuses_sqlite_source_with_other_migrations() {
    let Some(postgres) = TestDb::postgres().await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("behind.db");
    let source = file_db(&path).await;
    add_source_group(&source).await;
    forget_latest_migration(&source).await;
    source.sqlite_pool().close().await;

    let result = copy(&sqlite_url(&path), &postgres.postgres_url(), false).await;

    assert_refused_schema(&result);
    assert_eq!(
        postgres
            .scalar_i64("SELECT COUNT(*) FROM groups", args![])
            .await,
        1,
        "the target was not touched"
    );
}

#[tokio::test]
async fn test_copy_refuses_postgres_source_with_other_migrations() {
    let Some(source) = TestDb::postgres().await else {
        return;
    };
    add_source_group(&source).await;
    forget_latest_migration(&source).await;
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target.db");

    let result = copy(&source.postgres_url(), &sqlite_url(&target), false).await;

    assert_refused_schema(&result);
    assert!(!target.exists(), "the target was never created");
}

/// A PostgreSQL database nothing was ever migrated into has no `_sqlx_migrations`:
/// it reads as no migrations applied, not as a failure to read them.
#[tokio::test]
async fn test_copy_refuses_unmigrated_postgres_source() {
    let Some(source) = TestDb::empty_postgres().await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target.db");

    let result = copy(&source.postgres_url(), &sqlite_url(&target), false).await;

    assert_refused_schema(&result);
    assert!(!target.exists(), "the target was never created");
}

#[tokio::test]
async fn test_copy_reports_unparseable_timestamp() {
    let Some(postgres) = TestDb::postgres().await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("corrupt.db");
    let source = file_db(&path).await;
    source
        .exec(
            "INSERT INTO query_log (domain, record_type, client_ip, created_at)
             VALUES ('bad.example', 'A', '192.0.2.1', 'not-a-date')",
            args![],
        )
        .await;
    let id = source
        .scalar_i64("SELECT MAX(id) FROM query_log", args![])
        .await;
    source.sqlite_pool().close().await;

    let result = copy(&sqlite_url(&path), &postgres.postgres_url(), false).await;

    let Err(DomainError::DatabaseError(message)) = result else {
        panic!("expected a refusal, got {result:?}");
    };
    assert!(
        message.contains(&format!("query_log.created_at (id {id})")),
        "{message}"
    );
    assert_eq!(
        postgres
            .scalar_i64("SELECT COUNT(*) FROM groups", args![])
            .await,
        1,
        "the failed copy left the target as migrated"
    );
}

/// A SQLite source with three logged queries, closed so the copy can lock it.
async fn source_with_queries(path: &Path) {
    let source = file_db(path).await;
    for domain in ["a.example", "b.example", "c.example"] {
        source
            .exec(
                "INSERT INTO query_log (domain, record_type, client_ip, created_at)
                 VALUES (?, 'A', '192.0.2.1', '2026-12-01 10:00:00')",
                args![domain],
            )
            .await;
    }
    source.sqlite_pool().close().await;
}

/// Runs a copy into `postgres` with `trigger` installed on its `query_log`, which
/// corrupts what lands, and checks the copy fails and leaves the target as migrated.
async fn assert_check_rolls_back(postgres: &TestDb, trigger_body: &str) {
    postgres
        .exec(
            &format!(
                "CREATE FUNCTION corrupt() RETURNS trigger LANGUAGE plpgsql AS $$
                 BEGIN {trigger_body} END $$"
            ),
            args![],
        )
        .await;
    postgres
        .exec(
            "CREATE TRIGGER corrupt BEFORE INSERT ON query_log
             FOR EACH ROW EXECUTE FUNCTION corrupt()",
            args![],
        )
        .await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("source.db");
    source_with_queries(&path).await;

    let result = copy(&sqlite_url(&path), &postgres.postgres_url(), false).await;

    let Err(DomainError::DatabaseError(message)) = result else {
        panic!("expected the check to fail the copy, got {result:?}");
    };
    assert!(message.contains("query_log"), "{message}");
    for (table, seeded) in [("groups", 1), ("query_log", 0), ("users", 0)] {
        assert_eq!(
            postgres
                .scalar_i64(&format!("SELECT COUNT(*) FROM {table}"), args![])
                .await,
            seeded,
            "{table}: a failed check leaves the target as migrated"
        );
    }
}

/// A row that never lands fails the copy before anything is committed.
#[tokio::test]
async fn test_a_failed_row_count_leaves_the_target_as_migrated() {
    let Some(postgres) = TestDb::postgres().await else {
        return;
    };
    assert_check_rolls_back(
        &postgres,
        "IF NEW.domain = 'b.example' THEN RETURN NULL; END IF; RETURN NEW;",
    )
    .await;
}

/// Rows that land under other ids have the right count but the wrong ids.
#[tokio::test]
async fn test_moved_ids_fail_the_copy() {
    let Some(postgres) = TestDb::postgres().await else {
        return;
    };
    assert_check_rolls_back(&postgres, "NEW.id := NEW.id + 1000; RETURN NEW;").await;
}

/// SQLite holds a NUL in text, PostgreSQL cannot: the copy stores U+FFFD instead of
/// failing, as the server's own query-log writer does.
#[tokio::test]
async fn test_copy_replaces_nul_in_text_for_postgres() {
    let Some(postgres) = TestDb::postgres().await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nul.db");
    let source = file_db(&path).await;
    source
        .exec(
            "INSERT INTO query_log (domain, record_type, client_ip, created_at)
             VALUES (?, 'A', '192.0.2.1', '2026-12-01 10:00:00')",
            args!["a\0b.example"],
        )
        .await;
    source.sqlite_pool().close().await;

    copy(&sqlite_url(&path), &postgres.postgres_url(), false)
        .await
        .expect("the copy succeeds");

    assert_eq!(
        postgres
            .opt_text("SELECT domain FROM query_log", args![])
            .await
            .as_deref(),
        Some("a\u{FFFD}b.example")
    );
}

#[tokio::test]
async fn test_copy_refuses_same_backend() {
    let dir = tempfile::tempdir().unwrap();
    let result = copy(
        &sqlite_url(&dir.path().join("a.db")),
        &sqlite_url(&dir.path().join("b.db")),
        false,
    )
    .await;
    assert!(
        matches!(&result, Err(DomainError::InvalidInput(m)) if m.contains("--backup-database")),
        "{result:?}"
    );
}

/// The SQLite columns the copy writes as RFC 3339 are the ones that are text in
/// SQLite and timestamps in PostgreSQL.
#[tokio::test]
async fn test_rfc3339_column_list_matches_the_schemas() {
    let Some(postgres) = TestDb::postgres().await else {
        return;
    };
    let sqlite = TestDb::sqlite().await;
    for (table, column) in RFC3339_COLUMNS {
        let declared = sqlite
            .opt_text(
                &format!("SELECT type FROM pragma_table_info('{table}') WHERE name = '{column}'"),
                args![],
            )
            .await;
        assert_eq!(
            declared.as_deref(),
            Some("TEXT"),
            "{table}.{column} in SQLite"
        );
        let data_type = postgres
            .opt_text(
                "SELECT data_type::TEXT FROM information_schema.columns
                 WHERE table_name = ? AND column_name = ?",
                args![table, column],
            )
            .await;
        assert_eq!(
            data_type.as_deref(),
            Some("timestamp with time zone"),
            "{table}.{column} in PostgreSQL"
        );
    }
}
