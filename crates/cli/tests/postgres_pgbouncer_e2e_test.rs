//! The real binary on PostgreSQL, behind PgBouncer in transaction mode: it
//! migrates through the direct `migrations_url`, serves and logs queries through
//! the pooler, and starts again on the migrated database.
//!
//! Needs `FERROUS_TEST_POSTGRES_URL` (a server the test user can create databases
//! on) and `FERROUS_TEST_PGBOUNCER_URL` (a pooler in transaction mode in front of
//! it, with `max_prepared_statements` set and a `*` database entry). Without them
//! the test passes with a note, unless `FERROUS_TEST_POSTGRES_REQUIRED` is set.
#![cfg(unix)]

mod server_process;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use server_process::{http_get, server_log, wait_for_exit, FakeUpstream, TestConfig};
use sqlx::postgres::PgConnectOptions;
use sqlx::{AssertSqlSafe, ConnectOptions, Connection};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::str::FromStr;
use std::time::{Duration, Instant};

const UPSTREAM_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const NAMES: usize = 20;

fn reply(request: &Message) -> Message {
    let mut response = Message::new(request.id, MessageType::Response, OpCode::Query);
    response.metadata.recursion_desired = true;
    response.metadata.recursion_available = true;
    response.metadata.response_code = ResponseCode::NoError;
    for query in &request.queries {
        response.add_query(query.clone());
        if query.query_type() == RecordType::A {
            response.add_answer(Record::from_rdata(
                query.name().clone(),
                300,
                RData::A(A(UPSTREAM_IP)),
            ));
        }
    }
    response
}

fn ask(dns_port: u16, id: u16, name: &str) -> Vec<IpAddr> {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    let query = message.to_vec().unwrap();
    let mut buf = [0u8; 4096];
    for _ in 0..5 {
        socket.send_to(&query, ("127.0.0.1", dns_port)).unwrap();
        if let Ok(len) = socket.recv(&mut buf) {
            return Message::from_vec(&buf[..len])
                .unwrap()
                .answers
                .iter()
                .filter_map(|record| match &record.data {
                    RData::A(a) => Some(IpAddr::V4(a.0)),
                    _ => None,
                })
                .collect();
        }
    }
    panic!("the server never answered {name}");
}

/// `url` pointing at `database`, without its password.
fn url_for(url: &str, database: &str) -> String {
    let options = PgConnectOptions::from_str(url).expect("a PostgreSQL URL");
    let user = options.get_username();
    let host = options.get_host();
    let port = options.get_port();
    format!("postgres://{user}@{host}:{port}/{database}")
}

/// The password in `url`, which the server must take from the environment.
fn password_of(url: &str) -> String {
    let authority = url.split("://").nth(1).unwrap().split('@').next().unwrap();
    authority
        .split_once(':')
        .map(|(_, password)| password.to_string())
        .expect("the test URL carries the password")
}

/// Drops the test's database when it goes, whether the test passed or panicked.
/// `Drop` cannot wait on the test's runtime, so a thread with one of its own does it.
struct DropDatabase {
    admin: PgConnectOptions,
    name: String,
}

impl Drop for DropDatabase {
    fn drop(&mut self) {
        let (admin, name) = (self.admin.clone(), self.name.clone());
        let dropped = std::thread::spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            runtime.block_on(async {
                if let Ok(mut conn) = admin.connect().await {
                    let _ = sqlx::query(AssertSqlSafe(format!(
                        "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
                    )))
                    .execute(&mut conn)
                    .await;
                    let _ = conn.close().await;
                }
            });
        });
        let _ = dropped.join();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_server_runs_on_postgres_behind_pgbouncer_in_transaction_mode() {
    let (Ok(direct), Ok(pooled)) = (
        std::env::var("FERROUS_TEST_POSTGRES_URL"),
        std::env::var("FERROUS_TEST_PGBOUNCER_URL"),
    ) else {
        assert!(
            std::env::var_os("FERROUS_TEST_POSTGRES_REQUIRED").is_none(),
            "FERROUS_TEST_POSTGRES_REQUIRED is set without both PostgreSQL URLs"
        );
        eprintln!("skipped: FERROUS_TEST_POSTGRES_URL / FERROUS_TEST_PGBOUNCER_URL not set");
        return;
    };
    let database = format!("ferrous_e2e_{}", std::process::id());
    let admin = PgConnectOptions::from_str(&direct).unwrap();
    let mut conn = admin.connect().await.unwrap();
    sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {database}")))
        .execute(&mut conn)
        .await
        .unwrap();
    conn.close().await.ok();
    let _drop_database = DropDatabase {
        admin: admin.clone(),
        name: database.clone(),
    };

    let password = password_of(&direct);
    let upstream = FakeUpstream::spawn(reply);
    let config = TestConfig::filtering(upstream.addr);
    let toml = fs::read_to_string(&config.path).unwrap().replace(
        "[database]\n",
        &format!(
            "[database]\nbackend = \"postgres\"\nurl = \"{}\"\nmigrations_url = \"{}\"\n\
             query_log_flush_interval_ms = 50\n",
            url_for(&pooled, &database),
            url_for(&direct, &database),
        ),
    );
    fs::write(&config.path, toml).unwrap();
    let mut command = config.command();
    command.env("FERROUS_POSTGRES_DATABASE_PASSWORD", &password);

    let mut server = config.start_with(command);
    for i in 0..NAMES {
        assert_eq!(
            ask(
                config.dns_port,
                0x2b00 + i as u16,
                &format!("e2e-{i}.example")
            ),
            vec![IpAddr::V4(UPSTREAM_IP)],
            "{}",
            server_log(config.dir.path())
        );
    }

    let db = admin.clone().database(&database);
    let mut logged = 0;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let mut conn = db.connect().await.unwrap();
        logged = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM query_log WHERE query_source = 'client'",
        )
        .fetch_one(&mut conn)
        .await
        .unwrap();
        conn.close().await.ok();
        if logged >= NAMES as i64 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(logged, NAMES as i64, "{}", server_log(config.dir.path()));

    let web = (config.web_host, config.web_port).into();
    for path in [
        "/ferrous/api/v1/stats",
        "/ferrous/api/v1/queries?limit=5",
        "/ferrous/api/v1/queries/timeline",
        "/ferrous/api/v1/groups",
    ] {
        let (status, body) = http_get(web, path);
        assert_eq!(status, 200, "{path}: {body}");
    }
    let (_, body) = http_get(web, "/ferrous/api/v1/stats");
    let stats: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(stats["queries_total"], NAMES, "{body}");

    // A second start finds its migrations applied and the log in place.
    // SAFETY: plain kill(2) on the child this test spawned and still owns.
    unsafe { libc::kill(server.child.id() as libc::pid_t, libc::SIGTERM) };
    assert!(
        wait_for_exit(&mut server.child, Duration::from_secs(10)).is_some_and(|s| s.success()),
        "{}",
        server_log(config.dir.path())
    );
    let mut command = config.command();
    command.env("FERROUS_POSTGRES_DATABASE_PASSWORD", &password);
    let _server = config.start_with(command);
    assert_eq!(
        ask(config.dns_port, 0x2bff, "after-restart.example"),
        vec![IpAddr::V4(UPSTREAM_IP)]
    );
    let log = server_log(config.dir.path());
    assert!(!log.contains(&password), "the password reached the log");

    drop(_server);
}
