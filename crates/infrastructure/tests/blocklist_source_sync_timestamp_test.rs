//! Tests for the `last_synced_at` column on `blocklist_sources` and
//! `whitelist_sources`.
//!
//! The column exists so a source that stops fetching becomes visible: only a
//! successful download stamps it, so a date that stops advancing is the signal
//! that a URL has gone dead. A 404 is otherwise only `warn!`-logged while the
//! reload still reports success, which is how the broken HaGeZi URLs in issue
//! #216 stayed invisible.
//!
//! The write itself goes through the `ListSyncStatusStore` port rather than the
//! repositories, because the compiler stamps sources from the fetch path where
//! it already holds the source ids.

#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use backend::TestDb;
use ferrous_dns_application::ports::{BlockFilterEnginePort, FilterDecision, ListSourceKind};
use ferrous_dns_domain::BlockSource;
use ferrous_dns_infrastructure::dns::BlockFilterEngine;
use ferrous_dns_infrastructure::schedule::ScheduleStateStore;
use jiff::Timestamp;
use std::str::FromStr;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Duration, timeout};

/// The seeded `groups` row is `id = 1, is_default = 1`.
const DEFAULT_GROUP_ID: i64 = 1;

/// RFC 3339 UTC, the shape the compiler writes so JavaScript's `new Date()`
/// does not read the value as local time.
const STAMP: &str = "2026-09-06T18:25:19Z";

fn stamp() -> Timestamp {
    STAMP.parse().unwrap()
}

/// Sets every source's sync date to [`STAMP`]: RFC 3339 text in SQLite, as the
/// compiler writes it, and a `timestamptz` in PostgreSQL, which reads back alike.
async fn set_sync_dates(db: &TestDb, table: &str) {
    let stamp = if db.is_postgres() {
        args![stamp()]
    } else {
        args![STAMP]
    };
    db.exec(&format!("UPDATE {table} SET last_synced_at = ?"), stamp)
        .await;
}

/// The one blocklist source's sync date, as the repository reads it.
async fn blocklist_sync_date(db: &TestDb) -> String {
    db.stores().blocklist_source.get_all().await.unwrap()[0]
        .last_synced_at
        .clone()
        .expect("a sync date")
}

async fn blocklist_status(db: &TestDb) -> Option<i64> {
    db.opt_i64("SELECT last_status FROM blocklist_sources", args![])
        .await
}

async fn receive_request(listener: &TcpListener) -> (TcpStream, String) {
    timeout(Duration::from_secs(5), async {
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let path = line.split_whitespace().nth(1).unwrap().to_owned();
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
        }
        (reader.into_inner(), path)
    })
    .await
    .expect("compiler requested a source")
}

async fn respond(mut stream: TcpStream, status: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await.unwrap();
    stream.shutdown().await.unwrap();
}

/// An engine that has downloaded its one blocklist source, served by the
/// returned listener, so `held.test` is blocked. The source's sync date is
/// then reset to [`STAMP`].
async fn engine_holding_a_list(db: &TestDb) -> (Arc<BlockFilterEngine>, TcpListener) {
    let engine = BlockFilterEngine::new(
        db.stores().block_filter,
        DEFAULT_GROUP_ID,
        Arc::new(ScheduleStateStore::new()),
        true,
    )
    .await
    .unwrap();
    engine.reload().await.unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    db.stores()
        .blocklist_source
        .create(
            "Held list".to_owned(),
            Some(format!("{base_url}/held")),
            vec![DEFAULT_GROUP_ID],
            None,
            true,
        )
        .await
        .unwrap();
    let reloader = engine.clone();
    let reload = tokio::spawn(async move { reloader.reload().await });
    let (request, _) = receive_request(&listener).await;
    respond(request, "200 OK", "held.test\n").await;
    timeout(Duration::from_secs(5), reload)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        engine.check("held.test", None, DEFAULT_GROUP_ID),
        FilterDecision::Block(BlockSource::Blocklist)
    );
    set_sync_dates(db, "blocklist_sources").await;
    (engine, listener)
}

/// Syncs `engine`'s one list, answering its download with `status` and `body`.
async fn sync_answering(
    engine: &Arc<BlockFilterEngine>,
    listener: &TcpListener,
    status: &str,
    body: &str,
) {
    let refresher = engine.clone();
    let refresh = tokio::spawn(async move { refresher.refresh_lists().await });
    let (request, _) = receive_request(listener).await;
    respond(request, status, body).await;
    timeout(Duration::from_secs(5), refresh)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

backend_tests! {
    async fn test_last_synced_at_is_null_on_a_new_source(db: TestDb) {
        let repo = db.stores().blocklist_source;

        let source = repo
            .create(
                "Never Fetched".to_string(),
                Some("https://example.test/list.txt".to_string()),
                vec![DEFAULT_GROUP_ID],
                None,
                true,
            )
            .await
            .unwrap();

        assert!(
            source.last_synced_at.is_none(),
            "a source that has never been fetched must report no sync date"
        );

        let fetched = repo.get_by_id(source.id.unwrap()).await.unwrap().unwrap();
        assert!(
            fetched.last_synced_at.is_none(),
            "the null must survive a round trip through the database"
        );
    }

    async fn downloads_are_bounded_and_only_successes_advance_sync_timestamps(db: TestDb) {
        let engine = BlockFilterEngine::new(
            db.stores().block_filter,
            DEFAULT_GROUP_ID,
            Arc::new(ScheduleStateStore::new()),
            true,
        )
        .await
        .unwrap();
        engine.reload().await.unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let blocklists = db.stores().blocklist_source;
        let allowlists = db.stores().whitelist_source;
        for index in 0..5 {
            blocklists
                .create(
                    format!("blocklist-{index}"),
                    Some(format!("{base_url}/blocklist/{index}")),
                    vec![DEFAULT_GROUP_ID],
                    None,
                    true,
                )
                .await
                .unwrap();
            allowlists
                .create(
                    format!("whitelist-{index}"),
                    Some(format!("{base_url}/whitelist/{index}")),
                    vec![DEFAULT_GROUP_ID],
                    None,
                    true,
                )
                .await
                .unwrap();
        }
        // Both owners of one URL must be stamped, without another HTTP request.
        allowlists
            .create(
                "whitelist-alias".to_owned(),
                Some(format!("{base_url}/whitelist/0")),
                vec![DEFAULT_GROUP_ID],
                None,
                true,
            )
            .await
            .unwrap();
        for table in ["blocklist_sources", "whitelist_sources"] {
            set_sync_dates(&db, table).await;
        }

        let reloader = engine.clone();
        let reload = tokio::spawn(async move { reloader.reload().await });
        for kind in ["blocklist", "whitelist"] {
            let mut held = Vec::new();
            for _ in 0..4 {
                held.push(receive_request(&listener).await);
            }
            assert!(
                timeout(Duration::from_millis(50), listener.accept())
                    .await
                    .is_err(),
                "a fifth download must wait until one of the first four completes"
            );

            // Free a slot, then drain the remaining requests in this phase.
            for _ in 0..5 {
                let (stream, path) = match held.pop() {
                    Some(request) => request,
                    None => receive_request(&listener).await,
                };
                assert!(path.starts_with(&format!("/{kind}/")));
                let index = path.rsplit('/').next().unwrap();
                let body = if kind == "blocklist" {
                    format!("||bounded-{index}.test^\n")
                } else {
                    format!("*.bounded-{index}.test\n")
                };
                let status = if index == "4" {
                    "404 Not Found"
                } else {
                    "200 OK"
                };
                respond(stream, status, &body).await;
            }
        }
        timeout(Duration::from_secs(5), reload)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        let stores = db.stores();
        let blocklist_dates = stores.blocklist_source.get_all().await.unwrap().into_iter();
        let allowlist_dates = stores.whitelist_source.get_all().await.unwrap().into_iter();
        for rows in [
            blocklist_dates
                .map(|s| (s.name, s.last_synced_at))
                .collect::<Vec<_>>(),
            allowlist_dates
                .map(|s| (s.name, s.last_synced_at))
                .collect::<Vec<_>>(),
        ] {
            for (name, stamp) in rows {
                let stamp = stamp.expect("a sync date");
                if name.ends_with("-4") {
                    assert_eq!(stamp, STAMP, "failed fetch retains its previous sync date");
                } else {
                    assert_ne!(stamp, STAMP, "successful fetch advances its sync date");
                    Timestamp::from_str(&stamp).unwrap();
                }
            }
        }
        for index in 0..4 {
            assert_eq!(
                engine.check(&format!("bounded-{index}.test"), None, DEFAULT_GROUP_ID),
                FilterDecision::Block(BlockSource::Blocklist)
            );
            assert_eq!(
                engine.check(&format!("child.bounded-{index}.test"), None, DEFAULT_GROUP_ID),
                FilterDecision::ExplicitAllow
            );
        }
        assert_eq!(
            engine.check("bounded-4.test", None, DEFAULT_GROUP_ID),
            FilterDecision::Allow
        );
    }

    async fn test_mark_sources_synced_with_no_ids_is_a_no_op(db: TestDb) {
        let repo = db.stores().blocklist_source;

        let source = repo
            .create(
                "Untouched".to_string(),
                Some("https://example.test/list.txt".to_string()),
                vec![DEFAULT_GROUP_ID],
                None,
                true,
            )
            .await
            .unwrap();

        // A reload where every source failed passes an empty slice; building an
        // `IN ()` statement for it would be a syntax error.
        db.stores()
            .block_filter
            .sync_status
            .mark_synced(ListSourceKind::Blocklist, &[], stamp())
            .await
            .expect("an empty id slice must not error");

        let fetched = repo.get_by_id(source.id.unwrap()).await.unwrap().unwrap();
        assert!(
            fetched.last_synced_at.is_none(),
            "no ids means no rows touched"
        );
    }

    async fn test_update_preserves_last_synced_at(db: TestDb) {
        let repo = db.stores().blocklist_source;

        let source = repo
            .create(
                "Original Name".to_string(),
                Some("https://example.test/list.txt".to_string()),
                vec![DEFAULT_GROUP_ID],
                None,
                true,
            )
            .await
            .unwrap();
        let id = source.id.unwrap();

        db.stores()
            .block_filter
            .sync_status
            .mark_synced(ListSourceKind::Blocklist, &[id], stamp())
            .await
            .unwrap();

        // `update`'s SET clause deliberately omits `last_synced_at`: renaming a
        // source or moving it between groups says nothing about when it last
        // downloaded, and clearing the stamp would make a healthy source look as
        // though it had never synced.
        let updated = repo
            .update(
                id,
                Some("Renamed".to_string()),
                None,
                None,
                Some("now with a comment".to_string()),
                Some(false),
            )
            .await
            .unwrap();

        assert_eq!(updated.name.as_ref(), "Renamed");
        assert_eq!(
            updated.last_synced_at.as_deref(),
            Some(STAMP),
            "an unrelated update must not clear the sync date"
        );

        let fetched = repo.get_by_id(id).await.unwrap().unwrap();
        assert_eq!(
            fetched.last_synced_at.as_deref(),
            Some(STAMP),
            "the preserved stamp must be what is actually stored, not just what update returned"
        );
    }

    async fn queued_mutation_reloads_share_one_build_after_startup(db: TestDb) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let repo = db.stores().blocklist_source;
        let source = repo
            .create(
                "Changing source".to_owned(),
                Some(format!("{base_url}/old")),
                vec![DEFAULT_GROUP_ID],
                None,
                true,
            )
            .await
            .unwrap();
        let engine = BlockFilterEngine::new(
            db.stores().block_filter,
            DEFAULT_GROUP_ID,
            Arc::new(ScheduleStateStore::new()),
            true,
        )
        .await
        .unwrap();
        let (startup_request, path) = receive_request(&listener).await;
        assert_eq!(path, "/old");

        repo.update(
            source.id.unwrap(),
            None,
            Some(Some(format!("{base_url}/new"))),
            None,
            None,
            None,
        )
        .await
        .unwrap();
        // Several mutations queue behind the startup build, as concurrent API writes do.
        let reloads: Vec<_> = (0..3)
            .map(|_| {
                let reloader = engine.clone();
                tokio::spawn(async move { reloader.reload().await })
            })
            .collect();
        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err(),
            "a mutation reload must not fetch while startup is rebuilding"
        );

        respond(startup_request, "200 OK", "old-reload.test\n").await;
        let (mutation_request, path) = receive_request(&listener).await;
        assert_eq!(
            path, "/new",
            "the queued reload must load the changed source"
        );
        respond(mutation_request, "200 OK", "new-reload.test\n").await;
        // Every waiter is satisfied by the one build that started after all of them;
        // a second build would block on a request this test never answers.
        for reload in reloads {
            timeout(Duration::from_secs(5), reload)
                .await
                .expect("a build started after the request must satisfy it")
                .unwrap()
                .unwrap();
        }
        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err(),
            "covered reloads must not rebuild again"
        );
        assert_eq!(
            engine.check("new-reload.test", None, DEFAULT_GROUP_ID),
            FilterDecision::Block(BlockSource::Blocklist)
        );
        assert_eq!(
            engine.check("old-reload.test", None, DEFAULT_GROUP_ID),
            FilterDecision::Allow
        );
    }

    async fn abandoned_reload_still_publishes_the_committed_change(db: TestDb) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let engine = BlockFilterEngine::new(
            db.stores().block_filter,
            DEFAULT_GROUP_ID,
            Arc::new(ScheduleStateStore::new()),
            true,
        )
        .await
        .unwrap();
        engine.reload().await.unwrap();

        db.stores()
            .blocklist_source
            .create(
                "Added source".to_owned(),
                Some(format!("{base_url}/added")),
                vec![DEFAULT_GROUP_ID],
                None,
                true,
            )
            .await
            .unwrap();
        let reloader = engine.clone();
        let reload = tokio::spawn(async move { reloader.reload().await });
        let (request, _) = receive_request(&listener).await;
        // The HTTP client that triggered the reload disconnects mid-build.
        reload.abort();
        assert!(reload.await.unwrap_err().is_cancelled());
        respond(request, "200 OK", "added.test\n").await;

        // Poll the published index directly; `check` would memoize the pre-publish verdict.
        timeout(Duration::from_secs(5), async {
            while engine.compiled_domain_count() == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the committed change must be published without its caller");
        assert_eq!(
            engine.check("added.test", None, DEFAULT_GROUP_ID),
            FilterDecision::Block(BlockSource::Blocklist)
        );
    }

    async fn an_unrelated_rebuild_keeps_a_list_it_cannot_download_again(db: TestDb) {
        let (engine, listener) = engine_holding_a_list(&db).await;

        // The list server becomes unreachable, then an edit elsewhere, such as a
        // managed domain or a regex filter, rebuilds the index.
        drop(listener);
        engine.reload().await.unwrap();

        assert_eq!(
            engine.check("held.test", None, DEFAULT_GROUP_ID),
            FilterDecision::Block(BlockSource::Blocklist),
            "an edit elsewhere must not unblock a list that could not be downloaded again"
        );
    }

    async fn an_unrelated_rebuild_does_not_download_a_held_list_again(db: TestDb) {
        let (engine, listener) = engine_holding_a_list(&db).await;

        // The listener never answers, so a rebuild that downloaded would hang here.
        timeout(Duration::from_secs(5), engine.reload())
            .await
            .expect("an edit elsewhere must not wait on a download")
            .unwrap();

        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err(),
            "an edit elsewhere must not request the list again"
        );
        assert_eq!(blocklist_sync_date(&db).await, STAMP);
    }

    async fn a_sync_downloads_a_held_list_again(db: TestDb) {
        let (engine, listener) = engine_holding_a_list(&db).await;

        let refresher = engine.clone();
        let refresh = tokio::spawn(async move { refresher.refresh_lists().await });
        let (request, _) = receive_request(&listener).await;
        respond(request, "200 OK", "fresh.test\n").await;
        timeout(Duration::from_secs(5), refresh)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        assert_eq!(
            engine.check("fresh.test", None, DEFAULT_GROUP_ID),
            FilterDecision::Block(BlockSource::Blocklist)
        );
        assert_eq!(
            engine.check("held.test", None, DEFAULT_GROUP_ID),
            FilterDecision::Allow,
            "the new download replaces the held copy"
        );
        assert_ne!(blocklist_sync_date(&db).await, STAMP);
    }

    async fn each_download_records_the_list_status_as_gravity_does(db: TestDb) {
        // gravity.sh: 1 downloaded and changed, 2 unchanged, 3 failed but a copy
        // is in use, 4 failed with no copy.
        let (engine, listener) = engine_holding_a_list(&db).await;
        assert_eq!(blocklist_status(&db).await, Some(1), "first download");

        sync_answering(&engine, &listener, "200 OK", "held.test\n").await;
        assert_eq!(blocklist_status(&db).await, Some(2), "same content again");

        sync_answering(&engine, &listener, "200 OK", "fresh.test\n").await;
        assert_eq!(blocklist_status(&db).await, Some(1), "content changed");

        sync_answering(&engine, &listener, "503 Service Unavailable", "").await;
        assert_eq!(blocklist_status(&db).await, Some(3), "failed, copy kept");

        // An unrelated rebuild reuses the copy and leaves the status alone.
        engine.reload().await.unwrap();
        assert_eq!(blocklist_status(&db).await, Some(3));
    }

    async fn a_list_that_never_downloaded_records_no_copy(db: TestDb) {
        let engine = BlockFilterEngine::new(
            db.stores().block_filter,
            DEFAULT_GROUP_ID,
            Arc::new(ScheduleStateStore::new()),
            true,
        )
        .await
        .unwrap();
        engine.reload().await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        db.stores()
            .blocklist_source
            .create(
                "Dead list".to_owned(),
                Some(format!("{base_url}/dead")),
                vec![DEFAULT_GROUP_ID],
                None,
                true,
            )
            .await
            .unwrap();

        sync_answering(&engine, &listener, "404 Not Found", "").await;

        assert_eq!(blocklist_status(&db).await, Some(4));
    }

    async fn a_sync_whose_download_fails_keeps_the_held_copy(db: TestDb) {
        let (engine, listener) = engine_holding_a_list(&db).await;

        let refresher = engine.clone();
        let refresh = tokio::spawn(async move { refresher.refresh_lists().await });
        let (request, _) = receive_request(&listener).await;
        respond(request, "503 Service Unavailable", "").await;
        timeout(Duration::from_secs(5), refresh)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        assert_eq!(
            engine.check("held.test", None, DEFAULT_GROUP_ID),
            FilterDecision::Block(BlockSource::Blocklist),
            "a failed download must not unblock the list"
        );
        assert_eq!(
            blocklist_sync_date(&db).await,
            STAMP,
            "a kept copy retains its sync date as the staleness signal"
        );
    }
}
