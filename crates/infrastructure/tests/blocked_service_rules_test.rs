//! Issue #336: what blocking a catalog service puts in force. Its AdGuard
//! rules must block the names they cover for that group only: `||x^` the name
//! and every subdomain, `|x^` the name alone, and a `$dnsrewrite=NXDOMAIN`
//! rule like its base rule. A block made before a catalog fix catches up at
//! startup. The Public DNS resolvers service leaves Ferrous DNS's own upstream
//! lookups alone. Driven against a migrated database on each backend.

#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use backend::TestDb;
use ferrous_dns_application::ports::ManagedDomainUpdate;
use ferrous_dns_application::ports::{BlockFilterEnginePort, FilterDecision, ServiceCatalogPort};
use ferrous_dns_application::use_cases::{
    BlockServiceUseCase, CreateCustomServiceUseCase, SyncBlockedServicesUseCase,
    UpdateCustomServiceUseCase,
};
use ferrous_dns_domain::{BlockSource, ServiceDefinition};
use ferrous_dns_infrastructure::dns::BlockFilterEngine;
use ferrous_dns_infrastructure::dns::forwarding::HardeningOpts;
use ferrous_dns_infrastructure::dns::transport::resolver::UpstreamHostResolver;
use ferrous_dns_infrastructure::schedule::ScheduleStateStore;
use ferrous_dns_infrastructure::service_catalog::{CompositeServiceCatalog, ServiceCatalog};
use hickory_proto::op::{Message, MessageType, OpCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record, RecordType as WireType};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;

const DEFAULT_GROUP_ID: i64 = 1;
const KIDS: i64 = 2;

const BLOCKED: FilterDecision = FilterDecision::Block(BlockSource::ManagedDomain);

/// What the router answers for every A query.
const ROUTER_ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);

async fn seed_kids(db: &TestDb) {
    db.exec(
        "INSERT INTO groups (id, name, enabled, is_default) VALUES (?, 'Kids', TRUE, FALSE)",
        args![KIDS],
    )
    .await;
}

fn catalog() -> Arc<dyn ServiceCatalogPort> {
    Arc::new(CompositeServiceCatalog::new(
        ServiceCatalog::load().expect("embedded catalog"),
    ))
}

/// An engine with the database's rules compiled.
async fn engine_over(db: &TestDb) -> Arc<BlockFilterEngine> {
    let engine = BlockFilterEngine::new(
        db.stores().block_filter,
        DEFAULT_GROUP_ID,
        Arc::new(ScheduleStateStore::new()),
        true,
    )
    .await
    .expect("build engine");
    engine.reload().await.expect("compile block index");
    engine
}

/// The engine, after `services` were blocked for Kids.
async fn engine_blocking(db: &TestDb, services: &[&str]) -> Arc<BlockFilterEngine> {
    seed_kids(db).await;
    let engine = engine_over(db).await;
    let stores = db.stores();
    let block = BlockServiceUseCase::new(
        stores.blocked_service,
        stores.managed_domain,
        stores.group,
        engine.clone() as Arc<dyn BlockFilterEnginePort>,
        catalog(),
    );
    for service in services {
        block.execute(service, KIDS).await.expect(service);
    }
    engine
}

/// `service_id` blocked for Kids with the rows `domains`, as an older release
/// stored the block.
async fn seed_block(db: &TestDb, service_id: &str, service_name: &str, domains: &[&str]) {
    let stores = db.stores();
    stores
        .blocked_service
        .block_service(service_id, KIDS)
        .await
        .expect("block");
    let rows = domains
        .iter()
        .map(|domain| (format!("[{service_name}] {domain}"), domain.to_string()))
        .collect();
    stores
        .managed_domain
        .bulk_create_for_service(service_id, KIDS, rows)
        .await
        .expect("rows");
}

fn sync_over(db: &TestDb, catalog: Arc<dyn ServiceCatalogPort>) -> SyncBlockedServicesUseCase {
    let stores = db.stores();
    SyncBlockedServicesUseCase::new(stores.blocked_service, stores.managed_domain, catalog)
}

/// The custom service `custom_shop` with one `||domain^` rule per domain.
fn custom_shop(domains: &[&str]) -> ServiceDefinition {
    custom("custom_shop", "Shop", domains)
}

/// A custom service with one `||domain^` rule per domain, as
/// `custom_to_definition` writes them.
fn custom(id: &str, name: &str, domains: &[&str]) -> ServiceDefinition {
    ServiceDefinition {
        id: Arc::from(id),
        name: Arc::from(name),
        category_id: Arc::from("custom"),
        category_name: Arc::from("Custom"),
        icon_svg: Arc::from(""),
        rules: domains
            .iter()
            .map(|domain| Arc::from(format!("||{domain}^").as_str()))
            .collect(),
        is_custom: true,
    }
}

/// A `local_dns_server` that answers every A query with `ROUTER_ANSWER` and
/// every other type with no records.
async fn spawn_router() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 1500];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let Ok(req) = Message::from_vec(&buf[..len]) else {
                continue;
            };
            let Some(q) = req.queries.first().cloned() else {
                continue;
            };
            let mut resp = Message::new(req.id, MessageType::Response, OpCode::Query);
            resp.metadata.recursion_desired = req.metadata.recursion_desired;
            resp.metadata.recursion_available = true;
            resp.add_query(q.clone());
            if q.query_type() == WireType::A {
                resp.add_answer(Record::from_rdata(
                    q.name().clone(),
                    300,
                    RData::A(A(ROUTER_ANSWER)),
                ));
            }
            let _ = socket.send_to(&resp.to_vec().unwrap(), peer).await;
        }
    });
    addr
}

/// Every service row as `(id, domain)`, in id order.
async fn stored_service_rows(db: &TestDb) -> Vec<(i64, String)> {
    let mut rows: Vec<(i64, String)> = db
        .stores()
        .managed_domain
        .get_all()
        .await
        .expect("rows")
        .into_iter()
        .filter(|row| row.service_id.is_some())
        .map(|row| (row.id.expect("id"), row.domain.to_string()))
        .collect();
    rows.sort();
    rows
}

backend_tests! {
    async fn test_a_blocked_service_covers_the_subdomains_of_its_rules(db: TestDb) {
        let engine = engine_blocking(&db, &["youtube"]).await;

        assert_eq!(engine.check("youtube.com", None, KIDS), BLOCKED);
        assert_eq!(
            engine.check("www.youtube.com", None, KIDS),
            BLOCKED,
            "||youtube.com^ covers www"
        );
        assert_eq!(
            engine.check("i.ytimg.com", None, KIDS),
            BLOCKED,
            "||ytimg.com^ covers i."
        );
        assert_eq!(
            engine.check("www.youtube.com", None, DEFAULT_GROUP_ID),
            FilterDecision::Allow,
            "the service is blocked for Kids only"
        );
    }

    async fn test_a_dnsrewrite_nxdomain_rule_blocks_its_name(db: TestDb) {
        let engine = engine_blocking(&db, &["icloud_private_relay"]).await;

        assert_eq!(engine.check("mask.icloud.com", None, KIDS), BLOCKED);
        assert_eq!(engine.check("mask-h2.icloud.com", None, KIDS), BLOCKED);
    }

    async fn test_a_single_pipe_rule_blocks_its_exact_name(db: TestDb) {
        let engine = engine_blocking(&db, &["steam"]).await;

        assert_eq!(engine.check("steamcdn-a.akamaihd.net", None, KIDS), BLOCKED);
        assert_eq!(
            engine.check("sub.steamcdn-a.akamaihd.net", None, KIDS),
            FilterDecision::Allow,
            "|x^ names one host, not its subdomains"
        );
    }

    async fn test_a_shared_cdn_apex_stays_exact(db: TestDb) {
        let engine = engine_blocking(&db, &["amazon", "cloudflare"]).await;

        assert_eq!(engine.check("amazon.com", None, KIDS), BLOCKED);
        assert_eq!(engine.check("www.amazon.com", None, KIDS), BLOCKED);
        // Platforms whose subdomains are their customers' sites and mail
        // (Elastic Beanstalk, Amplify, Global Accelerator, AWS China, SES DKIM).
        for apex in [
            "cloudfront.net",
            "cloudflare.net",
            "pages.dev",
            "workers.dev",
            "elasticbeanstalk.com",
            "amplifyapp.com",
            "awsglobalaccelerator.com",
            "amazonses.com",
            "awsapps.cn",
            "awsapps.com.cn",
            "amazonaws.cn",
            "amazonaws.com.cn",
            "amazonaws-china.com",
            "cloudfront.cn",
            "cloudfront-cn.net",
            "cloudfront-test.cn",
        ] {
            assert_eq!(engine.check(apex, None, KIDS), BLOCKED, "{apex}");
            let third_party = format!("site.{apex}");
            assert_eq!(
                engine.check(&third_party, None, KIDS),
                FilterDecision::Allow,
                "{third_party} is any site behind the CDN, and CNAME cloaking checks it"
            );
        }
    }

    async fn test_the_startup_sync_brings_an_old_block_up_to_the_catalog(db: TestDb) {
        seed_kids(&db).await;
        seed_block(&db, "youtube", "YouTube", &["youtube.com", "ytimg.com"]).await;

        let rewritten = sync_over(&db, catalog()).execute().await.expect("sync");

        assert_eq!(rewritten, 1);
        let engine = engine_over(&db).await;
        assert_eq!(engine.check("www.youtube.com", None, KIDS), BLOCKED);
        assert_eq!(engine.check("youtubekids.com", None, KIDS), BLOCKED);
        assert_eq!(
            sync_over(&db, catalog()).execute().await.expect("sync"),
            0,
            "rewritten once"
        );
    }

    async fn test_the_startup_sync_leaves_a_synced_block_alone(db: TestDb) {
        engine_blocking(&db, &["youtube"]).await;
        let before = stored_service_rows(&db).await;

        let rewritten = sync_over(&db, catalog()).execute().await.expect("sync");

        assert_eq!(rewritten, 0);
        assert_eq!(
            stored_service_rows(&db).await,
            before,
            "same rows, same ids"
        );
    }

    /// Service rows are editable in Managed Domains; a start must not undo
    /// what the user did to them while the catalog stayed the same.
    async fn test_the_startup_sync_keeps_a_users_edits_to_service_rows(db: TestDb) {
        engine_blocking(&db, &["youtube"]).await;
        let managed = db.stores().managed_domain;
        let rows = managed.get_all().await.expect("rows");
        let id_of = |domain: &str| {
            rows.iter()
                .find(|row| &*row.domain == domain)
                .and_then(|row| row.id)
                .expect(domain)
        };
        managed
            .delete(id_of("youtubekids.com"))
            .await
            .expect("delete");
        managed
            .update(
                id_of("ytimg.com"),
                ManagedDomainUpdate {
                    enabled: Some(false),
                    ..Default::default()
                },
            )
            .await
            .expect("disable");
        let before = stored_service_rows(&db).await;

        let rewritten = sync_over(&db, catalog()).execute().await.expect("sync");

        assert_eq!(rewritten, 0, "the catalog did not change since the block");
        assert_eq!(
            stored_service_rows(&db).await,
            before,
            "the deleted row stays deleted"
        );
        let ytimg = managed
            .get_all()
            .await
            .expect("rows")
            .into_iter()
            .find(|row| &*row.domain == "ytimg.com")
            .expect("ytimg.com");
        assert!(!ytimg.enabled, "the disabled row stays disabled");
    }

    /// Row names are `[Service] domain` and unique per group, so a custom
    /// service named like a built-in one loses its colliding rows. The sync
    /// must still settle instead of rewriting both at every start.
    async fn test_the_startup_sync_settles_when_two_services_share_a_name(db: TestDb) {
        seed_kids(&db).await;
        let engine = engine_over(&db).await;
        let catalog = catalog();
        catalog.reload_custom(vec![custom("custom_youtube", "YouTube", &["youtube.com"])]);
        let stores = db.stores();
        let block = BlockServiceUseCase::new(
            stores.blocked_service,
            stores.managed_domain,
            stores.group,
            engine as Arc<dyn BlockFilterEnginePort>,
            catalog.clone(),
        );
        for service in ["youtube", "custom_youtube"] {
            block.execute(service, KIDS).await.expect(service);
        }

        sync_over(&db, catalog.clone())
            .execute()
            .await
            .expect("first start");
        let rewritten = sync_over(&db, catalog)
            .execute()
            .await
            .expect("second start");

        assert_eq!(rewritten, 0, "a second start rewrites nothing");
    }

    /// Blocks from before the digest existed are rewritten once; a custom
    /// service's rows come back as typed, and a service the catalog no longer
    /// has keeps its rows.
    async fn test_the_startup_sync_keeps_custom_and_unknown_services_rows(db: TestDb) {
        seed_kids(&db).await;
        seed_block(&db, "custom_shop", "Shop", &["shop.example.test"]).await;
        seed_block(&db, "retired_service", "Retired", &["retired.example.test"]).await;
        let catalog = catalog();
        catalog.reload_custom(vec![custom_shop(&["shop.example.test"])]);

        let rewritten = sync_over(&db, catalog).execute().await.expect("sync");

        assert_eq!(rewritten, 1, "the custom block, which had no digest yet");
        let mut domains: Vec<String> = stored_service_rows(&db)
            .await
            .into_iter()
            .map(|(_, d)| d)
            .collect();
        domains.sort();
        assert_eq!(domains, ["retired.example.test", "shop.example.test"]);
    }

    async fn test_the_startup_sync_rewrites_a_block_whose_catalog_rules_changed(db: TestDb) {
        seed_kids(&db).await;
        let engine = engine_over(&db).await;
        let catalog = catalog();
        catalog.reload_custom(vec![custom_shop(&[
            "shop.example.test",
            "old.example.test",
        ])]);
        let stores = db.stores();
        BlockServiceUseCase::new(
            stores.blocked_service,
            stores.managed_domain,
            stores.group,
            engine as Arc<dyn BlockFilterEnginePort>,
            catalog.clone(),
        )
        .execute("custom_shop", KIDS)
        .await
        .expect("block");
        // The same number of rows, one of them different.
        catalog.reload_custom(vec![custom_shop(&[
            "shop.example.test",
            "new.example.test",
        ])]);

        let rewritten = sync_over(&db, catalog).execute().await.expect("sync");

        assert_eq!(rewritten, 1);
        let mut domains: Vec<String> = stored_service_rows(&db)
            .await
            .into_iter()
            .map(|(_, d)| d)
            .collect();
        domains.sort();
        assert_eq!(domains, ["new.example.test", "shop.example.test"]);
    }

    async fn test_editing_a_blocked_custom_service_blocks_its_new_domains(db: TestDb) {
        seed_kids(&db).await;
        let engine = engine_over(&db).await;
        let stores = db.stores();
        let catalog = catalog();
        let created =
            CreateCustomServiceUseCase::new(stores.custom_service.clone(), catalog.clone())
                .execute("Shop", "Custom", vec!["old.example.test".to_string()])
                .await
                .expect("create");
        BlockServiceUseCase::new(
            stores.blocked_service.clone(),
            stores.managed_domain.clone(),
            stores.group.clone(),
            engine.clone() as Arc<dyn BlockFilterEnginePort>,
            catalog.clone(),
        )
        .execute(&created.service_id, KIDS)
        .await
        .expect("block");
        assert_eq!(engine.check("old.example.test", None, KIDS), BLOCKED);

        UpdateCustomServiceUseCase::new(
            stores.custom_service,
            catalog,
            stores.managed_domain,
            stores.blocked_service,
            engine.clone() as Arc<dyn BlockFilterEnginePort>,
        )
        .execute(
            &created.service_id,
            None,
            None,
            Some(vec!["new.example.test".to_string()]),
        )
        .await
        .expect("edit");

        assert_eq!(engine.check("new.example.test", None, KIDS), BLOCKED);
        assert_eq!(
            engine.check("old.example.test", None, KIDS),
            FilterDecision::Allow
        );
    }

    async fn test_the_public_dns_resolvers_service_blocks_resolver_names_for_its_group(db: TestDb) {
        let engine = engine_blocking(&db, &["public_dns_resolvers"]).await;

        for name in [
            "dns.google",
            "mozilla.cloudflare-dns.com",
            "dns.quad9.net",
            "abc123.dns.nextdns.io",
            "abc123.d.adguard-dns.com",
        ] {
            assert_eq!(engine.check(name, None, KIDS), BLOCKED, "{name}");
            assert_eq!(
                engine.check(name, None, DEFAULT_GROUP_ID),
                FilterDecision::Allow,
                "{name} for another group"
            );
        }
        for site in ["quad9.net", "www.google.com", "my.nextdns.io"] {
            assert_eq!(
                engine.check(site, None, KIDS),
                FilterDecision::Allow,
                "{site} is the provider's site, not its resolver"
            );
        }
    }

    /// Upstream host names are looked up through `local_dns_server` and the
    /// system resolver, never through the filter, so blocking the service in
    /// every group leaves an upstream such as `https://dns.google/dns-query`
    /// resolving.
    async fn test_blocking_public_dns_resolvers_everywhere_leaves_upstream_lookups_alone(
        db: TestDb,
    ) {
        let engine = engine_blocking(&db, &["public_dns_resolvers"]).await;
        let stores = db.stores();
        BlockServiceUseCase::new(
            stores.blocked_service,
            stores.managed_domain,
            stores.group,
            engine.clone() as Arc<dyn BlockFilterEnginePort>,
            catalog(),
        )
        .execute("public_dns_resolvers", DEFAULT_GROUP_ID)
        .await
        .expect("block for the default group");
        assert_eq!(engine.check("dns.google", None, DEFAULT_GROUP_ID), BLOCKED);
        assert_eq!(engine.check("dns.google", None, KIDS), BLOCKED);

        let resolver =
            UpstreamHostResolver::new(Some(spawn_router().await), HardeningOpts::default());
        let resolved = resolver
            .resolve_all("dns.google", 443, Duration::from_secs(5))
            .await
            .expect("the upstream's name still resolves");

        assert_eq!(resolved.addrs, [SocketAddr::from((ROUTER_ANSWER, 443))]);
    }
}
