//! Issue #336: what blocking a catalog service puts in force. Its AdGuard
//! rules must block the names they cover for that group only: `||x^` the name
//! and every subdomain, `|x^` the name alone, and a `$dnsrewrite=NXDOMAIN`
//! rule like its base rule. A block made before a catalog fix catches up at
//! startup. Driven against a migrated database on each backend.

#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use backend::TestDb;
use ferrous_dns_application::ports::{BlockFilterEnginePort, FilterDecision, ServiceCatalogPort};
use ferrous_dns_application::use_cases::{BlockServiceUseCase, SyncBlockedServicesUseCase};
use ferrous_dns_domain::{BlockSource, ServiceDefinition};
use ferrous_dns_infrastructure::dns::BlockFilterEngine;
use ferrous_dns_infrastructure::schedule::ScheduleStateStore;
use ferrous_dns_infrastructure::service_catalog::{CompositeServiceCatalog, ServiceCatalog};
use std::sync::Arc;

const DEFAULT_GROUP_ID: i64 = 1;
const KIDS: i64 = 2;

const BLOCKED: FilterDecision = FilterDecision::Block(BlockSource::ManagedDomain);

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

/// Every service row as `(id, domain)`, in id order.
async fn service_rows(db: &TestDb) -> Vec<(i64, String)> {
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

        assert_eq!(engine.check("youtube.com", KIDS), BLOCKED);
        assert_eq!(
            engine.check("www.youtube.com", KIDS),
            BLOCKED,
            "||youtube.com^ covers www"
        );
        assert_eq!(
            engine.check("i.ytimg.com", KIDS),
            BLOCKED,
            "||ytimg.com^ covers i."
        );
        assert_eq!(
            engine.check("www.youtube.com", DEFAULT_GROUP_ID),
            FilterDecision::Allow,
            "the service is blocked for Kids only"
        );
    }

    async fn test_a_dnsrewrite_nxdomain_rule_blocks_its_name(db: TestDb) {
        let engine = engine_blocking(&db, &["icloud_private_relay"]).await;

        assert_eq!(engine.check("mask.icloud.com", KIDS), BLOCKED);
        assert_eq!(engine.check("mask-h2.icloud.com", KIDS), BLOCKED);
    }

    async fn test_a_single_pipe_rule_blocks_its_exact_name(db: TestDb) {
        let engine = engine_blocking(&db, &["steam"]).await;

        assert_eq!(engine.check("steamcdn-a.akamaihd.net", KIDS), BLOCKED);
        assert_eq!(
            engine.check("other.akamaihd.net", KIDS),
            FilterDecision::Allow,
            "|x^ names one host, not its CDN"
        );
    }

    async fn test_a_shared_cdn_apex_stays_exact(db: TestDb) {
        let engine = engine_blocking(&db, &["amazon", "cloudflare"]).await;

        assert_eq!(engine.check("amazon.com", KIDS), BLOCKED);
        assert_eq!(engine.check("www.amazon.com", KIDS), BLOCKED);
        for apex in [
            "cloudfront.net",
            "cloudflare.net",
            "pages.dev",
            "workers.dev",
        ] {
            assert_eq!(engine.check(apex, KIDS), BLOCKED, "{apex}");
            let third_party = format!("site.{apex}");
            assert_eq!(
                engine.check(&third_party, KIDS),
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
        assert_eq!(engine.check("www.youtube.com", KIDS), BLOCKED);
        assert_eq!(engine.check("youtubekids.com", KIDS), BLOCKED);
    }

    async fn test_the_startup_sync_leaves_a_synced_block_alone(db: TestDb) {
        engine_blocking(&db, &["youtube"]).await;
        let before = service_rows(&db).await;

        let rewritten = sync_over(&db, catalog()).execute().await.expect("sync");

        assert_eq!(rewritten, 0);
        assert_eq!(service_rows(&db).await, before, "same rows, same ids");
    }

    async fn test_the_startup_sync_keeps_custom_and_unknown_services_rows(db: TestDb) {
        seed_kids(&db).await;
        seed_block(&db, "custom_shop", "Shop", &["shop.example.test"]).await;
        seed_block(&db, "retired_service", "Retired", &["retired.example.test"]).await;
        let catalog = catalog();
        catalog.reload_custom(vec![ServiceDefinition {
            id: Arc::from("custom_shop"),
            name: Arc::from("Shop"),
            category_id: Arc::from("custom"),
            category_name: Arc::from("Custom"),
            icon_svg: Arc::from(""),
            rules: vec![Arc::from("||shop.example.test^")],
            is_custom: true,
        }]);
        let before = service_rows(&db).await;

        let rewritten = sync_over(&db, catalog).execute().await.expect("sync");

        assert_eq!(rewritten, 0);
        assert_eq!(service_rows(&db).await, before);
    }
}
