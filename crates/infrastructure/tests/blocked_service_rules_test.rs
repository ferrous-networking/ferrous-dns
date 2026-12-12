//! Issue #336: what blocking a catalog service puts in force. Its AdGuard
//! rules must block the names they cover for that group only: `||x^` the name
//! and every subdomain, `|x^` the name alone, and a `$dnsrewrite=NXDOMAIN`
//! rule like its base rule. Driven against a migrated database on each backend.

#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use backend::TestDb;
use ferrous_dns_application::ports::{BlockFilterEnginePort, FilterDecision, ServiceCatalogPort};
use ferrous_dns_application::use_cases::BlockServiceUseCase;
use ferrous_dns_domain::BlockSource;
use ferrous_dns_infrastructure::dns::BlockFilterEngine;
use ferrous_dns_infrastructure::schedule::ScheduleStateStore;
use ferrous_dns_infrastructure::service_catalog::{CompositeServiceCatalog, ServiceCatalog};
use std::sync::Arc;

const DEFAULT_GROUP_ID: i64 = 1;
const KIDS: i64 = 2;

const BLOCKED: FilterDecision = FilterDecision::Block(BlockSource::ManagedDomain);

/// The engine, after `services` were blocked for Kids.
async fn engine_blocking(db: &TestDb, services: &[&str]) -> Arc<BlockFilterEngine> {
    db.exec(
        "INSERT INTO groups (id, name, enabled, is_default) VALUES (?, 'Kids', TRUE, FALSE)",
        args![KIDS],
    )
    .await;
    let stores = db.stores();
    let engine = BlockFilterEngine::new(
        stores.block_filter,
        DEFAULT_GROUP_ID,
        Arc::new(ScheduleStateStore::new()),
        true,
    )
    .await
    .expect("build engine");
    let catalog: Arc<dyn ServiceCatalogPort> = Arc::new(CompositeServiceCatalog::new(
        ServiceCatalog::load().expect("embedded catalog"),
    ));
    let block = BlockServiceUseCase::new(
        stores.blocked_service,
        stores.managed_domain,
        stores.group,
        engine.clone() as Arc<dyn BlockFilterEnginePort>,
        catalog,
    );
    for service in services {
        block.execute(service, KIDS).await.expect(service);
    }
    engine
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
}
