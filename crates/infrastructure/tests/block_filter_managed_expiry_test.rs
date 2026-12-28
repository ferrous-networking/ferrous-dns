//! A managed domain past its expiry stops applying at the next compile, even
//! before the expiry job deletes it. Driven against a real migrated database.

#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use backend::TestDb;
use ferrous_dns_application::ports::{BlockFilterEnginePort, FilterDecision};
use ferrous_dns_domain::BlockSource;
use ferrous_dns_infrastructure::dns::BlockFilterEngine;
use ferrous_dns_infrastructure::schedule::ScheduleStateStore;
use jiff::Timestamp;
use std::sync::Arc;

const DEFAULT_GROUP_ID: i64 = 1;

backend_tests! {
    async fn test_an_expired_managed_domain_is_not_compiled(db: TestDb) {
        for (name, domain, expires_at) in [
            (
                "expired",
                "expired.example.test",
                Some("2000-01-01T00:00:00Z"),
            ),
            (
                "current",
                "current.example.test",
                Some("2999-01-01T00:00:00Z"),
            ),
            ("permanent", "permanent.example.test", None),
        ] {
            db.exec(
                "INSERT INTO managed_domains
                 (name, domain, action, group_id, enabled, created_at, updated_at, expires_at)
             VALUES (?, ?, 'deny', ?, TRUE, '2026-08-01 00:00:00', '2026-08-01 00:00:00', ?)",
                args![
                    name,
                    domain,
                    DEFAULT_GROUP_ID,
                    expires_at.map(|at| at.parse::<Timestamp>().unwrap()),
                ],
            )
            .await;
        }

        let engine = BlockFilterEngine::new(
            db.stores().block_filter,
            DEFAULT_GROUP_ID,
            Arc::new(ScheduleStateStore::new()),
            true,
        )
        .await
        .expect("build engine");
        engine.reload().await.expect("compile block index");

        assert_eq!(
            engine.check("expired.example.test", None, DEFAULT_GROUP_ID),
            FilterDecision::Allow
        );
        for domain in ["current.example.test", "permanent.example.test"] {
            assert_eq!(
                engine.check(domain, None, DEFAULT_GROUP_ID),
                FilterDecision::Block(BlockSource::ManagedDomain),
                "{domain}"
            );
        }
    }
}
