//! Managed rules scoped to one DNS record type: a deny on AAAA answers only
//! AAAA queries, leaving every other type resolved. Driven against a real
//! migrated database, as the other block-filter tests are.

#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use backend::TestDb;
use ferrous_dns_application::ports::{BlockFilterEnginePort, FilterDecision};
use ferrous_dns_domain::{BlockSource, DomainAction, RecordType, RecordTypeBlockMode};
use ferrous_dns_infrastructure::dns::BlockFilterEngine;
use ferrous_dns_infrastructure::schedule::ScheduleStateStore;
use std::sync::Arc;

const DEFAULT_GROUP_ID: i64 = 1;
const OTHER_GROUP_ID: i64 = 2;

/// A deny rule scoped to `record_type`, answering with `block_mode` (or the
/// NODATA default when `None`).
async fn insert_typed_deny(
    db: &TestDb,
    name: &str,
    domain: &str,
    record_type: &str,
    block_mode: Option<&str>,
    group_id: i64,
) {
    db.exec(
        "INSERT INTO managed_domains
         (name, domain, action, group_id, enabled, created_at, updated_at, record_type, block_mode)
         VALUES (?, ?, 'deny', ?, TRUE, '2026-08-01 00:00:00', '2026-08-01 00:00:00', ?, ?)",
        args![name, domain, group_id, record_type, block_mode],
    )
    .await;
}

async fn insert_typed_allow(db: &TestDb, name: &str, domain: &str, record_type: &str) {
    db.exec(
        "INSERT INTO managed_domains
         (name, domain, action, group_id, enabled, created_at, updated_at, record_type)
         VALUES (?, ?, 'allow', ?, TRUE, '2026-08-01 00:00:00', '2026-08-01 00:00:00', ?)",
        args![name, domain, DEFAULT_GROUP_ID, record_type],
    )
    .await;
}

async fn insert_generic(db: &TestDb, name: &str, domain: &str, action: DomainAction) {
    db.exec(
        "INSERT INTO managed_domains
         (name, domain, action, group_id, enabled, created_at, updated_at)
         VALUES (?, ?, ?, ?, TRUE, '2026-08-01 00:00:00', '2026-08-01 00:00:00')",
        args![name, domain, action.to_str(), DEFAULT_GROUP_ID],
    )
    .await;
}

async fn engine_for(db: &TestDb) -> Arc<BlockFilterEngine> {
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

backend_tests! {
    async fn a_typed_deny_blocks_only_its_record_type(db: TestDb) {
        db.exec(
            "INSERT INTO groups (id, name, enabled, is_default) VALUES (?, 'Kids', TRUE, FALSE)",
            args![OTHER_GROUP_ID],
        )
        .await;
        insert_typed_deny(&db, "no-ipv6", "vpn.example.test", "AAAA", None, DEFAULT_GROUP_ID)
            .await;

        let engine = engine_for(&db).await;

        assert_eq!(
            engine.check("vpn.example.test", Some(RecordType::AAAA), DEFAULT_GROUP_ID),
            FilterDecision::BlockRecordType(RecordTypeBlockMode::NoData),
            "the scoped deny must answer its own type with its default mode"
        );
        assert_eq!(
            engine.check("vpn.example.test", Some(RecordType::A), DEFAULT_GROUP_ID),
            FilterDecision::Allow,
            "A must still resolve: the rule names AAAA only"
        );
        assert_eq!(
            engine.check("vpn.example.test", None, DEFAULT_GROUP_ID),
            FilterDecision::Allow,
            "a type-agnostic check must not see a typed rule"
        );
    }

    async fn a_typed_deny_answers_with_its_configured_mode(db: TestDb) {
        insert_typed_deny(
            &db,
            "no-ipv6-nodata",
            "vpn.example.test",
            "AAAA",
            Some("nodata"),
            DEFAULT_GROUP_ID,
        )
        .await;

        let engine = engine_for(&db).await;

        assert_eq!(
            engine.check("vpn.example.test", Some(RecordType::AAAA), DEFAULT_GROUP_ID),
            FilterDecision::BlockRecordType(RecordTypeBlockMode::NoData)
        );
    }

    async fn a_typed_deny_answers_nxdomain_when_configured(db: TestDb) {
        insert_typed_deny(
            &db,
            "no-ipv6-nxdomain",
            "vpn.example.test",
            "AAAA",
            Some("nxdomain"),
            DEFAULT_GROUP_ID,
        )
        .await;

        let engine = engine_for(&db).await;

        assert_eq!(
            engine.check("vpn.example.test", Some(RecordType::AAAA), DEFAULT_GROUP_ID),
            FilterDecision::BlockRecordType(RecordTypeBlockMode::Nxdomain),
            "an explicitly configured NXDOMAIN mode must survive"
        );
    }

    async fn a_typed_deny_wildcard_covers_subdomains_only(db: TestDb) {
        insert_typed_deny(
            &db,
            "wild",
            "*.example.test",
            "AAAA",
            None,
            DEFAULT_GROUP_ID,
        )
        .await;

        let engine = engine_for(&db).await;

        assert_eq!(
            engine.check("host.example.test", Some(RecordType::AAAA), DEFAULT_GROUP_ID),
            FilterDecision::BlockRecordType(RecordTypeBlockMode::NoData)
        );
        assert_eq!(
            engine.check("example.test", Some(RecordType::AAAA), DEFAULT_GROUP_ID),
            FilterDecision::Allow,
            "a *.x rule names subdomains of x, not x itself"
        );
        assert_eq!(
            engine.check("host.example.test", Some(RecordType::A), DEFAULT_GROUP_ID),
            FilterDecision::Allow
        );
    }

    async fn a_typed_deny_outranks_a_generic_allow(db: TestDb) {
        insert_generic(
            &db,
            "allow-all",
            "vpn.example.test",
            DomainAction::Allow,
        )
        .await;
        insert_typed_deny(
            &db,
            "no-ipv6",
            "vpn.example.test",
            "AAAA",
            None,
            DEFAULT_GROUP_ID,
        )
        .await;

        let engine = engine_for(&db).await;

        assert_eq!(
            engine.check("vpn.example.test", Some(RecordType::AAAA), DEFAULT_GROUP_ID),
            FilterDecision::BlockRecordType(RecordTypeBlockMode::NoData),
            "the scoped deny must win over the generic allow for its type"
        );
        assert_eq!(
            engine.check("vpn.example.test", Some(RecordType::A), DEFAULT_GROUP_ID),
            FilterDecision::ExplicitAllow,
            "every other type keeps the generic allow"
        );
    }

    async fn a_typed_allow_outranks_a_generic_deny(db: TestDb) {
        insert_generic(&db, "block-all", "vpn.example.test", DomainAction::Deny).await;
        insert_typed_allow(&db, "allow-ipv6", "vpn.example.test", "AAAA").await;

        let engine = engine_for(&db).await;

        assert_eq!(
            engine.check("vpn.example.test", Some(RecordType::AAAA), DEFAULT_GROUP_ID),
            FilterDecision::ExplicitAllow,
            "the scoped allow must win over the generic deny for its type"
        );
        assert_eq!(
            engine.check("vpn.example.test", Some(RecordType::A), DEFAULT_GROUP_ID),
            FilterDecision::Block(BlockSource::ManagedDomain),
            "every other type keeps the generic deny"
        );
    }

    async fn typed_rules_stay_in_their_group(db: TestDb) {
        db.exec(
            "INSERT INTO groups (id, name, enabled, is_default) VALUES (?, 'Kids', TRUE, FALSE)",
            args![OTHER_GROUP_ID],
        )
        .await;
        insert_typed_deny(&db, "no-ipv6", "vpn.example.test", "AAAA", None, OTHER_GROUP_ID)
            .await;

        let engine = engine_for(&db).await;

        assert_eq!(
            engine.check("vpn.example.test", Some(RecordType::AAAA), OTHER_GROUP_ID),
            FilterDecision::BlockRecordType(RecordTypeBlockMode::NoData)
        );
        assert_eq!(
            engine.check("vpn.example.test", Some(RecordType::AAAA), DEFAULT_GROUP_ID),
            FilterDecision::Allow,
            "the default group holds no rule for the domain"
        );
    }

    async fn a_generic_deny_is_unaffected_by_typed_rules(db: TestDb) {
        insert_typed_deny(&db, "no-ipv6", "vpn.example.test", "AAAA", None, DEFAULT_GROUP_ID)
            .await;
        insert_generic(&db, "block-all", "other.example.test", DomainAction::Deny).await;

        let engine = engine_for(&db).await;

        assert_eq!(
            engine.check("other.example.test", Some(RecordType::AAAA), DEFAULT_GROUP_ID),
            FilterDecision::Block(BlockSource::ManagedDomain),
            "a generic deny still blocks every type of its domain"
        );
    }
}
