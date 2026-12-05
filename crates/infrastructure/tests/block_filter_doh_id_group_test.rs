//! Integration tests for DoH Client ID group resolution and registration lookup
//! in `BlockFilterEngine` against a migrated database on each backend.

#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use backend::TestDb;
use ferrous_dns_application::ports::BlockFilterEnginePort;
use ferrous_dns_infrastructure::dns::BlockFilterEngine;
use ferrous_dns_infrastructure::schedule::ScheduleStateStore;
use std::net::IpAddr;
use std::sync::Arc;

const DEFAULT_GROUP_ID: i64 = 1;

backend_tests! {
    async fn doh_id_precedence_and_reload_on_real_engine(db: TestDb) {
        // Seed three additional groups: Adults (2), Subnet (3) and Kids (4), all enabled.
        db.exec(
            "INSERT INTO groups (id, name, enabled, is_default) VALUES
         (2, 'Adults', TRUE, FALSE),
         (3, 'SubnetGroup', TRUE, FALSE),
         (4, 'Kids', TRUE, FALSE)",
            args![],
        )
        .await;

        // Assign 10.0.0.50 to Adults (2) and 10.0.0.0/24 to SubnetGroup (3).
        db.exec(
            "INSERT INTO clients (ip_address, group_id) VALUES ('10.0.0.50', 2)",
            args![],
        )
        .await;
        db.exec(
            "INSERT INTO client_subnets (subnet_cidr, group_id) VALUES ('10.0.0.0/24', 3)",
            args![],
        )
        .await;

        // Register 'kids-tablet' in Kids (group 4).
        db.exec(
            "INSERT INTO doh_ids (name, client_id, group_id) VALUES ('Kids Tablet', 'kids-tablet', 4)",
            args![],
        )
        .await;

        let engine = BlockFilterEngine::new(
            db.stores().block_filter,
            DEFAULT_GROUP_ID,
            Arc::new(ScheduleStateStore::new()),
            true,
        )
        .await
        .expect("build engine");

        let client_ip: IpAddr = "10.0.0.50".parse().unwrap();
        let subnet_ip: IpAddr = "10.0.0.99".parse().unwrap();
        let other_ip: IpAddr = "192.168.1.10".parse().unwrap();

        // Registration checks.
        assert!(engine.is_doh_id_registered("kids-tablet"));
        assert!(!engine.is_doh_id_registered("unknown-device"));

        // 1. Registered DoH ID wins over explicit IP group, subnet group, and default group.
        assert_eq!(
            engine.resolve_group_for_request(client_ip, Some("kids-tablet")),
            4
        );
        assert_eq!(
            engine.resolve_group_for_request(subnet_ip, Some("kids-tablet")),
            4
        );
        assert_eq!(
            engine.resolve_group_for_request(other_ip, Some("kids-tablet")),
            4
        );

        // 2. Unregistered DoH ID falls back to IP -> Subnet -> Default.
        assert_eq!(
            engine.resolve_group_for_request(client_ip, Some("unknown-device")),
            2
        );
        assert_eq!(
            engine.resolve_group_for_request(subnet_ip, Some("unknown-device")),
            3
        );
        assert_eq!(
            engine.resolve_group_for_request(other_ip, Some("unknown-device")),
            DEFAULT_GROUP_ID
        );

        // 3. No DoH ID uses IP -> Subnet -> Default.
        assert_eq!(engine.resolve_group_for_request(client_ip, None), 2);
        assert_eq!(engine.resolve_group_for_request(subnet_ip, None), 3);
        assert_eq!(
            engine.resolve_group_for_request(other_ip, None),
            DEFAULT_GROUP_ID
        );

        // 4. Reload swaps in updated DoH ID mappings atomically.
        db.exec(
            "UPDATE doh_ids SET group_id = 3 WHERE client_id = 'kids-tablet'",
            args![],
        )
        .await;
        engine
            .load_client_groups()
            .await
            .expect("reload client groups");
        assert_eq!(
            engine.resolve_group_for_request(client_ip, Some("kids-tablet")),
            3
        );
    }
}
