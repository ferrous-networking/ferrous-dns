#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use backend::TestDb;
use jiff::{civil::DateTime, tz::TimeZone, SignedDuration, Timestamp};

use ferrous_dns_application::ports::{
    BulkManagedDomain, CreateManyOutcome, GroupSaveUpdate, GroupSaveWrites,
    ManagedDomainRepository, ManagedDomainUpdate, NewManagedDomain,
};
use ferrous_dns_domain::config::DatabaseConfig;
use ferrous_dns_domain::{DomainAction, DomainError, ManagedDomain, RecordType};
use ferrous_dns_infrastructure::persistence::sqlite::database::{
    create_query_log_pool, create_write_pool,
};
use ferrous_dns_infrastructure::persistence::sqlite::managed_domain_repository::SqliteManagedDomainRepository;
use sqlx::SqlitePool;
use std::time::Duration;

/// An enabled, permanent rule in the default group, with no comment.
fn new_domain(name: &str, domain: &str, action: DomainAction) -> NewManagedDomain {
    NewManagedDomain {
        name: name.to_string(),
        domain: domain.to_string(),
        action,
        group_id: 1,
        comment: None,
        enabled: true,
        expires_in: None,
        record_type: None,
        block_mode: None,
    }
}

async fn create(
    repo: &dyn ManagedDomainRepository,
    name: &str,
    action: DomainAction,
    enabled: bool,
) -> ManagedDomain {
    repo.create(NewManagedDomain {
        enabled,
        ..new_domain(name, "ads.example.com", action)
    })
    .await
    .unwrap()
}

/// `rule` with no fallback name.
fn bulk(rule: NewManagedDomain) -> BulkManagedDomain {
    BulkManagedDomain {
        rule,
        fallback_name: None,
    }
}

/// A rule named after its domain, falling back to `"<domain> (<action>)"`.
fn bulk_named_after(domain: &str, action: DomainAction) -> BulkManagedDomain {
    BulkManagedDomain {
        rule: new_domain(domain, domain, action),
        fallback_name: Some(ManagedDomain::fallback_name(domain, action)),
    }
}

fn created(outcome: &CreateManyOutcome) -> &ManagedDomain {
    match outcome {
        CreateManyOutcome::Created(rule) => rule,
        other => panic!("expected a created rule, got {other:?}"),
    }
}

/// The production layout: the write pool and the query log pool on one WAL
/// file.
async fn file_pools() -> (SqlitePool, SqlitePool, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}", dir.path().join("ferrous.db").display());
    let config = DatabaseConfig::default();
    let write = create_write_pool(&url, &config).await.unwrap();
    let query_log = create_query_log_pool(&url, &config).await.unwrap();
    (write, query_log, dir)
}

/// Holds the write lock on another connection, as the query log writer
/// does, for 300 ms.
async fn hold_write_lock(query_log: &SqlitePool) -> tokio::task::JoinHandle<()> {
    let mut conn = query_log.acquire().await.unwrap().detach();
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut conn)
        .await
        .unwrap();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        sqlx::query("COMMIT").execute(&mut conn).await.unwrap();
    })
}

#[tokio::test]
async fn test_create_many_waits_for_a_concurrent_writer() {
    let (write, query_log, _dir) = file_pools().await;
    let repo = SqliteManagedDomainRepository::new(write);
    let holder = hold_write_lock(&query_log).await;

    let result = repo
        .create_many(vec![bulk_named_after("a.com", DomainAction::Deny)])
        .await;
    holder.await.unwrap();

    assert!(result.is_ok(), "{result:?}");
}

backend_tests! {
    async fn test_create_and_get_by_id(db: TestDb) {
        let repo = db.stores().managed_domain;

        let domain = repo
            .create(NewManagedDomain {
                comment: Some("Block ads".to_string()),
                ..new_domain("Block Ads", "ads.example.com", DomainAction::Deny)
            })
            .await
            .unwrap();

        assert_eq!(domain.name.as_ref(), "Block Ads");
        assert_eq!(domain.domain.as_ref(), "ads.example.com");
        assert_eq!(domain.action, DomainAction::Deny);
        assert_eq!(domain.group_id, 1);
        assert_eq!(domain.comment.as_deref(), Some("Block ads"));
        assert!(domain.enabled);
        assert!(domain.service_id.is_none());
        assert!(domain.expires_at.is_none());

        let fetched = repo.get_by_id(domain.id.unwrap()).await.unwrap().unwrap();
        assert_eq!(fetched.name.as_ref(), "Block Ads");
        assert_eq!(fetched.action, DomainAction::Deny);
    }

    async fn test_create_with_expiry_stores_expires_at(db: TestDb) {
        let repo = db.stores().managed_domain;
        let before = Timestamp::now() + SignedDuration::from_secs(59 * 60);

        let domain = repo
            .create(NewManagedDomain {
                expires_in: Some(Duration::from_secs(3600)),
                ..new_domain("Temporary", "ads.example.com", DomainAction::Allow)
            })
            .await
            .unwrap();

        let expires_at = domain.expires_at.clone().expect("expiry stored");
        let parsed = DateTime::strptime("%Y-%m-%d %H:%M:%S", &expires_at)
            .unwrap()
            .to_zoned_datetime(TimeZone::UTC)
            .unwrap()
            .timestamp();
        assert!(parsed > before, "{expires_at} is not about an hour away");
        assert!(parsed <= Timestamp::now() + SignedDuration::from_secs(61 * 60));

        let fetched = repo.get_by_id(domain.id.unwrap()).await.unwrap().unwrap();
        assert_eq!(fetched.expires_at, Some(expires_at));
    }

    async fn test_delete_expired_removes_only_rules_past_their_expiry(db: TestDb) {
        let repo = db.stores().managed_domain;
        let permanent = repo
            .create(new_domain("Permanent", "permanent.example.com", DomainAction::Allow))
            .await
            .unwrap();
        let future = repo
            .create(NewManagedDomain {
                expires_in: Some(Duration::from_secs(3600)),
                ..new_domain("Future", "future.example.com", DomainAction::Allow)
            })
            .await
            .unwrap();
        let past = repo
            .create(new_domain("Past", "past.example.com", DomainAction::Allow))
            .await
            .unwrap();
        db.exec(
            "UPDATE managed_domains SET expires_at = '2000-01-01 00:00:00' WHERE id = ?",
            args![past.id],
        )
        .await;

        assert_eq!(repo.delete_expired().await.unwrap(), 1);

        let ids: Vec<Option<i64>> = repo
            .get_all()
            .await
            .unwrap()
            .into_iter()
            .map(|d| d.id)
            .collect();
        assert_eq!(ids, vec![future.id, permanent.id]);
        assert_eq!(repo.delete_expired().await.unwrap(), 0);
    }

    async fn test_create_allow_disabled_round_trips(db: TestDb) {
        let repo = db.stores().managed_domain;

        let id = create(repo.as_ref(), "Allow Company", DomainAction::Allow, false)
            .await
            .id
            .unwrap();

        let fetched = repo.get_by_id(id).await.unwrap().unwrap();
        assert_eq!(fetched.action, DomainAction::Allow);
        assert!(!fetched.enabled);
        assert!(fetched.comment.is_none());
    }

    async fn test_create_duplicate_name_fails(db: TestDb) {
        let repo = db.stores().managed_domain;
        create(repo.as_ref(), "Duplicate", DomainAction::Deny, true).await;

        // The same name on a different domain is a second domain of one rule.
        let second = repo
            .create(new_domain(
                "Duplicate",
                "tracker.example.com",
                DomainAction::Deny,
            ))
            .await;
        assert!(second.is_ok(), "got {second:?}");

        // The same name on the same domain is one rule written twice.
        let result = repo
            .create(new_domain(
                "Duplicate",
                "ads.example.com",
                DomainAction::Deny,
            ))
            .await;

        assert!(
            matches!(result, Err(DomainError::AlreadyExists(_))),
            "got {result:?}"
        );
    }

    async fn test_create_missing_group_returns_group_not_found(db: TestDb) {
        let repo = db.stores().managed_domain;

        let result = repo
            .create(NewManagedDomain {
                group_id: 999,
                ..new_domain("Orphan", "ads.example.com", DomainAction::Deny)
            })
            .await;

        assert!(
            matches!(result, Err(DomainError::GroupNotFound(999))),
            "got {result:?}"
        );
    }

    async fn test_get_by_id_not_found(db: TestDb) {
        let repo = db.stores().managed_domain;

        assert!(repo.get_by_id(999).await.unwrap().is_none());
    }

    async fn test_get_all_ordered_by_name(db: TestDb) {
        let repo = db.stores().managed_domain;
        repo.create(new_domain("Zebra Domain", "zebra.example.com", DomainAction::Deny))
            .await
            .unwrap();
        repo.create(new_domain("Alpha Domain", "alpha.example.com", DomainAction::Allow))
            .await
            .unwrap();
        repo.create(new_domain("Middle Domain", "middle.example.com", DomainAction::Deny))
            .await
            .unwrap();

        let names: Vec<String> = repo
            .get_all()
            .await
            .unwrap()
            .into_iter()
            .map(|d| d.name.to_string())
            .collect();

        assert_eq!(names, vec!["Alpha Domain", "Middle Domain", "Zebra Domain"]);
    }

    async fn test_get_all_paged_reports_total(db: TestDb) {
        let repo = db.stores().managed_domain;
        for (name, domain) in [
            ("a", "a.example.com"),
            ("b", "b.example.com"),
            ("c", "c.example.com"),
        ] {
            repo.create(new_domain(name, domain, DomainAction::Deny))
                .await
                .unwrap();
        }

        let (page, total) = repo.get_all_paged(2, 1, None).await.unwrap();

        assert_eq!(total, 3);
        let names: Vec<&str> = page.iter().map(|d| d.name.as_ref()).collect();
        assert_eq!(names, vec!["b", "c"]);
    }

    async fn test_get_all_paged_search_filters_total_and_page(db: TestDb) {
        let repo = db.stores().managed_domain;
        for (name, domain) in [
            ("Alpha", "ads.example.com"),
            ("Bravo", "tracker.example.net"),
            ("Charlie", "cdn.other.org"),
            ("Delta", "pixel.EXAMPLE.io"),
        ] {
            repo.create(new_domain(name, domain, DomainAction::Deny))
                .await
                .unwrap();
        }

        let (page, total) = repo.get_all_paged(2, 1, Some("example")).await.unwrap();

        assert_eq!(total, 3);
        let names: Vec<&str> = page.iter().map(|d| d.name.as_ref()).collect();
        assert_eq!(names, vec!["Bravo", "Delta"]);
    }

    async fn test_get_all_paged_orders_name_ties_by_group(db: TestDb) {
        let repo = db.stores().managed_domain;
        db.exec("INSERT INTO groups (id, name) VALUES (2, 'Kids')", args![])
            .await;
        for group_id in [2, 1] {
            repo.create(NewManagedDomain {
                group_id,
                ..new_domain("Shared", "ads.example.com", DomainAction::Deny)
            })
            .await
            .unwrap();
        }

        let (first, _) = repo.get_all_paged(1, 0, None).await.unwrap();
        let (second, _) = repo.get_all_paged(1, 1, None).await.unwrap();

        assert_eq!(first[0].group_id, 1);
        assert_eq!(second[0].group_id, 2);
    }

    async fn test_get_groups_paged_search_returns_every_rule_of_a_group(db: TestDb) {
        let repo = db.stores().managed_domain;
        repo.create(new_domain("Shop", "ads.example.com", DomainAction::Deny))
            .await
            .unwrap();
        repo.create(new_domain("Shop", "track.example.com", DomainAction::Deny))
            .await
            .unwrap();
        repo.create(new_domain("Other", "ads.other.org", DomainAction::Deny))
            .await
            .unwrap();

        let (page, total) = repo.get_groups_paged(100, 0, Some("ads.example")).await.unwrap();

        assert_eq!(total, 1);
        let group = &page[0];
        assert_eq!(group.name, "Shop");
        assert_eq!(group.rule_count, 2);
        assert_eq!(group.domains, vec!["ads.example.com", "track.example.com"]);
    }

    async fn test_update_name_keeps_other_fields(db: TestDb) {
        let repo = db.stores().managed_domain;
        let id = repo
            .create(NewManagedDomain {
                comment: Some("note".to_string()),
                enabled: false,
                ..new_domain("Original Name", "ads.example.com", DomainAction::Allow)
            })
            .await
            .unwrap()
            .id
            .unwrap();

        let updated = repo
            .update(
                id,
                ManagedDomainUpdate {
                    name: Some("New Name".to_string()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        assert_eq!(updated.name.as_ref(), "New Name");
        assert_eq!(updated.domain.as_ref(), "ads.example.com");
        assert_eq!(updated.action, DomainAction::Allow);
        assert_eq!(updated.comment.as_deref(), Some("note"));
        assert!(!updated.enabled);
    }

    async fn test_update_action_and_enabled(db: TestDb) {
        let repo = db.stores().managed_domain;
        let id = create(repo.as_ref(), "Toggle", DomainAction::Deny, true)
            .await
            .id
            .unwrap();

        repo.update(
            id,
            ManagedDomainUpdate {
                action: Some(DomainAction::Allow),
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let stored = repo.get_by_id(id).await.unwrap().unwrap();
        assert_eq!(stored.action, DomainAction::Allow);
        assert!(!stored.enabled);
    }

    async fn test_update_not_found(db: TestDb) {
        let repo = db.stores().managed_domain;

        let result = repo
            .update(
                999,
                ManagedDomainUpdate {
                    name: Some("New".to_string()),
                    ..Default::default()
                },
            )
            .await;

        assert!(
            matches!(result, Err(DomainError::ManagedDomainNotFound(999))),
            "got {result:?}"
        );
    }

    async fn test_update_to_missing_group_returns_group_not_found(db: TestDb) {
        let repo = db.stores().managed_domain;
        let id = create(repo.as_ref(), "Move", DomainAction::Deny, true)
            .await
            .id
            .unwrap();

        let result = repo
            .update(
                id,
                ManagedDomainUpdate {
                    group_id: Some(999),
                    ..Default::default()
                },
            )
            .await;

        assert!(
            matches!(result, Err(DomainError::GroupNotFound(999))),
            "got {result:?}"
        );
    }

    async fn test_delete_success(db: TestDb) {
        let repo = db.stores().managed_domain;
        let id = create(repo.as_ref(), "To Delete", DomainAction::Deny, true)
            .await
            .id
            .unwrap();

        repo.delete(id).await.unwrap();

        assert!(repo.get_by_id(id).await.unwrap().is_none());
    }

    async fn test_delete_not_found(db: TestDb) {
        let repo = db.stores().managed_domain;

        let result = repo.delete(999).await;

        assert!(
            matches!(result, Err(DomainError::ManagedDomainNotFound(999))),
            "got {result:?}"
        );
    }

    async fn test_bulk_create_for_service_is_idempotent(db: TestDb) {
        let repo = db.stores().managed_domain;
        let rules = || {
            vec![
                ("[Svc] a.example".to_string(), "a.example".to_string()),
                ("[Svc] b.example".to_string(), "b.example".to_string()),
            ]
        };

        assert_eq!(
            repo.bulk_create_for_service("svc", 1, rules())
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            repo.bulk_create_for_service("svc", 1, rules())
                .await
                .unwrap(),
            0
        );

        let all = repo.get_all().await.unwrap();
        assert_eq!(all.len(), 2);
        assert!(all.iter().all(|d| d.service_id.as_deref() == Some("svc")
            && d.action == DomainAction::Deny
            && d.enabled));
    }

    async fn test_delete_by_service_scopes_to_group(db: TestDb) {
        let repo = db.stores().managed_domain;
        db.exec("INSERT INTO groups (id, name) VALUES (2, 'Kids')", args![])
            .await;
        repo.bulk_create_for_service(
            "svc",
            1,
            vec![("[Svc] g1".to_string(), "a.example".to_string())],
        )
        .await
        .unwrap();
        repo.bulk_create_for_service(
            "svc",
            2,
            vec![("[Svc] g2".to_string(), "a.example".to_string())],
        )
        .await
        .unwrap();

        assert_eq!(repo.delete_by_service("svc", 1).await.unwrap(), 1);
        assert_eq!(repo.delete_all_by_service("svc").await.unwrap(), 1);
        assert!(repo.get_all().await.unwrap().is_empty());
    }

    async fn test_create_many_inserts_every_row(db: TestDb) {
        let repo = db.stores().managed_domain;

        let outcomes = repo
            .create_many(vec![
                bulk(new_domain("a.com", "a.com", DomainAction::Allow)),
                bulk(new_domain("*.b.com", "*.b.com", DomainAction::Deny)),
            ])
            .await
            .unwrap();

        assert_eq!(created(&outcomes[0]).domain.as_ref(), "a.com");
        assert_eq!(created(&outcomes[1]).action, DomainAction::Deny);
        assert!(created(&outcomes[0]).id.is_some());
        assert_eq!(repo.get_all().await.unwrap().len(), 2);
    }

    async fn test_create_many_reports_same_domain_group_action_as_already_present(db: TestDb) {
        let repo = db.stores().managed_domain;
        repo.create(new_domain("Shop", "shop.com", DomainAction::Allow))
            .await
            .unwrap();

        let outcomes = repo
            .create_many(vec![bulk_named_after("shop.com", DomainAction::Allow)])
            .await
            .unwrap();

        assert!(
            matches!(outcomes[0], CreateManyOutcome::AlreadyPresent),
            "{outcomes:?}"
        );
        assert_eq!(repo.get_all().await.unwrap().len(), 1);
    }

    async fn test_create_many_matches_a_legacy_uppercase_rule_as_already_present(db: TestDb) {
        let repo = db.stores().managed_domain;
        repo.create(new_domain("Legacy", "Shop.COM", DomainAction::Allow))
            .await
            .unwrap();

        let outcomes = repo
            .create_many(vec![bulk_named_after("shop.com", DomainAction::Allow)])
            .await
            .unwrap();

        assert!(
            matches!(outcomes[0], CreateManyOutcome::AlreadyPresent),
            "{outcomes:?}"
        );
    }

    async fn test_create_many_does_not_count_a_temporary_rule(db: TestDb) {
        let repo = db.stores().managed_domain;
        repo.create(NewManagedDomain {
            expires_in: Some(Duration::from_secs(3600)),
            ..new_domain("qlog-allow-for-a.com", "a.com", DomainAction::Allow)
        })
        .await
        .unwrap();

        let outcomes = repo
            .create_many(vec![bulk_named_after("a.com", DomainAction::Allow)])
            .await
            .unwrap();

        assert!(created(&outcomes[0]).expires_at.is_none());
    }

    async fn test_create_many_adds_a_typed_allow_beside_a_typed_deny(db: TestDb) {
        let repo = db.stores().managed_domain;
        repo.create(NewManagedDomain {
            record_type: Some(RecordType::AAAA),
            ..new_domain("Off", "b.com", DomainAction::Deny)
        })
        .await
        .unwrap();

        // The unique key is scoped to the action, so a bulk allow for the same
        // domain and type lands beside the deny; the engine checks an allow
        // before a deny, so the allow decides.
        let outcomes = repo
            .create_many(vec![BulkManagedDomain {
                rule: NewManagedDomain {
                    record_type: Some(RecordType::AAAA),
                    ..new_domain("b.com", "b.com", DomainAction::Allow)
                },
                fallback_name: Some("b.com (allow)".to_string()),
            }])
            .await
            .unwrap();

        let rule = created(&outcomes[0]);
        assert_eq!(rule.name.as_ref(), "b.com");
        assert_eq!(rule.action, DomainAction::Allow);
        assert_eq!(rule.record_type, Some(RecordType::AAAA));
        assert_eq!(repo.get_all().await.unwrap().len(), 2);
    }

    async fn test_create_many_treats_a_repeat_in_the_batch_as_already_present(db: TestDb) {
        let repo = db.stores().managed_domain;

        let outcomes = repo
            .create_many(vec![
                bulk_named_after("a.com", DomainAction::Allow),
                bulk_named_after("a.com", DomainAction::Allow),
            ])
            .await
            .unwrap();

        created(&outcomes[0]);
        assert!(
            matches!(outcomes[1], CreateManyOutcome::AlreadyPresent),
            "{outcomes:?}"
        );
        assert_eq!(repo.get_all().await.unwrap().len(), 1);
    }

    async fn test_create_many_adds_the_opposite_action(db: TestDb) {
        let repo = db.stores().managed_domain;
        repo.create(new_domain("Ads", "ads.com", DomainAction::Deny))
            .await
            .unwrap();

        let outcomes = repo
            .create_many(vec![bulk_named_after("ads.com", DomainAction::Allow)])
            .await
            .unwrap();

        let rule = created(&outcomes[0]);
        assert_eq!(rule.name.as_ref(), "ads.com");
        assert_eq!(rule.action, DomainAction::Allow);
    }

    async fn test_create_many_checks_presence_per_group(db: TestDb) {
        let repo = db.stores().managed_domain;
        db.exec("INSERT INTO groups (id, name) VALUES (2, 'Kids')", args![])
            .await;
        repo.create(new_domain("Shop", "shop.com", DomainAction::Allow))
            .await
            .unwrap();
        let mut kids = bulk_named_after("shop.com", DomainAction::Allow);
        kids.rule.group_id = 2;

        let outcomes = repo.create_many(vec![kids]).await.unwrap();

        assert_eq!(created(&outcomes[0]).group_id, 2);
    }

    async fn test_create_many_uses_the_fallback_name_when_the_name_is_taken(db: TestDb) {
        let repo = db.stores().managed_domain;
        // A typed rule holds the name both.com and the AAAA slot of its domain.
        repo.create(NewManagedDomain {
            record_type: Some(RecordType::AAAA),
            ..new_domain("both.com", "both.com", DomainAction::Deny)
        })
        .await
        .unwrap();

        // The type-agnostic bulk rule clashes on the name, so it takes its
        // fallback name, whose domain-and-type slot is still free.
        let outcomes = repo
            .create_many(vec![bulk_named_after("both.com", DomainAction::Allow)])
            .await
            .unwrap();

        let rule = created(&outcomes[0]);
        assert_eq!(rule.name.as_ref(), "both.com (allow)");
        assert_eq!(rule.domain.as_ref(), "both.com");
        assert!(rule.record_type.is_none());
        assert_eq!(repo.get_all().await.unwrap().len(), 2);
    }

    async fn test_create_many_reports_name_taken_when_the_name_is_held(db: TestDb) {
        let repo = db.stores().managed_domain;
        // A typed rule holds the name both.com for its domain.
        repo.create(NewManagedDomain {
            record_type: Some(RecordType::AAAA),
            ..new_domain("both.com", "both.com", DomainAction::Deny)
        })
        .await
        .unwrap();

        // The action-scoped index would let the allow beside the deny, but this
        // entry has no fallback name and the name itself is taken, so the name
        // key ends it.
        let outcomes = repo
            .create_many(vec![bulk(NewManagedDomain {
                record_type: Some(RecordType::AAAA),
                ..new_domain("both.com", "both.com", DomainAction::Allow)
            })])
            .await
            .unwrap();

        match &outcomes[0] {
            CreateManyOutcome::NameTaken(names) => {
                assert_eq!(names, &["both.com"], "no fallback name to try");
            }
            other => panic!("expected a name clash, got {other:?}"),
        }
        assert_eq!(repo.get_all().await.unwrap().len(), 1);
    }

    async fn test_create_many_keeps_comment_enabled_and_expiry(db: TestDb) {
        let repo = db.stores().managed_domain;

        let outcomes = repo
            .create_many(vec![bulk(NewManagedDomain {
                comment: Some("bulk import".to_string()),
                enabled: false,
                expires_in: Some(Duration::from_secs(3600)),
                ..new_domain("a.com", "a.com", DomainAction::Allow)
            })])
            .await
            .unwrap();

        let stored = repo
            .get_by_id(created(&outcomes[0]).id.unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.comment.as_deref(), Some("bulk import"));
        assert!(!stored.enabled);
        assert!(stored.expires_at.is_some());
    }

    async fn test_create_many_unknown_group_writes_nothing(db: TestDb) {
        let repo = db.stores().managed_domain;

        let result = repo
            .create_many(vec![
                bulk(new_domain("a.com", "a.com", DomainAction::Allow)),
                bulk(NewManagedDomain {
                    group_id: 999,
                    ..new_domain("b.com", "b.com", DomainAction::Allow)
                }),
            ])
            .await;

        assert!(
            matches!(result, Err(DomainError::GroupNotFound(999))),
            "got {result:?}"
        );
        assert!(repo.get_all().await.unwrap().is_empty(), "rolled back");
    }

    async fn test_create_many_does_not_count_a_service_rule_as_present(db: TestDb) {
        let repo = db.stores().managed_domain;
        repo.bulk_create_for_service(
            "youtube",
            1,
            vec![(
                "[YouTube] youtube.com".to_string(),
                "youtube.com".to_string(),
            )],
        )
        .await
        .unwrap();

        let outcomes = repo
            .create_many(vec![bulk_named_after("youtube.com", DomainAction::Deny)])
            .await
            .unwrap();
        repo.delete_by_service("youtube", 1).await.unwrap();

        assert!(
            matches!(outcomes[0], CreateManyOutcome::Created(_)),
            "{outcomes:?}"
        );
        assert_eq!(
            repo.get_all().await.unwrap().len(),
            1,
            "the user's deny outlives the service"
        );
    }

    async fn test_apply_group_save_applies_the_delete_update_and_create(db: TestDb) {
        let repo = db.stores().managed_domain;
        let x = repo
            .create(new_domain("Mine", "x.com", DomainAction::Deny))
            .await
            .unwrap();
        let y = repo
            .create(new_domain("Mine", "y.com", DomainAction::Deny))
            .await
            .unwrap();

        // The save drops y.com, carries the action onto what it keeps and adds
        // z.com. The update runs after the delete, so it meets only the kept
        // x.com — not the rule being dropped, and not the one being added.
        let updated = repo
            .apply_group_save(GroupSaveWrites {
                remove_ids: vec![y.id.unwrap()],
                update: Some(GroupSaveUpdate {
                    name: "Mine".to_string(),
                    group_id: 1,
                    update: ManagedDomainUpdate {
                        action: Some(DomainAction::Allow),
                        ..Default::default()
                    },
                }),
                creates: vec![new_domain("Mine", "z.com", DomainAction::Allow)],
            })
            .await
            .unwrap();

        assert_eq!(updated, 1, "only the kept x.com was updated");
        let mine = repo.list_by_name_group("Mine", 1).await.unwrap();
        let domains: Vec<&str> = mine.iter().map(|rule| rule.domain.as_ref()).collect();
        assert_eq!(domains, vec!["x.com", "z.com"]);
        assert!(
            mine.iter().all(|rule| rule.action == DomainAction::Allow),
            "the carried action reached both kept and added rules"
        );
        assert!(x.id.is_some() && y.id.is_some());
    }

    async fn test_apply_group_save_rolls_back_when_the_update_clashes(db: TestDb) {
        let repo = db.stores().managed_domain;
        // "Mine" holds x.com and y.com type-agnostic; "Other" already holds
        // x.com as an AAAA deny. Re-typing Mine's x.com to AAAA lands on the
        // (domain, group, record type, action) key Other's rule owns.
        repo.create(new_domain("Mine", "x.com", DomainAction::Deny))
            .await
            .unwrap();
        let y = repo
            .create(new_domain("Mine", "y.com", DomainAction::Deny))
            .await
            .unwrap();
        repo.create(NewManagedDomain {
            record_type: Some(RecordType::AAAA),
            ..new_domain("Other", "x.com", DomainAction::Deny)
        })
        .await
        .unwrap();

        // The save drops y.com and re-types what it keeps to AAAA.
        let result = repo
            .apply_group_save(GroupSaveWrites {
                remove_ids: vec![y.id.unwrap()],
                update: Some(GroupSaveUpdate {
                    name: "Mine".to_string(),
                    group_id: 1,
                    update: ManagedDomainUpdate {
                        record_type: Some(Some(RecordType::AAAA)),
                        ..Default::default()
                    },
                }),
                creates: vec![],
            })
            .await;

        assert!(
            matches!(result, Err(DomainError::AlreadyExists(_))),
            "got {result:?}"
        );
        // The whole save rolled back: y.com was not deleted and x.com kept its
        // type-agnostic scope.
        let mine = repo.list_by_name_group("Mine", 1).await.unwrap();
        assert_eq!(mine.len(), 2, "y.com survived the rollback");
        assert!(
            mine.iter().all(|rule| rule.record_type.is_none()),
            "x.com was not re-typed"
        );
    }
}
