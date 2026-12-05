#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use backend::TestDb;

use ferrous_dns_application::ports::{RegexFilterRepository, RegexFilterUpdate};
use ferrous_dns_domain::{DomainAction, DomainError};

async fn create(repo: &dyn RegexFilterRepository, name: &str, enabled: bool) -> i64 {
    repo.create(
        name.to_string(),
        r"^ads\.".to_string(),
        DomainAction::Allow,
        1,
        Some("note".to_string()),
        enabled,
    )
    .await
    .unwrap()
    .id
    .unwrap()
}

backend_tests! {
    async fn test_create_round_trips_action_and_enabled(db: TestDb) {
        let repo = db.stores().regex_filter;
        let id = create(repo.as_ref(), "f", false).await;

        let stored = repo.get_by_id(id).await.unwrap().unwrap();

        assert_eq!(stored.action, DomainAction::Allow);
        assert!(!stored.enabled);
        assert_eq!(stored.pattern.as_ref(), r"^ads\.");
    }

    async fn test_create_rejects_invalid_pattern(db: TestDb) {
        let repo = db.stores().regex_filter;

        let result = repo
            .create(
                "bad".to_string(),
                "(".to_string(),
                DomainAction::Deny,
                1,
                None,
                true,
            )
            .await;

        assert!(matches!(result, Err(DomainError::InvalidRegexFilter(_))));
        assert!(repo.get_all().await.unwrap().is_empty());
    }

    async fn test_create_missing_group_returns_group_not_found(db: TestDb) {
        let repo = db.stores().regex_filter;

        let result = repo
            .create(
                "orphan".to_string(),
                "x".to_string(),
                DomainAction::Deny,
                999,
                None,
                true,
            )
            .await;

        assert!(
            matches!(result, Err(DomainError::GroupNotFound(999))),
            "got {result:?}"
        );
    }

    async fn test_update_omitted_fields_keep_stored_values(db: TestDb) {
        let repo = db.stores().regex_filter;
        let id = create(repo.as_ref(), "f", true).await;

        let updated = repo
            .update(
                id,
                RegexFilterUpdate {
                    action: Some(DomainAction::Deny),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        assert_eq!(updated.action, DomainAction::Deny);
        assert_eq!(updated.name.as_ref(), "f");
        assert_eq!(updated.pattern.as_ref(), r"^ads\.");
        assert_eq!(updated.comment.as_deref(), Some("note"));
        assert!(updated.enabled);
    }

    async fn test_update_rejects_invalid_pattern(db: TestDb) {
        let repo = db.stores().regex_filter;
        let id = create(repo.as_ref(), "f", true).await;

        let result = repo
            .update(
                id,
                RegexFilterUpdate {
                    pattern: Some("(".to_string()),
                    ..Default::default()
                },
            )
            .await;

        assert!(matches!(result, Err(DomainError::InvalidRegexFilter(_))));
        let stored = repo.get_by_id(id).await.unwrap().unwrap();
        assert_eq!(stored.pattern.as_ref(), r"^ads\.");
    }

    async fn test_update_to_missing_group_returns_group_not_found(db: TestDb) {
        let repo = db.stores().regex_filter;
        let id = create(repo.as_ref(), "f", true).await;

        let result = repo
            .update(
                id,
                RegexFilterUpdate {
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

    async fn test_update_missing_filter_returns_not_found(db: TestDb) {
        let repo = db.stores().regex_filter;

        let result = repo
            .update(
                999,
                RegexFilterUpdate {
                    name: Some("x".to_string()),
                    ..Default::default()
                },
            )
            .await;

        assert!(matches!(result, Err(DomainError::RegexFilterNotFound(999))));
    }

    async fn test_duplicate_name_is_rejected(db: TestDb) {
        let repo = db.stores().regex_filter;
        create(repo.as_ref(), "dup", true).await;

        let result = repo
            .create(
                "dup".to_string(),
                "y".to_string(),
                DomainAction::Deny,
                1,
                None,
                true,
            )
            .await;

        assert!(matches!(result, Err(DomainError::AlreadyExists(_))));
    }

    async fn test_get_enabled_skips_disabled(db: TestDb) {
        let repo = db.stores().regex_filter;
        create(repo.as_ref(), "on", true).await;
        let off = create(repo.as_ref(), "off", true).await;
        repo.update(
            off,
            RegexFilterUpdate {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let names: Vec<String> = repo
            .get_enabled()
            .await
            .unwrap()
            .into_iter()
            .map(|f| f.name.to_string())
            .collect();

        assert_eq!(names, vec!["on"]);
    }
}
