#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use backend::TestDb;

use ferrous_dns_domain::{DomainError, SafeSearchEngine, YouTubeMode};

backend_tests! {
    async fn test_block_service_missing_group_returns_group_not_found(db: TestDb) {
        let repo = db.stores().blocked_service;

        let result = repo.block_service("youtube", 999).await;

        assert!(
            matches!(result, Err(DomainError::GroupNotFound(999))),
            "got {:?}",
            result.err()
        );
    }

    async fn test_block_service_twice_is_rejected(db: TestDb) {
        let repo = db.stores().blocked_service;
        repo.block_service("youtube", 1).await.unwrap();

        let result = repo.block_service("youtube", 1).await;

        assert!(matches!(
            result,
            Err(DomainError::BlockedServiceAlreadyExists(_))
        ));
        assert_eq!(repo.get_blocked_for_group(1).await.unwrap().len(), 1);
    }

    async fn test_unblock_missing_service_returns_not_found(db: TestDb) {
        let repo = db.stores().blocked_service;

        assert!(matches!(
            repo.unblock_service("youtube", 1).await,
            Err(DomainError::NotFound(_))
        ));
    }

    async fn test_safe_search_upsert_round_trips_and_overwrites(db: TestDb) {
        let repo = db.stores().safe_search_config;

        repo.upsert(1, SafeSearchEngine::YouTube, true, YouTubeMode::Moderate)
            .await
            .unwrap();
        repo.upsert(1, SafeSearchEngine::YouTube, false, YouTubeMode::Strict)
            .await
            .unwrap();

        let configs = repo.get_by_group(1).await.unwrap();
        assert_eq!(configs.len(), 1);
        assert_eq!(configs[0].engine, SafeSearchEngine::YouTube);
        assert!(!configs[0].enabled);
        assert_eq!(configs[0].youtube_mode, YouTubeMode::Strict);
    }

    async fn test_safe_search_upsert_missing_group_returns_group_not_found(db: TestDb) {
        let repo = db.stores().safe_search_config;

        let result = repo
            .upsert(999, SafeSearchEngine::Google, true, YouTubeMode::Strict)
            .await;

        assert!(
            matches!(result, Err(DomainError::GroupNotFound(999))),
            "got {result:?}"
        );
    }

    async fn test_custom_service_update_omitted_fields_keep_stored_values(db: TestDb) {
        let repo = db.stores().custom_service;
        repo.create("svc", "Svc", "Custom", &["a.example".to_string()])
            .await
            .unwrap();

        let updated = repo
            .update("svc", Some("Renamed".to_string()), None, None)
            .await
            .unwrap();

        assert_eq!(updated.name.as_ref(), "Renamed");
        assert_eq!(updated.category_name.as_ref(), "Custom");
        assert_eq!(updated.domains, vec!["a.example".into()]);
    }

    async fn test_custom_service_rename_does_not_overwrite_undecodable_domains(db: TestDb) {
        let repo = db.stores().custom_service;
        db.exec(
        "INSERT INTO custom_services (service_id, name, category_name, domains, created_at, updated_at)
         VALUES ('svc', 'Svc', 'Custom', 'not json', '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
        args![],
    )
    .await;

        repo.update("svc", Some("Renamed".to_string()), None, None)
            .await
            .unwrap();

        let domains = db
            .opt_text(
                "SELECT domains FROM custom_services WHERE service_id = 'svc'",
                args![],
            )
            .await;
        assert_eq!(domains.as_deref(), Some("not json"));
    }

    async fn test_custom_service_update_missing_returns_not_found(db: TestDb) {
        let repo = db.stores().custom_service;

        assert!(matches!(
            repo.update("nope", Some("x".to_string()), None, None).await,
            Err(DomainError::CustomServiceNotFound(_))
        ));
    }

    async fn test_custom_service_duplicate_id_is_rejected(db: TestDb) {
        let repo = db.stores().custom_service;
        repo.create("svc", "Svc", "Custom", &[]).await.unwrap();

        assert!(matches!(
            repo.create("svc", "Other", "Custom", &[]).await,
            Err(DomainError::CustomServiceAlreadyExists(_))
        ));
    }
}
