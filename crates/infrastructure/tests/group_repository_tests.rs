#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use backend::TestDb;
use ferrous_dns_domain::DomainError;

async fn insert_client(db: &TestDb, ip: &str, group_id: i64) {
    db.exec(
        "INSERT INTO clients (ip_address, group_id) VALUES (?, ?)",
        args![ip, group_id],
    )
    .await;
}

backend_tests! {
    async fn test_create_and_get_group(db: TestDb) {
        let repo = db.stores().group;

        let group = repo
            .create(
                "Test Group".to_string(),
                Some("Test comment".to_string()),
                true,
                true,
            )
            .await
            .unwrap();

        assert_eq!(group.name.as_ref(), "Test Group");
        assert!(group.enabled);
        assert_eq!(group.comment.as_deref(), Some("Test comment"));
        assert!(!group.is_default);
        assert!(group.malware_detection_enabled);

        let fetched = repo.get_by_id(group.id.unwrap()).await.unwrap().unwrap();
        assert_eq!(fetched.name.as_ref(), "Test Group");
    }

    async fn test_get_by_name(db: TestDb) {
        let repo = db.stores().group;
        repo.create("Test Group".to_string(), None, true, true)
            .await
            .unwrap();

        let fetched = repo.get_by_name("Test Group").await.unwrap().unwrap();
        assert_eq!(fetched.name.as_ref(), "Test Group");
        assert!(repo.get_by_name("Missing").await.unwrap().is_none());
    }

    /// Groups that existed before the column, and rows written without it, keep
    /// the malware detectors on.
    async fn test_groups_written_without_the_flag_keep_malware_detection_on(db: TestDb) {
        let repo = db.stores().group;
        db.exec("INSERT INTO groups (name) VALUES ('Legacy')", args![])
            .await;

        let groups = repo.get_all().await.unwrap();

        assert_eq!(groups.len(), 2);
        assert!(
            groups.iter().all(|g| g.malware_detection_enabled),
            "{groups:?}"
        );
    }

    async fn test_get_all_lists_default_group_first(db: TestDb) {
        let repo = db.stores().group;
        repo.create("Alpha".to_string(), None, true, true)
            .await
            .unwrap();
        repo.create("Beta".to_string(), None, true, true)
            .await
            .unwrap();

        let groups = repo.get_all().await.unwrap();

        let names: Vec<&str> = groups.iter().map(|g| g.name.as_ref()).collect();
        assert_eq!(names, vec!["Protected", "Alpha", "Beta"]);
        assert!(groups[0].is_default);
        assert!(groups[0].enabled);
    }

    async fn test_get_all_with_client_counts(db: TestDb) {
        let repo = db.stores().group;
        let kids = repo
            .create("Kids".to_string(), None, true, true)
            .await
            .unwrap();
        let kids_id = kids.id.unwrap();
        insert_client(&db, "192.168.1.1", kids_id).await;
        insert_client(&db, "192.168.1.2", kids_id).await;

        let counts = repo.get_all_with_client_counts().await.unwrap();

        let summary: Vec<(&str, bool, u64)> = counts
            .iter()
            .map(|(g, n)| (g.name.as_ref(), g.is_default, *n))
            .collect();
        assert_eq!(summary, vec![("Protected", true, 0), ("Kids", false, 2)]);
    }

    async fn test_update_group(db: TestDb) {
        let repo = db.stores().group;
        let id = repo
            .create("Original".to_string(), None, true, true)
            .await
            .unwrap()
            .id
            .unwrap();

        let updated = repo
            .update(
                id,
                Some("Updated".to_string()),
                Some(false),
                Some("New comment".to_string()),
                Some(false),
            )
            .await
            .unwrap();

        assert_eq!(updated.name.as_ref(), "Updated");
        assert!(!updated.enabled);
        assert_eq!(updated.comment.as_deref(), Some("New comment"));
        assert!(!updated.malware_detection_enabled);
    }

    async fn test_update_group_omitted_fields_keep_stored_values(db: TestDb) {
        let repo = db.stores().group;
        let id = repo
            .create("Keep".to_string(), Some("note".to_string()), true, false)
            .await
            .unwrap()
            .id
            .unwrap();

        let updated = repo
            .update(id, None, Some(false), None, None)
            .await
            .unwrap();

        assert_eq!(updated.name.as_ref(), "Keep");
        assert!(!updated.enabled);
        assert_eq!(updated.comment.as_deref(), Some("note"));
        assert!(!updated.malware_detection_enabled);
        let stored = repo.get_by_id(id).await.unwrap().unwrap();
        assert!(!stored.enabled);
        assert!(!stored.malware_detection_enabled);
    }

    async fn test_update_missing_group_returns_group_not_found(db: TestDb) {
        let repo = db.stores().group;

        let result = repo
            .update(999, Some("X".to_string()), None, None, None)
            .await;

        assert!(matches!(result, Err(DomainError::GroupNotFound(999))));
    }

    async fn test_update_to_existing_name_is_rejected(db: TestDb) {
        let repo = db.stores().group;
        repo.create("Taken".to_string(), None, true, true)
            .await
            .unwrap();
        let id = repo
            .create("Other".to_string(), None, true, true)
            .await
            .unwrap()
            .id
            .unwrap();

        let result = repo
            .update(id, Some("Taken".to_string()), None, None, None)
            .await;

        assert!(matches!(result, Err(DomainError::AlreadyExists(_))));
    }

    async fn test_unique_name_constraint(db: TestDb) {
        let repo = db.stores().group;
        repo.create("Unique Name".to_string(), None, true, true)
            .await
            .unwrap();

        let result = repo
            .create("Unique Name".to_string(), None, true, true)
            .await;

        assert!(matches!(result, Err(DomainError::AlreadyExists(_))));
    }

    async fn test_delete_group(db: TestDb) {
        let repo = db.stores().group;
        let id = repo
            .create("To Delete".to_string(), None, true, true)
            .await
            .unwrap()
            .id
            .unwrap();

        repo.delete(id).await.unwrap();

        assert!(repo.get_by_id(id).await.unwrap().is_none());
    }

    async fn test_delete_missing_group_returns_group_not_found(db: TestDb) {
        let repo = db.stores().group;

        assert!(matches!(
            repo.delete(999).await,
            Err(DomainError::GroupNotFound(999))
        ));
    }

    async fn test_delete_group_unassigns_its_clients(db: TestDb) {
        let repo = db.stores().group;
        let id = repo
            .create("Temp".to_string(), None, true, true)
            .await
            .unwrap()
            .id
            .unwrap();
        insert_client(&db, "192.168.1.1", id).await;

        repo.delete(id).await.unwrap();

        let clients = db.scalar_i64("SELECT COUNT(*) FROM clients", args![]).await;
        let group_id = db
            .opt_i64("SELECT MAX(group_id) FROM clients", args![])
            .await;
        assert_eq!((clients, group_id), (1, None));
    }

    async fn test_count_clients_in_group(db: TestDb) {
        let repo = db.stores().group;
        insert_client(&db, "192.168.1.1", 1).await;
        insert_client(&db, "192.168.1.2", 1).await;

        assert_eq!(repo.count_clients_in_group(1).await.unwrap(), 2);
    }

    async fn test_count_doh_ids_in_group(db: TestDb) {
        let repo = db.stores().group;
        db.exec(
            "INSERT INTO doh_ids (name, client_id, group_id) VALUES (?, ?, ?), (?, ?, ?)",
            args![
                "Alice Phone",
                "alice-phone",
                1,
                "Alice Laptop",
                "alice-laptop",
                1
            ],
        )
        .await;

        assert_eq!(repo.count_doh_ids_in_group(1).await.unwrap(), 2);
    }

    async fn test_get_clients_in_group(db: TestDb) {
        let repo = db.stores().group;
        let other = repo
            .create("Other".to_string(), None, true, true)
            .await
            .unwrap();
        insert_client(&db, "192.168.1.1", 1).await;
        insert_client(&db, "192.168.1.2", other.id.unwrap()).await;

        let clients = repo.get_clients_in_group(1).await.unwrap();

        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].ip_address.to_string(), "192.168.1.1");
        assert_eq!(clients[0].group_id, Some(1));
    }
}
