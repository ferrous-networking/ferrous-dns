#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use backend::TestDb;
use ferrous_dns_application::ports::ScheduleProfileRepository;
use ferrous_dns_domain::{DomainError, ScheduleAction, TimeSlot};
use jiff::{civil::Time, tz::TimeZone};

fn hm(time: &str) -> Time {
    TimeSlot::parse_time(time).unwrap()
}

async fn profile(repo: &dyn ScheduleProfileRepository, name: &str) -> i64 {
    repo.create(name.to_string(), TimeZone::UTC, None)
        .await
        .unwrap()
        .id
        .unwrap()
}

async fn slot(repo: &dyn ScheduleProfileRepository, pid: i64, start: &str, end: &str) -> i64 {
    repo.add_slot(pid, 31, hm(start), hm(end), ScheduleAction::BlockAll)
        .await
        .unwrap()
        .id
        .unwrap()
}

backend_tests! {
    async fn test_create_profile_returns_profile_with_id(db: TestDb) {
        let repo = db.stores().schedule_profile;

        let created = repo
            .create(
                "Test".to_string(),
                TimeZone::get("Europe/Lisbon").expect("Europe/Lisbon is a valid IANA zone"),
                Some("c".to_string()),
            )
            .await
            .unwrap();

        let fetched = repo.get_by_id(created.id.unwrap()).await.unwrap().unwrap();
        assert_eq!(fetched.name.as_ref(), "Test");
        assert_eq!(fetched.timezone, TimeZone::get("Europe/Lisbon").expect("Europe/Lisbon is a valid IANA zone"));
        assert_eq!(fetched.comment.as_deref(), Some("c"));
        let stored = db
            .opt_text("SELECT timezone FROM schedule_profiles", args![])
            .await;
        assert_eq!(stored.as_deref(), Some("Europe/Lisbon"));
    }

    async fn test_unparsable_stored_timezone_reads_as_utc(db: TestDb) {
        let repo = db.stores().schedule_profile;
        let id = profile(repo.as_ref(), "Legacy").await;
        db.exec(
            "UPDATE schedule_profiles SET timezone = 'Mars/Olympus' WHERE id = ?",
            args![id],
        )
        .await;

        let fetched = repo.get_by_id(id).await.unwrap().unwrap();

        assert_eq!(fetched.timezone, TimeZone::UTC);
        assert_eq!(repo.get_all().await.unwrap().len(), 1);
    }

    async fn test_create_profile_duplicate_name_returns_error(db: TestDb) {
        let repo = db.stores().schedule_profile;
        profile(repo.as_ref(), "Dup").await;

        let result = repo.create("Dup".to_string(), TimeZone::UTC, None).await;

        assert!(
            matches!(&result, Err(DomainError::DuplicateScheduleProfileName(n)) if n == "Dup"),
            "got {result:?}"
        );
    }

    async fn test_get_by_id_nonexistent_returns_none(db: TestDb) {
        let repo = db.stores().schedule_profile;

        assert!(repo.get_by_id(999).await.unwrap().is_none());
    }

    async fn test_get_all_ordered_by_name(db: TestDb) {
        let repo = db.stores().schedule_profile;
        profile(repo.as_ref(), "Night").await;
        profile(repo.as_ref(), "Day").await;

        let names: Vec<String> = repo
            .get_all()
            .await
            .unwrap()
            .into_iter()
            .map(|p| p.name.to_string())
            .collect();

        assert_eq!(names, vec!["Day", "Night"]);
    }

    async fn test_update_profile_name_and_timezone_keeps_comment(db: TestDb) {
        let repo = db.stores().schedule_profile;
        let id = repo
            .create("Old".to_string(), TimeZone::UTC, Some("keep".to_string()))
            .await
            .unwrap()
            .id
            .unwrap();

        let updated = repo
            .update(
                id,
                Some("New".to_string()),
                Some(TimeZone::get("Europe/Lisbon").expect("Europe/Lisbon is a valid IANA zone")),
                None,
            )
            .await
            .unwrap();

        assert_eq!(updated.name.as_ref(), "New");
        assert_eq!(updated.timezone.iana_name().unwrap_or_default(), "Europe/Lisbon");
        assert_eq!(updated.comment.as_deref(), Some("keep"));
    }

    async fn test_update_comment_only(db: TestDb) {
        let repo = db.stores().schedule_profile;
        let id = profile(repo.as_ref(), "Name").await;

        let updated = repo
            .update(id, None, None, Some("note".to_string()))
            .await
            .unwrap();

        assert_eq!(updated.name.as_ref(), "Name");
        assert_eq!(updated.timezone, TimeZone::UTC);
        assert_eq!(updated.comment.as_deref(), Some("note"));
    }

    async fn test_update_missing_profile_returns_not_found(db: TestDb) {
        let repo = db.stores().schedule_profile;

        let result = repo.update(999, Some("X".to_string()), None, None).await;

        assert!(matches!(
            result,
            Err(DomainError::ScheduleProfileNotFound(999))
        ));
    }

    async fn test_update_to_existing_name_returns_duplicate(db: TestDb) {
        let repo = db.stores().schedule_profile;
        profile(repo.as_ref(), "Taken").await;
        let id = profile(repo.as_ref(), "Other").await;

        let result = repo.update(id, Some("Taken".to_string()), None, None).await;

        assert!(matches!(
            result,
            Err(DomainError::DuplicateScheduleProfileName(_))
        ));
    }

    async fn test_delete_profile_removes_slots_cascade(db: TestDb) {
        let repo = db.stores().schedule_profile;
        let id = profile(repo.as_ref(), "Del").await;
        slot(repo.as_ref(), id, "08:00", "17:00").await;

        repo.delete(id).await.unwrap();

        assert!(repo.get_by_id(id).await.unwrap().is_none());
        assert!(repo.get_slots(id).await.unwrap().is_empty());
    }

    async fn test_delete_missing_profile_returns_not_found(db: TestDb) {
        let repo = db.stores().schedule_profile;

        assert!(matches!(
            repo.delete(999).await,
            Err(DomainError::ScheduleProfileNotFound(999))
        ));
    }

    async fn test_add_slot_and_get_slots_for_profile(db: TestDb) {
        let repo = db.stores().schedule_profile;
        let pid = profile(repo.as_ref(), "Slots").await;

        let created = repo
            .add_slot(pid, 31, hm("09:00"), hm("18:00"), ScheduleAction::AllowAll)
            .await
            .unwrap();

        assert_eq!(created.days, 31);
        let slots = repo.get_slots(pid).await.unwrap();
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].action, ScheduleAction::AllowAll);
        assert_eq!(slots[0].start_time, hm("09:00"));
        assert_eq!(slots[0].end_time, hm("18:00"));
        let start = db
            .opt_text("SELECT start_time FROM time_slots", args![])
            .await;
        let end = db
            .opt_text("SELECT end_time FROM time_slots", args![])
            .await;
        assert_eq!(
            (start.as_deref(), end.as_deref()),
            (Some("09:00"), Some("18:00"))
        );
    }

    async fn test_get_slots_skips_row_with_malformed_time(db: TestDb) {
        let repo = db.stores().schedule_profile;
        let pid = profile(repo.as_ref(), "Malformed").await;
        slot(repo.as_ref(), pid, "08:00", "12:00").await;
        let bad = slot(repo.as_ref(), pid, "13:00", "17:00").await;
        db.exec(
            "UPDATE time_slots SET start_time = '9:00' WHERE id = ?",
            args![bad],
        )
        .await;

        let slots = repo.get_slots(pid).await.unwrap();

        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].start_time, hm("08:00"));
    }

    async fn test_add_slot_to_missing_profile_returns_not_found(db: TestDb) {
        let repo = db.stores().schedule_profile;

        let result = repo
            .add_slot(999, 31, hm("08:00"), hm("12:00"), ScheduleAction::BlockAll)
            .await;

        assert!(
            matches!(result, Err(DomainError::ScheduleProfileNotFound(999))),
            "got {result:?}"
        );
    }

    async fn test_delete_slot_removes_only_that_slot(db: TestDb) {
        let repo = db.stores().schedule_profile;
        let pid = profile(repo.as_ref(), "TwoSlots").await;
        let s1 = slot(repo.as_ref(), pid, "08:00", "12:00").await;
        let s2 = slot(repo.as_ref(), pid, "13:00", "17:00").await;

        repo.delete_slot(s1).await.unwrap();

        let slots = repo.get_slots(pid).await.unwrap();
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].id, Some(s2));
        assert!(matches!(
            repo.delete_slot(s1).await,
            Err(DomainError::TimeSlotNotFound(_))
        ));
    }

    async fn test_assign_profile_to_group_replaces_previous(db: TestDb) {
        let repo = db.stores().schedule_profile;
        let first = profile(repo.as_ref(), "First").await;
        let second = profile(repo.as_ref(), "Second").await;

        repo.assign_to_group(1, first).await.unwrap();
        repo.assign_to_group(1, second).await.unwrap();

        assert_eq!(repo.get_group_assignment(1).await.unwrap(), Some(second));
        assert_eq!(
            repo.get_all_group_assignments().await.unwrap(),
            vec![(1, second)]
        );
    }

    async fn test_unassign_profile_from_group_leaves_profile_intact(db: TestDb) {
        let repo = db.stores().schedule_profile;
        let pid = profile(repo.as_ref(), "Unassign").await;
        repo.assign_to_group(1, pid).await.unwrap();

        repo.unassign_from_group(1).await.unwrap();

        assert!(repo.get_group_assignment(1).await.unwrap().is_none());
        assert!(repo.get_by_id(pid).await.unwrap().is_some());
    }

    async fn test_group_deletion_cascades_assignment(db: TestDb) {
        let repo = db.stores().schedule_profile;
        db.exec("INSERT INTO groups (id, name) VALUES (2, 'Kids')", args![])
            .await;
        let pid = profile(repo.as_ref(), "Bedtime").await;
        repo.assign_to_group(2, pid).await.unwrap();

        db.exec("DELETE FROM groups WHERE id = 2", args![]).await;

        assert!(repo.get_group_assignment(2).await.unwrap().is_none());
        assert!(repo.get_by_id(pid).await.unwrap().is_some());
    }
}
