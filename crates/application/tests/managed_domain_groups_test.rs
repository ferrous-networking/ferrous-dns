use ferrous_dns_application::ports::{
    GroupRepository, ManagedDomainRepository, ManagedDomainUpdate, NewManagedDomain,
};
use ferrous_dns_application::use_cases::managed_domains::{
    DeleteManagedDomainGroupUseCase, GetManagedDomainsUseCase, ManagedDomainGroupUpdate,
    SaveManagedDomainGroup, SaveManagedDomainGroupUseCase, UpdateManagedDomainGroupUseCase,
};
use ferrous_dns_domain::{DomainAction, DomainError, RecordType, RecordTypeBlockMode};
use std::sync::Arc;

mod helpers;
use helpers::{MockBlockFilterEngine, MockGroupRepository, MockManagedDomainRepository};

/// A permanent rule in the default group (id 1) with no comment.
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

fn save(name: &str, domains: &[&str]) -> SaveManagedDomainGroup {
    SaveManagedDomainGroup {
        name: name.to_string(),
        group_id: 1,
        domains: domains.iter().map(|d| d.to_string()).collect(),
        ..Default::default()
    }
}

fn setup() -> (
    Arc<MockManagedDomainRepository>,
    Arc<MockGroupRepository>,
    Arc<MockBlockFilterEngine>,
) {
    (
        Arc::new(MockManagedDomainRepository::new()),
        Arc::new(MockGroupRepository::new()),
        Arc::new(MockBlockFilterEngine::new()),
    )
}

#[tokio::test]
async fn test_save_adds_every_domain_under_a_new_name() {
    let (repo, groups, engine) = setup();
    let use_case = SaveManagedDomainGroupUseCase::new(repo.clone(), groups.clone(), engine.clone());

    let report = use_case
        .execute(SaveManagedDomainGroup {
            action: Some(DomainAction::Deny),
            ..save("My site", &["a.example.com", "b.example.com"])
        })
        .await
        .unwrap();

    let outcomes: Vec<(&str, &str)> = report
        .results
        .iter()
        .map(|(domain, outcome)| {
            (
                domain.as_str(),
                match outcome {
                    ferrous_dns_application::use_cases::GroupSaveOutcome::Added => "added",
                    _ => "other",
                },
            )
        })
        .collect();
    assert_eq!(
        outcomes,
        vec![("a.example.com", "added"), ("b.example.com", "added")]
    );
    assert!(report.removed.is_empty());
    assert_eq!(report.updated, 0);

    let rules = repo.list_by_name_group("My site", 1).await.unwrap();
    assert_eq!(rules.len(), 2);
    assert!(rules.iter().all(|r| r.name.as_ref() == "My site"));
    assert_eq!(engine.reload_count().await, 1);
}

#[tokio::test]
async fn test_save_keeps_existing_domains_and_removes_the_missing_ones() {
    let (repo, groups, engine) = setup();
    repo.create(new_domain("My site", "a.example.com", DomainAction::Deny))
        .await
        .unwrap();
    repo.create(new_domain("My site", "b.example.com", DomainAction::Deny))
        .await
        .unwrap();
    let use_case = SaveManagedDomainGroupUseCase::new(repo.clone(), groups.clone(), engine.clone());

    let report = use_case
        .execute(save("My site", &["a.example.com", "c.example.com"]))
        .await
        .unwrap();

    assert_eq!(report.removed, vec!["b.example.com".to_string()]);
    let statuses: Vec<(&str, &str)> = report
        .results
        .iter()
        .map(|(domain, outcome)| {
            (
                domain.as_str(),
                match outcome {
                    ferrous_dns_application::use_cases::GroupSaveOutcome::Kept => "kept",
                    ferrous_dns_application::use_cases::GroupSaveOutcome::Added => "added",
                    _ => "other",
                },
            )
        })
        .collect();
    assert_eq!(
        statuses,
        vec![("a.example.com", "kept"), ("c.example.com", "added")]
    );

    let rules = repo.list_by_name_group("My site", 1).await.unwrap();
    let domains: Vec<String> = rules.iter().map(|r| r.domain.to_string()).collect();
    assert_eq!(domains, vec!["a.example.com", "c.example.com"]);
}

#[tokio::test]
async fn test_save_applies_carried_fields_to_kept_rules() {
    let (repo, groups, engine) = setup();
    repo.create(new_domain("My site", "a.example.com", DomainAction::Deny))
        .await
        .unwrap();
    repo.create(new_domain("My site", "b.example.com", DomainAction::Deny))
        .await
        .unwrap();
    let use_case = SaveManagedDomainGroupUseCase::new(repo.clone(), groups.clone(), engine.clone());

    let report = use_case
        .execute(SaveManagedDomainGroup {
            enabled: Some(false),
            ..save("My site", &["a.example.com", "b.example.com"])
        })
        .await
        .unwrap();

    assert_eq!(report.updated, 2);
    let rules = repo.list_by_name_group("My site", 1).await.unwrap();
    assert!(rules.iter().all(|r| !r.enabled));
}

#[tokio::test]
async fn test_save_preserves_fields_the_rules_diverge_on() {
    let (repo, groups, engine) = setup();
    let mut typed = new_domain("My site", "a.example.com", DomainAction::Deny);
    typed.record_type = Some(RecordType::AAAA);
    repo.create(typed).await.unwrap();
    repo.create(new_domain("My site", "b.example.com", DomainAction::Deny))
        .await
        .unwrap();
    let use_case = SaveManagedDomainGroupUseCase::new(repo.clone(), groups.clone(), engine.clone());

    // The save carries only the enabled state: the record types of the two
    // rules disagree, and saving the group must not flatten one onto the
    // other.
    let report = use_case
        .execute(SaveManagedDomainGroup {
            enabled: Some(true),
            ..save("My site", &["a.example.com", "b.example.com"])
        })
        .await
        .unwrap();

    assert_eq!(report.updated, 2);
    let rules = repo.list_by_name_group("My site", 1).await.unwrap();
    let a = rules
        .iter()
        .find(|r| r.domain.as_ref() == "a.example.com")
        .unwrap();
    let b = rules
        .iter()
        .find(|r| r.domain.as_ref() == "b.example.com")
        .unwrap();
    assert_eq!(a.record_type, Some(RecordType::AAAA));
    assert_eq!(b.record_type, None);
}

#[tokio::test]
async fn test_save_reports_a_conflict_for_a_domain_another_name_holds() {
    let (repo, groups, engine) = setup();
    repo.create(new_domain("Other", "z.example.com", DomainAction::Deny))
        .await
        .unwrap();
    let use_case = SaveManagedDomainGroupUseCase::new(repo.clone(), groups.clone(), engine.clone());

    let report = use_case
        .execute(save("My site", &["z.example.com"]))
        .await
        .unwrap();

    assert_eq!(report.results.len(), 1);
    let (domain, outcome) = &report.results[0];
    assert_eq!(domain, "z.example.com");
    match outcome {
        ferrous_dns_application::use_cases::GroupSaveOutcome::Conflict(message) => {
            assert!(message.contains("Other"), "unexpected message: {message}");
        }
        other => panic!("expected a conflict, got {other:?}"),
    }
    assert!(
        repo.list_by_name_group("My site", 1)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn test_save_adds_a_domain_another_name_holds_under_a_different_record_type() {
    let (repo, groups, engine) = setup();
    let mut typed = new_domain("Other", "z.example.com", DomainAction::Deny);
    typed.record_type = Some(RecordType::AAAA);
    repo.create(typed).await.unwrap();
    let use_case = SaveManagedDomainGroupUseCase::new(repo.clone(), groups.clone(), engine.clone());

    // "Other" holds z.example.com scoped to AAAA. Adding it under a different
    // name scoped to A is not a clash: the database keys uniqueness per record
    // type, so the two rules coexist.
    let report = use_case
        .execute(SaveManagedDomainGroup {
            action: Some(DomainAction::Deny),
            record_type: Some(Some(RecordType::A)),
            ..save("My site", &["z.example.com"])
        })
        .await
        .unwrap();

    let (domain, outcome) = &report.results[0];
    assert_eq!(domain, "z.example.com");
    assert!(matches!(
        outcome,
        ferrous_dns_application::use_cases::GroupSaveOutcome::Added
    ));
}

#[tokio::test]
async fn test_save_reports_an_invalid_domain_per_domain() {
    let (repo, groups, engine) = setup();
    let use_case = SaveManagedDomainGroupUseCase::new(repo.clone(), groups.clone(), engine.clone());

    let report = use_case
        .execute(SaveManagedDomainGroup {
            action: Some(DomainAction::Deny),
            ..save("My site", &["not a domain", "a.example.com"])
        })
        .await
        .unwrap();

    let outcomes: Vec<(&str, &str)> = report
        .results
        .iter()
        .map(|(domain, outcome)| {
            (
                domain.as_str(),
                match outcome {
                    ferrous_dns_application::use_cases::GroupSaveOutcome::Invalid(_) => "invalid",
                    ferrous_dns_application::use_cases::GroupSaveOutcome::Added => "added",
                    _ => "other",
                },
            )
        })
        .collect();
    assert_eq!(
        outcomes,
        vec![("not a domain", "invalid"), ("a.example.com", "added")]
    );
}

#[tokio::test]
async fn test_save_clears_the_comment_when_sent_as_null() {
    let (repo, groups, engine) = setup();
    let mut commented = new_domain("My site", "a.example.com", DomainAction::Deny);
    commented.comment = Some("keep me".to_string());
    repo.create(commented).await.unwrap();
    let use_case = SaveManagedDomainGroupUseCase::new(repo.clone(), groups.clone(), engine.clone());

    let report = use_case
        .execute(SaveManagedDomainGroup {
            comment: Some(None),
            ..save("My site", &["a.example.com"])
        })
        .await
        .unwrap();

    assert_eq!(report.updated, 1);
    let rules = repo.list_by_name_group("My site", 1).await.unwrap();
    assert_eq!(rules[0].comment, None);
}

#[tokio::test]
async fn test_save_needs_an_action_when_the_group_disagrees() {
    let (repo, groups, engine) = setup();
    repo.create(new_domain("My site", "a.example.com", DomainAction::Deny))
        .await
        .unwrap();
    repo.create(new_domain("My site", "b.example.com", DomainAction::Allow))
        .await
        .unwrap();
    let use_case = SaveManagedDomainGroupUseCase::new(repo.clone(), groups.clone(), engine.clone());

    let result = use_case
        .execute(save("My site", &["a.example.com", "c.example.com"]))
        .await;

    assert!(matches!(result, Err(DomainError::InvalidManagedDomain(_))));
    // The group is untouched: the add never happened.
    let rules = repo.list_by_name_group("My site", 1).await.unwrap();
    assert_eq!(rules.len(), 2);
}

#[tokio::test]
async fn test_save_gives_added_domains_the_groups_uniform_record_type() {
    let (repo, groups, engine) = setup();
    let mut typed = new_domain("My site", "a.example.com", DomainAction::Deny);
    typed.record_type = Some(RecordType::AAAA);
    typed.block_mode = Some(RecordTypeBlockMode::NoData);
    repo.create(typed).await.unwrap();
    let use_case = SaveManagedDomainGroupUseCase::new(repo.clone(), groups.clone(), engine.clone());

    use_case
        .execute(save("My site", &["a.example.com", "b.example.com"]))
        .await
        .unwrap();

    let rules = repo.list_by_name_group("My site", 1).await.unwrap();
    let b = rules
        .iter()
        .find(|r| r.domain.as_ref() == "b.example.com")
        .unwrap();
    assert_eq!(b.record_type, Some(RecordType::AAAA));
    assert_eq!(b.block_mode, Some(RecordTypeBlockMode::NoData));
}

#[tokio::test]
async fn test_save_gives_added_domains_the_uniform_type_but_not_a_divergent_mode() {
    let (repo, groups, engine) = setup();
    // Both rules are scoped to AAAA, but their modes disagree.
    let mut a = new_domain("My site", "a.example.com", DomainAction::Deny);
    a.record_type = Some(RecordType::AAAA);
    a.block_mode = Some(RecordTypeBlockMode::NoData);
    repo.create(a).await.unwrap();
    let mut b = new_domain("My site", "b.example.com", DomainAction::Deny);
    b.record_type = Some(RecordType::AAAA);
    b.block_mode = Some(RecordTypeBlockMode::Nxdomain);
    repo.create(b).await.unwrap();
    let use_case = SaveManagedDomainGroupUseCase::new(repo.clone(), groups.clone(), engine.clone());

    // The record type and the mode are resolved on their own: the added rule
    // inherits the group's uniform AAAA, but because the modes diverge it is
    // left without a mode rather than inheriting one of the two.
    use_case
        .execute(save(
            "My site",
            &["a.example.com", "b.example.com", "c.example.com"],
        ))
        .await
        .unwrap();

    let rules = repo.list_by_name_group("My site", 1).await.unwrap();
    let c = rules
        .iter()
        .find(|r| r.domain.as_ref() == "c.example.com")
        .unwrap();
    assert_eq!(
        c.record_type,
        Some(RecordType::AAAA),
        "the uniform type was inherited"
    );
    assert_eq!(c.block_mode, None, "the divergent mode was not inherited");
}

#[tokio::test]
async fn test_save_rejects_an_empty_domain_set() {
    let (repo, groups, engine) = setup();
    let use_case = SaveManagedDomainGroupUseCase::new(repo, groups.clone(), engine.clone());

    let result = use_case.execute(save("My site", &[])).await;

    assert!(matches!(result, Err(DomainError::InvalidManagedDomain(_))));
}

#[tokio::test]
async fn test_save_clearing_the_record_type_clears_the_mode_with_it() {
    let (repo, groups, engine) = setup();
    let mut typed = new_domain("My site", "a.example.com", DomainAction::Deny);
    typed.record_type = Some(RecordType::AAAA);
    typed.block_mode = Some(RecordTypeBlockMode::Nxdomain);
    repo.create(typed).await.unwrap();
    let use_case = SaveManagedDomainGroupUseCase::new(repo.clone(), groups.clone(), engine.clone());

    // Clearing the scope without sending a mode clears the mode with it,
    // instead of leaving a scoped deny behind or failing the pair.
    let report = use_case
        .execute(SaveManagedDomainGroup {
            record_type: Some(None),
            ..save("My site", &["a.example.com"])
        })
        .await
        .unwrap();

    assert_eq!(report.updated, 1);
    let rules = repo.list_by_name_group("My site", 1).await.unwrap();
    assert_eq!(rules[0].record_type, None);
    assert_eq!(rules[0].block_mode, None);
}

#[tokio::test]
async fn test_save_clearing_the_record_type_makes_added_domains_type_agnostic_too() {
    let (repo, groups, engine) = setup();
    let mut typed = new_domain("My site", "a.example.com", DomainAction::Deny);
    typed.record_type = Some(RecordType::AAAA);
    typed.block_mode = Some(RecordTypeBlockMode::NoData);
    repo.create(typed).await.unwrap();
    let use_case = SaveManagedDomainGroupUseCase::new(repo.clone(), groups.clone(), engine.clone());

    // Clearing the scope while adding a domain clears it on the kept rule and
    // makes the added one type-agnostic too, rather than letting the added
    // rule inherit the group's former uniform pair.
    let report = use_case
        .execute(SaveManagedDomainGroup {
            record_type: Some(None),
            ..save("My site", &["a.example.com", "b.example.com"])
        })
        .await
        .unwrap();
    assert!(matches!(
        report
            .results
            .iter()
            .find(|(d, _)| d == "b.example.com")
            .unwrap()
            .1,
        ferrous_dns_application::use_cases::GroupSaveOutcome::Added
    ));

    let rules = repo.list_by_name_group("My site", 1).await.unwrap();
    for domain in ["a.example.com", "b.example.com"] {
        let rule = rules.iter().find(|r| r.domain.as_ref() == domain).unwrap();
        assert_eq!(rule.record_type, None, "{domain} kept a record type");
        assert_eq!(rule.block_mode, None, "{domain} kept a block mode");
    }
}

#[tokio::test]
async fn test_save_rejects_a_mode_without_a_type() {
    let (repo, groups, engine) = setup();
    let use_case = SaveManagedDomainGroupUseCase::new(repo, groups.clone(), engine.clone());

    let result = use_case
        .execute(SaveManagedDomainGroup {
            block_mode: Some(Some(RecordTypeBlockMode::NoData)),
            ..save("My site", &["a.example.com"])
        })
        .await;

    assert!(matches!(result, Err(DomainError::InvalidManagedDomain(_))));
}

#[tokio::test]
async fn test_save_reloads_the_engine_only_when_something_changed() {
    let (repo, groups, engine) = setup();
    repo.create(new_domain("My site", "a.example.com", DomainAction::Deny))
        .await
        .unwrap();
    let use_case = SaveManagedDomainGroupUseCase::new(repo.clone(), groups.clone(), engine.clone());

    // Only a rename of the requested set to the same domains, carrying no
    // fields: nothing changes, so the engine is not reloaded.
    use_case
        .execute(save("My site", &["a.example.com"]))
        .await
        .unwrap();
    assert_eq!(engine.reload_count().await, 0);

    use_case
        .execute(SaveManagedDomainGroup {
            enabled: Some(false),
            ..save("My site", &["a.example.com"])
        })
        .await
        .unwrap();
    assert_eq!(engine.reload_count().await, 1);
}

#[tokio::test]
async fn test_group_update_needs_enabled_or_a_target_group() {
    let (repo, groups, engine) = setup();
    let use_case = UpdateManagedDomainGroupUseCase::new(repo, groups.clone(), engine.clone());

    let result = use_case
        .execute(ManagedDomainGroupUpdate {
            name: "My site".to_string(),
            group_id: 1,
            enabled: None,
            target_group_id: None,
        })
        .await;

    assert!(matches!(result, Err(DomainError::InvalidManagedDomain(_))));
}

#[tokio::test]
async fn test_group_update_sets_enabled_on_every_rule_of_the_name() {
    let (repo, groups, engine) = setup();
    repo.create(new_domain("My site", "a.example.com", DomainAction::Deny))
        .await
        .unwrap();
    repo.create(new_domain("My site", "b.example.com", DomainAction::Deny))
        .await
        .unwrap();
    repo.create(new_domain("Other", "c.example.com", DomainAction::Deny))
        .await
        .unwrap();
    let use_case =
        UpdateManagedDomainGroupUseCase::new(repo.clone(), groups.clone(), engine.clone());

    let changed = use_case
        .execute(ManagedDomainGroupUpdate {
            name: "My site".to_string(),
            group_id: 1,
            enabled: Some(false),
            target_group_id: None,
        })
        .await
        .unwrap();

    assert_eq!(changed, 2);
    let mine = repo.list_by_name_group("My site", 1).await.unwrap();
    assert!(mine.iter().all(|r| !r.enabled));
    let other = repo.list_by_name_group("Other", 1).await.unwrap();
    assert!(other.iter().all(|r| r.enabled));
    assert_eq!(engine.reload_count().await, 1);
}

#[tokio::test]
async fn test_group_update_moves_the_name_to_another_group() {
    let (repo, groups, engine) = setup();
    let target = groups
        .create("Kids".to_string(), None, true, false)
        .await
        .unwrap();
    let target_id = target.id.unwrap();
    repo.create(new_domain("My site", "a.example.com", DomainAction::Deny))
        .await
        .unwrap();
    let use_case =
        UpdateManagedDomainGroupUseCase::new(repo.clone(), groups.clone(), engine.clone());

    let changed = use_case
        .execute(ManagedDomainGroupUpdate {
            name: "My site".to_string(),
            group_id: 1,
            enabled: None,
            target_group_id: Some(target_id),
        })
        .await
        .unwrap();

    assert_eq!(changed, 1);
    assert!(
        repo.list_by_name_group("My site", 1)
            .await
            .unwrap()
            .is_empty()
    );
    let moved = repo.list_by_name_group("My site", target_id).await.unwrap();
    assert_eq!(moved.len(), 1);
    assert_eq!(moved[0].group_id, target_id);
}

#[tokio::test]
async fn test_group_update_rejects_a_missing_target_group() {
    let (repo, groups, engine) = setup();
    let use_case = UpdateManagedDomainGroupUseCase::new(repo, groups.clone(), engine.clone());

    let result = use_case
        .execute(ManagedDomainGroupUpdate {
            name: "My site".to_string(),
            group_id: 1,
            enabled: None,
            target_group_id: Some(999),
        })
        .await;

    assert!(matches!(result, Err(DomainError::GroupNotFound(999))));
}

#[tokio::test]
async fn test_group_update_rejects_a_move_into_a_group_that_already_has_the_name() {
    let (repo, groups, engine) = setup();
    let target = groups
        .create("Kids".to_string(), None, true, false)
        .await
        .unwrap();
    let target_id = target.id.unwrap();
    // "My site" is owned by the source group and by the target group alike.
    repo.create(new_domain("My site", "a.example.com", DomainAction::Deny))
        .await
        .unwrap();
    repo.create(NewManagedDomain {
        group_id: target_id,
        ..new_domain("My site", "b.example.com", DomainAction::Deny)
    })
    .await
    .unwrap();

    let use_case =
        UpdateManagedDomainGroupUseCase::new(repo.clone(), groups.clone(), engine.clone());
    let result = use_case
        .execute(ManagedDomainGroupUpdate {
            name: "My site".to_string(),
            group_id: 1,
            enabled: None,
            target_group_id: Some(target_id),
        })
        .await;

    assert!(
        matches!(result, Err(DomainError::AlreadyExists(_))),
        "got {result:?}"
    );
    // Neither group changed: the clash was caught before any write.
    assert_eq!(
        repo.list_by_name_group("My site", 1).await.unwrap().len(),
        1
    );
    assert_eq!(
        repo.list_by_name_group("My site", target_id)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn test_group_delete_removes_every_rule_of_the_name_and_only_it() {
    let (repo, _groups, engine) = setup();
    repo.create(new_domain("My site", "a.example.com", DomainAction::Deny))
        .await
        .unwrap();
    repo.create(new_domain("My site", "b.example.com", DomainAction::Deny))
        .await
        .unwrap();
    repo.create(new_domain("Other", "c.example.com", DomainAction::Deny))
        .await
        .unwrap();
    let use_case = DeleteManagedDomainGroupUseCase::new(repo.clone(), engine.clone());

    let deleted = use_case.execute("My site", 1).await.unwrap();

    assert_eq!(deleted, 2);
    assert!(
        repo.list_by_name_group("My site", 1)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(repo.list_by_name_group("Other", 1).await.unwrap().len(), 1);
    assert_eq!(engine.reload_count().await, 1);
}

#[tokio::test]
async fn test_group_delete_reloads_the_engine_only_when_rules_were_deleted() {
    let (repo, _groups, engine) = setup();
    let use_case = DeleteManagedDomainGroupUseCase::new(repo, engine.clone());

    let deleted = use_case.execute("Missing", 1).await.unwrap();

    assert_eq!(deleted, 0);
    assert_eq!(engine.reload_count().await, 0);
}

#[tokio::test]
async fn test_groups_collapse_rules_sharing_a_name_and_report_divergence() {
    let (repo, _groups, _engine) = setup();
    let mut typed = new_domain("My site", "a.example.com", DomainAction::Deny);
    typed.record_type = Some(RecordType::AAAA);
    repo.create(typed).await.unwrap();
    repo.create(new_domain("My site", "b.example.com", DomainAction::Deny))
        .await
        .unwrap();
    let use_case = GetManagedDomainsUseCase::new(repo);

    let (page, total) = use_case.get_groups_paged(100, 0, None).await.unwrap();

    assert_eq!(total, 1);
    assert_eq!(page.len(), 1);
    let group = &page[0];
    assert_eq!(group.name, "My site");
    assert_eq!(group.group_id, 1);
    assert_eq!(group.rule_count, 2);
    assert_eq!(group.domains, vec!["a.example.com", "b.example.com"]);
    assert_eq!(group.action, Some(DomainAction::Deny));
    assert!(group.divergence.record_type);
    assert!(!group.divergence.action);
    assert_eq!(group.record_type, None);
}

#[tokio::test]
async fn test_groups_page_by_name_and_count_groups_not_rules() {
    let (repo, _groups, _engine) = setup();
    repo.create(new_domain("Alpha", "a.example.com", DomainAction::Deny))
        .await
        .unwrap();
    repo.create(new_domain("Alpha", "b.example.com", DomainAction::Deny))
        .await
        .unwrap();
    repo.create(new_domain("Beta", "c.example.com", DomainAction::Deny))
        .await
        .unwrap();
    let use_case = GetManagedDomainsUseCase::new(repo);

    let (page, total) = use_case.get_groups_paged(1, 1, None).await.unwrap();

    assert_eq!(total, 2);
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].name, "Beta");
}

#[tokio::test]
async fn test_groups_search_matches_name_or_domain() {
    let (repo, _groups, _engine) = setup();
    repo.create(new_domain("Alpha", "a.example.com", DomainAction::Deny))
        .await
        .unwrap();
    repo.create(new_domain("Beta", "gamma.example.com", DomainAction::Deny))
        .await
        .unwrap();
    let use_case = GetManagedDomainsUseCase::new(repo);

    let (by_name, total_name) = use_case
        .get_groups_paged(100, 0, Some("alpha"))
        .await
        .unwrap();
    assert_eq!(total_name, 1);
    assert_eq!(by_name[0].name, "Alpha");

    let (by_domain, total_domain) = use_case
        .get_groups_paged(100, 0, Some("gamma"))
        .await
        .unwrap();
    assert_eq!(total_domain, 1);
    assert_eq!(by_domain[0].name, "Beta");

    let (none, total_none) = use_case
        .get_groups_paged(100, 0, Some("missing"))
        .await
        .unwrap();
    assert_eq!(total_none, 0);
    assert!(none.is_empty());
}

#[tokio::test]
async fn test_groups_search_returns_every_domain_of_a_matching_group() {
    let (repo, _groups, _engine) = setup();
    repo.create(new_domain("Shop", "ads.example.com", DomainAction::Deny))
        .await
        .unwrap();
    repo.create(new_domain("Shop", "track.example.com", DomainAction::Deny))
        .await
        .unwrap();
    let use_case = GetManagedDomainsUseCase::new(repo);

    let (page, total) = use_case
        .get_groups_paged(100, 0, Some("ads"))
        .await
        .unwrap();

    assert_eq!(total, 1);
    let group = &page[0];
    assert_eq!(group.name, "Shop");
    assert_eq!(group.rule_count, 2);
    assert_eq!(group.domains, vec!["ads.example.com", "track.example.com"]);
}

#[tokio::test]
async fn test_update_by_name_group_applies_only_the_carried_fields() {
    let (repo, _groups, _engine) = setup();
    let mut typed = new_domain("My site", "a.example.com", DomainAction::Deny);
    typed.record_type = Some(RecordType::AAAA);
    repo.create(typed).await.unwrap();
    repo.create(new_domain("My site", "b.example.com", DomainAction::Deny))
        .await
        .unwrap();

    let changed = repo
        .update_by_name_group(
            "My site",
            1,
            ManagedDomainUpdate {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert_eq!(changed, 2);
    let rules = repo.list_by_name_group("My site", 1).await.unwrap();
    assert!(rules.iter().all(|r| !r.enabled));
    // The record types each rule carried survive the update.
    let a = rules
        .iter()
        .find(|r| r.domain.as_ref() == "a.example.com")
        .unwrap();
    assert_eq!(a.record_type, Some(RecordType::AAAA));
}
