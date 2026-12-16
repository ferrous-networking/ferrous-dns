#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use backend::TestDb;
use jiff::{SignedDuration, Timestamp};
use std::sync::Arc;

use ferrous_dns_domain::{DomainError, MfaChallenge, MfaMethod, WebauthnCredential};

fn future_ts(secs: i64) -> String {
    (Timestamp::now() + SignedDuration::from_secs(secs))
        .strftime("%Y-%m-%d %H:%M:%S")
        .to_string()
}

fn credential(credential_id: &str, sign_count: i64) -> WebauthnCredential {
    WebauthnCredential {
        id: None,
        username: Arc::from("admin"),
        credential_id: Arc::from(credential_id),
        label: None,
        passkey: "{}".into(),
        sign_count,
        created_at: None,
        last_used_at: None,
    }
}

backend_tests! {
    async fn totp_secret_upsert_enable_roundtrip(db: TestDb) {
        let repo = db.stores().mfa;

        assert!(repo.get("admin").await.unwrap().is_none());

        repo.upsert_secret("admin", "SECRET32").await.unwrap();
        let mfa = repo.get("admin").await.unwrap().unwrap();
        assert_eq!(mfa.totp_secret.as_ref(), "SECRET32");
        assert!(!mfa.totp_enabled);

        repo.enable("admin").await.unwrap();
        assert!(repo.get("admin").await.unwrap().unwrap().totp_enabled);

        // Re-enrolling resets the enabled flag.
        repo.upsert_secret("admin", "NEWSECRET").await.unwrap();
        let mfa = repo.get("admin").await.unwrap().unwrap();
        assert_eq!(mfa.totp_secret.as_ref(), "NEWSECRET");
        assert!(!mfa.totp_enabled);
    }

    async fn recovery_codes_replace_and_consume(db: TestDb) {
        let repo = db.stores().mfa;

        repo.replace_recovery_codes("admin", &["h1".into(), "h2".into(), "h3".into()])
            .await
            .unwrap();
        let codes = repo.list_unused_recovery_codes("admin").await.unwrap();
        assert_eq!(codes.len(), 3);

        repo.mark_recovery_code_used(codes[0].id).await.unwrap();
        assert_eq!(
            repo.list_unused_recovery_codes("admin")
                .await
                .unwrap()
                .len(),
            2
        );

        // Replace wipes the old set.
        repo.replace_recovery_codes("admin", &["x".into()])
            .await
            .unwrap();
        assert_eq!(
            repo.list_unused_recovery_codes("admin")
                .await
                .unwrap()
                .len(),
            1
        );
    }

    async fn challenge_lifecycle_and_expiry_cleanup(db: TestDb) {
        let repo = db.stores().mfa;

        let ch = MfaChallenge {
            token: Arc::from("tok1"),
            username: Arc::from("admin"),
            remember_me: true,
            kind: MfaMethod::Totp,
            state: None,
            expires_at: future_ts(300),
        };
        repo.create_challenge(&ch).await.unwrap();

        let got = repo.get_challenge("tok1").await.unwrap().unwrap();
        assert_eq!(got.username.as_ref(), "admin");
        assert!(got.remember_me);
        assert_eq!(got.kind, MfaMethod::Totp);

        // An already-expired challenge is removed by the cleanup sweep.
        let expired = MfaChallenge {
            token: Arc::from("tok2"),
            username: Arc::from("admin"),
            remember_me: false,
            kind: MfaMethod::Webauthn,
            state: Some("{}".into()),
            expires_at: future_ts(-10),
        };
        repo.create_challenge(&expired).await.unwrap();
        let removed = repo.delete_expired_challenges().await.unwrap();
        assert_eq!(removed, 1);
        assert!(repo.get_challenge("tok2").await.unwrap().is_none());
        assert!(repo.get_challenge("tok1").await.unwrap().is_some());

        repo.delete_challenge("tok1").await.unwrap();
        assert!(repo.get_challenge("tok1").await.unwrap().is_none());
    }

    async fn pending_anonymous_challenges_count_only_unexpired_passwordless_ones(db: TestDb) {
        let repo = db.stores().mfa;
        for (token, username, expires_in) in [
            ("anonymous-live-1", "", 300),
            ("anonymous-live-2", "", 300),
            ("anonymous-expired", "", -10),
            ("second-factor", "admin", 300),
        ] {
            repo.create_challenge(&MfaChallenge {
                token: Arc::from(token),
                username: Arc::from(username),
                remember_me: false,
                kind: MfaMethod::Webauthn,
                state: Some("{}".into()),
                expires_at: future_ts(expires_in),
            })
            .await
            .unwrap();
        }

        assert_eq!(repo.count_pending_anonymous().await.unwrap(), 2);
    }

    async fn webauthn_credentials_crud(db: TestDb) {
        let repo = db.stores().mfa;

        assert!(!repo.has_credentials("admin").await.unwrap());

        repo.add_credential(&WebauthnCredential {
            id: None,
            username: Arc::from("admin"),
            credential_id: Arc::from("cred-abc"),
            label: Some(Arc::from("YubiKey")),
            passkey: "{\"k\":1}".into(),
            sign_count: 0,
            created_at: None,
            last_used_at: None,
        })
        .await
        .unwrap();

        assert!(repo.has_credentials("admin").await.unwrap());
        let creds = repo.list_credentials("admin").await.unwrap();
        assert_eq!(creds.len(), 1);
        assert_eq!(creds[0].credential_id.as_ref(), "cred-abc");

        repo.update_credential("cred-abc", 5, "{\"k\":2}")
            .await
            .unwrap();
        let stored = &repo.list_credentials("admin").await.unwrap()[0];
        assert_eq!(stored.sign_count, 5);
        assert_eq!(stored.passkey, "{\"k\":2}");

        let id = creds[0].id.unwrap();
        repo.delete_credential(id, "admin").await.unwrap();
        assert!(!repo.has_credentials("admin").await.unwrap());
    }

    async fn find_credential_by_id_resolves_owner(db: TestDb) {
        let repo = db.stores().mfa;

        // Unknown id → None.
        assert!(repo.find_credential_by_id("nope").await.unwrap().is_none());

        repo.add_credential(&WebauthnCredential {
            id: None,
            username: Arc::from("alice"),
            credential_id: Arc::from("cred-xyz"),
            label: Some(Arc::from("Phone")),
            passkey: "{\"pk\":true}".into(),
            sign_count: 3,
            created_at: None,
            last_used_at: None,
        })
        .await
        .unwrap();

        // Usernameless login resolves the owner + stored passkey from the credential id.
        let found = repo
            .find_credential_by_id("cred-xyz")
            .await
            .unwrap()
            .expect("credential found by id");
        assert_eq!(found.username.as_ref(), "alice");
        assert_eq!(found.passkey, "{\"pk\":true}");
        assert_eq!(found.sign_count, 3);
    }

    async fn delete_all_wipes_every_factor(db: TestDb) {
        let repo = db.stores().mfa;

        repo.upsert_secret("admin", "S").await.unwrap();
        repo.enable("admin").await.unwrap();
        repo.replace_recovery_codes("admin", &["h".into()])
            .await
            .unwrap();
        repo.add_credential(&WebauthnCredential {
            id: None,
            username: Arc::from("admin"),
            credential_id: Arc::from("c1"),
            label: None,
            passkey: "{}".into(),
            sign_count: 0,
            created_at: None,
            last_used_at: None,
        })
        .await
        .unwrap();

        repo.delete_all("admin").await.unwrap();

        assert!(repo.get("admin").await.unwrap().is_none());
        assert!(repo
            .list_unused_recovery_codes("admin")
            .await
            .unwrap()
            .is_empty());
        assert!(!repo.has_credentials("admin").await.unwrap());
    }

    async fn recovery_code_cannot_be_spent_twice(db: TestDb) {
        let repo = db.stores().mfa;
        repo.replace_recovery_codes("admin", &["h1".into()])
            .await
            .unwrap();
        let id = repo.list_unused_recovery_codes("admin").await.unwrap()[0].id;

        repo.mark_recovery_code_used(id).await.unwrap();
        assert!(matches!(
            repo.mark_recovery_code_used(id).await,
            Err(DomainError::InvalidMfaCode)
        ));
    }

    async fn challenge_can_be_consumed_only_once(db: TestDb) {
        let repo = db.stores().mfa;
        repo.create_challenge(&MfaChallenge {
            token: Arc::from("tok"),
            username: Arc::from("admin"),
            remember_me: false,
            kind: MfaMethod::Totp,
            state: None,
            expires_at: future_ts(300),
        })
        .await
        .unwrap();

        repo.delete_challenge("tok").await.unwrap();
        assert!(matches!(
            repo.delete_challenge("tok").await,
            Err(DomainError::MfaChallengeExpired)
        ));
    }

    async fn challenge_with_unknown_kind_is_not_usable(db: TestDb) {
        db.exec(
            "INSERT INTO mfa_challenges (token, username, remember_me, kind, expires_at)
         VALUES ('tok', 'admin', ?, 'sms', ?)",
            args![false, Timestamp::now() + SignedDuration::from_secs(300)],
        )
        .await;

        assert!(db
            .stores()
            .mfa
            .get_challenge("tok")
            .await
            .unwrap()
            .is_none());
    }

    async fn credential_counter_must_increase_unless_authenticator_has_none(db: TestDb) {
        let repo = db.stores().mfa;
        repo.add_credential(&credential("counted", 0))
            .await
            .unwrap();
        repo.add_credential(&credential("counterless", 0))
            .await
            .unwrap();

        repo.update_credential("counted", 7, "{\"counter\":7}")
            .await
            .unwrap();
        for replayed in [7, 3, 0] {
            assert!(
                matches!(
                    repo.update_credential("counted", replayed, "{\"counter\":0}")
                        .await,
                    Err(DomainError::WebauthnError(_))
                ),
                "counter {replayed} after 7 must be rejected"
            );
        }
        let stored = repo
            .find_credential_by_id("counted")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.sign_count, 7);
        assert_eq!(stored.passkey, "{\"counter\":7}");

        repo.update_credential("counterless", 0, "{}")
            .await
            .unwrap();
        repo.update_credential("counterless", 0, "{}")
            .await
            .unwrap();
    }

    async fn totp_step_must_advance_and_restarts_with_a_new_secret(db: TestDb) {
        let repo = db.stores().mfa;
        repo.upsert_secret("admin", "SECRET").await.unwrap();

        assert!(repo.advance_totp_step("admin", 100).await.unwrap());
        assert!(!repo.advance_totp_step("admin", 100).await.unwrap());
        assert!(!repo.advance_totp_step("admin", 99).await.unwrap());
        assert!(repo.advance_totp_step("admin", 101).await.unwrap());
        assert!(!repo.advance_totp_step("nobody", 200).await.unwrap());

        repo.upsert_secret("admin", "NEWSECRET").await.unwrap();
        assert!(repo.advance_totp_step("admin", 50).await.unwrap());
    }
}
