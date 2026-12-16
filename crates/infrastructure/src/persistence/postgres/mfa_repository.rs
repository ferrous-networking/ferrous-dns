use crate::persistence::shared::mappers::{
    self, row_to_challenge, row_to_credential, row_to_recovery_code, row_to_user_mfa,
    CHALLENGE_COLUMNS, CREDENTIAL_COLUMNS, RECOVERY_CODE_COLUMNS, USER_MFA_COLUMNS,
};

use async_trait::async_trait;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::{AssertSqlSafe, PgPool};
use tracing::{instrument, warn};

use ferrous_dns_application::ports::{MfaRepository, PendingChallengeCounter};
use ferrous_dns_domain::{DomainError, MfaChallenge, RecoveryCode, UserMfa, WebauthnCredential};

use crate::persistence::shared::{db_err, parse_input_ts};

/// PostgreSQL-backed multi-factor store (TOTP, recovery codes, login challenges,
/// WebAuthn credentials), all keyed by username.
pub struct PostgresMfaRepository {
    pool: PgPool,
}

impl PostgresMfaRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

type MfaRow = mappers::UserMfaRow<jiff_sqlx::Timestamp>;
type RecoveryRow = mappers::RecoveryCodeRow<jiff_sqlx::Timestamp>;
type ChallengeRow = mappers::ChallengeRow<jiff_sqlx::Timestamp>;
type CredentialRow = mappers::CredentialRow<jiff_sqlx::Timestamp>;

#[async_trait]
impl MfaRepository for PostgresMfaRepository {
    #[instrument(skip(self))]
    async fn get(&self, username: &str) -> Result<Option<UserMfa>, DomainError> {
        let row: Option<MfaRow> = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT {USER_MFA_COLUMNS}
             FROM user_mfa WHERE username = $1"
        )))
        .bind(username)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err("get user_mfa"))?;

        Ok(row.map(row_to_user_mfa))
    }

    #[instrument(skip(self, secret))]
    async fn upsert_secret(&self, username: &str, secret: &str) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO user_mfa (username, totp_secret, totp_enabled)
             VALUES ($1, $2, FALSE)
             ON CONFLICT(username) DO UPDATE SET totp_secret = excluded.totp_secret,
                                                 totp_enabled = FALSE,
                                                 confirmed_at = NULL,
                                                 totp_last_step = NULL",
        )
        .bind(username)
        .bind(secret)
        .execute(&self.pool)
        .await
        .map_err(db_err("upsert user_mfa secret"))?;
        Ok(())
    }

    #[instrument(skip(self))]
    async fn enable(&self, username: &str) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE user_mfa SET totp_enabled = TRUE, confirmed_at = $1 WHERE username = $2",
        )
        .bind(Timestamp::now().to_sqlx())
        .bind(username)
        .execute(&self.pool)
        .await
        .map_err(db_err("enable user_mfa"))?;
        Ok(())
    }

    /// Compare-and-set in SQL so two concurrent submissions of one code cannot both pass.
    #[instrument(skip(self))]
    async fn advance_totp_step(&self, username: &str, step: u64) -> Result<bool, DomainError> {
        let step = i64::try_from(step).map_err(|_| DomainError::InvalidMfaCode)?;
        let result = sqlx::query(
            "UPDATE user_mfa SET totp_last_step = $1
             WHERE username = $2 AND (totp_last_step IS NULL OR totp_last_step < $3)",
        )
        .bind(step)
        .bind(username)
        .bind(step)
        .execute(&self.pool)
        .await
        .map_err(db_err("advance totp step"))?;
        Ok(result.rows_affected() == 1)
    }

    #[instrument(skip(self))]
    async fn delete_all(&self, username: &str) -> Result<(), DomainError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(db_err("begin delete_all"))?;
        for stmt in [
            "DELETE FROM user_mfa WHERE username = $1",
            "DELETE FROM mfa_recovery_codes WHERE username = $1",
            "DELETE FROM webauthn_credentials WHERE username = $1",
            "DELETE FROM mfa_challenges WHERE username = $1",
        ] {
            sqlx::query(stmt)
                .bind(username)
                .execute(&mut *tx)
                .await
                .map_err(db_err("delete_all mfa"))?;
        }
        tx.commit().await.map_err(db_err("commit delete_all"))?;
        Ok(())
    }

    #[instrument(skip(self, code_hashes))]
    async fn replace_recovery_codes(
        &self,
        username: &str,
        code_hashes: &[String],
    ) -> Result<(), DomainError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(db_err("begin replace_recovery"))?;
        sqlx::query("DELETE FROM mfa_recovery_codes WHERE username = $1")
            .bind(username)
            .execute(&mut *tx)
            .await
            .map_err(db_err("clear recovery codes"))?;
        for hash in code_hashes {
            sqlx::query("INSERT INTO mfa_recovery_codes (username, code_hash) VALUES ($1, $2)")
                .bind(username)
                .bind(hash)
                .execute(&mut *tx)
                .await
                .map_err(db_err("insert recovery code"))?;
        }
        tx.commit()
            .await
            .map_err(db_err("commit replace_recovery"))?;
        Ok(())
    }

    #[instrument(skip(self))]
    async fn list_unused_recovery_codes(
        &self,
        username: &str,
    ) -> Result<Vec<RecoveryCode>, DomainError> {
        let rows: Vec<RecoveryRow> = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT {RECOVERY_CODE_COLUMNS}
             FROM mfa_recovery_codes WHERE username = $1 AND used_at IS NULL"
        )))
        .bind(username)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("list recovery codes"))?;

        Ok(rows.into_iter().map(row_to_recovery_code).collect())
    }

    /// Conditional on `used_at IS NULL` so two concurrent logins cannot spend the same code.
    #[instrument(skip(self))]
    async fn mark_recovery_code_used(&self, id: i64) -> Result<(), DomainError> {
        let result = sqlx::query(
            "UPDATE mfa_recovery_codes SET used_at = $1 WHERE id = $2 AND used_at IS NULL",
        )
        .bind(Timestamp::now().to_sqlx())
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(db_err("mark recovery used"))?;
        if result.rows_affected() == 0 {
            return Err(DomainError::InvalidMfaCode);
        }
        Ok(())
    }

    #[instrument(skip(self, challenge))]
    async fn create_challenge(&self, challenge: &MfaChallenge) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO mfa_challenges (token, username, remember_me, kind, state, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(challenge.token.as_ref())
        .bind(challenge.username.as_ref())
        .bind(challenge.remember_me)
        .bind(challenge.kind.as_str())
        .bind(challenge.state.as_deref())
        .bind(parse_input_ts(&challenge.expires_at)?.to_sqlx())
        .execute(&self.pool)
        .await
        .map_err(db_err("create mfa challenge"))?;
        Ok(())
    }

    #[instrument(skip(self))]
    async fn get_challenge(&self, token: &str) -> Result<Option<MfaChallenge>, DomainError> {
        let row: Option<ChallengeRow> = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT {CHALLENGE_COLUMNS}
             FROM mfa_challenges WHERE token = $1"
        )))
        .bind(token)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err("get mfa challenge"))?;

        Ok(row.and_then(row_to_challenge))
    }

    /// Errors when nothing was deleted, so a challenge raced by a concurrent request mints at most one session.
    #[instrument(skip(self))]
    async fn delete_challenge(&self, token: &str) -> Result<(), DomainError> {
        let result = sqlx::query("DELETE FROM mfa_challenges WHERE token = $1")
            .bind(token)
            .execute(&self.pool)
            .await
            .map_err(db_err("delete mfa challenge"))?;
        if result.rows_affected() == 0 {
            return Err(DomainError::MfaChallengeExpired);
        }
        Ok(())
    }

    #[instrument(skip(self))]
    async fn delete_expired_challenges(&self) -> Result<u64, DomainError> {
        let result = sqlx::query("DELETE FROM mfa_challenges WHERE expires_at < $1")
            .bind(Timestamp::now().to_sqlx())
            .execute(&self.pool)
            .await
            .map_err(db_err("delete expired challenges"))?;
        Ok(result.rows_affected())
    }

    #[instrument(skip(self, cred))]
    async fn add_credential(&self, cred: &WebauthnCredential) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO webauthn_credentials
             (username, credential_id, label, passkey, sign_count)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(cred.username.as_ref())
        .bind(cred.credential_id.as_ref())
        .bind(cred.label.as_deref())
        .bind(&cred.passkey)
        .bind(cred.sign_count)
        .execute(&self.pool)
        .await
        .map_err(db_err("add webauthn credential"))?;
        Ok(())
    }

    #[instrument(skip(self))]
    async fn list_credentials(
        &self,
        username: &str,
    ) -> Result<Vec<WebauthnCredential>, DomainError> {
        let rows: Vec<CredentialRow> = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT {CREDENTIAL_COLUMNS} FROM webauthn_credentials WHERE username = $1 ORDER BY id"
        )))
        .bind(username)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("list webauthn credentials"))?;

        Ok(rows.into_iter().map(row_to_credential).collect())
    }

    #[instrument(skip(self))]
    async fn find_credential_by_id(
        &self,
        credential_id: &str,
    ) -> Result<Option<WebauthnCredential>, DomainError> {
        let row: Option<CredentialRow> = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT {CREDENTIAL_COLUMNS} FROM webauthn_credentials WHERE credential_id = $1"
        )))
        .bind(credential_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err("find webauthn credential by id"))?;

        Ok(row.map(row_to_credential))
    }

    /// The counter guard stays in SQL so two concurrent assertions cannot both advance from one baseline.
    #[instrument(skip(self, passkey_json))]
    async fn update_credential(
        &self,
        credential_id: &str,
        sign_count: i64,
        passkey_json: &str,
    ) -> Result<(), DomainError> {
        let result = sqlx::query(
            "UPDATE webauthn_credentials SET sign_count = $1, passkey = $2, last_used_at = $3
             WHERE credential_id = $4 AND ($1 > sign_count OR ($1 = 0 AND sign_count = 0))",
        )
        .bind(sign_count)
        .bind(passkey_json)
        .bind(Timestamp::now().to_sqlx())
        .bind(credential_id)
        .execute(&self.pool)
        .await
        .map_err(db_err("update credential"))?;
        if result.rows_affected() == 0 {
            warn!(
                credential_id,
                sign_count, "WebAuthn counter did not increase or credential missing"
            );
            return Err(DomainError::WebauthnError(
                "signature counter did not increase; possible cloned authenticator".into(),
            ));
        }
        Ok(())
    }

    #[instrument(skip(self))]
    async fn delete_credential(&self, id: i64, username: &str) -> Result<(), DomainError> {
        let result =
            sqlx::query("DELETE FROM webauthn_credentials WHERE id = $1 AND username = $2")
                .bind(id)
                .bind(username)
                .execute(&self.pool)
                .await
                .map_err(db_err("delete credential"))?;
        if result.rows_affected() == 0 {
            return Err(DomainError::NotFound(format!("passkey {id}")));
        }
        Ok(())
    }

    #[instrument(skip(self))]
    async fn has_credentials(&self, username: &str) -> Result<bool, DomainError> {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM webauthn_credentials WHERE username = $1)")
            .bind(username)
            .fetch_one(&self.pool)
            .await
            .map_err(db_err("has_credentials"))
    }
}

#[async_trait]
impl PendingChallengeCounter for PostgresMfaRepository {
    /// A passwordless ceremony is stored with no username until `finish`.
    #[instrument(skip(self))]
    async fn count_pending_anonymous(&self) -> Result<u64, DomainError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM mfa_challenges WHERE username = '' AND expires_at >= $1",
        )
        .bind(Timestamp::now().to_sqlx())
        .fetch_one(&self.pool)
        .await
        .map_err(db_err("count pending challenges"))?;
        Ok(count as u64)
    }
}
