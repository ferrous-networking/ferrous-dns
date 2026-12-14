use crate::persistence::shared::mappers::{self, row_to_session, SESSION_COLUMNS};

use async_trait::async_trait;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::{AssertSqlSafe, PgPool};
use tracing::instrument;

use ferrous_dns_application::ports::SessionRepository;
use ferrous_dns_domain::{AuthSession, DomainError};

use crate::persistence::shared::{db_err, parse_input_ts};

pub struct PostgresSessionRepository {
    pool: PgPool,
    /// Session lookups run on every authenticated request, off the write pool.
    read_pool: PgPool,
}

impl PostgresSessionRepository {
    pub fn new(pool: PgPool, read_pool: PgPool) -> Self {
        Self { pool, read_pool }
    }
}

type SessionRow = mappers::SessionRow<jiff_sqlx::Timestamp>;

#[async_trait]
impl SessionRepository for PostgresSessionRepository {
    #[instrument(skip(self, session))]
    async fn create(&self, session: &AuthSession) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO auth_sessions (id, username, role, ip_address, user_agent,
                                        remember_me, created_at, last_seen_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(session.id.as_ref())
        .bind(session.username.as_ref())
        .bind(session.role.as_str())
        .bind(session.ip_address.as_ref())
        .bind(session.user_agent.as_ref())
        .bind(session.remember_me)
        .bind(parse_input_ts(&session.created_at)?.to_sqlx())
        .bind(parse_input_ts(&session.last_seen_at)?.to_sqlx())
        .bind(parse_input_ts(&session.expires_at)?.to_sqlx())
        .execute(&self.pool)
        .await
        .map_err(db_err("Failed to create session"))?;

        Ok(())
    }

    #[instrument(skip(self))]
    async fn get_by_id(&self, id: &str) -> Result<Option<AuthSession>, DomainError> {
        let row: Option<SessionRow> = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT {SESSION_COLUMNS}
             FROM auth_sessions WHERE id = $1"
        )))
        .bind(id)
        .fetch_optional(&self.read_pool)
        .await
        .map_err(db_err("Failed to get session"))?;

        Ok(row.map(row_to_session))
    }

    #[instrument(skip(self))]
    async fn update_last_seen(&self, id: &str) -> Result<(), DomainError> {
        sqlx::query("UPDATE auth_sessions SET last_seen_at = $1 WHERE id = $2")
            .bind(Timestamp::now().to_sqlx())
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to update session last_seen"))?;

        Ok(())
    }

    /// `id` may be a raw token: a revoke cannot tell a handle from one.
    #[instrument(skip(self, id))]
    async fn delete(&self, id: &str) -> Result<(), DomainError> {
        sqlx::query("DELETE FROM auth_sessions WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to delete session"))?;

        Ok(())
    }

    #[instrument(skip(self))]
    async fn delete_expired(&self) -> Result<u64, DomainError> {
        let result = sqlx::query("DELETE FROM auth_sessions WHERE expires_at < $1")
            .bind(Timestamp::now().to_sqlx())
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to delete expired sessions"))?;

        Ok(result.rows_affected())
    }

    #[instrument(skip(self, keep_id))]
    async fn delete_other_sessions(
        &self,
        username: &str,
        keep_id: &str,
    ) -> Result<u64, DomainError> {
        let result = sqlx::query("DELETE FROM auth_sessions WHERE username = $1 AND id <> $2")
            .bind(username)
            .bind(keep_id)
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to delete other sessions"))?;

        Ok(result.rows_affected())
    }

    #[instrument(skip(self))]
    async fn get_all_active(&self) -> Result<Vec<AuthSession>, DomainError> {
        let rows: Vec<SessionRow> = sqlx::query_as(
            AssertSqlSafe(format!("SELECT {SESSION_COLUMNS}
             FROM auth_sessions WHERE expires_at >= $1 ORDER BY date_trunc('second', last_seen_at) DESC")),
        )
        .bind(Timestamp::now().to_sqlx())
        .fetch_all(&self.read_pool)
        .await
        .map_err(db_err("Failed to get active sessions"))?;

        Ok(rows.into_iter().map(row_to_session).collect())
    }
}
