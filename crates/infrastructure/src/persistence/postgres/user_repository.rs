use crate::persistence::shared::mappers::{self, row_to_user, USER_COLUMNS};

use async_trait::async_trait;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::{AssertSqlSafe, PgPool};
use tracing::{info, instrument};

use ferrous_dns_application::ports::UserRepository;
use ferrous_dns_domain::{DomainError, User, UserRole};

use crate::persistence::shared::db_err;
use crate::persistence::shared::write_errors;

pub struct PostgresUserRepository {
    pool: PgPool,
}

impl PostgresUserRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

type UserRow = mappers::UserRow<jiff_sqlx::Timestamp>;

#[async_trait]
impl UserRepository for PostgresUserRepository {
    #[instrument(skip(self, password_hash))]
    async fn create(
        &self,
        username: &str,
        display_name: Option<&str>,
        password_hash: &str,
        role: UserRole,
    ) -> Result<User, DomainError> {
        let now = Timestamp::now();

        let row: UserRow = sqlx::query_as(
            AssertSqlSafe(format!("INSERT INTO users (username, display_name, password_hash, role, enabled, created_at, updated_at)
             VALUES ($1, $2, $3, $4, TRUE, $5, $6)
             RETURNING {USER_COLUMNS}")),
        )
        .bind(username)
        .bind(display_name)
        .bind(password_hash)
        .bind(role.as_str())
        .bind(now.to_sqlx())
        .bind(now.to_sqlx())
        .fetch_one(&self.pool)
        .await
        .map_err(write_errors::user("Failed to create user", username))?;

        info!(username = username, "User created in database");
        Ok(row_to_user(row))
    }

    #[instrument(skip(self))]
    async fn get_by_username(&self, username: &str) -> Result<Option<User>, DomainError> {
        let row: Option<UserRow> = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT {USER_COLUMNS}
             FROM users WHERE username = $1"
        )))
        .bind(username)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err("Failed to get user by username"))?;

        Ok(row.map(row_to_user))
    }

    #[instrument(skip(self))]
    async fn get_by_id(&self, id: i64) -> Result<Option<User>, DomainError> {
        let row: Option<UserRow> = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT {USER_COLUMNS}
             FROM users WHERE id = $1"
        )))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err("Failed to get user by id"))?;

        Ok(row.map(row_to_user))
    }

    #[instrument(skip(self))]
    async fn get_all(&self) -> Result<Vec<User>, DomainError> {
        let rows: Vec<UserRow> = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT {USER_COLUMNS}
             FROM users ORDER BY id"
        )))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to get all users"))?;

        Ok(rows.into_iter().map(row_to_user).collect())
    }

    #[instrument(skip(self, password_hash))]
    async fn update_password(&self, id: i64, password_hash: &str) -> Result<(), DomainError> {
        let result =
            sqlx::query("UPDATE users SET password_hash = $1, updated_at = $2 WHERE id = $3")
                .bind(password_hash)
                .bind(Timestamp::now().to_sqlx())
                .bind(id)
                .execute(&self.pool)
                .await
                .map_err(db_err("Failed to update user password"))?;

        if result.rows_affected() == 0 {
            return Err(DomainError::UserNotFound(id.to_string()));
        }

        Ok(())
    }

    /// Username-keyed auth state has no FK: purge it so sessions die and a reused name inherits no factors.
    #[instrument(skip(self))]
    async fn delete(&self, id: i64) -> Result<(), DomainError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(db_err("Failed to begin user delete"))?;

        let deleted: Option<String> =
            sqlx::query_scalar("DELETE FROM users WHERE id = $1 RETURNING username")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err("Failed to delete user"))?;

        let Some(username) = deleted else {
            return Err(DomainError::UserNotFound(id.to_string()));
        };

        for stmt in [
            "DELETE FROM auth_sessions WHERE username = $1",
            "DELETE FROM user_mfa WHERE username = $1",
            "DELETE FROM mfa_recovery_codes WHERE username = $1",
            "DELETE FROM webauthn_credentials WHERE username = $1",
            "DELETE FROM mfa_challenges WHERE username = $1",
        ] {
            sqlx::query(stmt)
                .bind(&username)
                .execute(&mut *tx)
                .await
                .map_err(db_err("Failed to delete user auth state"))?;
        }

        tx.commit()
            .await
            .map_err(db_err("Failed to commit user delete"))?;

        Ok(())
    }
}
