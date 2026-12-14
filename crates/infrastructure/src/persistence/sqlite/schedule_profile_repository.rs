use crate::persistence::shared::db_err;
use crate::persistence::shared::mappers::{
    self, row_to_schedule_profile, row_to_time_slot, SCHEDULE_PROFILE_COLUMNS, TIME_SLOT_COLUMNS,
};
use crate::persistence::shared::rfc3339;
use crate::persistence::shared::write_errors;
use async_trait::async_trait;
use ferrous_dns_application::ports::ScheduleProfileRepository;
use ferrous_dns_domain::{DomainError, ScheduleAction, ScheduleProfile, TimeSlot};
use jiff::{civil::Time, tz::TimeZone, Timestamp};
use sqlx::{AssertSqlSafe, SqlitePool};

type ProfileRow = mappers::ScheduleProfileRow<String>;
type SlotRow = mappers::TimeSlotRow<String>;

pub struct SqliteScheduleProfileRepository {
    pool: SqlitePool,
}

impl SqliteScheduleProfileRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl ScheduleProfileRepository for SqliteScheduleProfileRepository {
    async fn create(
        &self,
        name: String,
        timezone: TimeZone,
        comment: Option<String>,
    ) -> Result<ScheduleProfile, DomainError> {
        let now = rfc3339(Timestamp::now());

        let row = sqlx::query_as::<_, ProfileRow>(AssertSqlSafe(format!(
            "INSERT INTO schedule_profiles (name, timezone, comment, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?)
             RETURNING {SCHEDULE_PROFILE_COLUMNS}"
        )))
        .bind(&name)
        .bind(timezone.iana_name().unwrap_or_default())
        .bind(&comment)
        .bind(&now)
        .bind(&now)
        .fetch_one(&self.pool)
        .await
        .map_err(write_errors::schedule_profile(
            "Failed to create schedule profile",
            Some(&name),
        ))?;

        Ok(row_to_schedule_profile(row))
    }

    async fn get_by_id(&self, id: i64) -> Result<Option<ScheduleProfile>, DomainError> {
        let row = sqlx::query_as::<_, ProfileRow>(AssertSqlSafe(format!(
            "SELECT {SCHEDULE_PROFILE_COLUMNS}
             FROM schedule_profiles WHERE id = ?"
        )))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err("Failed to query schedule profile by id"))?;

        Ok(row.map(row_to_schedule_profile))
    }

    async fn get_all(&self) -> Result<Vec<ScheduleProfile>, DomainError> {
        let rows = sqlx::query_as::<_, ProfileRow>(AssertSqlSafe(format!(
            "SELECT {SCHEDULE_PROFILE_COLUMNS}
             FROM schedule_profiles ORDER BY name"
        )))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to query all schedule profiles"))?;

        Ok(rows.into_iter().map(row_to_schedule_profile).collect())
    }

    async fn update(
        &self,
        id: i64,
        name: Option<String>,
        timezone: Option<TimeZone>,
        comment: Option<String>,
    ) -> Result<ScheduleProfile, DomainError> {
        let now = rfc3339(Timestamp::now());

        let row = sqlx::query_as::<_, ProfileRow>(AssertSqlSafe(format!(
            "UPDATE schedule_profiles
             SET name       = COALESCE(?, name),
                 timezone   = COALESCE(?, timezone),
                 comment    = COALESCE(?, comment),
                 updated_at = ?
             WHERE id = ?
             RETURNING {SCHEDULE_PROFILE_COLUMNS}"
        )))
        .bind(&name)
        .bind(timezone.map(|tz| tz.iana_name().unwrap_or_default().to_owned()))
        .bind(&comment)
        .bind(&now)
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(write_errors::schedule_profile(
            "Failed to update schedule profile",
            name.as_deref(),
        ))?
        .ok_or(DomainError::ScheduleProfileNotFound(id))?;

        Ok(row_to_schedule_profile(row))
    }

    async fn delete(&self, id: i64) -> Result<(), DomainError> {
        let result = sqlx::query("DELETE FROM schedule_profiles WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to delete schedule profile"))?;

        if result.rows_affected() == 0 {
            return Err(DomainError::ScheduleProfileNotFound(id));
        }
        Ok(())
    }

    async fn get_slots(&self, profile_id: i64) -> Result<Vec<TimeSlot>, DomainError> {
        let rows = sqlx::query_as::<_, SlotRow>(AssertSqlSafe(format!(
            "SELECT {TIME_SLOT_COLUMNS}
             FROM time_slots
             WHERE profile_id = ?
             ORDER BY days, start_time"
        )))
        .bind(profile_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("Failed to query time slots"))?;

        Ok(rows.into_iter().filter_map(row_to_time_slot).collect())
    }

    async fn add_slot(
        &self,
        profile_id: i64,
        days: u8,
        start_time: Time,
        end_time: Time,
        action: ScheduleAction,
    ) -> Result<TimeSlot, DomainError> {
        let now = rfc3339(Timestamp::now());

        let row = sqlx::query_as::<_, SlotRow>(AssertSqlSafe(format!(
            "INSERT INTO time_slots (profile_id, days, start_time, end_time, action, created_at)
             VALUES (?, ?, ?, ?, ?, ?)
             RETURNING {TIME_SLOT_COLUMNS}"
        )))
        .bind(profile_id)
        .bind(i64::from(days))
        .bind(start_time.strftime(TimeSlot::TIME_FORMAT).to_string())
        .bind(end_time.strftime(TimeSlot::TIME_FORMAT).to_string())
        .bind(action.to_str())
        .bind(&now)
        .fetch_one(&self.pool)
        .await
        .map_err(write_errors::time_slot(
            "Failed to add time slot",
            profile_id,
        ))?;

        row_to_time_slot(row)
            .ok_or_else(|| DomainError::DatabaseError("Invalid time slot row".into()))
    }

    async fn delete_slot(&self, slot_id: i64) -> Result<(), DomainError> {
        let result = sqlx::query("DELETE FROM time_slots WHERE id = ?")
            .bind(slot_id)
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to delete time slot"))?;

        if result.rows_affected() == 0 {
            return Err(DomainError::TimeSlotNotFound(slot_id));
        }
        Ok(())
    }

    async fn assign_to_group(&self, group_id: i64, profile_id: i64) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO group_schedule_profiles (group_id, profile_id)
             VALUES (?, ?)
             ON CONFLICT(group_id) DO UPDATE SET profile_id = excluded.profile_id",
        )
        .bind(group_id)
        .bind(profile_id)
        .execute(&self.pool)
        .await
        .map_err(db_err("Failed to assign schedule profile to group"))?;
        Ok(())
    }

    async fn unassign_from_group(&self, group_id: i64) -> Result<(), DomainError> {
        sqlx::query("DELETE FROM group_schedule_profiles WHERE group_id = ?")
            .bind(group_id)
            .execute(&self.pool)
            .await
            .map_err(db_err("Failed to unassign schedule profile from group"))?;
        Ok(())
    }

    async fn get_group_assignment(&self, group_id: i64) -> Result<Option<i64>, DomainError> {
        let row = sqlx::query_as::<_, (i64,)>(
            "SELECT profile_id FROM group_schedule_profiles WHERE group_id = ?",
        )
        .bind(group_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err("Failed to query group schedule assignment"))?;

        Ok(row.map(|(pid,)| pid))
    }

    async fn get_all_group_assignments(&self) -> Result<Vec<(i64, i64)>, DomainError> {
        sqlx::query_as::<_, (i64, i64)>("SELECT group_id, profile_id FROM group_schedule_profiles")
            .fetch_all(&self.pool)
            .await
            .map_err(db_err("Failed to query group schedule assignments"))
    }
}
