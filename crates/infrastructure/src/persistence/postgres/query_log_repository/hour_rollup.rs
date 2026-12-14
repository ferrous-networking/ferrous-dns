//! Hourly aggregates of client queries, for the top lists. A background job fills them
//! from the raw log one closed hour at a time (`shared::query_log::hour_rollup`); reads
//! take the hours they hold and the raw rows around them (`split_hours`). The coverage
//! rules are in `shared::query_log::coverage`.

use super::super::whole_second;
use super::PostgresQueryLogRepository;
use crate::persistence::shared::query_log::buckets::{bucket_time, HOUR_SECS};
use crate::persistence::shared::query_log::coverage::{first_open_hour, Coverage};
use crate::persistence::shared::query_log::hour_rollup::HourRollupStore;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::{AssertSqlSafe, Executor, PgConnection, Postgres};

async fn read_coverage<'e, E>(executor: E) -> Result<Coverage, sqlx::Error>
where
    E: Executor<'e, Database = Postgres>,
{
    let (since, until, floor) =
        sqlx::query_as("SELECT hour_since, hour_until, hour_floor FROM query_log_rollup_state")
            .fetch_one(executor)
            .await?;
    Ok(Coverage {
        since,
        until,
        floor,
    })
}

/// Replaces the coverage with `next`, inside `tx`, if it still is `current`. The
/// update locks the state row, so a concurrent retention run waits for this one.
async fn replace_coverage(
    tx: &mut PgConnection,
    current: Coverage,
    next: Coverage,
) -> Result<bool, sqlx::Error> {
    let replaced = sqlx::query(
        "UPDATE query_log_rollup_state SET hour_since = $1, hour_until = $2
         WHERE hour_since = $3 AND hour_until = $4 AND hour_floor = $5",
    )
    .bind(next.since)
    .bind(next.until)
    .bind(current.since)
    .bind(current.until)
    .bind(current.floor)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    Ok(replaced == 1)
}

fn first_open_hour_now() -> i64 {
    first_open_hour(Timestamp::now().as_second())
}

/// A window ending now, split for the hourly rollups: raw rows in `[cutoff, lead_end)`
/// and from `tail_start` on, buckets in `[from, until)`.
pub(super) struct HourSplit {
    pub cutoff: Timestamp,
    pub lead_end: Timestamp,
    pub from: i64,
    pub until: i64,
    pub tail_start: Timestamp,
}

/// Run the read that binds the split on the same transaction, so a retention run in
/// between cannot move the coverage under it.
pub(super) async fn split_hours<'e, E>(
    executor: E,
    start: Timestamp,
) -> Result<HourSplit, sqlx::Error>
where
    E: Executor<'e, Database = Postgres>,
{
    let span = read_coverage(executor)
        .await?
        .split(whole_second(start).as_second(), first_open_hour_now());
    Ok(HourSplit {
        cutoff: start,
        lead_end: bucket_time(span.from)?,
        tail_start: bucket_time(span.until)?,
        from: span.from,
        until: span.until,
    })
}

impl HourRollupStore for PostgresQueryLogRepository {
    async fn read_coverage(&self) -> Result<Coverage, sqlx::Error> {
        read_coverage(&self.write_pool).await
    }

    async fn oldest_client_row_secs(&self) -> Result<Option<i64>, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT floor(extract(epoch FROM MIN(created_at)))::BIGINT
             FROM query_log WHERE query_source = 'client'",
        )
        .fetch_one(&self.write_pool)
        .await
    }

    async fn give_back_hours(
        &self,
        current: Coverage,
        next: Coverage,
        first_open: i64,
    ) -> Result<bool, sqlx::Error> {
        let mut tx = self.write_pool.begin().await?;
        if !replace_coverage(&mut tx, current, next).await? {
            return Ok(false);
        }
        for table in ["query_log_hour_domain", "query_log_hour_client"] {
            sqlx::query(AssertSqlSafe(format!(
                "DELETE FROM {table} WHERE bucket >= $1"
            )))
            .bind(first_open)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    /// Aggregates the hour straight from the raw rows, inside the transaction that
    /// stores it.
    async fn store_hour(
        &self,
        current: Coverage,
        next: Coverage,
        hour: i64,
    ) -> Result<bool, sqlx::Error> {
        let mut tx = self.write_pool.begin().await?;
        if !replace_coverage(&mut tx, current, next).await? {
            return Ok(false);
        }
        let from = bucket_time(hour)?;
        let until = bucket_time(hour + HOUR_SECS)?;
        for (table, key_column, key_expr) in [
            ("query_log_hour_domain", "domain", "domain"),
            (
                "query_log_hour_client",
                "client_ip",
                "COALESCE(doh_client_id, client_ip)",
            ),
        ] {
            sqlx::query(AssertSqlSafe(format!(
                "DELETE FROM {table} WHERE bucket = $1"
            )))
            .bind(hour)
            .execute(&mut *tx)
            .await?;
            sqlx::query(AssertSqlSafe(format!(
                "INSERT INTO {table} (bucket, {key_column}, blocked, count)
                 SELECT $1, {key_expr}, blocked, COUNT(*) FROM query_log
                 WHERE query_source = 'client' AND created_at >= $2 AND created_at < $3
                 GROUP BY 2, 3"
            )))
            .bind(hour)
            .bind(from.to_sqlx())
            .bind(until.to_sqlx())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(true)
    }
}
