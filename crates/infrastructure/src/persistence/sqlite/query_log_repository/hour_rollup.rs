//! Hourly aggregates of client queries, for the top lists. A background job fills them
//! from the raw log one closed hour at a time (`shared::query_log::hour_rollup`); reads
//! take the hours they hold and the raw rows around them (`split_hours`). The coverage
//! rules are in `shared::query_log::coverage`. Schema in the `*_query_log_hour_rollups` migration,
//! SQL reference in `tests/support/hour_rollups.sql`.

use super::rollup::bucket_ts;
use super::SqliteQueryLogRepository;
use crate::persistence::shared::query_log::buckets::HOUR_SECS;
use crate::persistence::shared::query_log::coverage::{first_open_hour, Coverage};
use crate::persistence::shared::query_log::hour_rollup::HourRollupStore;
use crate::persistence::shared::sql_ts;
use chrono::{DateTime, Utc};
use sqlx::{AssertSqlSafe, Executor, Sqlite, SqliteConnection, SqlitePool};

/// Rows per insert: four binds each, within SQLite's 999-variable floor.
const ROWS_PER_INSERT: usize = 999 / 4;

async fn read_coverage<'e, E>(executor: E) -> Result<Coverage, sqlx::Error>
where
    E: Executor<'e, Database = Sqlite>,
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
/// update is the transaction's first statement, so it takes the write lock and
/// waits out a busy writer; a transaction that reads first cannot wait when it
/// upgrades.
async fn replace_coverage(
    tx: &mut SqliteConnection,
    current: Coverage,
    next: Coverage,
) -> Result<bool, sqlx::Error> {
    let replaced = sqlx::query(
        "UPDATE query_log_rollup_state SET hour_since = ?, hour_until = ?
         WHERE hour_since = ? AND hour_until = ? AND hour_floor = ?",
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
    first_open_hour(Utc::now().timestamp())
}

/// A window ending now, split for the hourly rollups: raw rows in `[cutoff, lead_end)`
/// and from `tail_start` on, buckets in `[from, until)`.
pub(super) struct HourSplit {
    pub cutoff: String,
    pub lead_end: String,
    pub from: i64,
    pub until: i64,
    pub tail_start: String,
}

/// Run the read that binds the split on the same transaction, so a retention run in
/// between cannot move the coverage under it.
pub(super) async fn split_hours<'e, E>(
    executor: E,
    start: DateTime<Utc>,
) -> Result<HourSplit, sqlx::Error>
where
    E: Executor<'e, Database = Sqlite>,
{
    let span = read_coverage(executor)
        .await?
        .split(start.timestamp(), first_open_hour_now());
    Ok(HourSplit {
        cutoff: sql_ts(start),
        lead_end: bucket_ts(span.from)?,
        tail_start: bucket_ts(span.until)?,
        from: span.from,
        until: span.until,
    })
}

impl HourRollupStore for SqliteQueryLogRepository {
    async fn read_coverage(&self) -> Result<Coverage, sqlx::Error> {
        read_coverage(&self.read_pool).await
    }

    async fn oldest_client_row_secs(&self) -> Result<Option<i64>, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT CAST(strftime('%s', MIN(created_at)) AS INTEGER)
             FROM query_log WHERE query_source = 'client'",
        )
        .fetch_one(&self.read_pool)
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
                "DELETE FROM {table} WHERE bucket >= ?"
            )))
            .bind(first_open)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    /// Aggregates the hour on the read pool, so the write lock is held only to store
    /// it.
    async fn store_hour(
        &self,
        current: Coverage,
        next: Coverage,
        hour: i64,
    ) -> Result<bool, sqlx::Error> {
        let domains = aggregate(&self.read_pool, "domain", hour).await?;
        let clients =
            aggregate(&self.read_pool, "COALESCE(doh_client_id, client_ip)", hour).await?;
        store(&self.write_pool, current, next, hour, &domains, &clients).await
    }
}

type HourCounts = Vec<(String, i64, i64)>;

async fn aggregate(
    pool: &SqlitePool,
    key_column: &str,
    hour: i64,
) -> Result<HourCounts, sqlx::Error> {
    sqlx::query_as(AssertSqlSafe(format!(
        "SELECT {key_column}, blocked != 0, COUNT(*) FROM query_log
         WHERE query_source = 'client' AND created_at >= ? AND created_at < ?
         GROUP BY 1, 2"
    )))
    .bind(bucket_ts(hour)?)
    .bind(bucket_ts(hour + HOUR_SECS)?)
    .fetch_all(pool)
    .await
}

/// Stores one hour with the `next` coverage, if the coverage is still `current`.
async fn store(
    pool: &SqlitePool,
    current: Coverage,
    next: Coverage,
    hour: i64,
    domains: &HourCounts,
    clients: &HourCounts,
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if !replace_coverage(&mut tx, current, next).await? {
        return Ok(false);
    }
    for (table, key_column, counts) in [
        ("query_log_hour_domain", "domain", domains),
        ("query_log_hour_client", "client_ip", clients),
    ] {
        sqlx::query(AssertSqlSafe(format!(
            "DELETE FROM {table} WHERE bucket = ?"
        )))
        .bind(hour)
        .execute(&mut *tx)
        .await?;
        for chunk in counts.chunks(ROWS_PER_INSERT) {
            let values = vec!["(?, ?, ?, ?)"; chunk.len()].join(", ");
            let sql = format!(
                "INSERT INTO {table} (bucket, {key_column}, blocked, count) VALUES {values}"
            );
            let mut q = sqlx::query(AssertSqlSafe(sql));
            for (key, blocked, count) in chunk {
                q = q.bind(hour).bind(key).bind(blocked).bind(count);
            }
            q.execute(&mut *tx).await?;
        }
    }
    tx.commit().await?;
    Ok(true)
}
