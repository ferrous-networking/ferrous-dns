//! Hourly aggregates of client queries, for the top lists. A background job fills them
//! from the raw log one closed hour at a time (`roll_up_hours`); reads take the hours
//! they hold and the raw rows around them (`split_hours`). The coverage rules are in
//! `shared::query_log::coverage`. Schema in the `*_query_log_hour_rollups` migration,
//! SQL reference in `tests/support/hour_rollups.sql`.

use super::rollup::bucket_ts;
use crate::persistence::shared::query_log::buckets::HOUR_SECS;
use crate::persistence::shared::query_log::coverage::{first_open_hour, Coverage};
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

/// Aggregates up to `max_hours` closed hours the rollups do not hold yet: the hours
/// after the last one held first, then the history before the first one, newest
/// first. Returns how many it stored.
///
/// Each hour is aggregated on the read pool, so the write lock is held only to store
/// it. A retention run that moved the coverage in between turns the store into a
/// no-op, since retention may be deleting that hour's rows.
pub(super) async fn roll_up_hours(
    read_pool: &SqlitePool,
    write_pool: &SqlitePool,
    max_hours: u32,
) -> Result<u32, sqlx::Error> {
    let mut stored = 0;
    for _ in 0..max_hours {
        let coverage = read_coverage(read_pool).await?;
        let open = first_open_hour_now();
        if coverage.holds_open_hours(open) {
            give_back_open_hours(write_pool, coverage, open).await?;
            continue;
        }
        let Some(hour) = next_hour(read_pool, coverage, open).await? else {
            break;
        };
        let domains = aggregate(read_pool, "domain", hour).await?;
        let clients = aggregate(read_pool, "COALESCE(doh_client_id, client_ip)", hour).await?;
        if store(write_pool, coverage, hour, &domains, &clients).await? {
            stored += 1;
        }
    }
    Ok(stored)
}

async fn next_hour(
    pool: &SqlitePool,
    coverage: Coverage,
    first_open: i64,
) -> Result<Option<i64>, sqlx::Error> {
    if let Some(hour) = coverage.next_hour_ahead(first_open) {
        return Ok(Some(hour));
    }
    let oldest: Option<i64> = sqlx::query_scalar(
        "SELECT CAST(strftime('%s', MIN(created_at)) AS INTEGER)
         FROM query_log WHERE query_source = 'client'",
    )
    .fetch_one(pool)
    .await?;
    Ok(coverage.previous_hour(oldest))
}

/// Drops the hours held from `first_open` on, which a clock running ahead closed too
/// early, unless the coverage changed since it was read.
async fn give_back_open_hours(
    pool: &SqlitePool,
    read_as: Coverage,
    first_open: i64,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    if !replace_coverage(&mut tx, read_as, read_as.without_hours_from(first_open)).await? {
        return Ok(());
    }
    for table in ["query_log_hour_domain", "query_log_hour_client"] {
        sqlx::query(AssertSqlSafe(format!(
            "DELETE FROM {table} WHERE bucket >= ?"
        )))
        .bind(first_open)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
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

/// Stores one hour and extends the coverage over it, unless the coverage is no
/// longer the one the hour was picked from.
async fn store(
    pool: &SqlitePool,
    picked_from: Coverage,
    hour: i64,
    domains: &HourCounts,
    clients: &HourCounts,
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if !replace_coverage(&mut tx, picked_from, picked_from.with_hour(hour)).await? {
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
