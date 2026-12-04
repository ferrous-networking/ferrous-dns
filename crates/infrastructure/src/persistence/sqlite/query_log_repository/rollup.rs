//! Per-minute aggregates kept beside the raw `query_log` rows; the rules and the
//! upserts are in `shared::query_log::minute_rollup`, the hourly ones in `hour_rollup`.

use crate::persistence::shared::query_log::buckets::{
    ceil_bucket, first_complete_minute as switch_minute, HOUR_SECS, MINUTE_SECS,
};
use crate::persistence::shared::query_log::minute_rollup::{
    MinuteRollup, UPSERT_BLOCK_SOURCE, UPSERT_MINUTE, UPSERT_RECORD_TYPE, UPSERT_UPSTREAM,
};
use crate::persistence::shared::unix_cutoff;
use sqlx::sqlite::{Sqlite, SqliteConnection};
use sqlx::{Executor, SqlitePool};

/// Column format of a bucket boundary. Boundaries come from stored rows, the clock or
/// a window start, all inside chrono's range; one outside it is an error rather than a
/// silently empty range.
pub(super) fn bucket_ts(unix_secs: i64) -> Result<String, sqlx::Error> {
    unix_cutoff(unix_secs)
        .ok_or_else(|| sqlx::Error::Protocol(format!("bucket {unix_secs} is outside the calendar")))
}

/// Where a read of the window starting at `cutoff_secs` switches to the minute
/// rollups (`buckets::first_complete_minute`).
pub(super) async fn first_complete_minute<'e, E>(
    executor: E,
    cutoff_secs: i64,
) -> Result<i64, sqlx::Error>
where
    E: Executor<'e, Database = Sqlite>,
{
    let since: i64 = sqlx::query_scalar("SELECT minute_since FROM query_log_rollup_state")
        .fetch_one(executor)
        .await?;
    Ok(switch_minute(cutoff_secs, since))
}

pub(super) async fn persist(
    rollup: &MinuteRollup,
    conn: &mut SqliteConnection,
    bucket: i64,
) -> Result<(), sqlx::Error> {
    for (source, counters) in &rollup.by_source {
        let mut q = sqlx::query(UPSERT_MINUTE)
            .bind(bucket)
            .bind(source.as_str());
        for value in counters.values() {
            q = q.bind(value);
        }
        q.execute(&mut *conn).await?;
    }
    for (record_type, count) in &rollup.record_types {
        sqlx::query(UPSERT_RECORD_TYPE)
            .bind(bucket)
            .bind(record_type.as_str())
            .bind(count)
            .execute(&mut *conn)
            .await?;
    }
    for (source, count) in &rollup.block_sources {
        sqlx::query(UPSERT_BLOCK_SOURCE)
            .bind(bucket)
            .bind(source.to_str())
            .bind(count)
            .execute(&mut *conn)
            .await?;
    }
    for ((pool, server), count) in &rollup.upstreams {
        sqlx::query(UPSERT_UPSTREAM)
            .bind(bucket)
            .bind(pool.as_deref().unwrap_or(""))
            .bind(server.as_deref().unwrap_or(""))
            .bind(count)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

/// Drops every bucket that starts before `unix_secs`, in one transaction so the
/// tables never disagree about the retained range. A bucket straddling the cutoff
/// goes whole while its newer raw rows stay, so the coverage in
/// `query_log_rollup_state` moves past it, and the hourly job never refills an
/// hour before it.
pub(super) async fn prune_before(pool: &SqlitePool, unix_secs: i64) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    for sql in [
        "DELETE FROM query_log_minute WHERE bucket < ?",
        "DELETE FROM query_log_minute_record_type WHERE bucket < ?",
        "DELETE FROM query_log_minute_block_source WHERE bucket < ?",
        "DELETE FROM query_log_minute_upstream WHERE bucket < ?",
        "DELETE FROM query_log_hour_domain WHERE bucket < ?",
        "DELETE FROM query_log_hour_client WHERE bucket < ?",
    ] {
        sqlx::query(sql).bind(unix_secs).execute(&mut *tx).await?;
    }
    // Raising the three hour bounds to the same value keeps since >= floor and
    // until >= since.
    sqlx::query(
        "UPDATE query_log_rollup_state SET
             minute_since = MAX(minute_since, ?1),
             hour_since = MAX(hour_since, ?2),
             hour_until = MAX(hour_until, ?2),
             hour_floor = MAX(hour_floor, ?2)",
    )
    .bind(ceil_bucket(unix_secs, MINUTE_SECS))
    .bind(ceil_bucket(unix_secs, HOUR_SECS))
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}
