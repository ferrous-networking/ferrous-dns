//! Per-minute aggregates kept beside the raw `query_log` rows; the rules and the
//! upserts are in `shared::query_log::minute_rollup` and are written with each batch
//! (`shared::query_log::batch`), the hourly ones in `hour_rollup`.

use crate::persistence::shared::query_log::buckets::{
    bucket_time, ceil_bucket, first_complete_minute as switch_minute, HOUR_SECS, MINUTE_SECS,
};
use crate::persistence::shared::sql_ts;
use sqlx::sqlite::Sqlite;
use sqlx::{Executor, SqlitePool};

/// Column format of a bucket boundary (`buckets::bucket_time`).
pub(super) fn bucket_ts(unix_secs: i64) -> Result<String, sqlx::Error> {
    bucket_time(unix_secs).map(sql_ts)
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
