//! The job that fills the hourly rollups, one closed hour at a time. Stores supply the
//! reads and the compare-and-swap writes; the order and the coverage rules live here.

use super::coverage::{first_open_hour, Coverage};
use jiff::Timestamp;

/// The reads and writes of the hour-rollup job, in a store's SQL. Each write stores the
/// next coverage only if the coverage is still `current`, in the same transaction as
/// the hour rows it adds or removes, and returns whether it did.
pub(crate) trait HourRollupStore {
    async fn read_coverage(&self) -> Result<Coverage, sqlx::Error>;

    /// The oldest client row's time, in Unix seconds.
    async fn oldest_client_row_secs(&self) -> Result<Option<i64>, sqlx::Error>;

    /// Drops the hour rows from `first_open` on.
    async fn give_back_hours(
        &self,
        current: Coverage,
        next: Coverage,
        first_open: i64,
    ) -> Result<bool, sqlx::Error>;

    /// Aggregates `hour` from the raw rows and stores it.
    async fn store_hour(
        &self,
        current: Coverage,
        next: Coverage,
        hour: i64,
    ) -> Result<bool, sqlx::Error>;
}

/// Aggregates up to `max_hours` closed hours the rollups do not hold yet: the hours
/// after the last one held first, then the history before the first one, newest
/// first. Returns how many it stored. A retention run that moved the coverage in
/// between turns the store into a no-op, since retention may be deleting that hour's
/// rows.
pub(crate) async fn roll_up_hours(
    store: &impl HourRollupStore,
    max_hours: u32,
) -> Result<u32, sqlx::Error> {
    let mut stored = 0;
    for _ in 0..max_hours {
        let coverage = store.read_coverage().await?;
        let open = first_open_hour(Timestamp::now().as_second());
        if coverage.holds_open_hours(open) {
            store
                .give_back_hours(coverage, coverage.without_hours_from(open), open)
                .await?;
            continue;
        }
        let hour = match coverage.next_hour_ahead(open) {
            Some(hour) => Some(hour),
            None => coverage.previous_hour(store.oldest_client_row_secs().await?),
        };
        let Some(hour) = hour else {
            break;
        };
        if store
            .store_hour(coverage, coverage.with_hour(hour), hour)
            .await?
        {
            stored += 1;
        }
    }
    Ok(stored)
}
