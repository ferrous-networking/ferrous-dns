//! Which hours the hourly rollups hold (`query_log_rollup_state`), and the rules that
//! read and move that coverage. Every adapter reads the coverage and stores the next
//! one with a compare-and-swap on all three bounds, in the same transaction as the
//! hour rows it adds or removes.

use super::buckets::{ceil_bucket, hour_bucket, HOUR_SECS};

/// How long after an hour ends before the job aggregates it. A flush stamps its rows
/// when it runs, so the last rows of an hour land just after the hour has closed.
pub const CLOSE_LAG_SECS: i64 = 60;

/// Start of the first hour the clock has not closed yet: every hour before it ended at
/// least `CLOSE_LAG_SECS` before `now_secs`.
pub fn first_open_hour(now_secs: i64) -> i64 {
    hour_bucket(now_secs - CLOSE_LAG_SECS)
}

/// Hours in `[since, until)` are held completely. `floor` is retention's cutoff
/// rounded up: no hour before it is filled, its raw rows may be going away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Coverage {
    pub since: i64,
    pub until: i64,
    pub floor: i64,
}

/// A window split for the hourly rollups: raw rows from the window start up to
/// `from`, buckets in `[from, until)`, raw rows again from `until` on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HourSpan {
    pub from: i64,
    pub until: i64,
}

impl Coverage {
    /// The split of a window starting at `cutoff_secs`, read while `first_open` is the
    /// first open hour.
    pub fn split(self, cutoff_secs: i64, first_open: i64) -> HourSpan {
        let from = ceil_bucket(cutoff_secs, HOUR_SECS).max(self.since);
        // Hours held beyond the clock were closed by a clock that ran ahead; it has since
        // stepped back and logs rows into them again, so they are read raw until the job
        // gives them back.
        let held_until = self.until.min(first_open);
        // Without a held hour inside the window, the whole window is a raw tail.
        if from < held_until {
            HourSpan {
                from,
                until: held_until,
            }
        } else {
            HourSpan {
                from: cutoff_secs,
                until: cutoff_secs,
            }
        }
    }

    /// Whether hours from `first_open` on are held, which a clock running ahead closed
    /// too early. The empty range holds nothing, so it never does.
    pub fn holds_open_hours(self, first_open: i64) -> bool {
        self.since < self.until && self.until > first_open
    }

    /// The coverage once the hours from `first_open` on are given back.
    pub fn without_hours_from(self, first_open: i64) -> Coverage {
        Coverage {
            since: self.since.min(first_open),
            until: first_open,
            ..self
        }
    }

    /// The closed hour right after the held ones, if the clock has closed it.
    pub fn next_hour_ahead(self, first_open: i64) -> Option<i64> {
        (self.until < first_open).then_some(self.until)
    }

    /// The hour right before the held ones, if the log still has rows that old.
    /// `oldest_row_secs` is the oldest client row's time. While retention deletes in
    /// batches the oldest row is still below its cutoff: `floor` is what keeps the job
    /// off an hour that is being deleted.
    pub fn previous_hour(self, oldest_row_secs: Option<i64>) -> Option<i64> {
        let previous = self.since - HOUR_SECS;
        oldest_row_secs
            .filter(|&oldest| previous >= hour_bucket(oldest).max(self.floor))
            .map(|_| previous)
    }

    /// The coverage once `hour`, picked from this coverage, is stored.
    pub fn with_hour(self, hour: i64) -> Coverage {
        if hour == self.until {
            Coverage {
                until: hour + HOUR_SECS,
                ..self
            }
        } else {
            Coverage {
                since: hour,
                ..self
            }
        }
    }
}
