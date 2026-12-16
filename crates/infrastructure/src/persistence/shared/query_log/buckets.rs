use crate::persistence::shared::sql_ts;
use ferrous_dns_application::ports::TimeGranularity;
use jiff::Timestamp;

pub(crate) const MINUTE_SECS: i64 = 60;
pub const HOUR_SECS: i64 = 3_600;

/// A bucket boundary as an instant. Boundaries come from the stored coverage, the clock
/// or a window start, all inside jiff's range; a stored one outside it fails to
/// decode rather than bounding a silently empty range.
pub(crate) fn bucket_time(unix_secs: i64) -> Result<Timestamp, sqlx::Error> {
    Timestamp::from_second(unix_secs).map_err(|_| {
        sqlx::Error::Decode(format!("bucket {unix_secs} is outside the calendar").into())
    })
}

/// Start of the minute containing `unix_secs`.
pub fn minute_bucket(unix_secs: i64) -> i64 {
    unix_secs - unix_secs.rem_euclid(MINUTE_SECS)
}

/// Start of the hour containing `unix_secs`.
pub fn hour_bucket(unix_secs: i64) -> i64 {
    unix_secs - unix_secs.rem_euclid(HOUR_SECS)
}

/// First bucket of `size` seconds that starts at or after `unix_secs`.
pub fn ceil_bucket(unix_secs: i64, size: i64) -> i64 {
    unix_secs.saturating_add(size - 1).div_euclid(size) * size
}

/// First rollup bucket of a window ending now. Rollup-backed reads are
/// minute-aligned: they include the whole minute the window starts in.
/// Saturates at the epoch so an absurd window can't overflow the subtraction.
pub fn window_start_bucket(hours: f32) -> i64 {
    let window_secs = (hours * 3_600.0) as i64;
    minute_bucket(
        Timestamp::now()
            .as_second()
            .saturating_sub(window_secs)
            .max(0),
    )
}

/// Where a read of the window starting at `cutoff_secs` switches to the minute
/// rollups: the first bucket inside the window that they hold completely, given the
/// first minute they hold (`minute_since`). Raw rows cover the window before it, so
/// raw part plus buckets equals the raw window.
pub fn first_complete_minute(cutoff_secs: i64, minute_since: i64) -> i64 {
    ceil_bucket(cutoff_secs, MINUTE_SECS).max(minute_since)
}

/// Every width divides a UTC day, so epoch-aligned buckets match wall-clock ones.
pub fn bucket_width_secs(granularity: TimeGranularity) -> i64 {
    match granularity {
        TimeGranularity::Minute => 60,
        TimeGranularity::TenMinutes => 600,
        TimeGranularity::QuarterHour => 900,
        TimeGranularity::Hour => 3_600,
        TimeGranularity::Day => 86_400,
    }
}

/// A timeline bucket's start as the API shows it.
pub(crate) fn format_bucket(unix_secs: i64) -> String {
    sql_ts(Timestamp::from_second(unix_secs).unwrap_or_default())
}
