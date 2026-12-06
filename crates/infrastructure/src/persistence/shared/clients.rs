//! When a client's details are due again, as ages both stores turn into cutoffs and
//! bind. The rules live here; each store's SQL only compares.

use chrono::TimeDelta;

/// A MAC address looked up longer ago than this is looked up again.
pub(crate) const MAC_MAX_AGE: TimeDelta = TimeDelta::minutes(5);

/// Only a client seen within this long gets its MAC looked up again.
pub(crate) const MAC_SEEN_WITHIN: TimeDelta = TimeDelta::days(1);

/// A hostname looked up longer ago than this is looked up again.
pub(crate) const HOSTNAME_MAX_AGE: TimeDelta = TimeDelta::hours(1);

/// Only a client seen within this long gets its hostname looked up again.
pub(crate) const HOSTNAME_SEEN_WITHIN: TimeDelta = TimeDelta::days(7);

/// A name announced over mDNS holds against PTR until the device has gone this long
/// without announcing it again.
pub(crate) const MDNS_NAME_HOLDS_FOR: TimeDelta = TimeDelta::days(1);

/// The windows of the client stats' `active_24h` and `active_7d`.
pub(crate) const ACTIVE_DAY: TimeDelta = TimeDelta::days(1);
pub(crate) const ACTIVE_WEEK: TimeDelta = TimeDelta::days(7);
