//! The `clients` SQL that the client and group repositories share.

use crate::persistence::shared::mappers;
use chrono::{DateTime, Utc};

pub(crate) type ClientRow = mappers::ClientRow<DateTime<Utc>>;

macro_rules! client_select {
    ($($tail:tt)*) => {
        concat!(
            "SELECT id, ip_address, mac_address, hostname, first_seen, last_seen, query_count,
            floor(extract(epoch FROM last_mac_update))::BIGINT AS last_mac_update,
            floor(extract(epoch FROM last_hostname_update))::BIGINT AS last_hostname_update,
            group_id,
            comment
     FROM clients",
            $($tail)*
        )
    };
}

pub(crate) const CLIENT_SELECT_BY_IP: &str = client_select!(" WHERE ip_address = $1");

pub(crate) const CLIENT_SELECT_BY_ID: &str = client_select!(" WHERE id = $1");

pub(crate) const CLIENT_SELECT_BY_GROUP: &str =
    client_select!(" WHERE group_id = $1 ORDER BY last_seen DESC");

// `id` breaks ties, so clients seen in the same second keep one order across pages
// and backends.
pub(crate) const CLIENT_SELECT_ALL: &str =
    client_select!(" ORDER BY date_trunc('second', last_seen) DESC, id DESC LIMIT $1 OFFSET $2");

pub(crate) const CLIENT_COUNT_ALL: &str = "SELECT COUNT(*) FROM clients";

pub(crate) const CLIENT_SELECT_ACTIVE: &str = client_select!(
    " WHERE last_seen > $1 ORDER BY date_trunc('second', last_seen) DESC, id DESC LIMIT $2 OFFSET $3"
);

/// Counts the rows [`CLIENT_SELECT_ACTIVE`] pages through.
pub(crate) const CLIENT_COUNT_ACTIVE: &str = "SELECT COUNT(*) FROM clients WHERE last_seen > $1";

/// Binds the MAC's and the last-seen cutoff (`shared::clients`), then the limit.
pub(crate) const CLIENT_SELECT_NEEDS_MAC_UPDATE: &str = client_select!(
    " WHERE (last_mac_update IS NULL OR last_mac_update < $1)
     AND last_seen > $2
     ORDER BY last_seen DESC LIMIT $3"
);

/// Clients whose name the PTR sync may replace: never one named by hand, and one
/// named over mDNS only once its announcement is older than the cutoff `$cutoff`.
macro_rules! ptr_may_rename {
    ($cutoff:literal) => {
        concat!(
            "(hostname_source IS NULL OR hostname_source = 'ptr'
          OR (hostname_source = 'mdns' AND last_hostname_update < ",
            $cutoff,
            "))"
        )
    };
}

/// Binds the hostname's, the mDNS name's and the last-seen cutoff
/// (`shared::clients`), then the limit.
pub(crate) const CLIENT_SELECT_NEEDS_HOSTNAME_UPDATE: &str = client_select!(
    " WHERE (last_hostname_update IS NULL OR last_hostname_update < $1)
     AND ",
    ptr_may_rename!("$2"),
    "
     AND last_seen > $3
     ORDER BY last_seen DESC LIMIT $4"
);

macro_rules! update_hostname {
    ($($guard:tt)*) => {
        concat!(
            "UPDATE clients SET
                 hostname = $1,
                 hostname_source = $2,
                 last_hostname_update = $3,
                 updated_at = $4
             WHERE ip_address = $5",
            $($guard)*
        )
    };
}

pub(crate) const UPDATE_HOSTNAME: &str = update_hostname!();

/// An automatic source never replaces a name set by hand.
pub(crate) const UPDATE_HOSTNAME_UNLESS_MANUAL: &str =
    update_hostname!(" AND (hostname_source IS NULL OR hostname_source <> 'manual')");

/// Binds the mDNS name's cutoff last.
pub(crate) const UPDATE_HOSTNAME_FROM_PTR: &str = update_hostname!(" AND ", ptr_may_rename!("$6"));
