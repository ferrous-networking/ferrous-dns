//! The PostgreSQL adapters. Schema in `migrations/postgres`; columns use native types
//! (`timestamptz`, `boolean`), and every adapter formats timestamps into the same
//! strings the SQLite adapters return, so the API cannot tell the backends apart.

mod api_token_repository;
mod block_filter_store;
mod blocked_service_repository;
mod blocklist_source_repository;
mod client_repository;
mod client_sql;
mod client_subnet_repository;
mod copy_end;
mod custom_service_repository;
mod database_info;
mod doh_id_repository;
mod group_repository;
mod list_source_sql;
mod managed_domain_repository;
mod mfa_repository;
mod pools;
mod query_log_repository;
mod regex_filter_repository;
mod safe_search_config_repository;
mod schedule_profile_repository;
mod session_repository;
mod user_repository;
mod whitelist_source_repository;

pub(crate) use api_token_repository::PostgresApiTokenRepository;
pub(crate) use block_filter_store::PostgresBlockFilterStore;
pub(crate) use blocked_service_repository::PostgresBlockedServiceRepository;
pub(crate) use blocklist_source_repository::PostgresBlocklistSourceRepository;
pub use client_repository::PostgresClientRepository;
pub(crate) use client_subnet_repository::PostgresClientSubnetRepository;
pub(crate) use copy_end::PostgresCopyEnd;
pub(crate) use custom_service_repository::PostgresCustomServiceRepository;
pub(crate) use database_info::PostgresDatabaseInfo;
pub(crate) use doh_id_repository::PostgresDohIdRepository;
pub(crate) use group_repository::PostgresGroupRepository;
pub(crate) use managed_domain_repository::PostgresManagedDomainRepository;
pub(crate) use mfa_repository::PostgresMfaRepository;
pub use pools::{connect_options, migrate, PostgresPools};
pub(crate) use query_log_repository::PostgresQueryLogRepository;
pub(crate) use regex_filter_repository::PostgresRegexFilterRepository;
pub(crate) use safe_search_config_repository::PostgresSafeSearchConfigRepository;
pub(crate) use schedule_profile_repository::PostgresScheduleProfileRepository;
pub(crate) use session_repository::PostgresSessionRepository;
pub(crate) use user_repository::PostgresUserRepository;
pub(crate) use whitelist_source_repository::PostgresWhitelistSourceRepository;

use crate::dns::BlockFilterStores;
use crate::persistence::shared::Bind;
use crate::persistence::Stores;
use ferrous_dns_application::drop_counter::DropCounter;
use ferrous_dns_domain::config::DatabaseConfig;
use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use sqlx::postgres::PgArguments;
use sqlx::query::Query;
use sqlx::{PgPool, Postgres};
use std::borrow::Cow;
use std::sync::Arc;

/// `sql` with each `?` placeholder numbered `$1`, `$2`, … in order, for the SQL
/// shared with SQLite. A `?` inside a quoted literal stays as it is.
pub fn numbered(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len() + 16);
    let mut n = 0;
    let mut quoted = false;
    for ch in sql.chars() {
        match ch {
            '\'' => {
                quoted = !quoted;
                out.push(ch);
            }
            '?' if !quoted => {
                n += 1;
                out.push('$');
                out.push_str(&n.to_string());
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Binds `binds` to the query's placeholders, in order.
pub(crate) fn bind_all<'q>(
    mut query: Query<'q, Postgres, PgArguments>,
    binds: &'q [Bind<'q>],
) -> Query<'q, Postgres, PgArguments> {
    for bind in binds {
        query = match bind {
            Bind::Text(text) => query.bind(text.as_ref()),
            Bind::Int(n) => query.bind(*n),
            // An instant before PostgreSQL's range bounds the same rows as its first one.
            Bind::Time(t) => query.bind((*t).max(earliest()).to_sqlx()),
        };
    }
    query
}

/// `text` as PostgreSQL can store it: a `text` value cannot hold U+0000, which a name
/// decoded from the wire may carry, so it becomes U+FFFD.
pub(crate) fn pg_text(text: &str) -> Cow<'_, str> {
    if text.contains('\0') {
        Cow::Owned(text.replace('\0', "\u{FFFD}"))
    } else {
        Cow::Borrowed(text)
    }
}

/// The first instant PostgreSQL and jiff both hold; earlier than any row.
pub(crate) fn earliest() -> Timestamp {
    Timestamp::from_second(-62_135_596_800).unwrap_or(Timestamp::UNIX_EPOCH)
}

/// `at` cut to its whole second. SQLite compares `YYYY-MM-DD HH:MM:SS` text, so a
/// window there starts with the whole second its cutoff falls in; PostgreSQL's cutoffs
/// are cut the same way, or the two backends disagree on that second's rows.
pub(crate) fn whole_second(at: Timestamp) -> Timestamp {
    // `as_second` truncates toward zero, so an instant before the epoch with a
    // fractional part needs a second taken off to floor it, matching how the
    // stored `YYYY-MM-DD HH:MM:SS` text compares lexicographically.
    let whole = Timestamp::from_second(at.as_second()).unwrap_or(Timestamp::MIN);
    if whole > at {
        whole
            .checked_sub(SignedDuration::from_secs(1))
            .unwrap_or(Timestamp::MIN)
    } else {
        whole
    }
}

/// The instant `delta` before now, to the second; [`earliest`] when that lies before
/// it, since windows and retentions come from unvalidated numbers.
pub(crate) fn before_now(delta: SignedDuration) -> Timestamp {
    Timestamp::now()
        .checked_sub(delta)
        .map(|at| whole_second(at).max(earliest()))
        .unwrap_or_else(|_| earliest())
}

/// The start of a window `hours` long, as [`before_now`] bounds it.
pub(crate) fn hours_before_now(hours: f32) -> Timestamp {
    whole_second(crate::persistence::shared::hours_ago(hours)).max(earliest())
}

/// The block filter's three stores, all on `pool`.
pub fn block_filter_stores(pool: PgPool) -> BlockFilterStores {
    let store = Arc::new(PostgresBlockFilterStore::new(pool));
    BlockFilterStores {
        rules: store.clone(),
        sync_status: store.clone(),
        client_groups: store,
    }
}

/// Every store, on PostgreSQL. Starts the query-log writer task.
pub fn stores(
    pools: &PostgresPools,
    cfg: &DatabaseConfig,
    query_log_dropped: Arc<DropCounter>,
) -> Stores {
    let write = &pools.write;
    Stores {
        query_log: Arc::new(PostgresQueryLogRepository::new(
            write.clone(),
            pools.query_log.clone(),
            pools.read.clone(),
            cfg,
            query_log_dropped,
        )),
        blocklist_source: Arc::new(PostgresBlocklistSourceRepository::new(write.clone())),
        whitelist_source: Arc::new(PostgresWhitelistSourceRepository::new(write.clone())),
        client: Arc::new(PostgresClientRepository::new(write.clone(), cfg)),
        group: Arc::new(PostgresGroupRepository::new(write.clone())),
        client_subnet: Arc::new(PostgresClientSubnetRepository::new(write.clone())),
        doh_id: Arc::new(PostgresDohIdRepository::new(write.clone())),
        managed_domain: Arc::new(PostgresManagedDomainRepository::new(write.clone())),
        regex_filter: Arc::new(PostgresRegexFilterRepository::new(write.clone())),
        blocked_service: Arc::new(PostgresBlockedServiceRepository::new(write.clone())),
        custom_service: Arc::new(PostgresCustomServiceRepository::new(write.clone())),
        safe_search_config: Arc::new(PostgresSafeSearchConfigRepository::new(write.clone())),
        schedule_profile: Arc::new(PostgresScheduleProfileRepository::new(write.clone())),
        session: Arc::new(PostgresSessionRepository::new(
            write.clone(),
            pools.read.clone(),
        )),
        user: Arc::new(PostgresUserRepository::new(write.clone())),
        api_token: Arc::new(PostgresApiTokenRepository::new(write.clone())),
        mfa: Arc::new(PostgresMfaRepository::new(write.clone())),
        block_filter: block_filter_stores(write.clone()),
        database_info: Arc::new(PostgresDatabaseInfo::new(pools.read.clone())),
    }
}
