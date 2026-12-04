pub mod api_token_repository;
mod block_filter_store;
pub mod blocked_service_repository;
pub mod blocklist_source_repository;
pub mod client_repository;
pub(crate) mod client_row_mapper;
pub mod client_subnet_repository;
pub mod custom_service_repository;
pub mod database;
mod database_info;
pub mod doh_id_repository;
pub mod group_repository;
mod list_source_sql;
pub mod managed_domain_repository;
mod mfa_repository;
mod pools;
pub mod query_log_repository;
pub mod regex_filter_repository;
pub mod safe_search_config_repository;
pub mod schedule_profile_repository;
pub mod session_repository;
mod stores;
pub mod user_repository;
mod wal_checkpoint;
pub mod whitelist_source_repository;

pub use api_token_repository::SqliteApiTokenRepository;
pub use block_filter_store::SqliteBlockFilterStore;
pub use blocked_service_repository::SqliteBlockedServiceRepository;
pub use blocklist_source_repository::SqliteBlocklistSourceRepository;
pub use client_repository::SqliteClientRepository;
pub use client_subnet_repository::SqliteClientSubnetRepository;
pub use custom_service_repository::SqliteCustomServiceRepository;
pub use database_info::SqliteDatabaseInfo;
pub use doh_id_repository::SqliteDohIdRepository;
pub use group_repository::SqliteGroupRepository;
pub use managed_domain_repository::SqliteManagedDomainRepository;
pub use mfa_repository::SqliteMfaRepository;
pub use pools::{close_pools, database_url, SqlitePools};
pub use regex_filter_repository::SqliteRegexFilterRepository;
pub use safe_search_config_repository::SqliteSafeSearchConfigRepository;
pub use schedule_profile_repository::SqliteScheduleProfileRepository;
pub use session_repository::SqliteSessionRepository;
pub use stores::stores;
pub use user_repository::SqliteUserRepository;
pub use wal_checkpoint::SqliteWalCheckpointer;
pub use whitelist_source_repository::SqliteWhitelistSourceRepository;

use crate::dns::BlockFilterStores;
use sqlx::SqlitePool;
use std::sync::Arc;

/// The block filter's three stores, all on `pool`.
pub fn block_filter_stores(pool: SqlitePool) -> BlockFilterStores {
    let store = Arc::new(SqliteBlockFilterStore::new(pool));
    BlockFilterStores {
        rules: store.clone(),
        sync_status: store.clone(),
        client_groups: store,
    }
}
