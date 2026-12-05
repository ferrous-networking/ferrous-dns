use super::pools::SqlitePools;
use super::{
    block_filter_stores, SqliteApiTokenRepository, SqliteBlockedServiceRepository,
    SqliteBlocklistSourceRepository, SqliteClientRepository, SqliteClientSubnetRepository,
    SqliteCustomServiceRepository, SqliteDatabaseInfo, SqliteDohIdRepository,
    SqliteGroupRepository, SqliteManagedDomainRepository, SqliteMfaRepository,
    SqliteRegexFilterRepository, SqliteSafeSearchConfigRepository, SqliteScheduleProfileRepository,
    SqliteSessionRepository, SqliteUserRepository, SqliteWhitelistSourceRepository,
};
use crate::persistence::sqlite::query_log_repository::SqliteQueryLogRepository;
use crate::persistence::Stores;
use ferrous_dns_application::drop_counter::DropCounter;
use ferrous_dns_domain::config::DatabaseConfig;
use std::sync::Arc;

/// Every store, on SQLite. Starts the query-log writer task.
pub fn stores(
    pools: &SqlitePools,
    cfg: &DatabaseConfig,
    query_log_dropped: Arc<DropCounter>,
) -> Stores {
    let write = &pools.write;
    Stores {
        query_log: Arc::new(SqliteQueryLogRepository::new(
            write.clone(),
            pools.query_log.clone(),
            pools.read.clone(),
            cfg,
            query_log_dropped,
        )),
        blocklist_source: Arc::new(SqliteBlocklistSourceRepository::new(write.clone())),
        whitelist_source: Arc::new(SqliteWhitelistSourceRepository::new(write.clone())),
        client: Arc::new(SqliteClientRepository::new(write.clone(), cfg)),
        group: Arc::new(SqliteGroupRepository::new(write.clone())),
        client_subnet: Arc::new(SqliteClientSubnetRepository::new(write.clone())),
        doh_id: Arc::new(SqliteDohIdRepository::new(write.clone())),
        managed_domain: Arc::new(SqliteManagedDomainRepository::new(write.clone())),
        regex_filter: Arc::new(SqliteRegexFilterRepository::new(write.clone())),
        blocked_service: Arc::new(SqliteBlockedServiceRepository::new(write.clone())),
        custom_service: Arc::new(SqliteCustomServiceRepository::new(write.clone())),
        safe_search_config: Arc::new(SqliteSafeSearchConfigRepository::new(write.clone())),
        schedule_profile: Arc::new(SqliteScheduleProfileRepository::new(write.clone())),
        session: Arc::new(SqliteSessionRepository::new(
            write.clone(),
            pools.read.clone(),
        )),
        user: Arc::new(SqliteUserRepository::new(write.clone())),
        api_token: Arc::new(SqliteApiTokenRepository::new(write.clone())),
        mfa: Arc::new(SqliteMfaRepository::new(write.clone())),
        block_filter: block_filter_stores(write.clone()),
        database_info: Arc::new(SqliteDatabaseInfo::new(&cfg.path)),
    }
}
