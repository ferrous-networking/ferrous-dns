pub mod copy;
mod endpoint;
pub mod postgres;
pub mod shared;
pub mod sqlite;

use crate::dns::BlockFilterStores;
use ferrous_dns_application::drop_counter::DropCounter;
use ferrous_dns_application::ports::{
    ApiTokenRepository, BlockedClientStatsRepository, BlockedServiceRepository,
    BlocklistSourceRepository, ClientActivityRepository, ClientRepository, ClientSubnetRepository,
    CustomServiceRepository, DatabaseInfoPort, DohIdRepository, FreeSpaceReclaimer,
    GroupRepository, ManagedDomainRepository, MfaRepository, PendingChallengeCounter,
    QueryLogRepository, QueryLogRollupRepository, QueryLogStorageRepository, RegexFilterRepository,
    SafeSearchConfigRepository, ScheduleProfileRepository, SessionRepository, UserRepository,
    WalCheckpointer, WhitelistSourceRepository,
};
use ferrous_dns_domain::config::{DatabaseBackend, DatabaseConfig};
use ferrous_dns_domain::DomainError;
use std::path::Path;
use std::sync::Arc;

pub use endpoint::{migrate, Endpoint};
pub use sqlite::database::{BackupReport, CompactionReport};

/// Rewrites the SQLite file at `path` without its free pages (`--compact-database`).
pub async fn compact_sqlite(path: &str) -> Result<CompactionReport, DomainError> {
    sqlite::database::compact_database(&sqlite::database_url(path)).await
}

/// Copies the live SQLite file at `path` to `target`, checked (`--backup-database`).
pub async fn backup_sqlite(path: &str, target: &Path) -> Result<BackupReport, DomainError> {
    sqlite::database::backup_database(&sqlite::database_url(path), target).await
}

/// Every query-log port, served by one store.
pub trait QueryLogStore:
    QueryLogRepository
    + BlockedClientStatsRepository
    + ClientActivityRepository
    + QueryLogStorageRepository
    + QueryLogRollupRepository
    + FreeSpaceReclaimer
{
}

impl<T> QueryLogStore for T where
    T: QueryLogRepository
        + BlockedClientStatsRepository
        + ClientActivityRepository
        + QueryLogStorageRepository
        + QueryLogRollupRepository
        + FreeSpaceReclaimer
{
}

/// The MFA store, with the counting view the login throttle uses.
pub trait MfaStore: MfaRepository + PendingChallengeCounter {}

impl<T> MfaStore for T where T: MfaRepository + PendingChallengeCounter {}

/// Every port the database backs, whichever backend serves it.
#[derive(Clone)]
pub struct Stores {
    pub query_log: Arc<dyn QueryLogStore>,
    pub blocklist_source: Arc<dyn BlocklistSourceRepository>,
    pub whitelist_source: Arc<dyn WhitelistSourceRepository>,
    pub client: Arc<dyn ClientRepository>,
    pub group: Arc<dyn GroupRepository>,
    pub client_subnet: Arc<dyn ClientSubnetRepository>,
    pub doh_id: Arc<dyn DohIdRepository>,
    pub managed_domain: Arc<dyn ManagedDomainRepository>,
    pub regex_filter: Arc<dyn RegexFilterRepository>,
    pub blocked_service: Arc<dyn BlockedServiceRepository>,
    pub custom_service: Arc<dyn CustomServiceRepository>,
    pub safe_search_config: Arc<dyn SafeSearchConfigRepository>,
    pub schedule_profile: Arc<dyn ScheduleProfileRepository>,
    pub session: Arc<dyn SessionRepository>,
    pub user: Arc<dyn UserRepository>,
    pub api_token: Arc<dyn ApiTokenRepository>,
    pub mfa: Arc<dyn MfaStore>,
    pub block_filter: BlockFilterStores,
    pub database_info: Arc<dyn DatabaseInfoPort>,
}

enum Backend {
    Sqlite(sqlite::SqlitePools),
    Postgres(postgres::PostgresPools),
}

/// The open database: its stores, and what the server runs beside it.
pub struct Persistence {
    pub stores: Stores,
    /// Present for a backend whose write-ahead log the server checkpoints itself.
    pub wal_checkpointer: Option<Arc<dyn WalCheckpointer>>,
    backend: Backend,
}

impl Persistence {
    /// Opens and migrates the configured database, and starts the query-log writer.
    /// `password` is the PostgreSQL password, used when the URL carries none.
    pub async fn open(
        cfg: &DatabaseConfig,
        password: Option<&str>,
        query_log_dropped: Arc<DropCounter>,
    ) -> Result<Self, DomainError> {
        let db_err = |e: sqlx::Error| DomainError::DatabaseError(e.to_string());
        match cfg.backend {
            DatabaseBackend::Sqlite => {
                let pools = sqlite::SqlitePools::open(cfg).await.map_err(db_err)?;
                pools.warm_page_cache();
                Ok(Self {
                    stores: sqlite::stores(&pools, cfg, query_log_dropped),
                    wal_checkpointer: Some(Arc::new(sqlite::SqliteWalCheckpointer::new(
                        pools.write.clone(),
                    ))),
                    backend: Backend::Sqlite(pools),
                })
            }
            DatabaseBackend::Postgres => {
                let pools = postgres::PostgresPools::open(cfg, password)
                    .await
                    .map_err(db_err)?;
                Ok(Self {
                    stores: postgres::stores(&pools, cfg, query_log_dropped),
                    wal_checkpointer: None,
                    backend: Backend::Postgres(pools),
                })
            }
        }
    }

    /// Closes every connection, waiting a bounded time for the ones in use.
    pub async fn close(&self) {
        match &self.backend {
            Backend::Sqlite(pools) => pools.close().await,
            Backend::Postgres(pools) => pools.close().await,
        }
    }
}
