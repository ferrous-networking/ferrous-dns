use ferrous_dns_application::ports::{
    ApiTokenRepository, BlockFilterEnginePort, BlockedServiceRepository, BlocklistSourceRepository,
    ClientRepository, ClientSubnetRepository, CustomServiceRepository, DatabaseInfoPort,
    DohIdRepository, GroupRepository, MalwareExemptionPort, ManagedDomainRepository, MfaRepository,
    PendingChallengeCounter, RegexFilterRepository, SafeSearchConfigRepository,
    SafeSearchEnginePort, ScheduleProfileRepository, ScheduleStatePort, ServiceCatalogPort,
    SessionRepository, UserRepository, WhitelistSourceRepository,
};
use ferrous_dns_application::use_cases::custom_services::custom_to_definition;
use ferrous_dns_application::use_cases::SyncBlockedServicesUseCase;
use ferrous_dns_domain::config::DatabaseConfig;
use ferrous_dns_domain::DomainError;
use ferrous_dns_infrastructure::dns::{
    BlockFilterEngine, GroupMalwareExemptions, ListCache, SafeSearchEnforcer, StartupBuild,
};
use ferrous_dns_infrastructure::persistence::{QueryLogStore, Stores};
use ferrous_dns_infrastructure::schedule::ScheduleStateStore;
use ferrous_dns_infrastructure::service_catalog::{CompositeServiceCatalog, ServiceCatalog};
use std::sync::Arc;
use tracing::{info, warn};

pub struct Repositories {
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
    pub database_info: Arc<dyn DatabaseInfoPort>,
    pub service_catalog: Arc<dyn ServiceCatalogPort>,
    pub block_filter_engine: Arc<dyn BlockFilterEnginePort>,
    /// The block filter's first build, which the listeners wait for.
    pub block_filter_startup: StartupBuild,
    pub safe_search_config: Arc<dyn SafeSearchConfigRepository>,
    pub safe_search_engine: Arc<dyn SafeSearchEnginePort>,
    pub malware_exemptions: Arc<dyn MalwareExemptionPort>,
    pub schedule_profile: Arc<dyn ScheduleProfileRepository>,
    pub schedule_state: Arc<dyn ScheduleStatePort>,
    pub session: Arc<dyn SessionRepository>,
    pub user: Arc<dyn UserRepository>,
    pub api_token: Arc<dyn ApiTokenRepository>,
    pub mfa: Arc<dyn MfaRepository>,
    /// The same store as `mfa`, seen through its one counting method.
    pub pending_challenges: Arc<dyn PendingChallengeCounter>,
}

/// The id of the default group; a database without one falls back to 1.
async fn default_group_id(groups: &dyn GroupRepository) -> Result<i64, DomainError> {
    let default = groups
        .get_all()
        .await?
        .into_iter()
        .find(|group| group.is_default)
        .and_then(|group| group.id);
    Ok(default.unwrap_or_else(|| {
        warn!("No default group found in database, falling back to group_id=1");
        1
    }))
}

/// Rewrites the rows of the blocked services the catalog changed since they
/// were written. Runs before the block filter's first build, so it compiles
/// them; a failure is logged and the rows stay as they were.
async fn sync_blocked_services(stores: &Stores, catalog: Arc<dyn ServiceCatalogPort>) {
    let sync = SyncBlockedServicesUseCase::new(
        stores.blocked_service.clone(),
        stores.managed_domain.clone(),
        catalog,
    );
    match sync.execute().await {
        Ok(0) => {}
        Ok(count) => info!(count, "Updated blocked services to the service catalog"),
        Err(e) => warn!(error = %e, "Failed to update blocked services to the service catalog"),
    }
}

impl Repositories {
    pub async fn new(
        stores: Stores,
        db_config: &DatabaseConfig,
        blocking_enabled: bool,
    ) -> Result<Self, DomainError> {
        let default_group_id = default_group_id(stores.group.as_ref()).await?;

        let schedule_state: Arc<dyn ScheduleStatePort> = Arc::new(ScheduleStateStore::new());

        let composite = CompositeServiceCatalog::new(ServiceCatalog::load()?);
        let service_catalog: Arc<dyn ServiceCatalogPort> = Arc::new(composite);

        if let Ok(customs) = stores.custom_service.get_all().await {
            let defs: Vec<_> = customs.iter().map(custom_to_definition).collect();
            let count = defs.len();
            service_catalog.reload_custom(defs);
            if count > 0 {
                info!(count = count, "Loaded custom services into catalog");
            }
        }

        sync_blocked_services(&stores, service_catalog.clone()).await;

        let (block_filter_engine, block_filter_startup) = BlockFilterEngine::start(
            stores.block_filter,
            default_group_id,
            schedule_state.clone(),
            blocking_enabled,
            ListCache::beside_database(&db_config.path),
        )
        .await?;
        let block_filter_engine: Arc<dyn BlockFilterEnginePort> = block_filter_engine;

        let safe_search_engine: Arc<dyn SafeSearchEnginePort> =
            SafeSearchEnforcer::new(stores.safe_search_config.clone()).await?;

        let malware_exemptions: Arc<dyn MalwareExemptionPort> =
            GroupMalwareExemptions::new(stores.group.clone()).await?;

        Ok(Self {
            query_log: stores.query_log,
            blocklist_source: stores.blocklist_source,
            whitelist_source: stores.whitelist_source,
            client: stores.client,
            group: stores.group,
            client_subnet: stores.client_subnet,
            doh_id: stores.doh_id,
            managed_domain: stores.managed_domain,
            regex_filter: stores.regex_filter,
            blocked_service: stores.blocked_service,
            custom_service: stores.custom_service,
            database_info: stores.database_info,
            service_catalog,
            block_filter_engine,
            block_filter_startup,
            safe_search_config: stores.safe_search_config,
            safe_search_engine,
            malware_exemptions,
            schedule_profile: stores.schedule_profile,
            schedule_state,
            session: stores.session,
            user: stores.user,
            mfa: stores.mfa.clone(),
            pending_challenges: stores.mfa,
            api_token: stores.api_token,
        })
    }
}
