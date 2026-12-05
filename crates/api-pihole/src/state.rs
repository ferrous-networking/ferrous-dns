use ferrous_dns_application::ports::{BlockFilterEnginePort, DnsCachePort};
use ferrous_dns_application::use_cases::{
    AppPasswordLoginUseCase, GetActiveSessionsUseCase, GetClientActivityUseCase,
    GetDatabaseLocationUseCase, GetMfaStatusUseCase, GetQueryLogStorageUseCase,
    GetTopAllowedDomainsUseCase, GetTopBlockedClientsUseCase, LoginUseCase, LogoutUseCase,
    RevokeSessionUseCase, ValidateSessionUseCase, VerifyMfaUseCase,
};
use ferrous_dns_application::use_cases::{
    BulkCreateManagedDomainsUseCase, CleanupOldQueryLogsUseCase, CreateBlocklistSourceUseCase,
    CreateClientSubnetUseCase, CreateGroupUseCase, CreateManualClientUseCase,
    CreateRegexFilterUseCase, CreateWhitelistSourceUseCase, DeleteBlocklistSourceUseCase,
    DeleteClientSubnetUseCase, DeleteClientUseCase, DeleteGroupUseCase, DeleteManagedDomainUseCase,
    DeleteRegexFilterUseCase, DeleteWhitelistSourceUseCase, GetBlocklistSourcesUseCase,
    GetClientSubnetsUseCase, GetClientsUseCase, GetGroupsUseCase, GetManagedDomainsUseCase,
    GetQueryRateUseCase, GetQueryStatsUseCase, GetRecentQueriesUseCase, GetRegexFiltersUseCase,
    GetTimelineUseCase, GetTopBlockedDomainsUseCase, GetTopClientsUseCase, GetUniqueDomainsUseCase,
    GetWhitelistSourcesUseCase, ReloadConfigUseCase, SetClientCommentUseCase,
    UpdateBlocklistSourceUseCase, UpdateClientSubnetUseCase, UpdateClientUseCase,
    UpdateGroupUseCase, UpdateManagedDomainUseCase, UpdateRegexFilterUseCase,
    UpdateWhitelistSourceUseCase,
};
use ferrous_dns_domain::Config;
use std::sync::Arc;
use tokio::sync::RwLock;

/// Shared state for the Pi-hole compatible API handlers.
///
/// Organised into domain sub-structs matching the Ferrous `AppState` pattern.
/// The Pi-hole API never accesses infrastructure directly — all reads
/// go through the same use cases as the Ferrous dashboard API.
#[derive(Clone)]
pub struct PiholeAppState {
    pub query: PiholeQueryState,
    pub blocking: PiholeBlockingState,
    pub lists: PiholeListsState,
    pub groups: PiholeGroupState,
    pub clients: PiholeClientState,
    pub system: PiholeSystemState,
    pub auth: PiholeAuthState,
}

/// The same auth use cases the Ferrous API uses, so Pi-hole logins share its
/// sessions and its login lockout. Not optional: a state without them would
/// serve every route unauthenticated.
#[derive(Clone)]
pub struct PiholeAuthState {
    pub login: Arc<LoginUseCase>,
    pub verify_mfa: Arc<VerifyMfaUseCase>,
    pub app_password_login: Arc<AppPasswordLoginUseCase>,
    pub logout: Arc<LogoutUseCase>,
    /// Ends a session `/auth/sessions` listed, by its stored handle.
    pub revoke_session: Arc<RevokeSessionUseCase>,
    pub validate_session: Arc<ValidateSessionUseCase>,
    /// Whether the admin has TOTP enrolled, reported as `totp` in every
    /// session object.
    pub get_mfa_status: Arc<GetMfaStatusUseCase>,
    /// The live sessions `/auth/sessions` lists.
    pub get_active_sessions: Arc<GetActiveSessionsUseCase>,
}

impl PiholeAppState {
    /// Reads `[auth] enabled` from the live config, so toggling it applies
    /// without a restart — the same source the Ferrous API checks.
    pub async fn auth_enabled(&self) -> bool {
        self.system.config.read().await.auth.enabled
    }
}

#[derive(Clone)]
pub struct PiholeQueryState {
    pub get_stats: Arc<GetQueryStatsUseCase>,
    pub get_timeline: Arc<GetTimelineUseCase>,
    pub get_top_blocked_domains: Arc<GetTopBlockedDomainsUseCase>,
    pub get_top_allowed_domains: Arc<GetTopAllowedDomainsUseCase>,
    pub get_top_clients: Arc<GetTopClientsUseCase>,
    pub get_top_blocked_clients: Arc<GetTopBlockedClientsUseCase>,
    pub get_client_activity: Arc<GetClientActivityUseCase>,
    pub get_query_log_storage: Arc<GetQueryLogStorageUseCase>,
    /// The database file FTL's `/info/database` stats, or the server's size.
    pub get_database_location: Arc<GetDatabaseLocationUseCase>,
    pub get_recent_queries: Arc<GetRecentQueriesUseCase>,
    /// FTL's query `frequency`.
    pub get_query_rate: Arc<GetQueryRateUseCase>,
    /// FTL's `unique_domains`.
    pub get_unique_domains: Arc<GetUniqueDomainsUseCase>,
}

#[derive(Clone)]
pub struct PiholeBlockingState {
    pub block_filter_engine: Arc<dyn BlockFilterEnginePort>,
    pub get_managed_domains: Arc<GetManagedDomainsUseCase>,
    /// Every exact-domain write, so an array costs one block filter rebuild.
    pub bulk_create_managed_domains: Arc<BulkCreateManagedDomainsUseCase>,
    pub update_managed_domain: Arc<UpdateManagedDomainUseCase>,
    pub delete_managed_domain: Arc<DeleteManagedDomainUseCase>,
    pub get_regex_filters: Arc<GetRegexFiltersUseCase>,
    pub create_regex_filter: Arc<CreateRegexFilterUseCase>,
    pub update_regex_filter: Arc<UpdateRegexFilterUseCase>,
    pub delete_regex_filter: Arc<DeleteRegexFilterUseCase>,
    /// Blocking-mode flip scheduled by `POST /dns/blocking {timer}`; at most one per instance.
    pub blocking_timer: Arc<tokio::sync::Mutex<Option<BlockingTimer>>>,
}

/// A pending revert of the blocking mode, due at `deadline`.
pub struct BlockingTimer {
    pub deadline: tokio::time::Instant,
    pub task: tokio::task::JoinHandle<()>,
}

#[derive(Clone)]
pub struct PiholeListsState {
    pub get_blocklist_sources: Arc<GetBlocklistSourcesUseCase>,
    pub create_blocklist_source: Arc<CreateBlocklistSourceUseCase>,
    pub update_blocklist_source: Arc<UpdateBlocklistSourceUseCase>,
    pub delete_blocklist_source: Arc<DeleteBlocklistSourceUseCase>,
    pub get_whitelist_sources: Arc<GetWhitelistSourcesUseCase>,
    pub create_whitelist_source: Arc<CreateWhitelistSourceUseCase>,
    pub update_whitelist_source: Arc<UpdateWhitelistSourceUseCase>,
    pub delete_whitelist_source: Arc<DeleteWhitelistSourceUseCase>,
}

#[derive(Clone)]
pub struct PiholeGroupState {
    pub get_groups: Arc<GetGroupsUseCase>,
    pub create_group: Arc<CreateGroupUseCase>,
    pub update_group: Arc<UpdateGroupUseCase>,
    pub delete_group: Arc<DeleteGroupUseCase>,
}

#[derive(Clone)]
pub struct PiholeClientState {
    pub get_clients: Arc<GetClientsUseCase>,
    pub create_manual_client: Arc<CreateManualClientUseCase>,
    pub update_client: Arc<UpdateClientUseCase>,
    pub set_client_comment: Arc<SetClientCommentUseCase>,
    pub delete_client: Arc<DeleteClientUseCase>,
    /// Subnets are FTL's CIDR clients.
    pub get_client_subnets: Arc<GetClientSubnetsUseCase>,
    pub create_client_subnet: Arc<CreateClientSubnetUseCase>,
    pub update_client_subnet: Arc<UpdateClientSubnetUseCase>,
    pub delete_client_subnet: Arc<DeleteClientSubnetUseCase>,
}

#[derive(Clone)]
pub struct PiholeSystemState {
    pub cleanup_query_logs: Arc<CleanupOldQueryLogsUseCase>,
    pub config: Arc<RwLock<Config>>,
    /// Absent when the server runs without a config file.
    pub reload_config: Option<Arc<ReloadConfigUseCase>>,
    pub process_start: std::time::Instant,
    /// Port the web server serves HTTPS on, or 0 for plain HTTP. Follows the
    /// TLS material that actually loaded, never `[server.web_tls] enabled`.
    pub https_port: u16,
    /// The resolver's cache, for dnsmasq's cache counters.
    pub dns_cache: Arc<dyn DnsCachePort>,
}
