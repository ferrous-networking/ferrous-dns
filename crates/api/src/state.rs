use ferrous_dns_application::drop_counter::ShedCounters;
use ferrous_dns_application::ports::{
    ConfigFilePersistence, DnsCachePort, DnssecStatsPort, TlsCertificatePort, UpstreamHealthPort,
    UpstreamReloadPort,
};
use ferrous_dns_application::response_counter::ResponseCounters;
use ferrous_dns_application::tls_certificates::LoadedCertificates;
use ferrous_dns_application::use_cases::{
    AssignClientGroupUseCase, AssignScheduleProfileUseCase, AuthenticatePasskeyUseCase,
    BacktestBlocklistsUseCase, BlockServiceUseCase, BulkCreateManagedDomainsUseCase,
    ChangePasswordUseCase, ConfirmTotpUseCase, CreateApiTokenUseCase, CreateBlocklistSourceUseCase,
    CreateClientSubnetUseCase, CreateCustomServiceUseCase, CreateDohIdUseCase, CreateGroupUseCase,
    CreateLocalRecordUseCase, CreateManagedDomainUseCase, CreateManualClientUseCase,
    CreateRegexFilterUseCase, CreateScheduleProfileUseCase, CreateUserUseCase,
    CreateWhitelistSourceUseCase, DeleteApiTokenUseCase, DeleteBlocklistSourceUseCase,
    DeleteClientSubnetUseCase, DeleteClientUseCase, DeleteCustomServiceUseCase, DeleteDohIdUseCase,
    DeleteGroupUseCase, DeleteLocalRecordUseCase, DeleteManagedDomainGroupUseCase,
    DeleteManagedDomainUseCase, DeletePasskeyUseCase, DeleteRegexFilterUseCase,
    DeleteSafeSearchConfigsUseCase, DeleteScheduleProfileUseCase, DeleteUserUseCase,
    DeleteWhitelistSourceUseCase, DisableMfaUseCase, DiscoverablePasskeyLoginUseCase,
    ExportConfigUseCase, GetActiveSessionsUseCase, GetApiTokensUseCase, GetAuthStatusUseCase,
    GetBlockFilterStatsUseCase, GetBlockedServicesUseCase, GetBlocklistSourcesUseCase,
    GetCacheStatsUseCase, GetClientSubnetsUseCase, GetClientsUseCase, GetCustomServicesUseCase,
    GetDohIdsUseCase, GetGroupsUseCase, GetManagedDomainsUseCase, GetMfaStatusUseCase,
    GetQueryRateUseCase, GetQueryStatsUseCase, GetRecentQueriesUseCase, GetRegexFiltersUseCase,
    GetSafeSearchConfigsUseCase, GetScheduleProfilesUseCase, GetServiceCatalogUseCase,
    GetTimelineUseCase, GetTopBlockedDomainsUseCase, GetTopClientsUseCase, GetUsersUseCase,
    GetWhitelistSourcesUseCase, ImportConfigUseCase, LoginUseCase, LogoutUseCase,
    ManageTimeSlotsUseCase, RegisterPasskeyUseCase, ReloadConfigUseCase, RevokeSessionUseCase,
    SaveManagedDomainGroupUseCase, SetupPasswordUseCase, SetupTotpUseCase,
    SyncBlocklistSourcesUseCase, TestDomainUseCase, ToggleSafeSearchUseCase, UnblockServiceUseCase,
    UpdateApiTokenUseCase, UpdateBlocklistSourceUseCase, UpdateClientUseCase,
    UpdateCustomServiceUseCase, UpdateDohIdUseCase, UpdateGroupUseCase, UpdateLocalRecordUseCase,
    UpdateManagedDomainGroupUseCase, UpdateManagedDomainUseCase, UpdateRegexFilterUseCase,
    UpdateScheduleProfileUseCase, UpdateWhitelistSourceUseCase, ValidateApiTokenUseCase,
    ValidateSessionUseCase, VerifyMfaUseCase,
};
use ferrous_dns_domain::Config;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::{Mutex, RwLock};

#[derive(Clone)]
pub struct QueryUseCases {
    pub get_stats: Arc<GetQueryStatsUseCase>,
    pub get_queries: Arc<GetRecentQueriesUseCase>,
    pub get_timeline: Arc<GetTimelineUseCase>,
    pub get_query_rate: Arc<GetQueryRateUseCase>,
    pub get_cache_stats: Arc<GetCacheStatsUseCase>,
    pub get_top_blocked_domains: Arc<GetTopBlockedDomainsUseCase>,
    pub get_top_clients: Arc<GetTopClientsUseCase>,
}

#[derive(Clone)]
pub struct DnsUseCases {
    pub cache: Arc<dyn DnsCachePort>,
    pub create_local_record: Arc<CreateLocalRecordUseCase>,
    pub update_local_record: Arc<UpdateLocalRecordUseCase>,
    pub delete_local_record: Arc<DeleteLocalRecordUseCase>,
    pub upstream_health: Arc<dyn UpstreamHealthPort>,
    pub reload_upstream: Arc<dyn UpstreamReloadPort>,
    /// Live DNSSEC validator cache counters (zeros when validation is off).
    pub dnssec_stats: Arc<dyn DnssecStatsPort>,
    /// Work shed under overload, per drop path, since boot.
    pub shed: ShedCounters,
    /// DNS replies by RCODE, since boot.
    pub responses: Arc<ResponseCounters>,
}

#[derive(Clone)]
pub struct GroupUseCases {
    pub get_groups: Arc<GetGroupsUseCase>,
    pub create_group: Arc<CreateGroupUseCase>,
    pub update_group: Arc<UpdateGroupUseCase>,
    pub delete_group: Arc<DeleteGroupUseCase>,
    pub assign_client_group: Arc<AssignClientGroupUseCase>,
}

#[derive(Clone)]
pub struct ClientUseCases {
    pub get_clients: Arc<GetClientsUseCase>,
    pub create_manual_client: Arc<CreateManualClientUseCase>,
    pub update_client: Arc<UpdateClientUseCase>,
    pub delete_client: Arc<DeleteClientUseCase>,
    pub get_client_subnets: Arc<GetClientSubnetsUseCase>,
    pub create_client_subnet: Arc<CreateClientSubnetUseCase>,
    pub delete_client_subnet: Arc<DeleteClientSubnetUseCase>,
}

#[derive(Clone)]
pub struct DohIdUseCases {
    pub get_doh_ids: Arc<GetDohIdsUseCase>,
    pub create_doh_id: Arc<CreateDohIdUseCase>,
    pub update_doh_id: Arc<UpdateDohIdUseCase>,
    pub delete_doh_id: Arc<DeleteDohIdUseCase>,
}

#[derive(Clone)]
pub struct BlockingUseCases {
    pub get_blocklist_sources: Arc<GetBlocklistSourcesUseCase>,
    pub create_blocklist_source: Arc<CreateBlocklistSourceUseCase>,
    pub update_blocklist_source: Arc<UpdateBlocklistSourceUseCase>,
    pub delete_blocklist_source: Arc<DeleteBlocklistSourceUseCase>,
    pub sync_blocklist_sources: Arc<SyncBlocklistSourcesUseCase>,
    pub get_whitelist_sources: Arc<GetWhitelistSourcesUseCase>,
    pub create_whitelist_source: Arc<CreateWhitelistSourceUseCase>,
    pub update_whitelist_source: Arc<UpdateWhitelistSourceUseCase>,
    pub delete_whitelist_source: Arc<DeleteWhitelistSourceUseCase>,
    pub get_managed_domains: Arc<GetManagedDomainsUseCase>,
    pub create_managed_domain: Arc<CreateManagedDomainUseCase>,
    pub bulk_create_managed_domains: Arc<BulkCreateManagedDomainsUseCase>,
    pub update_managed_domain: Arc<UpdateManagedDomainUseCase>,
    pub delete_managed_domain: Arc<DeleteManagedDomainUseCase>,
    pub update_managed_domain_group: Arc<UpdateManagedDomainGroupUseCase>,
    pub delete_managed_domain_group: Arc<DeleteManagedDomainGroupUseCase>,
    pub save_managed_domain_group: Arc<SaveManagedDomainGroupUseCase>,
    pub get_regex_filters: Arc<GetRegexFiltersUseCase>,
    pub create_regex_filter: Arc<CreateRegexFilterUseCase>,
    pub update_regex_filter: Arc<UpdateRegexFilterUseCase>,
    pub delete_regex_filter: Arc<DeleteRegexFilterUseCase>,
    pub get_block_filter_stats: Arc<GetBlockFilterStatsUseCase>,
    pub test_domain: Arc<TestDomainUseCase>,
    pub backtest: Arc<BacktestBlocklistsUseCase>,
}

#[derive(Clone)]
pub struct ServiceUseCases {
    pub get_service_catalog: Arc<GetServiceCatalogUseCase>,
    pub get_blocked_services: Arc<GetBlockedServicesUseCase>,
    pub block_service: Arc<BlockServiceUseCase>,
    pub unblock_service: Arc<UnblockServiceUseCase>,
    pub create_custom_service: Arc<CreateCustomServiceUseCase>,
    pub get_custom_services: Arc<GetCustomServicesUseCase>,
    pub update_custom_service: Arc<UpdateCustomServiceUseCase>,
    pub delete_custom_service: Arc<DeleteCustomServiceUseCase>,
}

#[derive(Clone)]
pub struct SafeSearchUseCases {
    pub get_configs: Arc<GetSafeSearchConfigsUseCase>,
    pub toggle: Arc<ToggleSafeSearchUseCase>,
    pub delete_configs: Arc<DeleteSafeSearchConfigsUseCase>,
}

#[derive(Clone)]
pub struct ScheduleUseCases {
    pub get_profiles: Arc<GetScheduleProfilesUseCase>,
    pub create_profile: Arc<CreateScheduleProfileUseCase>,
    pub update_profile: Arc<UpdateScheduleProfileUseCase>,
    pub delete_profile: Arc<DeleteScheduleProfileUseCase>,
    pub manage_slots: Arc<ManageTimeSlotsUseCase>,
    pub assign_profile: Arc<AssignScheduleProfileUseCase>,
}

#[derive(Clone)]
pub struct AuthUseCases {
    pub login: Arc<LoginUseCase>,
    pub logout: Arc<LogoutUseCase>,
    pub revoke_session: Arc<RevokeSessionUseCase>,
    pub validate_session: Arc<ValidateSessionUseCase>,
    pub setup_password: Arc<SetupPasswordUseCase>,
    pub change_password: Arc<ChangePasswordUseCase>,
    pub get_auth_status: Arc<GetAuthStatusUseCase>,
    pub get_active_sessions: Arc<GetActiveSessionsUseCase>,
    pub create_api_token: Arc<CreateApiTokenUseCase>,
    pub get_api_tokens: Arc<GetApiTokensUseCase>,
    pub update_api_token: Arc<UpdateApiTokenUseCase>,
    pub delete_api_token: Arc<DeleteApiTokenUseCase>,
    pub validate_api_token: Arc<ValidateApiTokenUseCase>,
    pub create_user: Arc<CreateUserUseCase>,
    pub get_users: Arc<GetUsersUseCase>,
    pub delete_user: Arc<DeleteUserUseCase>,
    pub verify_mfa: Arc<VerifyMfaUseCase>,
    pub setup_totp: Arc<SetupTotpUseCase>,
    pub confirm_totp: Arc<ConfirmTotpUseCase>,
    pub disable_mfa: Arc<DisableMfaUseCase>,
    pub get_mfa_status: Arc<GetMfaStatusUseCase>,
    pub register_passkey: Arc<RegisterPasskeyUseCase>,
    pub authenticate_passkey: Arc<AuthenticatePasskeyUseCase>,
    pub discoverable_passkey_login: Arc<DiscoverablePasskeyLoginUseCase>,
    pub delete_passkey: Arc<DeletePasskeyUseCase>,
}

#[derive(Clone)]
pub struct BackupUseCases {
    pub export: Arc<ExportConfigUseCase>,
    pub import: Arc<ImportConfigUseCase>,
}

#[derive(Clone)]
pub struct AppState {
    pub query: QueryUseCases,
    pub dns: DnsUseCases,
    pub groups: GroupUseCases,
    pub clients: ClientUseCases,
    pub doh_ids: DohIdUseCases,
    pub blocking: BlockingUseCases,
    pub services: ServiceUseCases,
    pub safe_search: SafeSearchUseCases,
    pub schedule: ScheduleUseCases,
    pub auth: AuthUseCases,
    pub backup: BackupUseCases,
    pub config: Arc<RwLock<Config>>,
    /// Serializes the API's config read-modify-write so the live upstream
    /// pools always match the last saved ones; `config` stays readable while
    /// a save waits on the pool hot-reload.
    pub config_writer: Arc<Mutex<()>>,
    pub config_file_persistence: Arc<dyn ConfigFilePersistence>,
    pub config_path: Option<Arc<str>>,
    /// Absent when the server runs without a config file.
    pub reload_config: Option<Arc<ReloadConfigUseCase>>,
    pub tls_cert: Arc<dyn TlsCertificatePort>,
    /// Whether the web server is actually serving HTTPS. Drives the session
    /// cookie's `Secure` attribute, so it must not be taken from the
    /// `[server.web_tls] enabled` flag: that one stays `true` when the
    /// certificate is missing and the server falls back to plain HTTP.
    pub tls_enabled: bool,
    /// Whether `[auth.webauthn]` is populated (passkeys usable).
    pub webauthn_configured: bool,
    /// Whether the malware detectors run in this process: `[dns]
    /// malware_detection_enabled` as it was at startup. A save rewrites
    /// `config` but only applies after a restart, so the dashboard reads this.
    pub malware_detection_enabled: bool,
    /// Set by a successful save that only takes effect after a restart. Kept
    /// in memory on purpose: a restart starts a new process with it cleared,
    /// which is exactly when the web UI's restart banner must go away.
    pub restart_pending: Arc<AtomicBool>,
    /// Whether the plain DNS listener is serving: set once every worker has
    /// bound, cleared if they all exit. `GET /health` answers 503 without it.
    pub dns_listening: Arc<AtomicBool>,
    /// The certificates the web, DoT and DoQ listeners loaded at start: what
    /// they serve until the next restart, whatever is on disk by then.
    pub loaded_certificates: Arc<LoadedCertificates>,
}

impl AppState {
    pub async fn auth_enabled(&self) -> bool {
        self.auth.get_auth_status.execute().await.auth_enabled
    }

    pub fn mark_restart_pending(&self) {
        self.restart_pending.store(true, Ordering::Relaxed);
    }

    pub fn is_restart_pending(&self) -> bool {
        self.restart_pending.load(Ordering::Relaxed)
    }

    pub fn is_dns_listening(&self) -> bool {
        self.dns_listening.load(Ordering::Relaxed)
    }
}
