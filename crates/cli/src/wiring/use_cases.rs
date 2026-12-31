use super::Repositories;
use ferrous_dns_application::use_cases::{
    AssignClientGroupUseCase, AssignScheduleProfileUseCase, BacktestBlocklistsUseCase,
    BlockServiceUseCase, BulkCreateManagedDomainsUseCase, CleanupOldClientsUseCase,
    CleanupOldQueryLogsUseCase, CreateBlocklistSourceUseCase, CreateClientSubnetUseCase,
    CreateCustomServiceUseCase, CreateDohIdUseCase, CreateGroupUseCase, CreateManagedDomainUseCase,
    CreateManualClientUseCase, CreateRegexFilterUseCase, CreateScheduleProfileUseCase,
    CreateWhitelistSourceUseCase, DeleteBlocklistSourceUseCase, DeleteClientSubnetUseCase,
    DeleteClientUseCase, DeleteCustomServiceUseCase, DeleteDohIdUseCase, DeleteGroupUseCase,
    DeleteManagedDomainGroupUseCase, DeleteManagedDomainUseCase, DeleteRegexFilterUseCase,
    DeleteSafeSearchConfigsUseCase, DeleteScheduleProfileUseCase, DeleteWhitelistSourceUseCase,
    GetBlockFilterStatsUseCase, GetBlockedServicesUseCase, GetBlocklistSourcesUseCase,
    GetCacheStatsUseCase, GetClientActivityUseCase, GetClientSubnetsUseCase, GetClientsUseCase,
    GetCustomServicesUseCase, GetDatabaseLocationUseCase, GetDohIdsUseCase, GetGroupsUseCase,
    GetManagedDomainsUseCase, GetQueryLogStorageUseCase, GetQueryRateUseCase, GetQueryStatsUseCase,
    GetRecentQueriesUseCase, GetRegexFiltersUseCase, GetSafeSearchConfigsUseCase,
    GetScheduleProfilesUseCase, GetServiceCatalogUseCase, GetTimelineUseCase,
    GetTopAllowedDomainsUseCase, GetTopBlockedClientsUseCase, GetTopBlockedDomainsUseCase,
    GetTopClientsUseCase, GetUniqueDomainsUseCase, GetWhitelistSourcesUseCase,
    ManageTimeSlotsUseCase, PurgeExpiredManagedDomainsUseCase, ReclaimFreeSpaceUseCase,
    RecordMdnsHostnamesUseCase, RollUpQueryLogUseCase, SaveManagedDomainGroupUseCase,
    SetClientCommentUseCase, SyncArpCacheUseCase, SyncBlocklistSourcesUseCase,
    SyncHostnamesUseCase, TestDomainUseCase, ToggleSafeSearchUseCase, UnblockServiceUseCase,
    UpdateBlocklistSourceUseCase, UpdateClientSubnetUseCase, UpdateClientUseCase,
    UpdateCustomServiceUseCase, UpdateDohIdUseCase, UpdateGroupUseCase,
    UpdateManagedDomainGroupUseCase, UpdateManagedDomainUseCase, UpdateRegexFilterUseCase,
    UpdateScheduleProfileUseCase, UpdateWhitelistSourceUseCase,
};
use ferrous_dns_domain::Config;
use ferrous_dns_infrastructure::dns::PoolManager;
use ferrous_dns_infrastructure::system::{LinuxArpReader, PtrHostnameResolver};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::RwLock;

pub struct UseCases {
    pub get_stats: Arc<GetQueryStatsUseCase>,
    pub get_queries: Arc<GetRecentQueriesUseCase>,
    pub get_timeline: Arc<GetTimelineUseCase>,
    pub get_query_rate: Arc<GetQueryRateUseCase>,
    pub get_unique_domains: Arc<GetUniqueDomainsUseCase>,
    pub get_block_filter_stats: Arc<GetBlockFilterStatsUseCase>,
    pub test_domain: Arc<TestDomainUseCase>,
    pub backtest: Arc<BacktestBlocklistsUseCase>,
    pub get_cache_stats: Arc<GetCacheStatsUseCase>,
    pub get_top_blocked_domains: Arc<GetTopBlockedDomainsUseCase>,
    pub get_top_allowed_domains: Arc<GetTopAllowedDomainsUseCase>,
    pub get_top_clients: Arc<GetTopClientsUseCase>,
    pub get_top_blocked_clients: Arc<GetTopBlockedClientsUseCase>,
    pub get_client_activity: Arc<GetClientActivityUseCase>,
    pub get_query_log_storage: Arc<GetQueryLogStorageUseCase>,
    pub get_database_location: Arc<GetDatabaseLocationUseCase>,
    pub get_clients: Arc<GetClientsUseCase>,
    pub sync_arp: Arc<SyncArpCacheUseCase>,
    pub sync_hostnames: Arc<SyncHostnamesUseCase>,
    pub record_mdns_hostnames: Arc<RecordMdnsHostnamesUseCase>,
    pub cleanup_clients: Arc<CleanupOldClientsUseCase>,
    pub cleanup_query_logs: Arc<CleanupOldQueryLogsUseCase>,
    pub roll_up_query_log: Arc<RollUpQueryLogUseCase>,
    pub reclaim_free_space: Arc<ReclaimFreeSpaceUseCase>,
    pub get_groups: Arc<GetGroupsUseCase>,
    pub create_group: Arc<CreateGroupUseCase>,
    pub update_group: Arc<UpdateGroupUseCase>,
    pub delete_group: Arc<DeleteGroupUseCase>,
    pub assign_client_group: Arc<AssignClientGroupUseCase>,
    pub get_client_subnets: Arc<GetClientSubnetsUseCase>,
    pub create_client_subnet: Arc<CreateClientSubnetUseCase>,
    pub delete_client_subnet: Arc<DeleteClientSubnetUseCase>,
    pub update_client_subnet: Arc<UpdateClientSubnetUseCase>,
    pub get_doh_ids: Arc<GetDohIdsUseCase>,
    pub create_doh_id: Arc<CreateDohIdUseCase>,
    pub update_doh_id: Arc<UpdateDohIdUseCase>,
    pub delete_doh_id: Arc<DeleteDohIdUseCase>,
    pub create_manual_client: Arc<CreateManualClientUseCase>,
    pub update_client: Arc<UpdateClientUseCase>,
    pub set_client_comment: Arc<SetClientCommentUseCase>,
    pub delete_client: Arc<DeleteClientUseCase>,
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
    pub purge_expired_managed_domains: Arc<PurgeExpiredManagedDomainsUseCase>,
    pub get_regex_filters: Arc<GetRegexFiltersUseCase>,
    pub create_regex_filter: Arc<CreateRegexFilterUseCase>,
    pub update_regex_filter: Arc<UpdateRegexFilterUseCase>,
    pub delete_regex_filter: Arc<DeleteRegexFilterUseCase>,
    pub get_service_catalog: Arc<GetServiceCatalogUseCase>,
    pub get_blocked_services: Arc<GetBlockedServicesUseCase>,
    pub block_service: Arc<BlockServiceUseCase>,
    pub unblock_service: Arc<UnblockServiceUseCase>,
    pub create_custom_service: Arc<CreateCustomServiceUseCase>,
    pub get_custom_services: Arc<GetCustomServicesUseCase>,
    pub update_custom_service: Arc<UpdateCustomServiceUseCase>,
    pub delete_custom_service: Arc<DeleteCustomServiceUseCase>,
    pub get_safe_search_configs: Arc<GetSafeSearchConfigsUseCase>,
    pub toggle_safe_search: Arc<ToggleSafeSearchUseCase>,
    pub delete_safe_search_configs: Arc<DeleteSafeSearchConfigsUseCase>,
    pub get_schedule_profiles: Arc<GetScheduleProfilesUseCase>,
    pub create_schedule_profile: Arc<CreateScheduleProfileUseCase>,
    pub update_schedule_profile: Arc<UpdateScheduleProfileUseCase>,
    pub delete_schedule_profile: Arc<DeleteScheduleProfileUseCase>,
    pub manage_time_slots: Arc<ManageTimeSlotsUseCase>,
    pub assign_schedule_profile: Arc<AssignScheduleProfileUseCase>,
}

impl UseCases {
    pub fn new(
        repos: &Repositories,
        pool_manager: Arc<PoolManager>,
        local_dns_server: Option<SocketAddr>,
        config: Arc<RwLock<Config>>,
    ) -> Self {
        let arp_reader = Arc::new(LinuxArpReader::new());
        let hostname_resolver = Arc::new(
            PtrHostnameResolver::new(pool_manager, 5).with_local_dns_server(local_dns_server),
        );

        Self {
            get_stats: Arc::new(GetQueryStatsUseCase::new(
                repos.query_log.clone(),
                repos.client.clone(),
            )),
            get_queries: Arc::new(GetRecentQueriesUseCase::new(repos.query_log.clone())),
            get_timeline: Arc::new(GetTimelineUseCase::new(repos.query_log.clone())),
            get_query_rate: Arc::new(GetQueryRateUseCase::new(repos.query_log.clone())),
            get_unique_domains: Arc::new(GetUniqueDomainsUseCase::new(repos.query_log.clone())),
            get_block_filter_stats: Arc::new(GetBlockFilterStatsUseCase::new(
                repos.block_filter_engine.clone(),
            )),
            test_domain: Arc::new(TestDomainUseCase::new(repos.block_filter_engine.clone())),
            backtest: Arc::new(BacktestBlocklistsUseCase::new(
                repos.block_filter_engine.clone(),
                repos.query_log.clone(),
            )),
            get_cache_stats: Arc::new(GetCacheStatsUseCase::new(repos.query_log.clone())),
            get_top_blocked_domains: Arc::new(GetTopBlockedDomainsUseCase::new(
                repos.query_log.clone(),
            )),
            get_top_allowed_domains: Arc::new(GetTopAllowedDomainsUseCase::new(
                repos.query_log.clone(),
            )),
            get_top_clients: Arc::new(GetTopClientsUseCase::new(repos.query_log.clone())),
            get_top_blocked_clients: Arc::new(GetTopBlockedClientsUseCase::new(
                repos.query_log.clone(),
            )),
            get_client_activity: Arc::new(GetClientActivityUseCase::new(repos.query_log.clone())),
            get_query_log_storage: Arc::new(GetQueryLogStorageUseCase::new(
                repos.query_log.clone(),
            )),
            get_database_location: Arc::new(GetDatabaseLocationUseCase::new(
                repos.database_info.clone(),
            )),
            get_clients: Arc::new(GetClientsUseCase::new(repos.client.clone())),
            sync_arp: Arc::new(SyncArpCacheUseCase::new(arp_reader, repos.client.clone())),
            sync_hostnames: Arc::new(SyncHostnamesUseCase::new(
                repos.client.clone(),
                hostname_resolver,
            )),
            record_mdns_hostnames: Arc::new(RecordMdnsHostnamesUseCase::new(repos.client.clone())),
            cleanup_clients: Arc::new(CleanupOldClientsUseCase::new(repos.client.clone())),
            cleanup_query_logs: Arc::new(CleanupOldQueryLogsUseCase::new(repos.query_log.clone())),
            roll_up_query_log: Arc::new(RollUpQueryLogUseCase::new(repos.query_log.clone())),
            reclaim_free_space: Arc::new(ReclaimFreeSpaceUseCase::new(repos.query_log.clone())),
            get_groups: Arc::new(GetGroupsUseCase::new(repos.group.clone())),
            create_group: Arc::new(CreateGroupUseCase::new(
                repos.group.clone(),
                repos.malware_exemptions.clone(),
            )),
            update_group: Arc::new(UpdateGroupUseCase::new(
                repos.group.clone(),
                repos.block_filter_engine.clone(),
                repos.malware_exemptions.clone(),
            )),
            delete_group: Arc::new(DeleteGroupUseCase::new(
                repos.group.clone(),
                repos.block_filter_engine.clone(),
                repos.malware_exemptions.clone(),
                config,
            )),
            assign_client_group: Arc::new(AssignClientGroupUseCase::new(
                repos.client.clone(),
                repos.group.clone(),
                repos.block_filter_engine.clone(),
            )),
            get_client_subnets: Arc::new(GetClientSubnetsUseCase::new(repos.client_subnet.clone())),
            create_client_subnet: Arc::new(CreateClientSubnetUseCase::new(
                repos.client_subnet.clone(),
                repos.group.clone(),
                repos.block_filter_engine.clone(),
            )),
            delete_client_subnet: Arc::new(DeleteClientSubnetUseCase::new(
                repos.client_subnet.clone(),
                repos.block_filter_engine.clone(),
            )),
            update_client_subnet: Arc::new(UpdateClientSubnetUseCase::new(
                repos.client_subnet.clone(),
                repos.group.clone(),
                repos.block_filter_engine.clone(),
            )),
            get_doh_ids: Arc::new(GetDohIdsUseCase::new(repos.doh_id.clone())),
            create_doh_id: Arc::new(CreateDohIdUseCase::new(
                repos.doh_id.clone(),
                repos.group.clone(),
                repos.block_filter_engine.clone(),
            )),
            update_doh_id: Arc::new(UpdateDohIdUseCase::new(
                repos.doh_id.clone(),
                repos.group.clone(),
                repos.block_filter_engine.clone(),
            )),
            delete_doh_id: Arc::new(DeleteDohIdUseCase::new(
                repos.doh_id.clone(),
                repos.block_filter_engine.clone(),
            )),
            create_manual_client: Arc::new(CreateManualClientUseCase::new(
                repos.client.clone(),
                repos.group.clone(),
                repos.block_filter_engine.clone(),
            )),
            update_client: Arc::new(UpdateClientUseCase::new(
                repos.client.clone(),
                repos.group.clone(),
                repos.block_filter_engine.clone(),
            )),
            set_client_comment: Arc::new(SetClientCommentUseCase::new(repos.client.clone())),
            delete_client: Arc::new(DeleteClientUseCase::new(
                repos.client.clone(),
                repos.block_filter_engine.clone(),
            )),
            get_blocklist_sources: Arc::new(GetBlocklistSourcesUseCase::new(
                repos.blocklist_source.clone(),
            )),
            create_blocklist_source: Arc::new(CreateBlocklistSourceUseCase::new(
                repos.blocklist_source.clone(),
                repos.group.clone(),
                repos.block_filter_engine.clone(),
            )),
            update_blocklist_source: Arc::new(UpdateBlocklistSourceUseCase::new(
                repos.blocklist_source.clone(),
                repos.group.clone(),
                repos.block_filter_engine.clone(),
            )),
            delete_blocklist_source: Arc::new(DeleteBlocklistSourceUseCase::new(
                repos.blocklist_source.clone(),
                repos.block_filter_engine.clone(),
            )),
            sync_blocklist_sources: Arc::new(SyncBlocklistSourcesUseCase::new(
                repos.block_filter_engine.clone(),
            )),
            get_whitelist_sources: Arc::new(GetWhitelistSourcesUseCase::new(
                repos.whitelist_source.clone(),
            )),
            create_whitelist_source: Arc::new(CreateWhitelistSourceUseCase::new(
                repos.whitelist_source.clone(),
                repos.group.clone(),
                repos.block_filter_engine.clone(),
            )),
            update_whitelist_source: Arc::new(UpdateWhitelistSourceUseCase::new(
                repos.whitelist_source.clone(),
                repos.group.clone(),
                repos.block_filter_engine.clone(),
            )),
            delete_whitelist_source: Arc::new(DeleteWhitelistSourceUseCase::new(
                repos.whitelist_source.clone(),
                repos.block_filter_engine.clone(),
            )),
            get_managed_domains: Arc::new(GetManagedDomainsUseCase::new(
                repos.managed_domain.clone(),
            )),
            create_managed_domain: Arc::new(CreateManagedDomainUseCase::new(
                repos.managed_domain.clone(),
                repos.group.clone(),
                repos.block_filter_engine.clone(),
            )),
            bulk_create_managed_domains: Arc::new(BulkCreateManagedDomainsUseCase::new(
                repos.managed_domain.clone(),
                repos.group.clone(),
                repos.block_filter_engine.clone(),
            )),
            update_managed_domain: Arc::new(UpdateManagedDomainUseCase::new(
                repos.managed_domain.clone(),
                repos.group.clone(),
                repos.block_filter_engine.clone(),
            )),
            delete_managed_domain: Arc::new(DeleteManagedDomainUseCase::new(
                repos.managed_domain.clone(),
                repos.block_filter_engine.clone(),
            )),
            update_managed_domain_group: Arc::new(UpdateManagedDomainGroupUseCase::new(
                repos.managed_domain.clone(),
                repos.group.clone(),
                repos.block_filter_engine.clone(),
            )),
            delete_managed_domain_group: Arc::new(DeleteManagedDomainGroupUseCase::new(
                repos.managed_domain.clone(),
                repos.block_filter_engine.clone(),
            )),
            save_managed_domain_group: Arc::new(SaveManagedDomainGroupUseCase::new(
                repos.managed_domain.clone(),
                repos.group.clone(),
                repos.block_filter_engine.clone(),
            )),
            purge_expired_managed_domains: Arc::new(PurgeExpiredManagedDomainsUseCase::new(
                repos.managed_domain.clone(),
                repos.block_filter_engine.clone(),
            )),
            get_regex_filters: Arc::new(GetRegexFiltersUseCase::new(repos.regex_filter.clone())),
            create_regex_filter: Arc::new(CreateRegexFilterUseCase::new(
                repos.regex_filter.clone(),
                repos.group.clone(),
                repos.block_filter_engine.clone(),
            )),
            update_regex_filter: Arc::new(UpdateRegexFilterUseCase::new(
                repos.regex_filter.clone(),
                repos.group.clone(),
                repos.block_filter_engine.clone(),
            )),
            delete_regex_filter: Arc::new(DeleteRegexFilterUseCase::new(
                repos.regex_filter.clone(),
                repos.block_filter_engine.clone(),
            )),
            get_service_catalog: Arc::new(GetServiceCatalogUseCase::new(
                repos.service_catalog.clone(),
            )),
            get_blocked_services: Arc::new(GetBlockedServicesUseCase::new(
                repos.blocked_service.clone(),
            )),
            block_service: Arc::new(BlockServiceUseCase::new(
                repos.blocked_service.clone(),
                repos.managed_domain.clone(),
                repos.group.clone(),
                repos.block_filter_engine.clone(),
                repos.service_catalog.clone(),
            )),
            unblock_service: Arc::new(UnblockServiceUseCase::new(
                repos.blocked_service.clone(),
                repos.managed_domain.clone(),
                repos.block_filter_engine.clone(),
            )),
            create_custom_service: Arc::new(CreateCustomServiceUseCase::new(
                repos.custom_service.clone(),
                repos.service_catalog.clone(),
            )),
            get_custom_services: Arc::new(GetCustomServicesUseCase::new(
                repos.custom_service.clone(),
            )),
            update_custom_service: Arc::new(UpdateCustomServiceUseCase::new(
                repos.custom_service.clone(),
                repos.service_catalog.clone(),
                repos.managed_domain.clone(),
                repos.blocked_service.clone(),
                repos.block_filter_engine.clone(),
            )),
            delete_custom_service: Arc::new(DeleteCustomServiceUseCase::new(
                repos.custom_service.clone(),
                repos.service_catalog.clone(),
                repos.blocked_service.clone(),
                repos.managed_domain.clone(),
                repos.block_filter_engine.clone(),
            )),
            get_safe_search_configs: Arc::new(GetSafeSearchConfigsUseCase::new(
                repos.safe_search_config.clone(),
                repos.group.clone(),
            )),
            toggle_safe_search: Arc::new(ToggleSafeSearchUseCase::new(
                repos.safe_search_config.clone(),
                repos.group.clone(),
                repos.safe_search_engine.clone(),
            )),
            delete_safe_search_configs: Arc::new(DeleteSafeSearchConfigsUseCase::new(
                repos.safe_search_config.clone(),
                repos.group.clone(),
                repos.safe_search_engine.clone(),
            )),
            get_schedule_profiles: Arc::new(GetScheduleProfilesUseCase::new(
                repos.schedule_profile.clone(),
            )),
            create_schedule_profile: Arc::new(CreateScheduleProfileUseCase::new(
                repos.schedule_profile.clone(),
            )),
            update_schedule_profile: Arc::new(UpdateScheduleProfileUseCase::new(
                repos.schedule_profile.clone(),
            )),
            delete_schedule_profile: Arc::new(DeleteScheduleProfileUseCase::new(
                repos.schedule_profile.clone(),
            )),
            manage_time_slots: Arc::new(ManageTimeSlotsUseCase::new(
                repos.schedule_profile.clone(),
            )),
            assign_schedule_profile: Arc::new(AssignScheduleProfileUseCase::new(
                repos.schedule_profile.clone(),
                repos.group.clone(),
            )),
        }
    }
}
