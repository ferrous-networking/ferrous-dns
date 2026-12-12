use crate::{
    dto::{
        config::{sinkhole_to_string, RateLimitConfigResponse},
        AuthConfigResponse, BlockingConfigResponse, ConfigResponse, DatabaseConfigResponse,
        Dns64ConfigResponse, DnsConfigResponse, EncryptedDnsConfigResponse, HealthCheckResponse,
        LoggingConfigResponse, ServerConfigResponse, SettingsDto, UpstreamPoolResponse,
        WebTlsConfigResponse,
    },
    state::AppState,
};
use axum::{extract::State, Json};
use ferrous_dns_application::tls_certificates::TlsListener;
use ferrous_dns_domain::config::url_without_password;
use tracing::{debug, instrument};

#[utoipa::path(
    get,
    path = "/config",
    tag = "config",
    responses(
        (status = 200, description = "Current configuration", body = ConfigResponse),
    ),
    security(("session_cookie" = []), ("api_key" = [])),
)]
#[instrument(skip(state), name = "api_get_config")]
pub async fn get_config(State(state): State<AppState>) -> Json<ConfigResponse> {
    debug!("Fetching current configuration");

    let config_path = state.config_path.as_deref().map(String::from);
    let writable = match &config_path {
        Some(path) => tokio::fs::metadata(path)
            .await
            .is_ok_and(|m| !m.permissions().readonly()),
        None => false,
    };
    let config = state.config.read().await;

    Json(ConfigResponse {
        server: ServerConfigResponse {
            dns_port: config.server.dns_port,
            web_port: config.server.web_port,
            bind_address: config.server.bind_address.to_string(),
            pihole_compat: config.server.pihole_compat,
            web_tls: WebTlsConfigResponse {
                enabled: config.server.web_tls.enabled,
                tls_cert_path: config.server.web_tls.tls_cert_path.clone(),
                tls_key_path: config.server.web_tls.tls_key_path.clone(),
            },
            encrypted_dns: EncryptedDnsConfigResponse {
                doh_enabled: config.server.encrypted_dns.doh_enabled,
                doh_allow_unregistered_ids: config.server.encrypted_dns.doh_allow_unregistered_ids,
            },
        },
        dns: DnsConfigResponse {
            upstream_servers: config.dns.upstream_servers.clone(),
            pools: config
                .dns
                .pools
                .iter()
                .map(|p| UpstreamPoolResponse {
                    name: p.name.clone(),
                    strategy: p.strategy.as_str().to_string(),
                    priority: p.priority,
                    servers: p.servers.clone(),
                    domains: p.domains.clone(),
                    groups: p.groups.clone(),
                    internal: p.internal,
                })
                .collect(),
            health_check: HealthCheckResponse {
                enabled: true,
                interval_seconds: config.dns.health_check.interval,
                timeout_ms: config.dns.health_check.timeout,
                failure_threshold: config.dns.health_check.failure_threshold,
                success_threshold: config.dns.health_check.success_threshold,
            },
            query_timeout: config.dns.query_timeout,
            cache_enabled: config.dns.cache_enabled,
            cache_ttl: config.dns.cache_ttl,
            dnssec_mode: config.dns.effective_dnssec_mode().as_str().to_string(),
            dnssec_enabled: config.dns.effective_dnssec_mode().validates(),
            cache_eviction_strategy: config.dns.cache_eviction_strategy,
            cache_max_entries: config.dns.cache_max_entries,
            cache_min_hit_rate: config.dns.cache_min_hit_rate,
            cache_min_frequency: config.dns.cache_min_frequency,
            cache_min_lfuk_score: config.dns.cache_min_lfuk_score,
            cache_compaction_interval: config.dns.cache_compaction_interval,
            cache_refresh_threshold: config.dns.cache_refresh_threshold,
            cache_optimistic_refresh: config.dns.cache_optimistic_refresh,
            cache_access_window_secs: config.dns.cache_access_window_secs,
            cache_min_ttl: config.dns.cache_min_ttl,
            cache_max_ttl: config.dns.cache_max_ttl,
            block_non_fqdn: config.dns.block_non_fqdn,
            block_private_ptr: config.dns.block_private_ptr,
            mozilla_canary: config.dns.mozilla_canary,
            local_domain: config.dns.local_domain.clone(),
            local_dns_server: config.dns.local_dns_server.clone(),
            mdns_enabled: config.dns.mdns_enabled,
            rate_limit: RateLimitConfigResponse {
                enabled: config.dns.rate_limit.enabled,
                queries_per_second: config.dns.rate_limit.queries_per_second,
                burst_size: config.dns.rate_limit.burst_size,
                ipv4_prefix_len: config.dns.rate_limit.ipv4_prefix_len,
                ipv6_prefix_len: config.dns.rate_limit.ipv6_prefix_len,
                whitelist: config.dns.rate_limit.whitelist.clone(),
                nxdomain_per_second: config.dns.rate_limit.nxdomain_per_second,
                slip_ratio: config.dns.rate_limit.slip_ratio,
                dry_run: config.dns.rate_limit.dry_run,
                stale_entry_ttl_secs: config.dns.rate_limit.stale_entry_ttl_secs,
                tcp_max_connections_per_ip: config.dns.rate_limit.tcp_max_connections_per_ip,
                dot_max_connections_per_ip: config.dns.rate_limit.dot_max_connections_per_ip,
                doq_max_connections_per_ip: config.dns.rate_limit.doq_max_connections_per_ip,
            },
            malware_detection_enabled: config.dns.malware_detection_enabled,
            rebinding_protection_enabled: config.dns.rebinding_protection_enabled,
            tunneling_detection: (&config.dns.tunneling_detection).into(),
            dga_detection: (&config.dns.dga_detection).into(),
            nxdomain_hijack: (&config.dns.nxdomain_hijack).into(),
            response_ip_filter: (&config.dns.response_ip_filter).into(),
        },
        blocking: BlockingConfigResponse {
            enabled: config.blocking.enabled,
            block_mode: config.blocking.block_mode.as_str().to_string(),
            block_ttl: config.blocking.block_ttl,
            sinkhole_ipv4: sinkhole_to_string(config.blocking.sinkhole_ipv4),
            sinkhole_ipv6: sinkhole_to_string(config.blocking.sinkhole_ipv6),
        },
        dns64: Dns64ConfigResponse {
            enabled: config.dns64.enabled,
            prefix: config.dns64.prefix.clone(),
        },
        logging: LoggingConfigResponse {
            level: config.logging.level.clone(),
        },
        database: DatabaseConfigResponse {
            backend: config.database.backend.to_string(),
            path: config.database.path.clone(),
            url: config.database.url.as_deref().map(url_without_password),
            log_queries: config.database.log_queries,
        },
        auth: AuthConfigResponse {
            enabled: config.auth.enabled,
            session_ttl_hours: config.auth.session_ttl_hours,
            remember_me_days: config.auth.remember_me_days,
            login_rate_limit_attempts: config.auth.login_rate_limit_attempts,
            login_rate_limit_window_secs: config.auth.login_rate_limit_window_secs,
        },
        config_path,
        writable,
        restart_required: state.is_restart_pending(),
        web_certificate_expires_at: state.loaded_certificates.not_after(TlsListener::Web),
    })
}

#[utoipa::path(
    get,
    path = "/settings",
    tag = "config",
    responses(
        (status = 200, description = "Current DNS settings", body = SettingsDto),
    ),
    security(("session_cookie" = []), ("api_key" = [])),
)]
#[instrument(skip(state), name = "api_get_settings")]
pub async fn get_settings(State(state): State<AppState>) -> Json<SettingsDto> {
    debug!("Fetching settings");
    Json(SettingsDto::from(&*state.config.read().await))
}
