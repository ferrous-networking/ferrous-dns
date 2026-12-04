use mimalloc::MiMalloc;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

use anyhow::Context;
use clap::Parser;
use ferrous_dns_application::drop_counter::ShedCounters;
use ferrous_dns_application::tls_certificates::TlsListener;
use ferrous_dns_infrastructure::dns::server::{BlockPolicy, DnsServerHandler};
use ferrous_dns_infrastructure::persistence::Persistence;
use ferrous_dns_infrastructure::tls::certificate_not_after;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tracing::{error, info, level_filters::LevelFilter, warn};

mod args;
mod bootstrap;
mod wiring;
use ferrous_dns::server;

/// The longest a start keeps its listeners closed while the blocklists
/// compile. A list host that is slow at start delays the server by this much
/// at most; past it, queries are answered unfiltered until the build ends.
const STARTUP_HOLD_LIMIT: Duration = Duration::from_secs(30);

fn main() -> anyhow::Result<()> {
    ferrous_dns::install_crypto_provider();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .thread_name("ferrous-dns-worker")
        .enable_all()
        .max_blocking_threads(16)
        .build()
        .context("Failed to build tokio runtime")?;

    runtime.block_on(async_main())
}

async fn async_main() -> anyhow::Result<()> {
    let cli = args::Cli::parse();
    // The copy names both databases itself and reads no config.
    if let Some(args::Command::CopyDatabase {
        from,
        to,
        without_query_log,
    }) = &cli.command
    {
        bootstrap::init_logging(LevelFilter::INFO);
        return bootstrap::copy_database(from, to, *without_query_log).await;
    }
    // The probe runs every 10 s beside the server: keep Docker's health log to its verdict.
    let log_level = bootstrap::init_logging(if cli.healthcheck {
        LevelFilter::WARN
    } else {
        LevelFilter::INFO
    });

    let config_path = bootstrap::resolve_config_path(cli.config.as_deref());
    let overrides = bootstrap::config_overrides(&cli);
    let config = bootstrap::load_config(config_path.as_deref(), &overrides)?;

    if cli.healthcheck {
        return bootstrap::check_health(&config.server).await;
    }

    bootstrap::apply_log_level(&log_level, &config);

    if let Some(args::Command::MigrateDatabase { url }) = &cli.command {
        return bootstrap::migrate_database(&config.database, url.as_deref()).await;
    }

    if cli.compact_database {
        return bootstrap::compact_database(&config.database).await;
    }
    if let Some(target) = cli.backup_database.as_deref() {
        return bootstrap::backup_database(&config.database, target).await;
    }

    info!("Starting Ferrous DNS Server v{}", env!("CARGO_PKG_VERSION"));

    ferrous_dns_infrastructure::dns::cache::coarse_clock::start_clock_ticker();

    let shed = ShedCounters::default();
    let password = bootstrap::database_password();
    let persistence = Persistence::open(
        &config.database,
        password.as_deref(),
        shed.query_log.clone(),
    )
    .await?;

    let config_arc = Arc::new(RwLock::new(config.clone()));

    let repos = wiring::Repositories::new(
        persistence.stores.clone(),
        &config.database,
        config.blocking.enabled,
    )
    .await?;
    let dns_services = wiring::DnsServices::new(&config, &repos, shed.upstream.clone()).await?;
    let use_cases = wiring::UseCases::new(
        &repos,
        dns_services.pool_manager.clone(),
        dns_services.local_dns_server,
        config_arc.clone(),
    );

    bootstrap::spawn_jobs(
        &use_cases,
        &repos,
        &config,
        persistence.wal_checkpointer.clone(),
    );

    let effective_config_path: Option<Arc<str>> = config_path.as_deref().map(Arc::from);
    let config_services = wiring::app_state::build_config_services(
        &dns_services,
        config_arc.clone(),
        effective_config_path.clone(),
        overrides,
    );

    let auth =
        wiring::build_auth_services(&repos, config_arc.clone(), effective_config_path.as_deref())
            .await;

    // The session cookie's `Secure` flag must follow the transport actually in
    // use, so the web TLS material is loaded before the state is built: with
    // `enabled = true` and no certificate on disk the server falls back to
    // plain HTTP, and a `Secure` cookie would then be dropped by the browser.
    let web_tls_config = if config.server.web_tls.enabled {
        server::load_server_tls_config(
            &config.server.web_tls.tls_cert_path,
            &config.server.web_tls.tls_key_path,
            "Web HTTPS",
            &[],
        )?
    } else {
        None
    };

    // Pi-hole's `https_port` follows the same live transport.
    let pihole_state = config.server.pihole_compat.then(|| {
        wiring::build_pihole_state(
            &use_cases,
            &auth,
            repos.block_filter_engine.clone(),
            dns_services.cache.clone(),
            config_arc.clone(),
            config_services.reload.clone(),
            web_tls_config
                .as_ref()
                .map_or(0, |_| config.server.web_port),
        )
    });

    let udp_fallback_shed = shed.udp_fallback.clone();
    let record_mdns_hostnames = use_cases.record_mdns_hostnames.clone();
    let app_state = wiring::build_app_state(
        use_cases,
        auth.use_cases,
        &repos,
        &dns_services,
        &config_services,
        shed,
        web_tls_config.is_some(),
    )
    .await;

    // What each TLS listener serves until the next restart, for `/metrics`
    // and the dashboard's expiry warning.
    let loaded_certificates = app_state.loaded_certificates.clone();
    let record_certificate = |listener: TlsListener, cert_path: &str| {
        if let Some(not_after) = certificate_not_after(cert_path) {
            loaded_certificates.record(listener, not_after);
        }
    };
    if web_tls_config.is_some() {
        record_certificate(TlsListener::Web, &config.server.web_tls.tls_cert_path);
    }

    let shutdown = bootstrap::shutdown_signal().context("Failed to listen for shutdown signals")?;
    tokio::pin!(shutdown);

    let listen = bootstrap::resolve_listen_config(&config.server);
    let dns_addr = listen.dns_listen_address();
    let handler_use_case = dns_services.handler_use_case;
    let responses = dns_services.responses;
    let tcp_conn_limiter = dns_services.tcp_conn_limiter;
    let dot_conn_limiter = dns_services.dot_conn_limiter;
    let doq_conn_limiter = dns_services.doq_conn_limiter;
    let block_policy = BlockPolicy {
        mode: config.blocking.block_mode,
        ttl: config.blocking.block_ttl,
        sinkhole_ipv4: config.blocking.sinkhole_ipv4,
        sinkhole_ipv6: config.blocking.sinkhole_ipv6,
    };
    let dns_handler =
        DnsServerHandler::new(handler_use_case.clone(), block_policy, responses.clone());
    let num_dns_workers = tokio::runtime::Handle::current().metrics().num_workers();

    // No listener opens before the lists are in force, so no query is
    // answered unfiltered after a start, and the dashboard and `/health`
    // come up with DNS.
    info!("Waiting for the blocklists before opening the listeners");
    tokio::select! {
        in_force = repos.block_filter_startup.wait(STARTUP_HOLD_LIMIT) => {
            if !in_force {
                warn!(
                    "Blocklists not compiled after {} s; serving without them until the build finishes",
                    STARTUP_HOLD_LIMIT.as_secs()
                );
            }
        }
        signal = &mut shutdown => {
            info!(signal, "Shutdown signal received");
            persistence.close().await;
            info!("Server shutdown complete");
            return Ok(());
        }
    }

    let proxy_protocol_enabled = config.server.proxy_protocol_enabled;
    let dns_listening = app_state.dns_listening.clone();
    tokio::spawn(async move {
        if let Err(e) = server::start_dns_server(
            dns_addr,
            dns_handler,
            num_dns_workers,
            proxy_protocol_enabled,
            tcp_conn_limiter,
            udp_fallback_shed,
            dns_listening,
        )
        .await
        {
            error!(error = %e, "DNS server error");
        }
    });

    if config.dns.mdns_enabled {
        tokio::spawn(server::start_mdns_listener(record_mdns_hostnames));
    }

    if config.server.encrypted_dns.dot_enabled {
        let dot_tls_config = server::load_server_tls_config(
            &config.server.encrypted_dns.tls_cert_path,
            &config.server.encrypted_dns.tls_key_path,
            "DoT",
            &[],
        )?;
        if let Some(tls_cfg) = dot_tls_config {
            record_certificate(TlsListener::Dot, &config.server.encrypted_dns.tls_cert_path);
            let dot_addr = listen.dot_listen_address();
            let dot_handler = Arc::new(DnsServerHandler::new(
                handler_use_case.clone(),
                block_policy,
                responses.clone(),
            ));
            tokio::spawn(async move {
                if let Err(e) = server::start_dot_server(
                    dot_addr,
                    dot_handler,
                    tls_cfg,
                    num_dns_workers,
                    proxy_protocol_enabled,
                    dot_conn_limiter,
                )
                .await
                {
                    error!(error = %e, "DoT server error");
                }
            });
        }
    }

    if config.server.encrypted_dns.doq_enabled {
        let doq_tls_config = server::load_server_tls_config(
            &config.server.encrypted_dns.tls_cert_path,
            &config.server.encrypted_dns.tls_key_path,
            "DoQ",
            &[b"doq"],
        )?;
        if let Some(tls_cfg) = doq_tls_config {
            record_certificate(TlsListener::Doq, &config.server.encrypted_dns.tls_cert_path);
            let doq_addr = listen.doq_listen_address();
            let doq_handler = Arc::new(DnsServerHandler::new(
                handler_use_case.clone(),
                block_policy,
                responses.clone(),
            ));
            tokio::spawn(async move {
                if let Err(e) =
                    server::start_doq_server(doq_addr, doq_handler, tls_cfg, doq_conn_limiter).await
                {
                    error!(error = %e, "DoQ server error");
                }
            });
        }
    }

    // DoH is plain HTTP here (TLS is terminated in front of it, or by the web
    // listener), so unlike DoT and DoQ it needs no certificate.
    let doh = config.server.encrypted_dns.doh_enabled.then(|| {
        Arc::new(server::DohContext {
            handler: Arc::new(DnsServerHandler::new(
                handler_use_case,
                block_policy,
                responses,
            )),
            trusted_proxies: config.server.trusted_proxies.clone(),
            block_filter: repos.block_filter_engine.clone(),
            config: app_state.config.clone(),
        })
    });
    let web_doh = match (doh, listen.doh_listen_address()) {
        (Some(doh), Some(doh_addr)) => {
            tokio::spawn(async move {
                if let Err(e) = server::start_doh_server(doh_addr, doh).await {
                    error!(error = %e, "DoH server error");
                }
            });
            None
        }
        (doh, _) => doh,
    };

    let web_addr = listen.web_listen_address();

    let web_server = server::start_web_server(
        web_addr,
        app_state,
        pihole_state,
        &config.server.cors_allowed_origins,
        config.server.metrics_enabled,
        web_doh,
        web_tls_config,
    );

    tokio::select! {
        result = web_server => result?,
        signal = &mut shutdown => {
            info!(signal, "Shutdown signal received");
            persistence.close().await;
        }
    }

    info!("Server shutdown complete");
    Ok(())
}
