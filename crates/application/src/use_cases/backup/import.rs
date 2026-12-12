use std::collections::HashMap;
use std::sync::Arc;

use ferrous_dns_domain::{Config, DnsProtocol, DomainError, LocalDnsRecord};
use tokio::sync::{Mutex, RwLock};
use tracing::{error, info, instrument, warn};

use crate::ports::{
    BlockFilterEnginePort, BlocklistSourceCreator, ConfigFilePersistence, GroupCreator,
    GroupRepository, LocalRecordCreator, MalwareExemptionPort,
};

use super::snapshot::{BackupSnapshot, ImportSummary, SnapshotConfig};

const SUPPORTED_VERSION: &str = "1";

/// Pre-existing entities are expected on re-import and are skipped silently.
fn is_duplicate_error(e: &DomainError) -> bool {
    matches!(e, DomainError::AlreadyExists(_))
}

/// The exporting server's group ids, keyed to the ids the same groups have
/// here; `Err` carries the first id that has none.
fn translate_group_ids(ids: &[i64], here: &HashMap<i64, i64>) -> Result<Vec<i64>, i64> {
    ids.iter()
        .map(|id| here.get(id).copied().ok_or(*id))
        .collect()
}

/// What an import leaves as it is on this server.
#[derive(Debug, Clone, Copy, Default)]
pub struct ImportOptions {
    /// Keeps this server's ports, bind addresses, web TLS switch and passkey
    /// origin: what a backup copied to a second server must not overwrite.
    pub keep_host_settings: bool,
}

/// The settings that belong to the server a backup came from: where it
/// listens, whether its web listener serves TLS and the name its passkeys are
/// bound to. The certificate and key paths are never restored: `/tls/upload`
/// writes there, so only this server's config file may set them.
fn restore_host_settings(config: &mut Config, sc: &SnapshotConfig) -> Result<(), String> {
    let not_restored = |e: String| format!("Config section not restored: {e}");
    let parse = |host: &str| {
        ferrous_dns_domain::config::server::parse_bind_host(host).map_err(not_restored)
    };
    config.server.dns_port = sc.server.dns_port;
    config.server.web_port = sc.server.web_port;
    config.server.bind_address = sc.server.bind_address.parse().map_err(not_restored)?;
    if let Some(web_bind_address) = &sc.server.web_bind_address {
        config.server.web_bind_address = web_bind_address.as_deref().map(parse).transpose()?;
    }
    config.server.web_tls.enabled = sc.server.tls_enabled;
    config.auth.webauthn.rp_id = sc.auth.webauthn_rp_id.clone();
    config.auth.webauthn.rp_origin = sc.auth.webauthn_rp_origin.clone();
    Ok(())
}

/// The live config an import restores into, and the file it is saved to.
/// `writer` is the lock every config writer holds for its read-modify-write.
pub struct ConfigDestination {
    pub config: Arc<RwLock<Config>>,
    pub writer: Arc<Mutex<()>>,
    pub persistence: Arc<dyn ConfigFilePersistence>,
    pub path: Option<String>,
}

pub struct ImportConfigUseCase {
    destination: ConfigDestination,
    group_creator: Arc<dyn GroupCreator>,
    group_repo: Arc<dyn GroupRepository>,
    malware_exemptions: Arc<dyn MalwareExemptionPort>,
    blocklist_source_creator: Arc<dyn BlocklistSourceCreator>,
    local_record_creator: Arc<dyn LocalRecordCreator>,
    block_filter_engine: Arc<dyn BlockFilterEnginePort>,
}

impl ImportConfigUseCase {
    pub fn new(
        destination: ConfigDestination,
        group_creator: Arc<dyn GroupCreator>,
        group_repo: Arc<dyn GroupRepository>,
        malware_exemptions: Arc<dyn MalwareExemptionPort>,
        blocklist_source_creator: Arc<dyn BlocklistSourceCreator>,
        local_record_creator: Arc<dyn LocalRecordCreator>,
        block_filter_engine: Arc<dyn BlockFilterEnginePort>,
    ) -> Self {
        Self {
            destination,
            group_creator,
            group_repo,
            malware_exemptions,
            blocklist_source_creator,
            local_record_creator,
            block_filter_engine,
        }
    }

    #[instrument(skip(self, snapshot), name = "import_config")]
    pub async fn execute(
        &self,
        snapshot: BackupSnapshot,
        options: ImportOptions,
    ) -> Result<ImportSummary, DomainError> {
        if snapshot.version != SUPPORTED_VERSION {
            return Err(DomainError::InvalidInput(format!(
                "Unsupported backup version '{}'. Expected '{}'.",
                snapshot.version, SUPPORTED_VERSION
            )));
        }

        let mut errors: Vec<String> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();

        // Groups first: pools and blocklist sources name them by id.
        let (groups_imported, groups_skipped) = self.import_groups(&snapshot, &mut errors).await;
        let group_ids = self.map_group_ids(&snapshot).await?;

        let (config_updated, restart_required) = match self
            .apply_config(&snapshot, group_ids.as_ref(), options, &mut warnings)
            .await
        {
            Ok(changed) => (true, changed),
            Err(e) => {
                errors.push(e);
                (false, false)
            }
        };

        let (blocklist_sources_imported, blocklist_sources_skipped) = self
            .import_blocklist_sources(&snapshot, group_ids.as_ref(), &mut errors)
            .await;

        // The creator above deliberately skips the per-source reload, so the
        // whole batch costs one block index rebuild instead of one each.
        if blocklist_sources_imported > 0 {
            if let Err(e) = self.block_filter_engine.reload().await {
                error!(error = %e, "Failed to reload block filter after backup import");
            }
        }

        let (local_records_imported, local_records_skipped) =
            self.import_local_records(&snapshot, &mut errors).await;

        info!(
            config_updated,
            restart_required,
            groups_imported,
            groups_skipped,
            blocklist_sources_imported,
            blocklist_sources_skipped,
            local_records_imported,
            local_records_skipped,
            errors = errors.len(),
            warnings = warnings.len(),
            "Backup import completed"
        );

        Ok(ImportSummary {
            config_updated,
            restart_required,
            groups_imported,
            groups_skipped,
            blocklist_sources_imported,
            blocklist_sources_skipped,
            local_records_imported,
            local_records_skipped,
            errors,
            warnings,
        })
    }

    /// Maps each backed-up group's id to the id it has here: its name's, or
    /// for the default group, whatever this server calls it. `None` for an
    /// older backup, whose groups carry no ids.
    async fn map_group_ids(
        &self,
        snapshot: &BackupSnapshot,
    ) -> Result<Option<HashMap<i64, i64>>, DomainError> {
        if snapshot.data.groups.iter().all(|group| group.id.is_none()) {
            return Ok(None);
        }
        let here = self.group_repo.get_all().await?;
        let default_here = here
            .iter()
            .find(|group| group.is_default)
            .and_then(|group| group.id);
        let by_name: HashMap<&str, i64> = here
            .iter()
            .filter_map(|group| group.id.map(|id| (group.name.as_ref(), id)))
            .collect();
        Ok(Some(
            snapshot
                .data
                .groups
                .iter()
                .filter_map(|group| {
                    let id_here = if group.is_default {
                        default_here
                    } else {
                        by_name.get(group.name.as_str()).copied()
                    };
                    group.id.zip(id_here)
                })
                .collect(),
        ))
    }

    /// Restores the config section and returns whether it differs from the
    /// config that was running; `Err` says why it was not restored. What it
    /// restored differently from the backup goes to `warnings`.
    async fn apply_config(
        &self,
        snapshot: &BackupSnapshot,
        group_ids: Option<&HashMap<i64, i64>>,
        options: ImportOptions,
        warnings: &mut Vec<String>,
    ) -> Result<bool, String> {
        let Some(path) = &self.destination.path else {
            let msg = "No config file path available — config section not restored.";
            warn!(msg);
            return Err(msg.to_string());
        };

        // Merged and stored under the write guard: a writer that slipped in
        // between reading and storing would be overwritten.
        let _writer = self.destination.writer.lock().await;
        let mut config = self.destination.config.write().await;
        let mut new_config = config.clone();

        let sc = &snapshot.config;
        if !options.keep_host_settings {
            restore_host_settings(&mut new_config, sc)?;
        }
        new_config.server.pihole_compat = sc.server.pihole_compat;

        new_config.dns.upstream_servers = sc.dns.upstream_servers.clone();
        new_config.dns.cache_enabled = sc.dns.cache_enabled;
        if let Some(ref mode) = sc.dns.dnssec_mode {
            new_config.dns.dnssec_mode = mode.parse::<ferrous_dns_domain::DnssecMode>().ok();
        } else if let Some(enabled) = sc.dns.dnssec_enabled {
            // Back-compat: older snapshots carried a boolean.
            new_config.dns.dnssec_mode = Some(if enabled {
                ferrous_dns_domain::DnssecMode::Permissive
            } else {
                ferrous_dns_domain::DnssecMode::Off
            });
        }
        // A backup always names the mode, while a config that never set it
        // runs the default. When they agree, keep it written as it is here,
        // so restoring the same settings changes nothing.
        if new_config.dns.effective_dnssec_mode() == config.dns.effective_dnssec_mode() {
            new_config.dns.dnssec_mode = config.dns.dnssec_mode;
            new_config.dns.dnssec_enabled = config.dns.dnssec_enabled;
        }
        new_config.dns.cache_eviction_strategy = sc.dns.cache_eviction_strategy;
        new_config.dns.cache_max_entries = sc.dns.cache_max_entries;
        new_config.dns.cache_min_hit_rate = sc.dns.cache_min_hit_rate;
        new_config.dns.cache_min_frequency = sc.dns.cache_min_frequency;
        new_config.dns.cache_min_lfuk_score = sc.dns.cache_min_lfuk_score;
        new_config.dns.cache_compaction_interval = sc.dns.cache_compaction_interval;
        new_config.dns.cache_refresh_threshold = sc.dns.cache_refresh_threshold;
        new_config.dns.cache_optimistic_refresh = sc.dns.cache_optimistic_refresh;
        new_config.dns.cache_access_window_secs = sc.dns.cache_access_window_secs;
        new_config.dns.cache_min_ttl = sc.dns.cache_min_ttl;
        new_config.dns.cache_max_ttl = sc.dns.cache_max_ttl;
        new_config.dns.block_non_fqdn = sc.dns.block_non_fqdn;
        new_config.dns.block_private_ptr = sc.dns.block_private_ptr;
        if let Some(v) = sc.dns.mozilla_canary {
            new_config.dns.mozilla_canary = v;
        }
        new_config.dns.mdns_enabled = sc.dns.mdns_enabled;
        new_config.dns.local_domain = sc.dns.local_domain.clone();
        new_config.dns.local_dns_server = sc.dns.local_dns_server.clone();
        if let Some(pools) = &sc.dns.pools {
            let no_groups = HashMap::new();
            let mut restored = pools.clone();
            for pool in &mut restored {
                // Every backup that has pools lists its group ids, so a
                // route's ids are always translated, never used as they are.
                pool.groups = translate_group_ids(&pool.groups, group_ids.unwrap_or(&no_groups))
                    .map_err(|id| {
                        format!(
                            "Config section not restored: pool '{}' is routed for client group {id}, which is not in the backup or could not be created here",
                            pool.name
                        )
                    })?;
                // `validate` does not parse servers; the resolver would fail
                // on them at the next start.
                if let Some(e) = pool
                    .servers
                    .iter()
                    .find_map(|server| server.parse::<DnsProtocol>().err())
                {
                    return Err(format!(
                        "Config section not restored: pool '{}': {e}",
                        pool.name
                    ));
                }
            }
            new_config.dns.pools = restored;
        }
        if let Some(rate_limit) = &sc.dns.rate_limit {
            new_config.dns.rate_limit = rate_limit.clone();
        }
        if let Some(malware) = &sc.dns.malware {
            new_config.dns.malware_detection_enabled = malware.enabled;
            new_config.dns.rebinding_protection_enabled = malware.rebinding_protection_enabled;
            new_config.dns.tunneling_detection = malware.tunneling_detection.clone();
            new_config.dns.dga_detection = malware.dga_detection.clone();
            new_config.dns.nxdomain_hijack = malware.nxdomain_hijack.clone();
            new_config.dns.response_ip_filter = malware.response_ip_filter.clone();
        }

        new_config.blocking.enabled = sc.blocking.enabled;
        new_config.blocking.block_mode = sc.blocking.block_mode;
        new_config.blocking.block_ttl = sc.blocking.block_ttl;
        new_config.blocking.sinkhole_ipv4 = sc.blocking.sinkhole_ipv4;
        new_config.blocking.sinkhole_ipv6 = sc.blocking.sinkhole_ipv6;

        new_config.dns64.enabled = sc.dns64.enabled;
        if let Some(prefix) = sc.dns64.prefix.clone() {
            new_config.dns64.prefix = prefix;
        }

        new_config.logging.level = sc.logging.level.clone();

        // A backup can turn login and its lockout on but never off: a file
        // handed to the dashboard must not open it to everyone, nor to
        // unlimited password guesses (0 attempts switches the lockout off).
        let kept_auth_on = new_config.auth.enabled && !sc.auth.enabled;
        new_config.auth.enabled |= sc.auth.enabled;
        new_config.auth.session_ttl_hours = sc.auth.session_ttl_hours;
        new_config.auth.remember_me_days = sc.auth.remember_me_days;
        let kept_lockout_on =
            new_config.auth.login_rate_limit_attempts > 0 && sc.auth.login_rate_limit_attempts == 0;
        if !kept_lockout_on {
            new_config.auth.login_rate_limit_attempts = sc.auth.login_rate_limit_attempts;
        }
        new_config.auth.login_rate_limit_window_secs = sc.auth.login_rate_limit_window_secs;

        new_config
            .validate()
            .map_err(|e| format!("Config section not restored: {e}"))?;

        match self
            .destination
            .persistence
            .save_config_to_file(&new_config, path)
        {
            Ok(_) => {
                // Compared as the config handlers compare, pools included: a
                // save applies pools live, an import applies nothing live.
                let changed =
                    serde_json::to_value(&*config).ok() != serde_json::to_value(&new_config).ok();
                *config = new_config;
                if kept_auth_on {
                    warnings.push(
                        "The backup has authentication off; it stays on here. Turn off Enable Authentication under Settings > Security if you mean to."
                            .to_string(),
                    );
                }
                if kept_lockout_on {
                    warnings.push(
                        "The backup has the login lockout off; it stays on here. Set login_rate_limit_attempts = 0 in ferrous-dns.toml if you mean to."
                            .to_string(),
                    );
                }
                Ok(changed)
            }
            Err(e) => {
                error!(error = %e, "Config persistence failed during import");
                Err(format!("Failed to persist config: {}", e))
            }
        }
    }

    async fn import_groups(
        &self,
        snapshot: &BackupSnapshot,
        errors: &mut Vec<String>,
    ) -> (usize, usize) {
        let mut imported = 0usize;
        let mut skipped = 0usize;

        for group in &snapshot.data.groups {
            match self
                .group_creator
                .create_group(
                    group.name.clone(),
                    group.comment.clone(),
                    group.enabled.unwrap_or(true),
                    group.malware_detection_enabled.unwrap_or(true),
                )
                .await
            {
                Ok(_) => imported += 1,
                Err(e) if is_duplicate_error(&e) => {
                    skipped += 1;
                }
                Err(e) => {
                    warn!(name = %group.name, error = %e, "Skipping group during import");
                    skipped += 1;
                    errors.push(format!("Group '{}': {}", group.name, e));
                }
            }
        }

        self.restore_group_switches(snapshot, errors).await;
        (imported, skipped)
    }

    /// The create above skips a group that already exists here, the default
    /// group always among them, so their Enabled and Malware Detection
    /// switches are set from the backup on their own. A backup without a
    /// switch leaves it as it is, and the default group is never disabled.
    async fn restore_group_switches(&self, snapshot: &BackupSnapshot, errors: &mut Vec<String>) {
        let here = match self.group_repo.get_all().await {
            Ok(groups) => groups,
            Err(e) => {
                errors.push(format!("Groups: {e}"));
                return;
            }
        };
        let mut enabled_changed = false;
        let mut malware_changed = false;
        for group in &snapshot.data.groups {
            let local = here.iter().find(|local| {
                if group.is_default {
                    local.is_default
                } else {
                    local.name.as_ref() == group.name
                }
            });
            let Some(local) = local else {
                continue;
            };
            let enabled = group
                .enabled
                .filter(|&on| !local.is_default && on != local.enabled);
            let malware = group
                .malware_detection_enabled
                .filter(|&on| on != local.malware_detection_enabled);
            let Some(id) = local.id.filter(|_| enabled.is_some() || malware.is_some()) else {
                continue;
            };
            match self
                .group_repo
                .update(id, None, enabled, None, malware)
                .await
            {
                Ok(_) => {
                    enabled_changed |= enabled.is_some();
                    malware_changed |= malware.is_some();
                }
                Err(e) => {
                    warn!(name = %group.name, error = %e, "Skipping a group's switches during import");
                    errors.push(format!("Group '{}': {}", group.name, e));
                }
            }
        }
        if malware_changed {
            if let Err(e) = self.malware_exemptions.reload().await {
                error!(error = %e, "Failed to reload malware detection exemptions after backup import");
            }
        }
        if enabled_changed {
            if let Err(e) = self.block_filter_engine.load_client_groups().await {
                error!(error = %e, "Failed to reload client groups after backup import");
            }
        }
    }

    async fn import_blocklist_sources(
        &self,
        snapshot: &BackupSnapshot,
        group_ids: Option<&HashMap<i64, i64>>,
        errors: &mut Vec<String>,
    ) -> (usize, usize) {
        let mut imported = 0usize;
        let mut skipped = 0usize;

        for source in &snapshot.data.blocklist_sources {
            // An older backup's ids are used as they are, as they always were.
            let source_group_ids = match group_ids {
                Some(here) => match translate_group_ids(&source.group_ids, here) {
                    Ok(ids) => ids,
                    Err(id) => {
                        skipped += 1;
                        errors.push(format!(
                            "Blocklist source '{}': client group {id} is not in the backup or could not be created here",
                            source.name
                        ));
                        continue;
                    }
                },
                None => source.group_ids.clone(),
            };
            match self
                .blocklist_source_creator
                .create_blocklist_source(
                    source.name.clone(),
                    source.url.clone(),
                    source_group_ids,
                    source.comment.clone(),
                    source.enabled,
                )
                .await
            {
                Ok(_) => imported += 1,
                Err(e) if is_duplicate_error(&e) => {
                    skipped += 1;
                }
                Err(e) => {
                    warn!(name = %source.name, error = %e, "Skipping blocklist source during import");
                    skipped += 1;
                    errors.push(format!("Blocklist source '{}': {}", source.name, e));
                }
            }
        }

        (imported, skipped)
    }

    async fn import_local_records(
        &self,
        snapshot: &BackupSnapshot,
        errors: &mut Vec<String>,
    ) -> (usize, usize) {
        let mut imported = 0usize;
        let mut skipped = 0usize;

        for record in &snapshot.data.local_records {
            {
                let config = self.destination.config.read().await;
                // A and AAAA for the same name are distinct records, so the type is part of the key.
                let already_exists = config.dns.local_records.iter().any(|r| {
                    r.hostname == record.hostname
                        && r.domain.as_deref().unwrap_or("")
                            == record.domain.as_deref().unwrap_or("")
                        && r.record_type
                            .as_str()
                            .eq_ignore_ascii_case(&record.record_type)
                });
                if already_exists {
                    skipped += 1;
                    continue;
                }
            }

            let parsed = LocalDnsRecord::parse(
                record.hostname.clone(),
                record.domain.clone(),
                &record.ip,
                &record.record_type,
                record.ttl,
            );
            let created = match parsed {
                Ok(parsed) => self.local_record_creator.create_local_record(parsed).await,
                Err(e) => Err(e),
            };
            match created {
                Ok(()) => imported += 1,
                Err(e) => {
                    warn!(hostname = %record.hostname, error = %e, "Skipping local record during import");
                    skipped += 1;
                    let fqdn = match &record.domain {
                        Some(d) => format!("{}.{}", record.hostname, d),
                        None => record.hostname.clone(),
                    };
                    errors.push(format!("Local record '{}': {}", fqdn, e));
                }
            }
        }

        (imported, skipped)
    }
}
