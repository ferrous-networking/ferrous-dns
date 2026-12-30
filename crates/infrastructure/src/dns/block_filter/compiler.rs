use super::block_index::{
    AllowlistIndex, BlockIndex, ManagedRule, RegexRule, SourceBitSet, SourceDescriptor, SourceMeta,
    TypedRuleSet, MANUAL_SOURCE_BIT, MANUAL_SOURCE_BIT_INDEX, UNNAMED_ALLOW_BIT,
};
use super::download::ListDownloader;
use super::list_cache::ListCache;
use super::suffix_trie::SuffixTrie;
use crate::dns::cache::bloom::AtomicBloom;
use aho_corasick::AhoCorasick;
use compact_str::CompactString;
use dashmap::{DashMap, DashSet};
use fancy_regex::Regex;
use ferrous_dns_application::ports::{
    AllowlistAssignment, BlockFilterRuleSource, ClientGroupAssignments, FilterRuleRecord,
    ListSourceKind, ListSyncStatusStore,
};
use ferrous_dns_domain::{
    DomainAction, DomainError, ListSyncStatus, RecordType, RecordTypeBlockMode,
};
use futures::{stream, StreamExt};
use jiff::Timestamp;
use rayon::prelude::*;
use rustc_hash::FxBuildHasher;
use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::{Arc, LazyLock};
use tracing::{info, warn};

/// `None` when the dedicated pool cannot be built: the build then runs on
/// rayon's global pool instead.
static BLOCKLIST_BUILD_POOL: LazyLock<Option<rayon::ThreadPool>> = LazyLock::new(|| {
    let parallelism = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    let num_threads = (parallelism / 2).clamp(1, 4);
    rayon::ThreadPoolBuilder::new()
        .num_threads(num_threads)
        .build()
        .inspect_err(|e| {
            warn!(error = %e, "Blocklist build pool unavailable; using the global rayon pool");
        })
        .ok()
});

const MAX_CONCURRENT_DOWNLOADS: usize = 4;

/// The last successful download of each list, keyed by URL.
pub(super) type HeldLists = HashMap<String, Arc<str>>;

/// Where the block filter reads its rules and client groups, and records how each
/// list download went.
#[derive(Clone)]
pub struct BlockFilterStores {
    pub rules: Arc<dyn BlockFilterRuleSource>,
    pub sync_status: Arc<dyn ListSyncStatusStore>,
    pub client_groups: Arc<dyn ClientGroupAssignments>,
}

/// Whether a build downloads the lists it already holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ListFetch {
    /// Download only the lists not held yet, such as a newly added source.
    ReuseHeld,
    /// Download every list again, as a sync does.
    Redownload,
}

#[derive(Debug)]
pub enum ParsedEntry {
    Exact(String),
    Wildcard(String),
    Pattern(String),
    /// Adblock `||domain^`: the domain itself AND every subdomain of it.
    /// Compiles to an exact entry plus a suffix rule.
    DomainAndSubdomains(String),
}

fn parse_list_line(line: &str) -> Option<ParsedEntry> {
    let line = line.trim();

    if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
        return None;
    }

    if line.starts_with("@@") {
        return None;
    }

    if line.starts_with('/') && line.ends_with('/') && line.len() > 2 {
        return Some(ParsedEntry::Pattern(line[1..line.len() - 1].to_lowercase()));
    }

    if line.starts_with("||") {
        let inner = line.strip_prefix("||").unwrap_or("");
        let domain = match inner.find('^') {
            Some(pos) => &inner[..pos],
            None => inner,
        };
        let domain = domain.trim().to_ascii_lowercase();
        if domain.is_empty() || !domain.contains('.') {
            return None;
        }
        if domain.starts_with("*.") {
            return Some(ParsedEntry::Wildcard(domain));
        }
        return Some(ParsedEntry::DomainAndSubdomains(domain));
    }

    if line.starts_with("*.") {
        let pattern = line.to_ascii_lowercase();
        return Some(ParsedEntry::Wildcard(pattern));
    }

    let parts: Vec<&str> = line.split_whitespace().collect();

    if parts.len() >= 2 {
        let addr = parts[0];
        let domain = parts[1];

        let is_hosts_addr = matches!(addr, "0.0.0.0" | "127.0.0.1" | "::" | "::1");
        if is_hosts_addr {
            if matches!(
                domain,
                "localhost" | "0.0.0.0" | "broadcasthost" | "ip6-localhost" | "ip6-loopback"
            ) {
                return None;
            }
            if !domain.contains('.') {
                return None;
            }
            return Some(ParsedEntry::Exact(domain.to_ascii_lowercase()));
        }
    }

    if parts.len() == 1 && parts[0].contains('.') {
        return Some(ParsedEntry::Exact(parts[0].to_ascii_lowercase()));
    }

    None
}

pub fn parse_list_text(text: &str) -> Vec<ParsedEntry> {
    text.lines().filter_map(parse_list_line).collect()
}

struct SourceLoad {
    sources: Vec<SourceMeta>,
    url_tasks: Vec<(u8, String)>,
    all_group_ids: Vec<i64>,
    /// Reverse map from source bit index (0..=63) to the owning source.
    bit_to_source: Vec<Option<SourceDescriptor>>,
}

async fn load_sources(rules: &dyn BlockFilterRuleSource) -> Result<SourceLoad, DomainError> {
    // Bits 0..=62 go to downloaded sources; bit 63 is the manual blocklist.
    let source_rows = rules.enabled_blocklist_sources().await?;

    if source_rows.len() > 63 {
        warn!(
            count = source_rows.len(),
            "More than 63 blocklist sources; only the first 63 will be used"
        );
    }

    let id_to_bit: HashMap<i64, u8> = source_rows
        .iter()
        .take(63)
        .enumerate()
        .map(|(idx, source)| (source.id, idx as u8))
        .collect();

    // Length 64: indices 0..=62 are downloaded sources, index 63 is the manual list.
    let mut bit_to_source: Vec<Option<SourceDescriptor>> = vec![None; 64];
    for (idx, source) in source_rows.iter().take(63).enumerate() {
        bit_to_source[idx] = Some(SourceDescriptor {
            id: source.id,
            name: source.name.clone(),
        });
    }

    // One entry per assignment of an enabled source: the same bit can serve several groups.
    let sources: Vec<SourceMeta> = rules
        .blocklist_assignments()
        .await?
        .into_iter()
        .filter_map(|assignment| {
            id_to_bit.get(&assignment.source_id).map(|&bit| SourceMeta {
                group_id: assignment.group_id,
                bit,
            })
        })
        .collect();

    let url_tasks: Vec<(u8, String)> = source_rows
        .into_iter()
        .take(63)
        .enumerate()
        .filter_map(|(idx, source)| source.url.map(|u| (idx as u8, u)))
        .collect();

    // Load ALL group IDs so every group gets a mask entry (even if no blocklists)
    let all_group_ids = rules.group_ids().await?;

    Ok(SourceLoad {
        sources,
        url_tasks,
        all_group_ids,
        bit_to_source,
    })
}

fn build_group_masks(sources: &[SourceMeta], all_group_ids: &[i64]) -> HashMap<i64, SourceBitSet> {
    // Pre-populate ALL groups with MANUAL_SOURCE_BIT only (global manual blocklist).
    // Each group is independent — no inheritance from default.
    let mut group_masks: HashMap<i64, SourceBitSet> = HashMap::with_capacity(all_group_ids.len());
    for &gid in all_group_ids {
        group_masks.insert(gid, MANUAL_SOURCE_BIT);
    }

    // Add each source's bit ONLY to its assigned group
    for src in sources {
        let entry = group_masks.entry(src.group_id).or_insert(MANUAL_SOURCE_BIT);
        *entry |= 1u64 << src.bit;
    }

    group_masks
}

/// Puts the text of every URL into `next`: the copy in `held`, or else the one
/// kept in `cache`, unless `fetch` asks for a new download or there is no copy.
/// A failed download keeps the copy, so a flaky server cannot unblock a whole
/// list, and a successful one is kept in `cache`. Returns how each download
/// this call tried went; a reused copy is not tried.
async fn fetch_lists(
    urls: HashSet<String>,
    downloader: &ListDownloader,
    cache: Option<&ListCache>,
    held: &HeldLists,
    fetch: ListFetch,
    kind: ListSourceKind,
    next: &mut HeldLists,
) -> HashMap<String, ListSyncStatus> {
    let mut to_download = Vec::new();
    let mut copies = HeldLists::new();
    for url in urls {
        let copy = match (held.get(&url), cache) {
            (Some(text), _) => Some(Arc::clone(text)),
            (None, Some(cache)) => cache.read(&url).await,
            (None, None) => None,
        };
        match copy {
            Some(text) if fetch == ListFetch::ReuseHeld => {
                next.insert(url, text);
            }
            Some(text) => {
                copies.insert(url.clone(), text);
                to_download.push(url);
            }
            None => to_download.push(url),
        }
    }

    let results: Vec<_> = stream::iter(to_download)
        .map(|url| async move {
            let result = downloader.fetch(&url).await;
            (url, result)
        })
        .buffer_unordered(MAX_CONCURRENT_DOWNLOADS)
        .collect()
        .await;

    let kind = kind.as_str();
    let mut outcomes = HashMap::new();
    for (url, result) in results {
        let status = match (result, copies.get(&url)) {
            (Ok(text), _) => {
                info!(url = %url, "Fetched {kind} source");
                if let Some(cache) = cache {
                    cache.write(&url, &text).await;
                }
                let unchanged = copies.get(&url).is_some_and(|old| old.as_ref() == text);
                next.insert(url.clone(), Arc::from(text));
                if unchanged {
                    ListSyncStatus::Unchanged
                } else {
                    ListSyncStatus::Updated
                }
            }
            (Err(e), Some(text)) => {
                warn!(url = %url, error = %e, "Failed to fetch {kind} source; keeping the previous download");
                next.insert(url.clone(), Arc::clone(text));
                ListSyncStatus::FailedKeptCopy
            }
            (Err(e), None) => {
                warn!(url = %url, error = %e, "Failed to fetch {kind} source");
                ListSyncStatus::FailedNoCopy
            }
        };
        outcomes.insert(url, status);
    }
    outcomes
}

/// Stamps the sources whose list downloaded and records every tried
/// download's status. Failures are logged: a build still serves its lists.
async fn record_downloads(
    store: &dyn ListSyncStatusStore,
    kind: ListSourceKind,
    statuses: Vec<(i64, ListSyncStatus)>,
) {
    // Only a download made now advances the timestamp; a reused or kept copy
    // retains the previous one as a staleness signal.
    let synced: Vec<i64> = statuses
        .iter()
        .filter(|(_, status)| status.downloaded())
        .map(|(id, _)| *id)
        .collect::<std::collections::BTreeSet<i64>>()
        .into_iter()
        .collect();
    let name = kind.as_str();
    if let Err(e) = store.mark_synced(kind, &synced, Timestamp::now()).await {
        warn!(error = %e, "Failed to record {name} source sync timestamps");
    }
    if let Err(e) = store.record_status(kind, &statuses).await {
        warn!(error = %e, "Failed to record {name} source download status");
    }
}

struct ManagedDomainEntry {
    id: i64,
    name: String,
    domain: String,
    action: DomainAction,
    group_id: i64,
    /// `None` keeps the rule type-agnostic; `Some` scopes it to one record type.
    record_type: Option<RecordType>,
    /// The answer a scoped deny gives; `None` defaults to NXDOMAIN.
    block_mode: Option<RecordTypeBlockMode>,
}

struct BlockIndexData {
    total_exact: usize,
    total_wildcard: usize,
    /// Distinct names across `exact` and the suffix trie.
    total_names: usize,
    bloom: AtomicBloom,
    exact: DashMap<CompactString, SourceBitSet, FxBuildHasher>,
    wildcard: SuffixTrie,
    patterns: Vec<(AhoCorasick, SourceBitSet)>,
}

fn build_exact_and_wildcard(
    manual_domains: &[String],
    source_entries: &HashMap<u8, Vec<ParsedEntry>>,
) -> BlockIndexData {
    let exact_count: usize = manual_domains.len()
        + source_entries
            .values()
            .flat_map(|entries| entries.iter())
            .filter(|e| {
                matches!(
                    e,
                    ParsedEntry::Exact(_) | ParsedEntry::DomainAndSubdomains(_)
                )
            })
            .count();

    let bloom_capacity = (exact_count + 100).max(1000);
    let bloom = AtomicBloom::new(bloom_capacity, 0.001);
    let exact: DashMap<CompactString, SourceBitSet, FxBuildHasher> =
        DashMap::with_capacity_and_hasher(exact_count, FxBuildHasher);
    let mut wildcard = SuffixTrie::default();
    let mut patterns_by_source: HashMap<u8, Vec<String>> = HashMap::new();

    for domain in manual_domains {
        // A manually added `*.example.com` is a suffix rule, not a literal
        // name — inserting it into `exact` would make it match nothing. It
        // goes into the suffix trie below, once every exact entry is in.
        if domain.starts_with("*.") {
            continue;
        }
        bloom.set(domain);
        exact
            .entry(CompactString::new(domain))
            .and_modify(|bits| *bits |= MANUAL_SOURCE_BIT)
            .or_insert(MANUAL_SOURCE_BIT);
    }

    source_entries.par_iter().for_each(|(bit, entries)| {
        let source_bit: SourceBitSet = 1u64 << *bit;
        for entry in entries {
            if let ParsedEntry::Exact(domain) | ParsedEntry::DomainAndSubdomains(domain) = entry {
                bloom.set(domain);
                exact
                    .entry(CompactString::new(domain))
                    .and_modify(|bits| *bits |= source_bit)
                    .or_insert(source_bit);
            }
        }
    });

    // Every exact entry is in by now, so a suffix whose name is also an exact
    // entry, like the two halves of an adblock `||domain^`, is one name.
    let mut suffix_only_names = 0;
    let mut insert_suffix = |pattern: &str, source_bit: SourceBitSet| {
        let name = pattern.strip_prefix("*.").unwrap_or(pattern);
        if wildcard.insert_wildcard(pattern, source_bit) && !exact.contains_key(name) {
            suffix_only_names += 1;
        }
    };
    for domain in manual_domains.iter().filter(|d| d.starts_with("*.")) {
        insert_suffix(domain, MANUAL_SOURCE_BIT);
    }
    for (bit, entries) in source_entries {
        let source_bit: SourceBitSet = 1u64 << *bit;
        for entry in entries {
            match entry {
                ParsedEntry::Exact(_) => {}
                ParsedEntry::Wildcard(pattern) => insert_suffix(pattern, source_bit),
                // The exact half was inserted above; this covers the subdomains.
                // `insert_wildcard` keys on the bare suffix, and `lookup` only
                // reports proper suffixes, so this cannot double-count the apex.
                ParsedEntry::DomainAndSubdomains(domain) => insert_suffix(domain, source_bit),
                ParsedEntry::Pattern(pat) => {
                    patterns_by_source
                        .entry(*bit)
                        .or_default()
                        .push(pat.clone());
                }
            }
        }
    }

    let mut patterns: Vec<(AhoCorasick, SourceBitSet)> = Vec::new();
    for (bit, pats) in patterns_by_source {
        if pats.is_empty() {
            continue;
        }
        match AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&pats)
        {
            Ok(ac) => {
                patterns.push((ac, 1u64 << bit));
            }
            Err(e) => {
                warn!(source_bit = bit, error = %e, "Failed to compile Aho-Corasick patterns");
            }
        }
    }

    let total_wildcard = wildcard.len();

    BlockIndexData {
        total_exact: exact.len(),
        total_wildcard,
        total_names: exact.len() + suffix_only_names,
        bloom,
        exact,
        wildcard,
        patterns,
    }
}

struct RegexFilterMaps {
    block_patterns: HashMap<i64, Vec<RegexRule>>,
    allow_patterns: HashMap<i64, Vec<RegexRule>>,
}

fn build_regex_filters(rows: &[FilterRuleRecord]) -> RegexFilterMaps {
    let mut block_patterns: HashMap<i64, Vec<RegexRule>> = HashMap::new();
    let mut allow_patterns: HashMap<i64, Vec<RegexRule>> = HashMap::new();

    for row in rows {
        let pattern = &row.value;
        let Some(action) = parse_action(&row.action) else {
            continue;
        };

        match Regex::new(&format!("(?i){}", pattern)) {
            Ok(regex) => {
                let rule = RegexRule {
                    id: row.id,
                    name: row.name.clone(),
                    regex,
                };
                let patterns = match action {
                    DomainAction::Deny => &mut block_patterns,
                    DomainAction::Allow => &mut allow_patterns,
                };
                patterns.entry(row.group_id).or_default().push(rule);
            }
            Err(e) => {
                warn!(
                    pattern = %pattern,
                    error = %e,
                    "Skipping invalid regex filter pattern during compilation"
                );
            }
        }
    }

    info!(
        block_regex = block_patterns.values().map(|v| v.len()).sum::<usize>(),
        allow_regex = allow_patterns.values().map(|v| v.len()).sum::<usize>(),
        "Loaded regex filter patterns"
    );

    RegexFilterMaps {
        block_patterns,
        allow_patterns,
    }
}

/// A stored `action`; `None`, logged, for a value no rule can carry.
fn parse_action(action: &str) -> Option<DomainAction> {
    let parsed = action.parse().ok();
    if parsed.is_none() {
        warn!(action = %action, "Skipping rule with an unknown action");
    }
    parsed
}

pub(super) async fn compile_block_index(
    stores: &BlockFilterStores,
    downloader: &ListDownloader,
    cache: Option<&ListCache>,
    held: &mut HeldLists,
    fetch: ListFetch,
) -> Result<BlockIndex, DomainError> {
    let SourceLoad {
        sources,
        url_tasks,
        all_group_ids,
        bit_to_source,
    } = load_sources(stores.rules.as_ref()).await?;
    // Only lists still in use carry over, so a removed source releases its text.
    let mut next = HeldLists::new();
    let outcomes = fetch_lists(
        url_tasks.iter().map(|(_, url)| url.clone()).collect(),
        downloader,
        cache,
        held,
        fetch,
        ListSourceKind::Blocklist,
        &mut next,
    )
    .await;
    let source_texts: HashMap<u8, Arc<str>> = url_tasks
        .iter()
        .filter_map(|(bit, url)| next.get(url).map(|text| (*bit, Arc::clone(text))))
        .collect();

    let statuses = url_tasks
        .iter()
        .filter_map(|(bit, url)| {
            let id = bit_to_source[*bit as usize].as_ref()?.id;
            Some((id, *outcomes.get(url)?))
        })
        .collect();
    record_downloads(
        stores.sync_status.as_ref(),
        ListSourceKind::Blocklist,
        statuses,
    )
    .await;

    let manual_rows = stores.rules.manual_blocklist().await?;
    // An expired rule stops applying here even before the expiry job deletes it.
    let managed_rows = stores
        .rules
        .active_managed_domains(Timestamp::now())
        .await?;
    let regex_rows = stores.rules.enabled_regex_filters().await?;
    let allowlist_load = load_allowlists(stores, downloader, cache, held, fetch, &mut next).await?;
    *held = next;
    if let Some(cache) = cache {
        cache.retain(held.keys()).await;
    }

    let build = move || {
        let group_masks = build_group_masks(&sources, &all_group_ids);
        let source_entries = source_texts
            .into_par_iter()
            .map(|(bit, text)| (bit, parse_list_text(&text)))
            .collect();
        let manual_domains: Vec<String> = manual_rows
            .iter()
            .map(|domain| domain.to_ascii_lowercase())
            .collect();
        let managed_entries: Vec<ManagedDomainEntry> = managed_rows
            .iter()
            .filter_map(|row| {
                // A record type the build cannot read would silently widen a
                // scoped rule to every type, so the rule is dropped instead.
                let record_type = match row.record_type.as_deref() {
                    None => None,
                    Some(text) => match RecordType::from_str(text) {
                        Ok(record_type) => Some(record_type),
                        Err(e) => {
                            warn!(rule_id = row.id, error = %e, "Skipping rule with an unknown record type");
                            return None;
                        }
                    },
                };
                Some(ManagedDomainEntry {
                    id: row.id,
                    name: row.name.clone(),
                    domain: row.value.to_ascii_lowercase(),
                    action: parse_action(&row.action)?,
                    group_id: row.group_id,
                    record_type,
                    // An unreadable mode leaves the scoped deny at its NODATA
                    // default rather than dropping the rule.
                    block_mode: row
                        .block_mode
                        .as_deref()
                        .and_then(|text| RecordTypeBlockMode::from_str(text).ok()),
                })
            })
            .collect();
        let regex_filters = build_regex_filters(&regex_rows);
        let BlockIndexData {
            total_exact,
            total_wildcard,
            total_names,
            bloom,
            exact,
            wildcard,
            patterns,
        } = build_exact_and_wildcard(&manual_domains, &source_entries);

        let mut managed_denies: HashMap<i64, DashSet<CompactString, FxBuildHasher>> =
            HashMap::new();
        let mut managed_deny_wildcards: HashMap<i64, SuffixTrie> = HashMap::new();
        let mut managed_deny_rules: HashMap<i64, HashMap<CompactString, Vec<ManagedRule>>> =
            HashMap::new();
        let mut managed_typed: HashMap<i64, HashMap<u16, TypedRuleSet>> = HashMap::new();
        for entry in &managed_entries {
            // A typed rule lives only in `managed_typed`: the generic structures
            // would apply it to every record type.
            if let Some(record_type) = entry.record_type {
                let sets = managed_typed
                    .entry(entry.group_id)
                    .or_default()
                    .entry(record_type.to_u16())
                    .or_default();
                match entry.action {
                    DomainAction::Deny => {
                        sets.deny_rules
                            .entry(CompactString::new(&entry.domain))
                            .or_default()
                            .push(entry.block_mode.unwrap_or_default());
                        sets.deny_identities
                            .entry(CompactString::new(&entry.domain))
                            .or_default()
                            .push(ManagedRule {
                                id: entry.id,
                                name: entry.name.clone(),
                            });
                        if entry.domain.starts_with("*.") {
                            sets.denies.wildcard.insert_wildcard(&entry.domain, 1u64);
                        } else {
                            sets.denies.exact.insert(CompactString::new(&entry.domain));
                        }
                    }
                    DomainAction::Allow => {
                        sets.allow_identities
                            .entry(CompactString::new(&entry.domain))
                            .or_default()
                            .push(ManagedRule {
                                id: entry.id,
                                name: entry.name.clone(),
                            });
                        if entry.domain.starts_with("*.") {
                            sets.allows.wildcard.insert_wildcard(&entry.domain, 1u64);
                        } else {
                            sets.allows.exact.insert(CompactString::new(&entry.domain));
                        }
                    }
                }
                continue;
            }
            if entry.action == DomainAction::Deny {
                managed_deny_rules
                    .entry(entry.group_id)
                    .or_default()
                    .entry(CompactString::new(&entry.domain))
                    .or_default()
                    .push(ManagedRule {
                        id: entry.id,
                        name: entry.name.clone(),
                    });
            }
            match entry.action {
                DomainAction::Deny if entry.domain.starts_with("*.") => {
                    managed_deny_wildcards
                        .entry(entry.group_id)
                        .or_default()
                        .insert_wildcard(&entry.domain, 1u64);
                }
                DomainAction::Deny => {
                    managed_denies
                        .entry(entry.group_id)
                        .or_insert_with(|| DashSet::with_hasher(FxBuildHasher))
                        .insert(CompactString::new(&entry.domain));
                }
                DomainAction::Allow => {}
            }
        }
        let allowlists = build_allowlist_index(allowlist_load, &managed_entries);
        let groups_with_advanced_rules = managed_denies
            .keys()
            .chain(managed_deny_wildcards.keys())
            .chain(regex_filters.allow_patterns.keys())
            .chain(regex_filters.block_patterns.keys())
            .copied()
            .collect();

        info!(
            exact = total_exact,
            wildcards = total_wildcard,
            pattern_automata = patterns.len(),
            "Block index compiled"
        );
        BlockIndex {
            group_masks,
            total_blocked_domains: total_names,
            exact,
            bloom,
            wildcard,
            patterns,
            allowlists,
            managed_denies,
            managed_deny_wildcards,
            managed_deny_rules,
            managed_typed,
            allow_regex_patterns: regex_filters.allow_patterns,
            block_regex_patterns: regex_filters.block_patterns,
            groups_with_advanced_rules,
            bit_to_source,
        }
    };

    tokio::task::spawn_blocking(move || match BLOCKLIST_BUILD_POOL.as_ref() {
        Some(pool) => pool.install(build),
        None => build(),
    })
    .await
    .map_err(|e| {
        DomainError::BlockFilterCompileError(format!("block index build task failed: {e}"))
    })
}

/// The `(source_id, group_id)` assignments that use one list.
type ListAssignments = Vec<(i64, i64)>;

struct AllowlistLoad {
    manual_domains: Vec<String>,
    /// Each downloaded list with the assignments that use it.
    sources: Vec<(ListAssignments, Arc<str>)>,
    /// Every enabled source with a list, by id.
    names: Vec<(i64, String)>,
}

async fn load_allowlists(
    stores: &BlockFilterStores,
    downloader: &ListDownloader,
    cache: Option<&ListCache>,
    held: &HeldLists,
    fetch: ListFetch,
    next: &mut HeldLists,
) -> Result<AllowlistLoad, DomainError> {
    let manual_domains = stores.rules.manual_allowlist().await?;
    let source_rows = stores.rules.allowlist_assignments().await?;

    // Fetch a URL once, retaining every (source, group) assignment that uses it.
    let mut urls: HashMap<String, ListAssignments> = HashMap::new();
    let mut names: HashMap<i64, String> = HashMap::new();
    for AllowlistAssignment {
        source_id,
        group_id,
        url,
        name,
    } in source_rows
    {
        urls.entry(url).or_default().push((source_id, group_id));
        names.insert(source_id, name);
    }

    let outcomes = fetch_lists(
        urls.keys().cloned().collect(),
        downloader,
        cache,
        held,
        fetch,
        ListSourceKind::Allowlist,
        next,
    )
    .await;
    let statuses: Vec<(i64, ListSyncStatus)> = urls
        .iter()
        .filter_map(|(url, assignments)| Some((assignments, *outcomes.get(url)?)))
        .flat_map(|(assignments, status)| assignments.iter().map(move |(id, _)| (*id, status)))
        .collect::<HashMap<i64, ListSyncStatus>>()
        .into_iter()
        .collect();
    record_downloads(
        stores.sync_status.as_ref(),
        ListSourceKind::Allowlist,
        statuses,
    )
    .await;

    Ok(AllowlistLoad {
        manual_domains,
        sources: urls
            .into_iter()
            .filter_map(|(url, assignments)| {
                next.get(&url).map(|text| (assignments, Arc::clone(text)))
            })
            .collect(),
        names: names.into_iter().collect(),
    })
}

fn build_allowlist_index(
    loaded: AllowlistLoad,
    managed_entries: &[ManagedDomainEntry],
) -> AllowlistIndex {
    let mut allowlists = AllowlistIndex::default();

    // Sources get bits 0..=62 in id order; any past those share the unnamed bit.
    let mut names = loaded.names;
    names.sort_unstable_by_key(|(id, _)| *id);
    let mut source_bit: HashMap<i64, SourceBitSet> = HashMap::with_capacity(names.len());
    allowlists.bit_to_source = vec![None; 64];
    for (idx, (id, name)) in names.into_iter().enumerate() {
        if idx < MANUAL_SOURCE_BIT_INDEX {
            source_bit.insert(id, 1u64 << idx);
            allowlists.bit_to_source[idx] = Some(SourceDescriptor { id, name });
        } else {
            source_bit.insert(id, UNNAMED_ALLOW_BIT);
        }
    }

    for domain in loaded.manual_domains {
        let domain = domain.to_ascii_lowercase();
        if domain.starts_with("*.") {
            allowlists.global_wildcard.insert_wildcard(&domain, 1u64);
        } else {
            allowlists.global_exact.insert(CompactString::new(domain));
        }
    }

    for entry in managed_entries {
        // A typed allow is scoped by `managed_typed`; the generic allowlist
        // would let it through for every record type.
        match (entry.action, entry.record_type) {
            (DomainAction::Allow, None) if entry.domain.starts_with("*.") => {
                allowlists
                    .group_wildcard
                    .entry(entry.group_id)
                    .or_default()
                    .insert_wildcard(&entry.domain, UNNAMED_ALLOW_BIT);
            }
            (DomainAction::Allow, None) => {
                insert_allow(
                    &mut allowlists,
                    entry.group_id,
                    &entry.domain,
                    UNNAMED_ALLOW_BIT,
                );
            }
            _ => {}
        }
    }

    for (assignments, text) in loaded.sources {
        let entries = parse_list_text(&text);
        // The sources that use this list in each group.
        let mut group_bits: HashMap<i64, SourceBitSet> = HashMap::new();
        for (source_id, group_id) in assignments {
            let bit = source_bit
                .get(&source_id)
                .copied()
                .unwrap_or(UNNAMED_ALLOW_BIT);
            *group_bits.entry(group_id).or_default() |= bit;
        }
        for (group_id, bits) in group_bits {
            for entry in &entries {
                match entry {
                    ParsedEntry::Exact(domain) => {
                        insert_allow(&mut allowlists, group_id, domain, bits);
                    }
                    ParsedEntry::Wildcard(pattern) => {
                        allowlists
                            .group_wildcard
                            .entry(group_id)
                            .or_default()
                            .insert_wildcard(pattern, bits);
                    }
                    ParsedEntry::DomainAndSubdomains(domain) => {
                        insert_allow(&mut allowlists, group_id, domain, bits);
                        allowlists
                            .group_wildcard
                            .entry(group_id)
                            .or_default()
                            .insert_wildcard(domain, bits);
                    }
                    ParsedEntry::Pattern(_) => {}
                }
            }
        }
    }
    allowlists
}

/// Adds `bits` to the sources that allow `domain` exactly in `group_id`.
fn insert_allow(allowlists: &mut AllowlistIndex, group_id: i64, domain: &str, bits: SourceBitSet) {
    allowlists
        .group_exact
        .entry(group_id)
        .or_insert_with(|| DashMap::with_hasher(FxBuildHasher))
        .entry(CompactString::new(domain))
        .and_modify(|existing| *existing |= bits)
        .or_insert(bits);
}
