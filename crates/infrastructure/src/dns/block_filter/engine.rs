use super::block_index::{BlockIndex, Verdict};
use super::compiler::{
    BlockFilterStores, HeldLists, ListFetch, ParsedEntry, compile_block_index, parse_list_text,
};
use super::decision_cache::{
    BlockDecisionCache, decision_key, decision_l0_clear, decision_l0_get_by_key,
    decision_l0_set_by_key,
};
use super::download::ListDownloader;
use super::list_cache::ListCache;
use super::suffix_trie::SuffixTrie;
use crate::dns::cache::coarse_clock::coarse_now_secs;
use aho_corasick::AhoCorasick;
use arc_swap::ArcSwap;
use async_trait::async_trait;
use dashmap::DashMap;
use fancy_regex::Regex;
use ferrous_dns_application::ports::{
    BlockFilterEnginePort, FilterDecision, GroupMatch, ScheduleStatePort,
};
use ferrous_dns_domain::{
    BlockSource, ClientSubnet, DomainError, FilterExplanation, GroupOverride, SubnetMatcher,
};
use lru::LruCache;
use rustc_hash::FxBuildHasher;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::{Mutex, oneshot};
use tracing::{error, info, warn};

/// Cached entry: (group_id, expiry_secs, epoch_at_insert).
type GroupL0Cache = LruCache<IpAddr, (i64, u64, u64), FxBuildHasher>;

/// Registered DoH Client ID → group id.
type DohIdGroups = HashMap<Arc<str>, i64, FxBuildHasher>;

const GROUP_L0_CAPACITY: NonZeroUsize = match NonZeroUsize::new(256) {
    Some(capacity) => capacity,
    None => NonZeroUsize::MIN,
};

/// Monotonic counter bumped when client-to-group mappings change.
/// Entries written under an older epoch are treated as stale.
static GROUP_EPOCH: AtomicU64 = AtomicU64::new(0);

thread_local! {
    static GROUP_L0: RefCell<GroupL0Cache> =
        RefCell::new(LruCache::with_hasher(GROUP_L0_CAPACITY, FxBuildHasher));
}

/// Held for a whole build, which serializes builds.
struct BuildState {
    /// Newest ticket covered by a published index.
    published_ticket: u64,
    /// The lists the published index was built from, reused by later builds.
    lists: HeldLists,
}

/// Ends when the engine's first build has ended, published or failed.
pub struct StartupBuild(oneshot::Receiver<()>);

impl StartupBuild {
    /// Waits up to `limit` for the first build; returns whether it ended in time.
    pub async fn wait(self, limit: Duration) -> bool {
        // A sender dropped unsent, by a build task that panicked, ends it too.
        tokio::time::timeout(limit, self.0).await.is_ok()
    }
}

pub struct BlockFilterEngine {
    index: ArcSwap<BlockIndex>,
    /// Reload tickets issued so far. A build covers every ticket its Acquire load observes.
    reload_tickets: AtomicU64,
    build: Mutex<BuildState>,
    /// Lets `reload` run its build detached from a cancellable caller.
    this: Weak<Self>,
    decision_cache: BlockDecisionCache,
    client_groups: Arc<DashMap<IpAddr, i64, FxBuildHasher>>,
    /// Registered DoH Client IDs mapped to their group. Rebuilt whole and swapped
    /// in, so a reload never shows a registered ID as unknown.
    doh_id_groups: ArcSwap<DohIdGroups>,
    subnet_matcher: ArcSwap<Option<SubnetMatcher>>,
    /// Shared in-memory store of active schedule overrides per group.
    /// Written by `ScheduleEvaluatorJob` every 60 s; read in `check()` on every query.
    schedule_state: Arc<dyn ScheduleStatePort>,
    /// Global blocking toggle — when `false`, `check()` returns `Allow` immediately.
    blocking_enabled: AtomicBool,
    default_group_id: i64,
    stores: BlockFilterStores,
    downloader: ListDownloader,
    /// Where each download is kept for the next start; `None` keeps nothing.
    list_cache: Option<ListCache>,
}

impl BlockFilterEngine {
    /// [`Self::start`] without a list cache or its handle: returns while the
    /// first build runs.
    pub async fn new(
        stores: BlockFilterStores,
        default_group_id: i64,
        schedule_state: Arc<dyn ScheduleStatePort>,
        blocking_enabled: bool,
    ) -> Result<Arc<Self>, DomainError> {
        let (engine, _) = Self::launch(
            stores,
            default_group_id,
            schedule_state,
            blocking_enabled,
            None,
        )
        .await?;
        Ok(engine)
    }

    /// Builds the engine and compiles its lists in the background, from the
    /// copies in `list_cache` when an earlier run kept them; those are then
    /// downloaded again. The handle tells when that first build has ended, so
    /// a caller can keep its listeners closed until the lists are in force.
    pub async fn start(
        stores: BlockFilterStores,
        default_group_id: i64,
        schedule_state: Arc<dyn ScheduleStatePort>,
        blocking_enabled: bool,
        list_cache: ListCache,
    ) -> Result<(Arc<Self>, StartupBuild), DomainError> {
        Self::launch(
            stores,
            default_group_id,
            schedule_state,
            blocking_enabled,
            Some(list_cache),
        )
        .await
    }

    async fn launch(
        stores: BlockFilterStores,
        default_group_id: i64,
        schedule_state: Arc<dyn ScheduleStatePort>,
        blocking_enabled: bool,
        list_cache: Option<ListCache>,
    ) -> Result<(Arc<Self>, StartupBuild), DomainError> {
        let downloader = ListDownloader::new()?;

        let engine = Arc::new_cyclic(|this| Self {
            index: ArcSwap::from_pointee(BlockIndex::empty()),
            reload_tickets: AtomicU64::new(0),
            build: Mutex::new(BuildState {
                published_ticket: 0,
                lists: HeldLists::new(),
            }),
            this: this.clone(),
            decision_cache: BlockDecisionCache::new(),
            client_groups: Arc::new(DashMap::with_hasher(FxBuildHasher)),
            doh_id_groups: ArcSwap::from_pointee(DohIdGroups::default()),
            subnet_matcher: ArcSwap::from_pointee(None),
            schedule_state,
            blocking_enabled: AtomicBool::new(blocking_enabled),
            default_group_id,
            stores,
            downloader,
            list_cache,
        });

        engine.load_client_groups_inner().await?;

        info!("BlockFilterEngine initialized; blocklist compilation starting in background");
        let ticket = engine.issue_reload_ticket();
        let background_engine = Arc::clone(&engine);
        let (built, startup) = oneshot::channel();
        tokio::spawn(async move {
            let has_copies = match &background_engine.list_cache {
                Some(cache) => cache.has_copies().await,
                None => false,
            };
            if has_copies {
                info!(
                    "Compiling the blocklists kept on disk; they are downloaded again once in force"
                );
            }
            if let Err(e) = background_engine
                .rebuild_through(ticket, ListFetch::ReuseHeld)
                .await
            {
                error!(
                    error = %e,
                    "Block filter initial compilation failed; DNS queries will not be filtered until next reload"
                );
            }
            let _ = built.send(());

            // A start downloads every list, as it did before lists were kept;
            // a first start just has. A failure is logged by the build.
            if has_copies {
                let ticket = background_engine.issue_reload_ticket();
                let _ = background_engine
                    .rebuild_through(ticket, ListFetch::Redownload)
                    .await;
            }
        });

        Ok((engine, StartupBuild(startup)))
    }

    /// Issued after the caller's database changes are committed.
    fn issue_reload_ticket(&self) -> u64 {
        // Release: a build whose Acquire load observes this ticket also observes those changes.
        self.reload_tickets.fetch_add(1, Ordering::Release) + 1
    }

    /// Publishes an index loaded after `ticket` was issued, building one only
    /// if no build that started later has already been published. A redownload
    /// always builds, because a published build may have reused held lists.
    async fn rebuild_through(&self, ticket: u64, fetch: ListFetch) -> Result<(), DomainError> {
        let mut build = self.build.lock().await;
        if fetch == ListFetch::ReuseHeld && build.published_ticket >= ticket {
            return Ok(());
        }
        let covered = self.reload_tickets.load(Ordering::Acquire);

        info!("Block filter reload started");
        let new_index = compile_block_index(
            &self.stores,
            &self.downloader,
            self.list_cache.as_ref(),
            &mut build.lists,
            fetch,
        )
        .await
        .inspect_err(|e| error!(error = %e, "Block filter reload failed"))?;

        self.index.store(Arc::new(new_index));
        self.decision_cache.clear();
        decision_l0_clear();
        build.published_ticket = covered;
        info!("Block filter reload completed");
        Ok(())
    }

    async fn rebuild_detached(&self, fetch: ListFetch) -> Result<(), DomainError> {
        let ticket = self.issue_reload_ticket();
        let engine = self.this.upgrade().ok_or_else(|| {
            DomainError::BlockFilterCompileError("block filter engine is shutting down".into())
        })?;
        // Detached so a client disconnecting cannot drop the reload its committed change needs.
        tokio::spawn(async move { engine.rebuild_through(ticket, fetch).await })
            .await
            .map_err(|e| {
                DomainError::BlockFilterCompileError(format!(
                    "block filter reload task failed: {e}"
                ))
            })?
    }

    fn resolve_group_uncached(&self, ip: IpAddr) -> i64 {
        if let Some(gid) = self.client_groups.get(&ip) {
            return *gid;
        }

        let guard = self.subnet_matcher.load();
        if let Some(matcher) = guard.as_ref()
            && let Some(gid) = matcher.find_group_for_ip(ip)
        {
            return gid;
        }

        self.default_group_id
    }

    /// The group a match resolves to: its own, or the default group when its group
    /// is disabled.
    fn effective_group(&self, m: &GroupMatch) -> i64 {
        if m.group_enabled == Some(false) {
            self.default_group_id
        } else {
            m.group_id
        }
    }

    async fn load_client_groups_inner(&self) -> Result<(), DomainError> {
        // Every match whose group is disabled, by IP, subnet or DoH ID, maps
        // to the default group, so that group's rules apply to the client.
        let assignments = &self.stores.client_groups;
        let client_rows = assignments.client_ip_groups().await?;

        self.client_groups.clear();
        for row in &client_rows {
            if let Ok(ip) = row.key.parse::<IpAddr>() {
                self.client_groups.insert(ip, self.effective_group(row));
            }
        }

        let subnet_rows = assignments.subnet_groups().await?;
        let subnets: Vec<ClientSubnet> = subnet_rows
            .iter()
            .map(|row| ClientSubnet {
                id: None,
                subnet_cidr: Arc::from(row.key.as_str()),
                group_id: self.effective_group(row),
                comment: None,
                created_at: None,
                updated_at: None,
            })
            .collect();

        let matcher = match SubnetMatcher::new(subnets) {
            Ok(m) => Some(m),
            Err(e) => {
                warn!(error = %e, "Failed to build SubnetMatcher; CIDR-based group lookup disabled");
                None
            }
        };
        self.subnet_matcher.store(Arc::new(matcher));

        let doh_rows = assignments.doh_id_groups().await?;
        let mut doh_id_groups =
            DohIdGroups::with_capacity_and_hasher(doh_rows.len(), FxBuildHasher);
        for row in &doh_rows {
            doh_id_groups.insert(Arc::from(row.key.as_str()), self.effective_group(row));
        }
        self.doh_id_groups.store(Arc::new(doh_id_groups));

        info!(
            clients = client_rows.len(),
            doh_ids = doh_rows.len(),
            "Client groups loaded"
        );

        Ok(())
    }

    /// Resolves the compiled verdict for `domain`, consulting the thread-local
    /// L0 cache and then the shared L1 cache before touching the index. Split out
    /// of `check` so the precedence rules there read as precedence rules.
    #[inline]
    fn resolve_verdict(&self, domain: &str, group_id: i64, key: u64, skip_cache: bool) -> Verdict {
        if !skip_cache {
            if let Some(cached) = decision_l0_get_by_key(key) {
                return cached;
            }

            if let Some((cached, expires_at)) = self.decision_cache.get_by_key(key) {
                decision_l0_set_by_key(key, cached, expires_at);
                return cached;
            }
        }

        let verdict = self.index.load().evaluate(domain, group_id);

        let expires_at = self.decision_cache.set_by_key(key, verdict);
        decision_l0_set_by_key(key, verdict, expires_at);

        verdict
    }

    /// The verdict a record-type-scoped managed rule gives for `domain`, if
    /// one matches: an allow first, then the deny with its rule's mode. Typed
    /// rules are few and looked up in O(1) structures, so they stay out of the
    /// decision cache, whose generic verdict says nothing about a type they
    /// name.
    #[inline]
    fn typed_decision(
        &self,
        domain: &str,
        record_type: ferrous_dns_domain::RecordType,
        group_id: i64,
    ) -> Option<FilterDecision> {
        let index = self.index.load();
        let sets = index
            .managed_typed
            .get(&group_id)?
            .get(&record_type.to_u16())?;
        if sets.allows.matches(domain) {
            return Some(FilterDecision::ExplicitAllow);
        }
        if sets.denies.matches(domain) {
            return Some(FilterDecision::BlockRecordType(sets.deny_mode(domain)));
        }
        None
    }
}

#[async_trait]
impl BlockFilterEnginePort for BlockFilterEngine {
    fn resolve_group(&self, ip: IpAddr) -> i64 {
        let current_epoch = GROUP_EPOCH.load(Ordering::Acquire);

        if let Some(gid) = GROUP_L0.with(|c| {
            let mut cache = c.borrow_mut();
            if let Some(&(gid, expires, epoch)) = cache.get(&ip) {
                if epoch == current_epoch && coarse_now_secs() < expires {
                    return Some(gid);
                }
                cache.pop(&ip);
            }
            None
        }) {
            return gid;
        }

        let gid = self.resolve_group_uncached(ip);
        GROUP_L0.with(|c| {
            c.borrow_mut()
                .put(ip, (gid, coarse_now_secs() + 60, current_epoch));
        });
        gid
    }

    fn resolve_group_for_request(&self, ip: IpAddr, doh_client_id: Option<&str>) -> i64 {
        if let Some(cid) = doh_client_id
            && let Some(&gid) = self.doh_id_groups.load().get(cid)
        {
            return gid;
        }
        self.resolve_group(ip)
    }

    fn is_doh_id_registered(&self, client_id: &str) -> bool {
        self.doh_id_groups.load().contains_key(client_id)
    }

    fn check(
        &self,
        domain: &str,
        record_type: Option<ferrous_dns_domain::RecordType>,
        group_id: i64,
    ) -> FilterDecision {
        // A managed rule scoped to the queried record type outranks every
        // type-agnostic rule — including a manual allow — and sits above the
        // blocking toggle and the schedule overrides like any manual rule.
        if let Some(record_type) = record_type
            && let Some(decision) = self.typed_decision(domain, record_type, group_id)
        {
            return decision;
        }

        // Schedule changes must not be memoized with per-domain decisions.
        let schedule_override = self.schedule_state.get(group_id);

        // A bypass window that has just lapsed must not read back the verdict
        // memoized while it was still in force.
        let skip_decision_cache = matches!(
            schedule_override,
            Some(GroupOverride::TimedBypassUntil(t)) if coarse_now_secs() >= t
        );

        let key = decision_key(domain, group_id);
        let verdict = self.resolve_verdict(domain, group_id, key, skip_decision_cache);

        // Tier 1 — manual allow/deny. Highest priority in the whole pipeline:
        // this is the operator overruling everything else, including themselves
        // having paused blocking or scheduled a bypass.
        match verdict {
            Verdict::ManualAllow => return FilterDecision::ExplicitAllow,
            Verdict::ManualDeny(source) => return FilterDecision::Block(source),
            Verdict::Block(_) | Verdict::NoMatch => {}
        }

        // Tier 2 — global blocking toggle.
        if !self.blocking_enabled.load(Ordering::Acquire) {
            return FilterDecision::Allow;
        }

        // Tier 3 — schedule overrides.
        match schedule_override {
            Some(GroupOverride::BlockAll) => return FilterDecision::Block(BlockSource::Schedule),
            Some(GroupOverride::AllowAll) => return FilterDecision::Allow,
            Some(GroupOverride::TimedBypassUntil(t)) if coarse_now_secs() < t => {
                return FilterDecision::Allow;
            }
            Some(GroupOverride::TimedBlockUntil(t)) if coarse_now_secs() < t => {
                return FilterDecision::Block(BlockSource::Schedule);
            }
            Some(GroupOverride::TimedBypassUntil(_) | GroupOverride::TimedBlockUntil(_)) | None => {
            } // expired or no override — fall through to the compiled rules
        }

        // Tier 4 — downloaded blocklists. Manual verdicts returned in tier 1.
        match verdict {
            Verdict::Block(source) => FilterDecision::Block(source),
            Verdict::NoMatch | Verdict::ManualAllow | Verdict::ManualDeny(_) => {
                FilterDecision::Allow
            }
        }
    }

    fn explain(&self, domain: &str, group_id: i64) -> FilterExplanation {
        self.index.load().explain(domain, group_id)
    }

    fn explain_batch(&self, domains: &[String], group_id: i64) -> Vec<FilterExplanation> {
        let guard = self.index.load();
        domains.iter().map(|d| guard.explain(d, group_id)).collect()
    }

    fn match_candidate(
        &self,
        domains: &[String],
        list_lines: &[String],
        regexes: &[String],
    ) -> Result<Vec<bool>, DomainError> {
        // Compiled the way `compile_block_index` compiles a real list, so a
        // candidate matches exactly what it would enforce once added.
        let mut exact: HashSet<String> = HashSet::new();
        let mut suffixes = SuffixTrie::default();
        let mut patterns: Vec<String> = Vec::new();
        for entry in parse_list_text(&list_lines.join("\n")) {
            match entry {
                ParsedEntry::Exact(domain) => {
                    exact.insert(domain);
                }
                ParsedEntry::Wildcard(pattern) => {
                    suffixes.insert_wildcard(&pattern, 1);
                }
                ParsedEntry::DomainAndSubdomains(domain) => {
                    suffixes.insert_wildcard(&domain, 1);
                    exact.insert(domain);
                }
                ParsedEntry::Pattern(pattern) => patterns.push(pattern),
            }
        }
        let substrings = if patterns.is_empty() {
            None
        } else {
            AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .build(&patterns)
                .inspect_err(|e| warn!(error = %e, "Failed to compile candidate patterns"))
                .ok()
        };

        let compiled: Vec<Regex> = regexes
            .iter()
            .map(|p| {
                Regex::new(&format!("(?i){p}")).map_err(|e| {
                    DomainError::InvalidRegexFilter(format!("invalid regex '{p}': {e}"))
                })
            })
            .collect::<Result<_, _>>()?;

        let result = domains
            .iter()
            .map(|d| {
                let domain = d.to_ascii_lowercase();
                exact.contains(&domain)
                    || suffixes.lookup(&domain) != 0
                    || substrings.as_ref().is_some_and(|ac| ac.is_match(&domain))
                    || compiled
                        .iter()
                        .any(|re| re.is_match(&domain).unwrap_or(false))
            })
            .collect();

        Ok(result)
    }

    fn store_cname_decision(&self, domain: &str, group_id: i64, ttl_secs: u64) {
        let key = decision_key(domain, group_id);
        // Not a manual rule: a CNAME-derived block still yields to the blocking
        // toggle and to schedule overrides.
        let verdict = Verdict::Block(BlockSource::CnameCloaking);
        let expires_at = self
            .decision_cache
            .set_by_key_with_ttl(key, verdict, ttl_secs);
        decision_l0_set_by_key(key, verdict, expires_at);
    }

    async fn reload(&self) -> Result<(), DomainError> {
        self.rebuild_detached(ListFetch::ReuseHeld).await
    }

    async fn refresh_lists(&self) -> Result<(), DomainError> {
        self.rebuild_detached(ListFetch::Redownload).await
    }

    async fn load_client_groups(&self) -> Result<(), DomainError> {
        self.load_client_groups_inner().await?;
        // Client-to-group mappings changed — invalidate all cached lookups.
        GROUP_EPOCH.fetch_add(1, Ordering::Release);
        self.decision_cache.clear();
        decision_l0_clear();
        Ok(())
    }

    fn compiled_domain_count(&self) -> usize {
        self.index.load().total_blocked_domains
    }

    fn is_blocking_enabled(&self) -> bool {
        self.blocking_enabled.load(Ordering::Acquire)
    }

    fn set_blocking_enabled(&self, enabled: bool) {
        self.blocking_enabled.store(enabled, Ordering::Release);
        info!(enabled, "Blocking toggle changed");
    }
}
