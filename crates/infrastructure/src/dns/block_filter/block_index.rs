use super::suffix_trie::SuffixTrie;
use crate::dns::cache::bloom::AtomicBloom;
use aho_corasick::AhoCorasick;
use compact_str::CompactString;
use dashmap::{DashMap, DashSet};
use fancy_regex::Regex;
use ferrous_dns_domain::{
    AllowMatch, AllowMatchKind, BlockMatch, BlockMatchKind, BlockSource, FilterExplanation,
    MatchType, RecordType, RecordTypeBlockMode,
};
use rustc_hash::FxBuildHasher;
use std::collections::{HashMap, HashSet};

pub type SourceBitSet = u64;

pub const MANUAL_SOURCE_BIT: u64 = 1u64 << 63;

/// Bit index reserved for the global manual blocklist.
pub const MANUAL_SOURCE_BIT_INDEX: usize = 63;

/// Allowlist bit of an entry no source names: a managed allow domain, or a
/// source past the 63 that get a bit of their own.
pub const UNNAMED_ALLOW_BIT: u64 = 1u64 << 63;

/// How the compiled index classifies a domain.
///
/// The `Manual*` variants come from rules the operator wrote themselves — the
/// allowlist, managed domains, regex filters and the manual blocklist. They form
/// a tier of their own because they outrank the global blocking toggle and every
/// schedule override; a hit from a downloaded blocklist does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    ManualAllow,
    ManualDeny(BlockSource),
    Block(BlockSource),
    NoMatch,
}

/// A hit carrying the manual-blocklist bit was typed in by the operator, so it
/// belongs to the manual tier; anything else came from a downloaded list.
#[inline]
fn classify_deny(source: BlockSource, matched_bits: SourceBitSet) -> Verdict {
    if matched_bits & MANUAL_SOURCE_BIT != 0 {
        Verdict::ManualDeny(source)
    } else {
        Verdict::Block(source)
    }
}

#[derive(Debug, Clone)]
pub struct SourceMeta {
    pub group_id: i64,
    pub bit: u8,
}

/// Reverse mapping target for a source bit: which blocklist source owns it.
#[derive(Debug, Clone)]
pub struct SourceDescriptor {
    pub id: i64,
    pub name: String,
}

/// A compiled regex filter that retains its database identity for attribution.
#[derive(Debug, Clone)]
pub struct RegexRule {
    pub id: i64,
    pub name: String,
    pub regex: Regex,
}

/// A managed rule's database identity — deny or allow — kept for attribution
/// only: the hot path reads the match structures, not this.
#[derive(Debug, Clone)]
pub struct ManagedRule {
    pub id: i64,
    pub name: String,
}

/// Domains a typed rule set matches: exact entries and `*.` suffix patterns.
#[derive(Default)]
pub struct TypedMatch {
    pub exact: DashSet<CompactString, FxBuildHasher>,
    pub wildcard: SuffixTrie,
}

impl TypedMatch {
    #[inline]
    pub fn matches(&self, domain: &str) -> bool {
        self.exact.contains(domain)
            || (!self.wildcard.is_empty() && self.wildcard.lookup(domain) != 0)
    }
}

/// The managed rules of one DNS record type in one group. An allow outranks
/// the denies, as it does everywhere else in the engine.
#[derive(Default)]
pub struct TypedRuleSet {
    pub allows: TypedMatch,
    pub denies: TypedMatch,
    /// The mode of the deny rules under the domain or pattern they are stored
    /// as, so a block can answer with the mode its rule picked.
    pub deny_rules: HashMap<CompactString, Vec<RecordTypeBlockMode>>,
    /// The deny rules' identities under the domain or pattern they are stored
    /// as, so `explain` can name them.
    pub deny_identities: HashMap<CompactString, Vec<ManagedRule>>,
    /// The allow rules' identities under the domain or pattern they are stored
    /// as, so `explain` can name them.
    pub allow_identities: HashMap<CompactString, Vec<ManagedRule>>,
}

impl TypedRuleSet {
    /// The mode of the deny rule answering `domain`: an exact rule ahead of a
    /// wildcard one, the more specific pattern winning. The caller only asks
    /// once [`Self::denies`] matched, so the fallback never fires in practice.
    pub fn deny_mode(&self, domain: &str) -> RecordTypeBlockMode {
        if let Some(mode) = self.deny_mode_under(domain) {
            return mode;
        }
        for (dot, _) in domain.match_indices('.') {
            let suffix = &domain[dot + 1..];
            let pattern = CompactString::new(format!("*.{suffix}").as_str());
            if let Some(mode) = self.deny_mode_under(&pattern) {
                return mode;
            }
        }
        RecordTypeBlockMode::default()
    }

    fn deny_mode_under(&self, key: &str) -> Option<RecordTypeBlockMode> {
        self.deny_rules
            .get(key)
            .and_then(|modes| modes.first())
            .copied()
    }
}

#[derive(Default)]
pub struct AllowlistIndex {
    /// The manual allowlist, which names no source.
    pub global_exact: DashSet<CompactString, FxBuildHasher>,
    pub global_wildcard: SuffixTrie,
    /// Per group, each entry with the bits of the sources that hold it (see
    /// `bit_to_source`) or [`UNNAMED_ALLOW_BIT`].
    pub group_exact: HashMap<i64, DashMap<CompactString, SourceBitSet, FxBuildHasher>>,
    pub group_wildcard: HashMap<i64, SuffixTrie>,
    /// Reverse map from allowlist source bit (0..=62) to the owning source.
    pub bit_to_source: Vec<Option<SourceDescriptor>>,
}

impl AllowlistIndex {
    #[inline]
    pub fn is_allowed(&self, domain: &str, group_id: i64) -> bool {
        if let Some(entries) = self.group_exact.get(&group_id) {
            if entries.contains_key(domain) {
                return true;
            }
        }
        if let Some(trie) = self.group_wildcard.get(&group_id) {
            if trie.lookup(domain) != 0 {
                return true;
            }
        }
        if self.global_exact.contains(domain) {
            return true;
        }
        if self.global_wildcard.lookup(domain) != 0 {
            return true;
        }
        false
    }
}

pub struct BlockIndex {
    pub group_masks: HashMap<i64, SourceBitSet>,
    pub total_blocked_domains: usize,
    pub exact: DashMap<CompactString, SourceBitSet, FxBuildHasher>,
    pub bloom: AtomicBloom,
    pub wildcard: SuffixTrie,
    pub patterns: Vec<(AhoCorasick, SourceBitSet)>,
    pub allowlists: AllowlistIndex,
    pub managed_denies: HashMap<i64, DashSet<CompactString, FxBuildHasher>>,
    pub managed_deny_wildcards: HashMap<i64, SuffixTrie>,
    /// Per group, the managed deny rules under the domain they store (`x` or
    /// `*.x`), so `explain` can name them.
    pub managed_deny_rules: HashMap<i64, HashMap<CompactString, Vec<ManagedRule>>>,
    /// Per group, then per record-type code, the managed rules scoped to that
    /// type. Checked ahead of every type-agnostic structure, and outside the
    /// decision cache: the generic verdict a domain carries says nothing about
    /// a type the rules do not name.
    pub managed_typed: HashMap<i64, HashMap<u16, TypedRuleSet>>,
    pub allow_regex_patterns: HashMap<i64, Vec<RegexRule>>,
    pub block_regex_patterns: HashMap<i64, Vec<RegexRule>>,
    pub groups_with_advanced_rules: HashSet<i64>,
    /// Reverse map from source bit index (0..=63) to the owning source.
    /// Index 63 (`MANUAL_SOURCE_BIT_INDEX`) describes the manual blocklist.
    pub bit_to_source: Vec<Option<SourceDescriptor>>,
}

impl BlockIndex {
    pub fn empty() -> Self {
        Self {
            group_masks: HashMap::new(),
            total_blocked_domains: 0,
            exact: DashMap::with_hasher(FxBuildHasher),
            bloom: AtomicBloom::new(1000, 0.001),
            wildcard: SuffixTrie::default(),
            patterns: Vec::new(),
            allowlists: AllowlistIndex::default(),
            managed_denies: HashMap::new(),
            managed_deny_wildcards: HashMap::new(),
            managed_deny_rules: HashMap::new(),
            managed_typed: HashMap::new(),
            allow_regex_patterns: HashMap::new(),
            block_regex_patterns: HashMap::new(),
            groups_with_advanced_rules: HashSet::new(),
            bit_to_source: Vec::new(),
        }
    }

    /// Returns the bitmask for a group. Groups not in the map get only the
    /// manual-blocklist bit — they are NOT promoted to the default group.
    #[inline]
    pub fn group_mask(&self, group_id: i64) -> SourceBitSet {
        self.group_masks
            .get(&group_id)
            .copied()
            .unwrap_or(MANUAL_SOURCE_BIT)
    }

    /// Classifies `domain` for `group_id`, keeping rules the operator wrote
    /// themselves in a tier of their own (see [`Verdict`]).
    #[inline]
    pub fn evaluate(&self, domain: &str, group_id: i64) -> Verdict {
        if self.allowlists.is_allowed(domain, group_id) {
            return Verdict::ManualAllow;
        }

        let mask = self.group_mask(group_id);
        let has_advanced = self.groups_with_advanced_rules.contains(&group_id);

        if has_advanced {
            if let Some(regexes) = self.allow_regex_patterns.get(&group_id) {
                for rule in regexes {
                    if rule.regex.is_match(domain).unwrap_or(false) {
                        return Verdict::ManualAllow;
                    }
                }
            }

            if let Some(set) = self.managed_denies.get(&group_id) {
                if set.contains(domain) {
                    return Verdict::ManualDeny(BlockSource::ManagedDomain);
                }
            }

            if let Some(trie) = self.managed_deny_wildcards.get(&group_id) {
                if trie.lookup(domain) != 0 {
                    return Verdict::ManualDeny(BlockSource::ManagedDomain);
                }
            }

            // Deny regexes are hand-written rules, so they resolve ahead of
            // the downloaded lists: a plain `Block` would be released by the
            // blocking toggle and any bypass window despite the manual rule.
            // The scan is not free, but `evaluate` runs once per domain per
            // group and is then memoized by the decision cache.
            if let Some(regexes) = self.block_regex_patterns.get(&group_id) {
                for rule in regexes {
                    if rule.regex.is_match(domain).unwrap_or(false) {
                        return Verdict::ManualDeny(BlockSource::RegexFilter);
                    }
                }
            }
        }

        // The bloom filter is built from exact entries only, so it can vouch
        // for `exact` and nothing else. A miss must NOT short-circuit the whole
        // lookup: suffix (wildcard) and substring rules are keyed on parts of
        // the name that were never inserted into the filter.
        if self.bloom.check(&domain) {
            if let Some(entry) = self.exact.get(domain) {
                let matched = entry.value() & mask;
                if matched != 0 {
                    return classify_deny(BlockSource::Blocklist, matched);
                }
            }
        }

        if self.has_suffix_or_substring_rules() {
            if let Some(matched) = self.check_wildcard_and_patterns(domain, mask) {
                return classify_deny(BlockSource::Blocklist, matched);
            }
        }

        Verdict::NoMatch
    }

    /// Whether the compiled index holds any rule that the exact-entry bloom
    /// filter cannot speak for. Both checks are O(1), and lists in hosts or
    /// plain-domain format compile to none of these, which keeps the fast
    /// reject path intact for them.
    #[inline]
    fn has_suffix_or_substring_rules(&self) -> bool {
        !self.wildcard.is_empty() || !self.patterns.is_empty()
    }

    /// Returns the source bits that matched, so the caller can tell a manual
    /// entry apart from a downloaded one. `None` means no rule matched.
    #[inline]
    fn check_wildcard_and_patterns(
        &self,
        domain: &str,
        mask: SourceBitSet,
    ) -> Option<SourceBitSet> {
        let wildcard_bits = self.wildcard.lookup(domain) & mask;
        if wildcard_bits != 0 {
            return Some(wildcard_bits);
        }

        for (ac, source_mask) in &self.patterns {
            let matched = source_mask & mask;
            if matched != 0 && ac.is_match(domain) {
                return Some(matched);
            }
        }

        None
    }

    /// Read-only, exhaustive attribution of how the static filter index evaluates
    /// `domain` for `group_id`.
    ///
    /// Unlike [`BlockIndex::evaluate`], this collects ALL matching rules (allow
    /// and block) and resolves them to named sources. It never mutates any cache
    /// and deliberately skips the bloom short-circuit so the result is exhaustive.
    /// Dynamic runtime rules (schedule, CNAME, rebinding, …) are out of scope.
    pub fn explain(&self, domain: &str, group_id: i64) -> FilterExplanation {
        let mask = self.group_mask(group_id);

        let mut allow_reasons: Vec<AllowMatch> = Vec::new();
        let mut block_matches: Vec<BlockMatch> = Vec::new();

        self.collect_allow_matches(domain, group_id, &mut allow_reasons);

        // Managed (custom) deny domains, one match per rule.
        if let Some(set) = self.managed_denies.get(&group_id) {
            if set.contains(domain) {
                self.collect_managed_deny_matches(
                    group_id,
                    &[domain],
                    MatchType::Exact,
                    &mut block_matches,
                );
            }
        }
        if let Some(trie) = self.managed_deny_wildcards.get(&group_id) {
            if trie.lookup(domain) != 0 {
                // Each ancestor of `domain` may hold a `*.` rule of its own.
                let patterns: Vec<String> = domain
                    .match_indices('.')
                    .map(|(dot, _)| format!("*.{}", &domain[dot + 1..]))
                    .collect();
                let patterns: Vec<&str> = patterns.iter().map(String::as_str).collect();
                self.collect_managed_deny_matches(
                    group_id,
                    &patterns,
                    MatchType::Wildcard,
                    &mut block_matches,
                );
            }
        }

        // Exact blocklist entries.
        if let Some(entry) = self.exact.get(domain) {
            let bits = entry.value() & mask;
            self.collect_bit_matches(bits, MatchType::Exact, &mut block_matches);
        }

        // Wildcard (suffix) blocklist entries.
        let wildcard_bits = self.wildcard.lookup(domain) & mask;
        self.collect_bit_matches(wildcard_bits, MatchType::Wildcard, &mut block_matches);

        // Aho-Corasick substring patterns.
        for (ac, source_mask) in &self.patterns {
            let bits = source_mask & mask;
            if bits != 0 && ac.is_match(domain) {
                self.collect_bit_matches(bits, MatchType::Pattern, &mut block_matches);
            }
        }

        // Deny regex filters.
        if let Some(rules) = self.block_regex_patterns.get(&group_id) {
            for rule in rules {
                if rule.regex.is_match(domain).unwrap_or(false) {
                    block_matches.push(BlockMatch {
                        kind: BlockMatchKind::Regex,
                        source_id: Some(rule.id),
                        name: rule.name.clone(),
                        match_type: MatchType::Regex,
                        record_type: None,
                    });
                }
            }
        }

        // The verdict the type-agnostic rules give: a typed match only narrows
        // or widens one record type, so it never flips this verdict.
        let blocked = allow_reasons.is_empty() && !block_matches.is_empty();

        // Record-type-scoped managed rules, tagged with the type they answer
        // for; they are listed, not folded into the verdict above.
        self.collect_typed_matches(domain, group_id, &mut allow_reasons, &mut block_matches);

        FilterExplanation {
            domain: domain.to_string(),
            group_id,
            blocked,
            allow_reasons,
            block_matches,
        }
    }

    /// Append the record-type-scoped managed rules matching `domain`, each
    /// tagged with the type it answers for. Exact matches come first, then
    /// every ancestor `*.` pattern, as the generic path does.
    fn collect_typed_matches(
        &self,
        domain: &str,
        group_id: i64,
        allow_reasons: &mut Vec<AllowMatch>,
        block_matches: &mut Vec<BlockMatch>,
    ) {
        let Some(types) = self.managed_typed.get(&group_id) else {
            return;
        };
        // Stable order for the API response, whatever the map's iteration is.
        let mut codes: Vec<&u16> = types.keys().collect();
        codes.sort_unstable();
        for code in codes {
            let Some(sets) = types.get(code) else {
                continue;
            };
            let Some(record_type) = RecordType::from_u16(*code) else {
                continue;
            };
            let record_type = record_type.as_str();

            if sets.allows.matches(domain) {
                let found = Self::typed_identities_for(&sets.allow_identities, domain);
                if found.is_empty() {
                    allow_reasons.push(AllowMatch {
                        kind: AllowMatchKind::ManagedDomain,
                        source_id: None,
                        name: "Managed domain".to_string(),
                        match_type: MatchType::Exact,
                        record_type: Some(record_type.to_string()),
                    });
                }
                for (rule, match_type) in found {
                    allow_reasons.push(AllowMatch {
                        kind: AllowMatchKind::ManagedDomain,
                        source_id: Some(rule.id),
                        name: rule.name.clone(),
                        match_type,
                        record_type: Some(record_type.to_string()),
                    });
                }
            }

            if sets.denies.matches(domain) {
                let found = Self::typed_identities_for(&sets.deny_identities, domain);
                if found.is_empty() {
                    block_matches.push(BlockMatch {
                        kind: BlockMatchKind::ManagedDomain,
                        source_id: None,
                        name: "Managed domain".to_string(),
                        match_type: MatchType::Exact,
                        record_type: Some(record_type.to_string()),
                    });
                }
                for (rule, match_type) in found {
                    block_matches.push(BlockMatch {
                        kind: BlockMatchKind::ManagedDomain,
                        source_id: Some(rule.id),
                        name: rule.name.clone(),
                        match_type,
                        record_type: Some(record_type.to_string()),
                    });
                }
            }
        }
    }

    /// The rules stored under `domain` itself, then under every ancestor `*.`
    /// pattern of it, each with the match type it was stored as.
    fn typed_identities_for<'a>(
        identities: &'a HashMap<CompactString, Vec<ManagedRule>>,
        domain: &str,
    ) -> Vec<(&'a ManagedRule, MatchType)> {
        let mut found: Vec<(&'a ManagedRule, MatchType)> = Vec::new();
        if let Some(rules) = identities.get(domain) {
            found.extend(rules.iter().map(|rule| (rule, MatchType::Exact)));
        }
        for (dot, _) in domain.match_indices('.') {
            let pattern = format!("*.{}", &domain[dot + 1..]);
            if let Some(rules) = identities.get(pattern.as_str()) {
                found.extend(rules.iter().map(|rule| (rule, MatchType::Wildcard)));
            }
        }
        found
    }

    /// One named [`BlockMatch`] per managed deny rule stored under any of
    /// `patterns`, or a single unnamed one when none is found.
    fn collect_managed_deny_matches(
        &self,
        group_id: i64,
        patterns: &[&str],
        match_type: MatchType,
        out: &mut Vec<BlockMatch>,
    ) {
        let before = out.len();
        if let Some(rules) = self.managed_deny_rules.get(&group_id) {
            for rule in patterns
                .iter()
                .filter_map(|pattern| rules.get(*pattern))
                .flatten()
            {
                out.push(BlockMatch {
                    kind: BlockMatchKind::ManagedDomain,
                    source_id: Some(rule.id),
                    name: rule.name.clone(),
                    match_type,
                    record_type: None,
                });
            }
        }
        if out.len() == before {
            out.push(BlockMatch {
                kind: BlockMatchKind::ManagedDomain,
                source_id: None,
                name: "Managed domain".to_string(),
                match_type,
                record_type: None,
            });
        }
    }

    /// Resolve every set bit in `bits` to a named [`BlockMatch`] and append it.
    fn collect_bit_matches(
        &self,
        bits: SourceBitSet,
        match_type: MatchType,
        out: &mut Vec<BlockMatch>,
    ) {
        let mut remaining = bits;
        while remaining != 0 {
            let idx = remaining.trailing_zeros() as usize;
            remaining &= remaining - 1;
            if idx == MANUAL_SOURCE_BIT_INDEX {
                out.push(BlockMatch {
                    kind: BlockMatchKind::Manual,
                    source_id: None,
                    name: "Manual blocklist".to_string(),
                    match_type,
                    record_type: None,
                });
            } else if let Some(Some(desc)) = self.bit_to_source.get(idx) {
                out.push(BlockMatch {
                    kind: BlockMatchKind::Blocklist,
                    source_id: Some(desc.id),
                    name: desc.name.clone(),
                    match_type,
                    record_type: None,
                });
            } else {
                out.push(BlockMatch {
                    kind: BlockMatchKind::Blocklist,
                    source_id: None,
                    name: format!("source bit {idx}"),
                    match_type,
                    record_type: None,
                });
            }
        }
    }

    /// Collect every allow rule (allowlist exact/wildcard, allow regex) matching `domain`.
    fn collect_allow_matches(&self, domain: &str, group_id: i64, out: &mut Vec<AllowMatch>) {
        let al = &self.allowlists;
        if let Some(entries) = al.group_exact.get(&group_id) {
            if let Some(bits) = entries.get(domain) {
                self.collect_allow_bits(*bits, MatchType::Exact, out);
            }
        }
        if let Some(trie) = al.group_wildcard.get(&group_id) {
            self.collect_allow_bits(trie.lookup(domain), MatchType::Wildcard, out);
        }
        if al.global_exact.contains(domain) {
            out.push(AllowMatch {
                kind: AllowMatchKind::Allowlist,
                source_id: None,
                name: "Global allowlist".to_string(),
                match_type: MatchType::Exact,
                record_type: None,
            });
        }
        if al.global_wildcard.lookup(domain) != 0 {
            out.push(AllowMatch {
                kind: AllowMatchKind::Allowlist,
                source_id: None,
                name: "Global allowlist".to_string(),
                match_type: MatchType::Wildcard,
                record_type: None,
            });
        }
        if let Some(rules) = self.allow_regex_patterns.get(&group_id) {
            for rule in rules {
                if rule.regex.is_match(domain).unwrap_or(false) {
                    out.push(AllowMatch {
                        kind: AllowMatchKind::Regex,
                        source_id: Some(rule.id),
                        name: rule.name.clone(),
                        match_type: MatchType::Regex,
                        record_type: None,
                    });
                }
            }
        }
    }

    /// One [`AllowMatch`] per allowlist source in `bits`, and one unnamed match
    /// for [`UNNAMED_ALLOW_BIT`].
    fn collect_allow_bits(
        &self,
        bits: SourceBitSet,
        match_type: MatchType,
        out: &mut Vec<AllowMatch>,
    ) {
        let mut remaining = bits;
        while remaining != 0 {
            let idx = remaining.trailing_zeros() as usize;
            remaining &= remaining - 1;
            let source = self
                .allowlists
                .bit_to_source
                .get(idx)
                .and_then(Option::as_ref);
            out.push(AllowMatch {
                kind: AllowMatchKind::Allowlist,
                source_id: source.map(|s| s.id),
                name: source.map_or_else(|| "Group allowlist".to_string(), |s| s.name.clone()),
                match_type,
                record_type: None,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    // `BlockIndex` and its attribution maps are private to this module, so the
    // explain logic is exercised here rather than as an integration test.
    use super::*;
    use ferrous_dns_domain::{AllowMatchKind, BlockMatchKind, MatchType};

    fn idx_with_sources() -> BlockIndex {
        let mut idx = BlockIndex::empty();
        idx.bit_to_source = vec![None; 64];
        idx.bit_to_source[0] = Some(SourceDescriptor {
            id: 10,
            name: "EasyList".to_string(),
        });
        idx.bit_to_source[1] = Some(SourceDescriptor {
            id: 20,
            name: "StevenBlack".to_string(),
        });
        // group 1 sees source bits 0 and 1 plus the manual bit
        idx.group_masks
            .insert(1, MANUAL_SOURCE_BIT | (1 << 0) | (1 << 1));
        // group 2 sees only source bit 1
        idx.group_masks.insert(2, 1 << 1);
        idx
    }

    #[test]
    fn explain_attributes_exact_blocklist_source_by_name() {
        let idx = idx_with_sources();
        idx.exact
            .insert(CompactString::new("ads.example.com"), 1 << 0);

        let exp = idx.explain("ads.example.com", 1);
        assert!(exp.blocked);
        assert_eq!(exp.block_matches.len(), 1);
        let m = &exp.block_matches[0];
        assert_eq!(m.kind, BlockMatchKind::Blocklist);
        assert_eq!(m.source_id, Some(10));
        assert_eq!(m.name, "EasyList");
        assert_eq!(m.match_type, MatchType::Exact);
    }

    #[test]
    fn explain_respects_group_mask() {
        let idx = idx_with_sources();
        idx.exact
            .insert(CompactString::new("ads.example.com"), 1 << 0);
        // group 2's mask excludes bit 0 → not blocked there
        let exp = idx.explain("ads.example.com", 2);
        assert!(!exp.blocked);
        assert!(exp.block_matches.is_empty());
    }

    #[test]
    fn explain_attributes_manual_blocklist() {
        let idx = idx_with_sources();
        idx.exact
            .insert(CompactString::new("manual.test"), MANUAL_SOURCE_BIT);
        let exp = idx.explain("manual.test", 1);
        assert!(exp.blocked);
        assert_eq!(exp.block_matches.len(), 1);
        assert_eq!(exp.block_matches[0].kind, BlockMatchKind::Manual);
        assert_eq!(exp.block_matches[0].source_id, None);
    }

    #[test]
    fn explain_attributes_wildcard_match() {
        let mut idx = idx_with_sources();
        idx.wildcard.insert_wildcard("ads.net", 1 << 1);
        let exp = idx.explain("tracker.ads.net", 1);
        assert!(exp.blocked);
        assert_eq!(exp.block_matches.len(), 1);
        assert_eq!(exp.block_matches[0].name, "StevenBlack");
        assert_eq!(exp.block_matches[0].match_type, MatchType::Wildcard);
    }

    #[test]
    fn explain_allowlist_overrides_block() {
        let idx = idx_with_sources();
        idx.exact
            .insert(CompactString::new("allowed.example.com"), 1 << 0);
        idx.allowlists
            .global_exact
            .insert(CompactString::new("allowed.example.com"));
        let exp = idx.explain("allowed.example.com", 1);
        assert!(!exp.blocked);
        assert_eq!(exp.allow_reasons.len(), 1);
        assert_eq!(exp.allow_reasons[0].kind, AllowMatchKind::Allowlist);
        // the matched block rule is still reported for transparency
        assert_eq!(exp.block_matches.len(), 1);
    }

    #[test]
    fn explain_attributes_deny_regex_by_name() {
        let mut idx = idx_with_sources();
        idx.groups_with_advanced_rules.insert(1);
        idx.block_regex_patterns.insert(
            1,
            vec![RegexRule {
                id: 7,
                name: "block-ads".to_string(),
                regex: Regex::new("(?i)^ads\\.").unwrap(),
            }],
        );
        let exp = idx.explain("ads.tracker.io", 1);
        assert!(exp.blocked);
        assert!(exp
            .block_matches
            .iter()
            .any(|m| m.kind == BlockMatchKind::Regex
                && m.name == "block-ads"
                && m.source_id == Some(7)));
    }

    #[test]
    fn explain_attributes_typed_deny_without_flipping_the_verdict() {
        let mut idx = idx_with_sources();
        let mut sets = TypedRuleSet::default();
        sets.denies
            .exact
            .insert(CompactString::new("vpn.example.com"));
        sets.deny_rules.insert(
            CompactString::new("vpn.example.com"),
            vec![RecordTypeBlockMode::NoData],
        );
        sets.deny_identities.insert(
            CompactString::new("vpn.example.com"),
            vec![ManagedRule {
                id: 5,
                name: "No IPv6".to_string(),
            }],
        );
        idx.managed_typed
            .entry(1)
            .or_default()
            .insert(RecordType::AAAA.to_u16(), sets);

        let exp = idx.explain("vpn.example.com", 1);
        // The typed rule answers for AAAA alone, so the type-agnostic verdict
        // stays "not blocked"...
        assert!(!exp.blocked);
        // ...but the rule is attributed, tagged with the type it answers for.
        assert_eq!(exp.block_matches.len(), 1);
        let m = &exp.block_matches[0];
        assert_eq!(m.kind, BlockMatchKind::ManagedDomain);
        assert_eq!(m.source_id, Some(5));
        assert_eq!(m.name, "No IPv6");
        assert_eq!(m.match_type, MatchType::Exact);
        assert_eq!(m.record_type.as_deref(), Some("AAAA"));
    }

    #[test]
    fn explain_attributes_typed_wildcard_deny_and_typed_allow() {
        let mut idx = idx_with_sources();
        let mut types: HashMap<u16, TypedRuleSet> = HashMap::new();

        let mut denies = TypedRuleSet::default();
        denies
            .denies
            .wildcard
            .insert_wildcard("*.example.com", 1u64);
        denies.deny_identities.insert(
            CompactString::new("*.example.com"),
            vec![ManagedRule {
                id: 11,
                name: "Block v6".to_string(),
            }],
        );

        let mut allows = TypedRuleSet::default();
        allows
            .allows
            .exact
            .insert(CompactString::new("office.example.com"));
        allows.allow_identities.insert(
            CompactString::new("office.example.com"),
            vec![ManagedRule {
                id: 12,
                name: "Office".to_string(),
            }],
        );

        types.insert(RecordType::AAAA.to_u16(), denies);
        types.insert(RecordType::A.to_u16(), allows);
        idx.managed_typed.insert(1, types);

        let denied = idx.explain("www.example.com", 1);
        assert!(!denied.blocked);
        assert_eq!(denied.block_matches.len(), 1);
        assert_eq!(denied.block_matches[0].name, "Block v6");
        assert_eq!(denied.block_matches[0].match_type, MatchType::Wildcard);
        assert_eq!(denied.block_matches[0].record_type.as_deref(), Some("AAAA"));

        let allowed = idx.explain("office.example.com", 1);
        assert!(!allowed.blocked);
        assert_eq!(allowed.allow_reasons.len(), 1);
        assert_eq!(allowed.allow_reasons[0].kind, AllowMatchKind::ManagedDomain);
        assert_eq!(allowed.allow_reasons[0].source_id, Some(12));
        assert_eq!(allowed.allow_reasons[0].name, "Office");
        assert_eq!(allowed.allow_reasons[0].record_type.as_deref(), Some("A"));
    }
}
