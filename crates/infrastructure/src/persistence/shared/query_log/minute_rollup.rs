//! Per-minute aggregates kept beside the raw `query_log` rows, built in memory from
//! one flush. Schema and the SQL reference definitions live in the
//! `*_query_log_rollups` migrations; `*_upstream_time_counts_answers_only` narrows the
//! reference's upstream response time. The upserts are portable SQL with `?`
//! placeholders; PostgreSQL needs the table name on a column `excluded` also has.

use super::entry::QueryLogEntry;
use crate::persistence::shared::Bind;
use ferrous_dns_domain::{BlockSource, DnssecStatus, QuerySource, RecordType};
use std::borrow::Cow;
use std::sync::Arc;

// One list drives the struct, the column list, the upsert's SET clause and the
// value order, so a counter cannot be added to one and silently missed elsewhere.
macro_rules! minute_counters {
    (@placeholder $_field:ident) => {
        ", ?"
    };
    ($first:ident $(, $rest:ident)* $(,)?) => {
        /// Counters of one `query_log_minute` row; declaration order is column order.
        #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
        pub(crate) struct MinuteCounters {
            pub $first: i64,
            $(pub $rest: i64,)*
        }

        pub(crate) const UPSERT_MINUTE: &str = concat!(
            "INSERT INTO query_log_minute (bucket, query_source, ",
            stringify!($first), $(", ", stringify!($rest),)*
            ") VALUES (?, ?, ?", $(minute_counters!(@placeholder $rest),)*
            ") ON CONFLICT (bucket, query_source) DO UPDATE SET ",
            stringify!($first), " = query_log_minute.", stringify!($first), " + excluded.", stringify!($first),
            $(", ", stringify!($rest), " = query_log_minute.", stringify!($rest), " + excluded.", stringify!($rest),)*
        );

        impl MinuteCounters {
            const COUNT: usize = [stringify!($first) $(, stringify!($rest))*].len();

            /// The counters in column order, for binding after `bucket, query_source`.
            pub(crate) fn values(&self) -> [i64; Self::COUNT] {
                [self.$first $(, self.$rest)*]
            }
        }
    };
}

minute_counters!(
    total,
    blocked,
    cache_hits,
    cache_refreshes,
    cache_misses,
    local_dns,
    rate_limited,
    malware,
    dns64_synthesized,
    dnssec_validated,
    dnssec_secure,
    dnssec_insecure,
    dnssec_bogus,
    dnssec_indeterminate,
    timed,
    response_us_sum,
    cache_timed,
    cache_response_us_sum,
    upstream_timed,
    upstream_response_us_sum,
);

pub(crate) const UPSERT_RECORD_TYPE: &str = "INSERT INTO query_log_minute_record_type \
    (bucket, record_type, count) VALUES (?, ?, ?) \
    ON CONFLICT (bucket, record_type) DO UPDATE SET count = query_log_minute_record_type.count + excluded.count";

pub(crate) const UPSERT_BLOCK_SOURCE: &str = "INSERT INTO query_log_minute_block_source \
    (bucket, block_source, count) VALUES (?, ?, ?) \
    ON CONFLICT (bucket, block_source) DO UPDATE SET count = query_log_minute_block_source.count + excluded.count";

pub(crate) const UPSERT_UPSTREAM: &str = "INSERT INTO query_log_minute_upstream \
    (bucket, upstream_pool, upstream_server, count) VALUES (?, ?, ?, ?) \
    ON CONFLICT (bucket, upstream_pool, upstream_server) DO UPDATE SET count = query_log_minute_upstream.count + excluded.count";

/// Not answered locally: not served from cache, not blocked, not a local record.
fn is_upstream(e: &QueryLogEntry) -> bool {
    !e.cache_hit && !e.blocked && e.response_status != Some("LOCAL_DNS")
}

/// Answered by an upstream, which the log names. A timeout or SERVFAIL names
/// none, so its wait stays out of the upstream response time.
fn is_upstream_answer(e: &QueryLogEntry) -> bool {
    is_upstream(e) && e.upstream_server.is_some()
}

impl MinuteCounters {
    fn add(&mut self, e: &QueryLogEntry) {
        let upstream_answer = is_upstream_answer(e);
        self.total += 1;
        self.blocked += i64::from(e.blocked);
        self.cache_hits += i64::from(e.cache_hit);
        self.cache_refreshes += i64::from(e.cache_refresh);
        self.cache_misses += i64::from(!e.cache_hit && !e.cache_refresh && !e.blocked);
        self.local_dns += i64::from(e.response_status == Some("LOCAL_DNS"));
        self.rate_limited += i64::from(matches!(
            e.response_status,
            Some("RATE_LIMITED" | "RATE_LIMITED_TC")
        ));
        self.malware += i64::from(e.blocked && e.block_source.is_some_and(BlockSource::is_malware));
        self.dns64_synthesized += i64::from(e.dns64_synthesized);
        if let Some(status) = e.dnssec_status {
            self.dnssec_validated += 1;
            match status {
                DnssecStatus::Secure => self.dnssec_secure += 1,
                DnssecStatus::Insecure => self.dnssec_insecure += 1,
                DnssecStatus::Bogus => self.dnssec_bogus += 1,
                DnssecStatus::Indeterminate => self.dnssec_indeterminate += 1,
            }
        }
        if let Some(us) = e.response_time_us {
            self.timed += 1;
            self.response_us_sum += us;
            if e.cache_hit {
                self.cache_timed += 1;
                self.cache_response_us_sum += us;
            }
            if upstream_answer {
                self.upstream_timed += 1;
                self.upstream_response_us_sum += us;
            }
        }
    }
}

/// `(upstream_pool, upstream_server)` as logged.
pub(crate) type UpstreamKey = (Option<Arc<str>>, Option<Arc<str>>);

/// Aggregate of one flush. A flush stamps every row with the same time, so the
/// whole batch lands in one bucket and the keys here omit it. Key sets are a
/// handful of entries, so linear scans beat hashing.
#[derive(Debug, Default)]
pub(crate) struct MinuteRollup {
    pub(crate) by_source: Vec<(QuerySource, MinuteCounters)>,
    pub(crate) record_types: Vec<(RecordType, i64)>,
    pub(crate) block_sources: Vec<(BlockSource, i64)>,
    pub(crate) upstreams: Vec<(UpstreamKey, i64)>,
}

/// A logged pool or server name; one the log does not name is stored as `''`.
fn named(name: &Option<Arc<str>>) -> Bind<'_> {
    Bind::Text(Cow::Borrowed(name.as_deref().unwrap_or("")))
}

fn bump<K: PartialEq>(counts: &mut Vec<(K, i64)>, key: K) {
    match counts.iter_mut().find(|(k, _)| *k == key) {
        Some((_, n)) => *n += 1,
        None => counts.push((key, 1)),
    }
}

impl MinuteRollup {
    pub(crate) fn add(&mut self, e: &QueryLogEntry) {
        let i = match self
            .by_source
            .iter()
            .position(|(s, _)| *s == e.query_source)
        {
            Some(i) => i,
            None => {
                self.by_source
                    .push((e.query_source, MinuteCounters::default()));
                self.by_source.len() - 1
            }
        };
        self.by_source[i].1.add(e);

        if e.query_source != QuerySource::Client {
            return;
        }
        bump(&mut self.record_types, e.record_type);
        if e.blocked {
            if let Some(source) = e.block_source {
                bump(&mut self.block_sources, source);
            }
        }
        if is_upstream(e) {
            bump(
                &mut self.upstreams,
                (e.upstream_pool.clone(), e.upstream_server.clone()),
            );
        }
    }

    /// The upserts that add this rollup to `bucket`, each with its binds.
    pub(crate) fn upserts(
        &self,
        bucket: i64,
    ) -> impl Iterator<Item = (&'static str, Vec<Bind<'_>>)> + '_ {
        let text = |s: &'static str| Bind::Text(Cow::Borrowed(s));
        let minutes = self.by_source.iter().map(move |(source, counters)| {
            let mut binds = Vec::with_capacity(2 + MinuteCounters::COUNT);
            binds.push(Bind::Int(bucket));
            binds.push(text(source.as_str()));
            binds.extend(counters.values().map(Bind::Int));
            (UPSERT_MINUTE, binds)
        });
        let record_types = self.record_types.iter().map(move |(record_type, count)| {
            (
                UPSERT_RECORD_TYPE,
                vec![
                    Bind::Int(bucket),
                    text(record_type.as_str()),
                    Bind::Int(*count),
                ],
            )
        });
        let block_sources = self.block_sources.iter().map(move |(source, count)| {
            (
                UPSERT_BLOCK_SOURCE,
                vec![Bind::Int(bucket), text(source.to_str()), Bind::Int(*count)],
            )
        });
        let upstreams = self.upstreams.iter().map(move |((pool, server), count)| {
            (
                UPSERT_UPSTREAM,
                vec![
                    Bind::Int(bucket),
                    named(pool),
                    named(server),
                    Bind::Int(*count),
                ],
            )
        });
        minutes
            .chain(record_types)
            .chain(block_sources)
            .chain(upstreams)
    }
}
