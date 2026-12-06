//! Flushing the whole cache (`DnsCache::clear`), as `POST /cache/flush`, the
//! Pi-hole `restartdns` action and a change of pool routing do.
//!
//! A flush drops every cached answer, in every view, but local DNS records
//! are configuration: they answer throughout, and a Local DNS edit made during
//! a flush is not lost. The counters stay monotonic since start, as `/metrics`
//! exports them.

use ferrous_dns_application::ports::{CacheFlushSummary, DnsCachePort};
use ferrous_dns_domain::RecordType;
use ferrous_dns_infrastructure::dns::cache::coarse_clock;
use ferrous_dns_infrastructure::dns::{
    BorrowedKey, CachedAddresses, CachedData, DnsCache, DnsCacheAccess, DnsCacheConfig,
    EvictionStrategy, LocalRecordStatus,
};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Barrier};
use std::thread;

/// Local records the race tests keep, enough that restoring them one by one
/// takes long enough for a reader to see the gap.
const LOCAL_RECORDS: usize = 5_000;

/// Sweeps over every local name the reader makes while flushes run.
const READER_SWEEPS: usize = 50;

fn make_cache(max_entries: usize) -> DnsCache {
    coarse_clock::tick();
    DnsCache::new(DnsCacheConfig {
        max_entries,
        eviction_strategy: EvictionStrategy::HitRate,
        refresh_threshold: 0.0,
        batch_eviction_percentage: 0.2,
        min_frequency: 0,
        min_lfuk_score: 0.0,
        shard_amount: 4,
        access_window_secs: 7200,
        eviction_sample_size: 8,
        lfuk_k_value: 0.5,
        min_ttl: 0,
        max_ttl: 86_400,
        renew_ahead: true,
        retry_lapsed_after_secs: 300,
    })
}

fn make_ip_data(ip: &str) -> CachedData {
    let addr: IpAddr = ip.parse().unwrap();
    CachedData::IpAddresses(CachedAddresses::new(Arc::new(vec![addr])))
}

fn local_names(prefix: &str) -> Vec<String> {
    (0..LOCAL_RECORDS)
        .map(|i| format!("{prefix}{i}.home.lan"))
        .collect()
}

/// Whether `name` still answers as a local A record: the resolver's ownership
/// check and the cached record itself.
fn answers_locally(cache: &DnsCache, name: &str) -> bool {
    cache.local_record_status(name, &RecordType::A) == LocalRecordStatus::Present
        && DnsCacheAccess::get(cache, name, &RecordType::A, 0).is_some()
}

/// Every counter the cache keeps, in `CacheMetrics` order.
fn counter_cells(cache: &DnsCache) -> [&AtomicU64; 13] {
    let m = cache.metrics();
    [
        &m.hits,
        &m.misses,
        &m.insertions,
        &m.evictions,
        &m.optimistic_refreshes,
        &m.stale_hits,
        &m.lazy_deletions,
        &m.compactions,
        &m.expirations,
        &m.batch_evictions,
        &m.transient_upstream_errors,
        &m.stale_refresh_drops,
        &m.optimistic_refresh_shed,
    ]
}

fn counters(cache: &DnsCache) -> [u64; 13] {
    counter_cells(cache).map(|counter| counter.load(Ordering::Relaxed))
}

#[test]
fn test_flush_keeps_the_cache_counters() {
    let cache = make_cache(100);
    cache.insert(
        "a.test",
        RecordType::A,
        make_ip_data("192.0.2.1"),
        300,
        None,
    );
    cache.insert(
        "b.test",
        RecordType::A,
        make_ip_data("192.0.2.2"),
        300,
        None,
    );
    assert!(cache.get("a.test", &RecordType::A).is_some());
    assert!(cache.get("absent.test", &RecordType::A).is_none());
    assert!(cache.remove("b.test", &RecordType::A));
    let before = cache.cache_metrics_snapshot();
    assert!(before.hits > 0 && before.misses > 0 && before.evictions > 0);

    cache.clear();

    let after = cache.cache_metrics_snapshot();
    assert_eq!(
        (after.hits, after.misses, after.evictions),
        (before.hits, before.misses, before.evictions),
        "/metrics exports these as counters since start; a flush must not send them back"
    );
}

#[test]
fn test_flush_empties_every_view_and_the_negative_cache() {
    let cache = make_cache(100);
    cache.insert_permanent("nas.home.lan", RecordType::A, make_ip_data("10.0.0.5"), 300);
    cache.insert(
        "a.test",
        RecordType::A,
        make_ip_data("192.0.2.1"),
        300,
        None,
    );
    DnsCacheAccess::insert(
        &cache,
        BorrowedKey::new("corp.test", RecordType::A).in_view(3),
        make_ip_data("10.1.1.1"),
        300,
        None,
        false,
    );
    cache.insert(
        "nx.test",
        RecordType::A,
        CachedData::NegativeResponse,
        300,
        None,
    );
    assert!(DnsCacheAccess::get(&cache, "corp.test", &RecordType::A, 3).is_some());
    assert!(DnsCacheAccess::get(&cache, "nx.test", &RecordType::A, 0).is_some());

    cache.clear();

    assert!(cache.get("a.test", &RecordType::A).is_none());
    assert!(DnsCacheAccess::get(&cache, "corp.test", &RecordType::A, 3).is_none());
    assert!(DnsCacheAccess::get(&cache, "nx.test", &RecordType::A, 0).is_none());
    assert!(answers_locally(&cache, "nas.home.lan"));
}

#[test]
fn test_flush_reports_what_it_removed_and_kept() {
    let cache = make_cache(100);
    cache.insert_permanent("nas.home.lan", RecordType::A, make_ip_data("10.0.0.5"), 300);
    cache.insert(
        "a.test",
        RecordType::A,
        make_ip_data("192.0.2.1"),
        300,
        None,
    );
    DnsCacheAccess::insert(
        &cache,
        BorrowedKey::new("corp.test", RecordType::A).in_view(3),
        make_ip_data("10.1.1.1"),
        300,
        None,
        false,
    );
    cache.insert(
        "nx.test",
        RecordType::A,
        CachedData::NegativeResponse,
        300,
        None,
    );

    assert_eq!(
        cache.clear(),
        CacheFlushSummary {
            removed: 3,
            local_records_kept: 1,
        }
    );
    assert_eq!(
        cache.clear(),
        CacheFlushSummary {
            removed: 0,
            local_records_kept: 1,
        }
    );
}

/// A reader sweeps every local name while flushes run back to back. Each
/// flush has to leave the local records where they are: a name that misses
/// for an instant goes to the upstream, which does not know it.
#[test]
fn test_local_records_answer_throughout_a_flush() {
    let cache = Arc::new(make_cache(LOCAL_RECORDS * 4));
    let names = local_names("host");
    for name in &names {
        cache.insert_permanent(name, RecordType::A, make_ip_data("10.0.0.5"), 300);
    }

    let reader = {
        let cache = Arc::clone(&cache);
        thread::spawn(move || {
            let mut misses = 0usize;
            for _ in 0..READER_SWEEPS {
                misses += names
                    .iter()
                    .filter(|name| !answers_locally(&cache, name))
                    .count();
            }
            misses
        })
    };
    let mut flushes = 0usize;
    while !reader.is_finished() {
        cache.insert(
            "upstream.test",
            RecordType::A,
            make_ip_data("192.0.2.1"),
            300,
            None,
        );
        cache.clear();
        flushes += 1;
    }
    let misses = reader.join().unwrap();

    assert!(flushes > 0);
    assert_eq!(
        misses, 0,
        "local records missed {misses} times over {flushes} flushes"
    );
}

#[test]
fn test_flush_resets_no_counter() {
    let cache = make_cache(100);
    for (i, counter) in counter_cells(&cache).into_iter().enumerate() {
        counter.store(i as u64 + 10, Ordering::Relaxed);
    }
    cache.insert(
        "a.test",
        RecordType::A,
        make_ip_data("192.0.2.1"),
        300,
        None,
    );
    let before = counters(&cache);

    cache.clear();

    assert_eq!(counters(&cache), before);
}

/// After a flush a local A record still owns its name: other types answer
/// NODATA, and an upstream answer for one of them is gone.
#[test]
fn test_flush_keeps_the_name_ownership_of_local_records() {
    let cache = make_cache(100);
    cache.insert_permanent("nas.home.lan", RecordType::A, make_ip_data("10.0.0.5"), 300);
    cache.insert(
        "nas.home.lan",
        RecordType::AAAA,
        make_ip_data("2001:db8::9"),
        300,
        None,
    );

    cache.clear();

    assert_eq!(
        cache.local_record_status("nas.home.lan", &RecordType::AAAA),
        LocalRecordStatus::MissingType
    );
    assert!(DnsCacheAccess::get(&cache, "nas.home.lan", &RecordType::AAAA, 0).is_none());
    assert!(answers_locally(&cache, "nas.home.lan"));
}

/// Another thread holds the name in its own L1 copy; after the flush that
/// copy must miss too, so its next query goes upstream.
#[test]
fn test_a_flushed_name_misses_in_another_threads_l1() {
    let cache = Arc::new(make_cache(100));
    cache.insert_permanent("nas.home.lan", RecordType::A, make_ip_data("10.0.0.5"), 300);
    let (warmed, wait_warm) = mpsc::channel();
    let (flushed, wait_flush) = mpsc::channel();

    let worker = {
        let cache = Arc::clone(&cache);
        thread::spawn(move || {
            // Storing on this thread also fills this thread's L1.
            cache.insert(
                "a.test",
                RecordType::A,
                make_ip_data("192.0.2.1"),
                300,
                None,
            );
            warmed
                .send(cache.get("a.test", &RecordType::A).is_some())
                .unwrap();
            wait_flush.recv().unwrap();
            (
                cache.get("a.test", &RecordType::A).is_some(),
                answers_locally(&cache, "nas.home.lan"),
            )
        })
    };
    assert!(wait_warm.recv().unwrap(), "the worker reads its own answer");

    cache.clear();
    flushed.send(()).unwrap();
    let (still_answered, local_answered) = worker.join().unwrap();

    assert!(
        !still_answered,
        "the worker's L1 kept serving a flushed name"
    );
    assert!(local_answered);
}

/// A Local DNS record added while flushes run: each insert lands before,
/// during or after a flush, and none may be lost, old or new.
#[test]
fn test_a_local_record_added_during_a_flush_survives() {
    let cache = Arc::new(make_cache(LOCAL_RECORDS * 4));
    let old_names = local_names("old");
    for name in &old_names {
        cache.insert_permanent(name, RecordType::A, make_ip_data("10.0.0.5"), 300);
    }
    let start = Arc::new(Barrier::new(2));
    let inserted = Arc::new(AtomicUsize::new(0));

    let writer = {
        let cache = Arc::clone(&cache);
        let start = Arc::clone(&start);
        let inserted = Arc::clone(&inserted);
        thread::spawn(move || {
            let names = local_names("new");
            start.wait();
            for name in &names {
                cache.insert_permanent(name, RecordType::A, make_ip_data("10.0.0.6"), 300);
                inserted.fetch_add(1, Ordering::Relaxed);
            }
            names
        })
    };
    start.wait();
    let mut flushes_during_inserts = 0usize;
    while !writer.is_finished() {
        let progress = inserted.load(Ordering::Relaxed);
        cache.clear();
        if progress > 0 && inserted.load(Ordering::Relaxed) < LOCAL_RECORDS {
            flushes_during_inserts += 1;
        }
    }
    let new_names = writer.join().unwrap();

    assert!(flushes_during_inserts > 0, "no flush ran between inserts");
    let lost: Vec<&String> = old_names
        .iter()
        .chain(&new_names)
        .filter(|name| !answers_locally(&cache, name))
        .collect();
    assert!(
        lost.is_empty(),
        "{} of {} local records were lost during flushes, e.g. {:?}",
        lost.len(),
        old_names.len() + new_names.len(),
        lost.first()
    );
}
