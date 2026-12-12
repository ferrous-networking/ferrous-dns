---
name: cache-eviction-random-branch-deadlock
description: A dashmap Iter holds its shard's read guard — collect keys before removing, or the thread deadlocks (#228)
type: project
paths: crates/infrastructure/src/dns/cache/storage.rs
verified: 2026-12-09
---

`DashMap::iter()` returns an `Iter` that holds the `RwLockReadGuard` of the
shard it is currently walking. `remove()` wants that same shard's *write* guard,
and `parking_lot`'s `RawRwLock` is not reentrant, so removing while the iterator
is alive blocks the thread forever.

Dropping the `RefMulti` does not help — the guard belongs to the `Iter`. And on
edition 2021 (workspace-wide) the temporary in an `if let` / `match` scrutinee
lives until the end of the block, so this deadlocks:

```rust
if let Some(entry) = self.cache.iter().next() {
    let key = entry.key().clone();
    drop(entry);              // drops the RefMulti, NOT the Iter
    self.cache.remove(&key);  // blocks forever
}
```

The safe shape ends the statement — which drops the `Iter` — before removing:

```rust
let keys: Vec<CacheKey> = self.cache.iter().filter(..).map(..).take(n).collect();
for key in &keys { self.cache.remove(key); }
```

The reference shape in the tree is `DnsCache::evict_by_strategy` (`storage.rs`): each
walk snapshots keys and ends before the next starts, and every removal comes after,
as its doc comment says. Read-only walks (`rotate_bloom`, `listing.rs`) are fine.

**History.** `DnsCache::evict_random_entry` had the bug — found 2026-09-19 while
reviewing PR #227, filed as issue #228, fixed the same day by PR #229 on branch
`fix/cache-eviction-deadlock` (26d14ea commits the test red, cf278e4 the fix).
Its successor `evict_arbitrary_entries` was removed by #360 (`776daeda`, 2026-11-03),
together with the hardcoded `use_probabilistic_eviction` flag; `evict_by_strategy`
is now the only eviction walk, and `cache_eviction_deadlock_test.rs` guards both of
its walks ([[cache-eviction-prefix-sample-fixed-batch]]).

**Skipping permanent entries is load-bearing, not polish.** No eviction path
cleans `permanent_records`, so dropping a local DNS record from the backing map
leaves the ownership index claiming a name the map no longer holds — exactly the
wrong NODATA of [[local-record-exact-nodata]]. See also
[[wildcard-local-records]].

**Left unfixed, worth a follow-up:** no eviction path calls `l1_clear()` (only
`remove` and `clear` do), so a thread-local L1 copy keeps serving an evicted record
until its own expiry. How the walks are pinned in tests:
[[deadlock-tests-need-timeout-guard]].
