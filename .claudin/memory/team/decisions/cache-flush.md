---
name: cache-flush
description: Issue 422 (2026-12-06) — POST /cache/flush, the Cache Control button and Pi-hole restartdns flush in place with retain, keep local records and every counter, and leave the DNSSEC keys; why clear() stopped snapshot-and-restore
type: project
scope: dns cache, api, api-pihole, web UI
impact: functional
---

**Decision:** one flush operation, `DnsCache::clear()` behind `DnsCachePort::flush()`. It is reached by `POST /ferrous/api/v1/cache/flush`, by the **Flush cache** button in Cache Control, by Pi-hole `POST /api/action/restartdns` (after the config reload) and, as before, by a config reload that changes pool routing (`upstream_reload_adapter.rs`). Viudes picked every point on 2026-12-06, on branch `feat/cache-flush`.

- **In place.** `cache.retain(|_, r| r.is_permanent())` removes every cached answer in every view; the negative cache is emptied; `l1_clear()` runs after the removal. `permanent_records` and the bloom are not touched.
- **Counters untouched.** `hits`, `misses` and `evictions` are no longer zeroed, and a flush is not counted as an eviction. `/metrics` exports them as counters since start.
- **Reply:** `200 {"removed", "local_records_kept"}`; `removed` sums the main map and the negative cache. The UI's toast shows the counts.
- **Off the runtime.** Both handlers call it in `spawn_blocking`: one pass over up to `cache_max_entries`.

**Why:** the old `clear()` took a snapshot of the local records, cleared everything, then put them back.
- Between `permanent_records.clear()` and the restore, a local name was `NotLocal` and went upstream. A test with 5,000 local records saw about 142,000 misses over 65–67 flushes per run.
- A Local DNS insert landing between the snapshot and the clear was lost: about 1,000 of 5,000 in the same test.
- It zeroed 3 of the 13 cache counters, so Prometheus saw a counter reset on every flush.
A user button would have made all three routine. The red tests are in `crates/infrastructure/tests/cache_flush_test.rs`.

**What changes for a teammate:**
- Never drop permanent entries to put them back. Remove around them, so nothing outside the cache sees them missing.
- A stale bloom bit is harmless: the bloom is only a negative gate, and a key it lets through falls back to the negative cache. Clearing it is what opens a window.
- `restartdns` now flushes. That matches FTL, where the action restarts the resolver.

**Not flushed, on purpose:**
- The DNSSEC key cache (DNSKEY/DS). It has no `clear()`, and dropping it costs a chain fetch per zone.
- The block-filter decision cache. It does not hold answers, and a filter reload clears it.
- In-flight answers whose upstream query started before the flush. They are stored after it.
- Orphaned refresh and expiry timers. They find no record and stop by `expires_at + ttl`.

**Rejected:**
- Keeping snapshot-and-restore and documenting the window.
- Resetting all 12 counters, or keeping the partial reset.
- `204` with no body.
- A separate `negative_removed`. Upstream NXDOMAIN and NODATA answers live in the main map as wire data (listed with no answers), so the negative cache holds only the server's own NXDOMAINs (a `local_domain` name nothing answers) and answers with nothing to relay. A flush of 100k entries with NXDOMAINs among them reported `negative_removed: 0`. Counting them by rcode would mean parsing every entry's wire during the flush.
- Flushing the DNSSEC keys too.

**Evidence:** plan `.claudin/plans/dreamy-roaming-dongarra.md`; issue #422. Related: [[wildcard-local-records]], [[cache-per-entry-refresh-timer]].
