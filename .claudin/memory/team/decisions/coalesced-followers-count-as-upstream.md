---
name: coalesced-followers-count-as-upstream
description: Coalesced followers are logged as upstream answers with a marker, not cache hits (PR #308)
type: project
scope: query-log, cache
impact: functional
paths:
  - crates/infrastructure/src/dns/resolver/cache_layer.rs
  - crates/domain/src/entities/query_log.rs
---

**Decision:** a coalesced follower is a query that waited on another query's in-flight upstream fetch (`resolve_as_follower` in `cache_layer.rs`). It is logged with its leader's `cache_hit`, upstream server and pool, plus `coalesced: follower`. A leader that had any follower is logged `coalesced: leader`. Viudes made the product call; PR #308 (`115e8524`, merged 2026-10-24).

**Why:** followers used to be logged as cache hits, timed with their whole wait for the leader's upstream query. Real cache hits take about 1.5 µs (live A/B on 2026-10-12, 46k hits), so a few followers waiting 100–300 ms on DoH dominated the dashboard's Cache Time. With 5 concurrent clients behind a 400 ms upstream, Cache Time read 320 ms on main and 0.058 ms with the fix. Followers also inflated Cache Hits and the Query Source "Cache" slice, and Pi-hole compat reported them as CACHE instead of FORWARDED.

**What changes for a teammate:**
- Don't count followers as cache hits again. A follower of a leader that found the answer cached on its re-check is a cache hit, because that leader publishes `cache_hit: true`.
- The Query Log shows the `coalesced-icon` in the CLIENT cell for both roles. The column is `query_log.coalesced` (`leader`/`follower`/NULL, SQLite migration `20261023000001`), and the API carries it.
- Still unmarked, offered as follow-ups and unfiled: a leader that fails publishes nothing, so its followers fall back to the cache (a negative-cache NXDOMAIN is logged with no marker and no upstream) or resolve again themselves.

**Rejected:** none recorded.

**Evidence:** PR #308.
