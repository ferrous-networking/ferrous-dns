# Architecture Overview

Ferrous DNS is built on **Clean Architecture** principles with strict layer separation. All business logic lives in the innermost layers, completely isolated from frameworks, databases, and I/O.

---

## Layer Diagram

```
┌─────────────────────────────────────────────────────────────────┐
│                            CLI                                   │
│        (entrypoint, dependency wiring, server bootstrap)        │
├───────────────┬──────────────────────────┬──────────────────────┤
│     API       │        API (Pi-hole)     │         Jobs         │
│  (Axum REST)  │     (Pi-hole v6 compat)  │  (background tasks)  │
├───────────────┴──────────────────────────┴──────────────────────┤
│                        Application                               │
│              (use cases, ports/traits, services)                │
├─────────────────────────────────────────────────────────────────┤
│                          Domain                                  │
│          (entities, value objects, domain errors)               │
│                      zero external deps                         │
└─────────────────────────────────────────────────────────────────┘
                              ↑
                       Infrastructure
               (SQLite/PostgreSQL, cache L1/L2, DNS adapters,
                resolvers, transport, repositories)
```

### Dependency Rules

```
domain          ← no dependencies
application     ← domain only
infrastructure  ← domain + application (implements ports)
api             ← application (use cases via DI, never infra directly)
api-pihole      ← application (same use cases as api, never imports api)
jobs            ← application (ports only, never imports infrastructure)
cli             ← all crates (the only place concrete types are wired)
```

**Critical rule**: `api` and `api-pihole` never import each other. Only `cli` knows both.

---

## DNS Resolution Pipeline

The resolver is a layered decorator chain. Each layer wraps the previous one and implements the same `DnsResolver` trait:

```
FilteredResolver          ← safe search enforcement, query filters
  └── CachedResolver      ← L1/L2 cache + in-flight coalescing
        └── DnssecResolver ← DNSSEC signature validation
              └── LocalPtrResolver ← auto PTR for local A records
                    └── CoreResolver ← upstream forwarding (UDP/DoH/DoT/DoQ/H3)
```

Each layer is independent. Adding new functionality means adding a new layer without touching existing code.

### In-Flight Coalescing

When multiple clients query the same domain simultaneously during a cache miss, Ferrous DNS sends exactly **one** upstream request and fans out the response to all waiters:

```
Client A ─┐
Client B ─┼──► 1 upstream request ──► response ──► all clients
Client C ─┘
```

This eliminates thundering-herd on popular domains under high load.

Each waiter is logged with the answer the leader got: an upstream answer, with the leader's server, or a cache hit when the leader found the answer already cached. Its response time is its own wait, so a wait for the upstream never counts toward Cache Hits or Cache Time. The Query Log marks the leader and every waiter with a merge icon.

---

## Upstream Load Balancing

```
Query
  │
  ▼
Pool Router
  │
  ├── Pool 1 (priority 1, healthy)
  │     ├── Strategy: Parallel
  │     └── Upstreams: DoQ + DoH + DoH
  │
  └── Pool 2 (priority 2, fallback)
        ├── Strategy: Failover
        └── Upstreams: UDP + UDP
```

The pool router selects the highest-priority pool with at least one healthy upstream. Upstream health is monitored continuously.

---

## Write Pipeline for Query Logs

The query log write path is fully async and never blocks the DNS hot path:

```
DNS handler
    │
    │ try_send (non-blocking)
    ▼
Channel (10k capacity)
    │
    │ batch read (up to 2k entries)
    ▼
Background flush task
    │
    │ one transaction: raw rows + per-minute rollup upserts
    ▼
SQLite (WAL mode) or PostgreSQL
```

If the channel is full (backpressure), entries are dropped and a warning is logged. The DNS response is never delayed.

Each flush aggregates its batch in memory and upserts a handful of rows into the `query_log_minute*` rollup tables in the same transaction as the raw rows, so the two never disagree. Dashboard summaries, cache and DNSSEC stats and the timeline read the rollups; the raw `query_log` keeps a single `(query_source, created_at, blocked)` index for the log view, top-N lists, the query rate and retention. Retention prunes both.

---

## Technology Stack

| Layer | Technology |
|:------|:----------|
| Language | Rust (async) |
| Web server | Axum |
| DNS protocol | Hickory DNS |
| Cache | Two-level: per-thread L1 + sharded L2 |
| Cache eviction | Hit-rate scoring by default (`lru` / `lfu` / `lfu-k` selectable) |
| Database | SQLite (async, WAL mode) by default, or PostgreSQL |
| TLS/QUIC | rustls, QUIC (HTTP/3 + DoQ) |
| Frontend | Alpine.js + Chart.js + Lucide, embedded in the binary |

---

## Design Patterns

### Decorator (Resolver Pipeline)

Each resolver layer wraps the previous one. Adding caching, DNSSEC, or rate limiting requires only a new layer -- existing layers are never modified.

### Builder (Complex Object Construction)

Objects with multiple optional parameters are assembled step-by-step. The resolver pipeline, for example, is built by chaining optional layers (cache, DNSSEC, filters) onto a base resolver.

### Strategy (Algorithms)

Upstream resolution strategy (`Parallel` / `Balanced` / `Failover`) and cache eviction policy (`hit_rate` / `lfu` / `lru`) are interchangeable at runtime via configuration.

### Observer (Async Events)

DNS query side effects (logging, metrics) are decoupled from query processing via async channels. The DNS handler emits events without blocking. Background workers consume and persist them.

### Repository (Data Access Abstraction)

Use cases interact with data through abstract interfaces (ports). The SQLite and PostgreSQL implementations live in the infrastructure layer, under `persistence/`, and are invisible to business logic. `Persistence::open` picks the backend once, from the config, and hands the rest of the server trait objects only. Rules both backends need (the row mappers, what a failed write tells the caller, the query-log flush, page SQL and stats, rollup coverage, the rollup and retention loops, the bulk import of managed domains) are written once in `persistence/shared/`; each adapter keeps only its SQL.

### Guard (Automatic Cleanup)

Resources like in-flight map entries are automatically cleaned up when they go out of scope, even on failure or cancellation.

---

## Hot Path Performance Rules

The DNS hot path is: **UDP recv -> L1 cache -> L2 cache -> in-flight check -> upstream -> send**

Key constraints on the hot path:

- No memory allocations for cache hits
- No global locks -- only per-shard or per-thread access
- Hardware timestamp counter for low-overhead timing
- Shared string references instead of copies
- Case-insensitive comparison without allocation

---

## Single Binary

Ferrous DNS ships as a single binary containing:

- DNS server (UDP + TCP)
- DoT server (TCP/TLS)
- DoH server (HTTP/HTTPS)
- REST API (Axum)
- Web dashboard and API explorer (every asset embedded — no CDN, works without internet access)
- Background jobs (blocklist sync, cache maintenance, WAL checkpoint)

No external dependencies at runtime — just the binary and an SQLite file, or a PostgreSQL server if you choose one.
