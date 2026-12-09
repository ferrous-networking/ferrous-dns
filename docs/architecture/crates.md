# Crate Structure

Ferrous DNS is organized as a Rust workspace with 7 crates. Each crate has a single, well-defined responsibility.

---

## Workspace Layout

```text
ferrous-dns/
├── crates/
│   ├── domain/          # Entities, value objects, domain errors — zero external deps
│   ├── application/     # Use cases, ports (traits), orchestration services
│   ├── infrastructure/  # DB, cache, DNS adapters, resolvers, transport
│   ├── api/             # HTTP handlers, DTOs, REST routes, middleware
│   ├── api-pihole/      # Pi-hole v6 API adapter
│   ├── jobs/            # Background jobs, scheduler, job runner
│   └── cli/             # Entrypoint, dependency wiring, server bootstrap
├── tests/               # Integration tests (cross-crate)
│   ├── common/          # Shared test helpers
│   ├── flows/           # End-to-end flow tests
│   └── performance/     # Benchmarks
├── web/static/          # Frontend (Alpine.js; third-party files in vendor/)
├── migrations/          # sqlx migrations: sqlite/ and postgres/, one of each per schema change
└── Cargo.toml           # Workspace root
```

---

## `crates/domain`

**Pure business logic.** Depends only on `thiserror`, `serde`, `toml` and `ipnetwork`.

Contains:
- Entities (`QueryLog`, `Group`, `BlocklistSource`, `ManagedDomain`, `User`, …)
- Value objects (`RecordType`, `DnsQuery`, `DnsRequest`, `DnsProtocol`, `PrivateIpFilter`)
- Domain configuration types
- `DomainError` — the single error type used across all layers
- Business rules that don't depend on any I/O

**Rule**: no I/O, no frameworks, no database access. If you need I/O, it belongs in `infrastructure`.

---

## `crates/application`

**Use cases and ports. Depends only on `domain`.**

Contains:
- Use cases (one file per operation, e.g. `handle_dns_query.rs`, `create_blocklist_source.rs`)
- Port traits (`DnsResolver`, `BlocklistSourceRepository`, `QueryLogRepository`)
- Orchestration services (subnet matching, schedule evaluation)
- No infrastructure details

Ports define abstract interfaces (e.g., `DnsResolver`, `BlocklistSourceRepository`, `QueryLogRepository`). Use cases orchestrate operations by depending on these interfaces, not concrete implementations.

**Rule**: use cases never instantiate infrastructure types. They receive abstract interfaces via constructor injection.

---

## `crates/infrastructure`

**Implements all ports. Knows about I/O.**

Contains:
- Persistence (`persistence/`): the SQLite adapters (`sqlite/`), the PostgreSQL adapters (`postgres/`), the rules both share (`shared/`), `Persistence::open`, which picks the backend, and `copy-database` (`copy/`)
- DNS resolver pipeline (`CoreResolver`, `CachedResolver`, `DnssecResolver`, `FilteredResolver`)
- DNS transport implementations (`udp.rs`, `tls.rs`, `https.rs`, `quic.rs`, `h3.rs`)
- Upstream load balancer (`Parallel`, `Balanced`, `Failover` strategies)
- Cache L1/L2 (`thread_local.rs`, `dashmap_cache.rs`)
- Bloom filter
- In-flight coalescing map
- `ResolverBuilder` for assembling the resolver pipeline
- Background job implementations

```text
crates/infrastructure/src/
├── persistence/
│   ├── sqlite/             # Sqlite* adapters, pools, backup/compact, WAL checkpoint
│   ├── postgres/           # Postgres* adapters, pools, migrator
│   ├── shared/             # rules both backends use (row mappers, write errors, query-log flush, page SQL, stats, coverage, retention)
│   └── copy/               # copy-database: SQLite ⇄ PostgreSQL (each backend's end in its own folder)
├── repositories/           # TOML config store
├── dns/
│   ├── resolver/
│   │   ├── builder.rs      # Builder pattern
│   │   ├── cache_layer.rs  # CachedResolver (Decorator)
│   │   ├── core.rs         # CoreResolver (upstream forwarding)
│   │   └── filters.rs      # FilteredResolver (safe search, query filters)
│   ├── transport/
│   │   ├── udp.rs
│   │   ├── tcp.rs
│   │   ├── tls.rs
│   │   ├── https.rs
│   │   ├── quic.rs
│   │   └── h3.rs
│   └── load_balancer/
│       ├── strategy.rs     # Strategy enum dispatch
│       ├── balanced.rs
│       ├── failover.rs
│       └── parallel.rs
└── cache/
    ├── l1/
    └── l2/
```

---

## `crates/api`

**Axum HTTP handlers for the Ferrous DNS REST API.**

Contains:
- Route handlers (one file per resource, e.g. `blocklist_sources.rs`, `query_log.rs`)
- Request/response DTOs
- `AppState` — shared state injected into all handlers
- `ApiError` — maps `DomainError` to HTTP status codes
- Middleware (API key, compression)

Handlers delegate to use cases -- they contain zero business logic. Request parsing, validation, and response formatting happen in the API layer, but all data access and domain logic flows through application use cases.

**Rule**: handlers never access infrastructure directly. All data access is through use cases.

---

## `crates/api-pihole`

**Pi-hole v6 API compatibility adapter.**

A thin layer that exposes the Pi-hole v6 REST API format at `/api/*`, reusing the same use cases from `application`. Enables third-party Pi-hole integrations to work with Ferrous DNS without modification.

- Never imports `crates/api`
- Never imports `crates/infrastructure`
- Reuses all use cases from `application`

---

## `crates/jobs`

**Background jobs and scheduler.**

Contains:
- `BlocklistSyncJob` — downloads and indexes blocklists periodically
- `WalCheckpointJob` — periodic SQLite WAL PASSIVE checkpoint, escalated to TRUNCATE once the WAL passes 64 MiB
- `ClientSyncJob` — syncs client MAC addresses from the IPv4 ARP cache and the IPv6 neighbour table, and resolves client hostnames
- `ScheduleEvaluatorJob` — activates/deactivates time-based blocking rules

**Rule**: jobs use ports from `application` only. They never import `infrastructure` directly.

---

## `crates/cli`

**The entrypoint. The only crate that wires everything together.**

Contains:
- `main.rs` — startup, config loading, signal handling
- `wiring/` — dependency injection graph (instantiates concrete types and injects them)
- Server bootstrap (UDP server, TCP server, DoT, DoH, Axum)
- Graceful shutdown coordination

```text
cli/src/
├── main.rs
└── wiring/
    ├── dns/
    │   ├── resolver.rs     # assembles resolver pipeline
    │   ├── pools.rs        # creates upstream pool manager
    │   └── cache.rs        # creates L1/L2 cache
    ├── api.rs              # wires API handlers with use cases
    └── jobs.rs             # wires jobs with repositories
```

**Rule**: `cli` is the only place where concrete infrastructure types (cache implementations, the block filter engine, etc.) are instantiated and injected into use cases. The database stores come from `Persistence::open` as trait objects, so the wiring never names a backend.

---

## `tests/`

Cross-crate integration tests that test complete flows end-to-end:

```text
tests/
├── common/          # Mock repositories, test builders, helpers
├── flows/           # End-to-end scenarios (block query, cache hit, etc.)
└── performance/     # dnsperf benchmark scripts and data
```

Run all tests:
```bash
cargo test --workspace
```

---

## Coverage Targets

See [Contributing — Coverage Targets](../contributing.md#coverage-targets) for per-crate minimums and how to run coverage reports.
