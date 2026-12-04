---
paths:
  - "**/*.rs"
  - "**/*.sql"
  - "**/*.js"
---
<!-- claudin:module-map -->
# Module Map

Generated from the tracked file list, and meant to be edited by hand. The
structure and the `(N)` counts are kept current automatically; the `←`
annotations are not — replace each `TODO` with what the directory is for,
and that text will survive every later refresh.

```
├── crates/ (876)                   ← workspace member crates
│   ├── api-pihole/ (69)            ← Pi-hole-compatible API
│   │   ├── src/ (48)               ← TODO
│   │   │   ├── dto/ (19)           ← TODO
│   │   │   └── handlers/ (17)      ← TODO
│   │   └── tests/ (19)             ← TODO
│   │       └── helpers/ (3)        ← TODO
│   ├── api/ (113)                  ← axum REST API + OpenAPI
│   │   ├── src/ (79)               ← TODO
│   │   │   ├── dto/ (31)           ← TODO
│   │   │   └── handlers/ (38)      ← TODO
│   │   └── tests/ (41)             ← TODO
│   │       └── helpers/ (8)        ← TODO
│   ├── application/ (257)          ← use cases + port traits
│   │   ├── src/ (197)              ← TODO
│   │   │   ├── ports/ (52)         ← TODO
│   │   │   └── use_cases/ (147)    ← TODO
│   │   └── tests/ (45)             ← TODO
│   │       └── helpers/ (3)        ← TODO
│   ├── cli/ (59)                   ← the binary; wires everything
│   │   ├── src/ (35)               ← TODO
│   │   │   ├── bootstrap/ (5)      ← TODO
│   │   │   ├── server/ (13)        ← TODO
│   │   │   └── wiring/ (9)         ← TODO
│   │   └── tests/ (27)             ← TODO
│   ├── domain/ (78)                ← pure business logic, no I/O
│   │   ├── src/ (58)               ← TODO
│   │   │   ├── config/ (22)        ← TODO
│   │   │   ├── entities/ (22)      ← TODO
│   │   │   └── value_objects/ (7)  ← TODO
│   │   └── tests/ (26)             ← TODO
│   ├── infrastructure/ (300)       ← DB, DNS adapters, auth
│   │   ├── src/ (204)              ← TODO
│   │   │   ├── auth/ (6)           ← TODO
│   │   │   ├── dns/ (110)          ← TODO
│   │   │   ├── persistence/ (77)   ← database adapters; `Persistence::open` picks the backend
│   │   │   │   ├── copy/ (3)       ← `copy-database`: SQLite ⇄ PostgreSQL row copy
│   │   │   │   ├── postgres/ (28)  ← `Postgres*` adapters, pools, migrator
│   │   │   │   ├── shared/ (11)    ← rules both backends use (query-log filters, coverage, batching)
│   │   │   │   └── sqlite/ (34)    ← `Sqlite*` adapters, pools, backup/compact, WAL checkpoint
│   │   │   ├── repositories/ (3)   ← TOML config store only
│   │   │   └── system/ (3)         ← TODO
│   │   └── tests/ (163)            ← TODO
│   │       ├── helpers/ (3)        ← TODO
│   │       └── support/ (9)        ← TODO
│   └── jobs/ (21)                  ← background jobs
│       ├── src/ (14)               ← TODO
│       └── tests/ (7)              ← TODO
├── fuzz/ (5)                       ← libFuzzer workspace (nightly)
│   └── fuzz_targets/ (5)           ← the 5 fuzz targets
├── migrations/ (81)                ← sqlx migrations, append-only; one per backend per change
│   ├── postgres/ (1)               ← PostgreSQL schema (baseline + later changes)
│   └── sqlite/ (80)                ← SQLite schema history
├── tests/ (10)                     ← integration/performance harness crate
│   ├── common/ (3)                 ← shared fixtures + test server
│   └── performance/ (5)            ← competitor benchmarks (#[ignore]d)
└── web/ (61)                       ← admin UI frontend
    └── static/ (61)                ← vanilla HTML/CSS/JS served by the API
        └── vendor/ (20)            ← TODO
```
