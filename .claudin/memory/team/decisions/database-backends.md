---
name: database-backends
description: Why ferrous-dns has two database backends (SQLite default, PostgreSQL opt-in, #311, branch feat/postgres-backend, 2026-12-04) as two adapter sets behind the same ports, native PG types, the password only from an env var, and copy-database as an auxiliary subcommand; what was rejected and why
type: project
scope: database
impact: structural
---

**Decision (2026-12-04, Viudes, issue #311, branch `feat/postgres-backend`, not merged yet):** PostgreSQL is a second, opt-in backend; SQLite stays the default and keeps every existing behaviour ([[upgrades-keep-existing-behaviour]]).

- **Two adapter sets behind the existing ports.** `persistence/sqlite/` (`Sqlite*`) and `persistence/postgres/` (`Postgres*`), each with SQL idiomatic for its backend. `Persistence::open` picks the backend once; `cli` wiring holds only `Arc<dyn Port>` and has no sqlx in `src`.
- **A rule lives once**, in `persistence/shared/` (row mappers generic over the timestamp type, write errors, client refresh ages, the query-log flush, page SQL with a `SqlDialect`, stats arithmetic, rollup coverage, the rollup and retention loops behind store traits, the bulk import) or in the engine (disabled-group fallback). Adapters only fetch and store; the copy's two ends (`CopyEnd`) live with their backends.
- **Native PG types** (`timestamptz`, `boolean`, identity ids); IP/CIDR stay `text` because the Query Log client filter is a `LIKE`. Adapters return timestamps in SQLite's shapes (`sql_ts`, or RFC 3339 for `copy::RFC3339_COLUMNS`), so the API can't tell the backends apart. Viudes: "tipos específicos para não usar muita CPU".
- **Config**: `[database] backend`, `url`, `migrations_url` (direct connection for migrations behind PgBouncer transaction mode). **Password only from `FERROUS_POSTGRES_DATABASE_PASSWORD`**, never in `Config`, TOML, `GET /config` or backups.
- **Tools**: `ferrous-dns migrate-database [--url]` and `ferrous-dns copy-database --from --to [--without-query-log]`, subcommands. Viudes wanted the copy as an auxiliary command, not a server flag. The copy follows the target's catalog (tables, columns, FK order), one transaction, `setval` on identities, row-count check.
- **One instance per database.** HA is a separate future issue.
- **PR shape**: one PR, one commit per phase (refactor, PG backend, tools, docs). Squash folds them on `main`.

**Rejected:** sqlx `Any` (no chrono, `$N` everywhere, PRAGMA/maintenance still split); a query builder (new dependency, hot SQL harder to control); PG partitioning of `query_log` now (follow-up, decide with a 10M-row PG bench); flat `--copy-database-to` flag (Viudes: auxiliary command).

**How to apply:** every schema change ships `migrations/sqlite/` + `migrations/postgres/` (`schema_parity_test.rs`); a DB-backed port gets both adapters; DB tests use `tests/support/backend.rs` and run with `make test-postgres`. Rules in `.claudin/rules/architecture.md`.
