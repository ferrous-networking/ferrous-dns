---
name: query-log-sqlite-bench-recipe
description: How to measure a query_log reader or index change before trusting a benchmark — pre/post schema DBs built from migrations/, 1M synthetic rows with decorrelated data classes, plans and timings on the reader's real SQL, the PRAGMA optimize check for a new index's stat1 seed, and write cost in the app's flush pattern
type: project
---

Written after reviewing PR #424 (2026-12-02, response-time sort on the Query Log), which added two `query_log` indexes and extended `SEED_QUERY_LOG_STATS`. About an hour end to end with the `sqlite3` CLI (3.54.0). The numbers are for before/after ratios on one machine, not for absolute latency.

**Schema, before and after.** `ls migrations/sqlite/*.sql | grep -v <new migration> | xargs cat | sqlite3 pre.sqlite` builds `main`'s schema. Copy the file and `.read` the new migration into the copy, with `.timer on` (#424's two `CREATE INDEX` took 0.8 s and 0.9 s over 1M rows). Run every query on both files.

**Rows.** One recursive CTE inserts 1,000,000 rows with `id = i` and `created_at = datetime(1767225600 + i * 2592 / 1000, 'unixepoch')`, which spans 30 days. Spread the data classes with different multipliers: `(i * 16807) % 100 < 2` for a NULL timing, `(i * 48271) % 100 < 10` for `query_source = 'internal'`. Plain modulos alias (every multiple of 20 or 50 is a multiple of 10), so the first dataset had no slow client rows and every timing read 0 rows. Count each class with one `SELECT` before timing anything.

**Planner statistics.** `ANALYZE sqlite_schema` creates `sqlite_stat1`; then `.read` the app's `SEED_QUERY_LOG_STATS` text verbatim (`crates/infrastructure/src/persistence/sqlite/database/mod.rs`). A stat row carries one number per index column. To prove a new index needs its seed row: delete that row, run `PRAGMA optimize` on a fresh connection, read `sqlite_stat1` again. Rows rewritten means ANALYZE counted the whole table (#424: 24.6 ms at 1M rows without its two rows, 0.05 ms and unchanged with them).

**Queries.** Paste `select_query_log!`'s SELECT and JOINs (`query_log_repository/reader.rs`) with the WHERE and ORDER BY branch under test, binds written as literals. `created_at` is TEXT in `YYYY-MM-DD HH:MM:SS`, UTC, so cutoffs compare as strings. `EXPLAIN QUERY PLAN` first, then timed runs; pipe the output through `awk -F'|' 'NF!=23'` to drop the result rows and keep the plans and `Run Time` lines. Read a plan for what is missing too: no `USE TEMP B-TREE FOR ORDER BY`, and still `ANY(query_source)` on the retention scan (`SELECT rowid FROM query_log WHERE created_at < ? LIMIT 1000`).

**Write cost.** Python's `sqlite3` with `isolation_level=None`, explicit `BEGIN`/`COMMIT`, `journal_mode=WAL`, `synchronous=NORMAL` and `wal_autocheckpoint=0`; the `-wal` file's size before a checkpoint is the WAL bytes per transaction. Run it at 1, 10 and 100 rows per transaction (#424's two indexes: a single-row flush went from 17.6 to 34.4 µs and from 14.5 to 33.6 KB of WAL; 100 rows from 54 to 350 KB). A 64 MB `cache_size` made no difference.

**Caveats.** Synthetic rows are more uniform than a real log, and the server runs whichever SQLite sqlx links, which need not be the CLI's version. On #424 the CLI's plans matched what the PR reported for 3.54.1; treat a disagreement as a version question first.
