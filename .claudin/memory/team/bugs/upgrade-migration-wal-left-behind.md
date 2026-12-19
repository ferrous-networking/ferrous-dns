---
name: upgrade-migration-wal-left-behind
description: Issue 449 — a query_log index migration left its build in the WAL; a deleted -wal corrupted the DB
type: project
paths:
  - crates/infrastructure/src/persistence/sqlite/database/mod.rs
  - migrations/sqlite/
---

**Symptom (v1.0.2, Raspberry Pi with an SSD, Docker, 3-day log, 2026-12-19):**
1. The first start after the upgrade opened its ports with a 691 MiB WAL, and every write took 3–16 s.
2. A stop 30 s later hit the 5 s close timeout (`Database still in use at shutdown`) and left the WAL behind.
3. The next start sat in the leftover-WAL checkpoint for over 7.5 min. It logged one line and nothing after.
4. That start was restarted and began the copy again. The `-wal` was then deleted, and the database was corrupted, because the interrupted copies had already moved part of the WAL into the `.db`.

**Where:** `20261202000001_query_log_response_time_index.sql` (#424) builds two indexes over every `query_log` row. That costs about 86 B per row, so the 691 MiB matches roughly 8.4 M rows.
- Migrations ran after the startup checkpoint (`create_write_pool`), so the whole build stayed in the WAL. The checkpoint job then copied it back while the writers waited.
- The leftover copy runs before any port opens and reported no progress, so on slow storage it looked hung.

**Repro:** `crates/cli/tests/upgrade_start_wal_live_test.rs`. A v1.0.1-schema file with 300k rows opened its ports with 26 MB of WAL. A reader that pins the WAL makes the leftover copy wait 30 s with no line logged.

**Status (2026-12-19):** fixed on `fix/upgrade-start-folds-wal` for #449 ([[startup-folds-migration-wal]]). The failure mode stays for the next such migration:
- A migration that indexes `query_log`, or rewrites its rows, is a full-table build at the first start of every upgraded install, and takes minutes on a Pi. #345 rejected a backfill migration for this reason ([[query-log-rollups-and-disk-space]]).
- An applied migration file can never be edited to undo it. sqlx checksums the file at compile time and refuses a mismatch (`VersionMismatch`).
