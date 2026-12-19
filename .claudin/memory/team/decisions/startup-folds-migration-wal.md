---
name: startup-folds-migration-wal
description: Issue 449 — response-time indexes stay; a start that migrated truncates its WAL before the ports open
type: project
scope: database, startup
impact: functional
---

**Decision (Viudes, 2026-12-19, issue #449):** both response-time indexes from #424 stay for every install, and an upgrade from v1.0.1 still builds them at its first start. What changes is the start itself:
- It logs the pending migrations, or `Creating the database schema` on a new file.
- Once they are applied, it truncates the WAL (`truncate_wal`) before the other pools and the ports open. A start with nothing pending is unchanged.
- The leftover-WAL copy, the migration run and the post-migration copy each log a `Still …` line every 15 s (`with_progress`). Every WAL line says the `-wal` holds committed changes and must not be deleted.
- The healthcheck is unchanged: the restart in #449 was manual, and Docker alone never restarts an `unhealthy` container.

**Why:** with the build's WAL left to the checkpoint job, the ports opened next to it. Writes waited 3–16 s while the job copied it back, and a stop in that window left it for the next start to replay ([[upgrade-migration-wal-left-behind]]). Folding at boot makes the upgrade start longer, once: an estimated ~10 min on a Pi, accepted with the progress lines. Afterwards there is no window of slow writes or leftover WAL.

**What changes for a teammate:**
- A startup step that can take minutes goes through `with_progress`.
- A migration over `query_log` costs a full build plus a WAL copy at the first start of every upgraded install, so weigh it before shipping one.
- Never edit or delete an applied migration file to undo one.

**Rejected:**
- **Dropping the indexes** (a runtime no-op for 20261202000001 plus a `DROP INDEX` migration): Viudes kept the sort's speed. #424 measured the top 100 by response time at 0.2 ms with the indexes and 197 ms without, at 1 M rows.
- **Editing the migration file:** the compile-time checksum changes, and every v1.0.2 install fails with `VersionMismatch`.
- **Deleting the migration file:** this needs `ignore_missing`, and `copy-database` then refuses every v1.0.2 source (`copy/mod.rs`: applied set ≠ shipped set).
- **Building the indexes in a background job:** SQLite has no online `CREATE INDEX`. The build holds the write lock past the writer's 30 s busy timeout, the same reason #278 rejected a background ANALYZE, and it still writes the whole index into the WAL.
- **A healthcheck "starting" state:** not needed for a manual restart. The troubleshooting page tells autoheal users to pause the tool during an upgrade.

**Evidence:** issue #449 (logs and timeline). The red run on `087f40b9` showed 26,116,712 bytes of WAL at port open, and a 30 s copy with no line logged.
