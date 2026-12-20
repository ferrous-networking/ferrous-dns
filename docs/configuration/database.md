# Database Configuration

Ferrous DNS keeps its data (the query log, blocklists, clients, groups, rules, users and sessions) in **SQLite** by default: one file, no server to run. It can use **PostgreSQL** instead, for a large query log or a database you already operate; see [PostgreSQL](#postgresql) below. [Moving Between SQLite and PostgreSQL](../operations/database-migration.md) copies an existing database from one to the other.

---

## Basic Options

```toml
[database]
path = "ferrous-dns.db"
log_queries = true
queries_log_stored = 30
client_tracking_interval = 60
```

| Option | Default | Description |
|:-------|:--------|:------------|
| `backend` | `"sqlite"` | `"sqlite"` or `"postgres"` |
| `path` | `./ferrous-dns.db` | Path to the SQLite database file. The last download of each blocklist is kept in a `lists` directory beside it ([Restarts](../operations/sizing.md#restarts)), on either backend |
| `log_queries` | `true` | Store every DNS query for analytics and the query log dashboard |
| `queries_log_stored` | `30` | Days to retain query log entries. Cleanup runs every 4 hours, the first time 10 minutes after startup so it does not compete with the boot. Each run deletes 1000 rows at a time and then pauses at least as long as each batch took, so other writers are not blocked; `0` deletes every entry at each run |
| `client_tracking_interval` | `60` | Minimum seconds between consecutive last-seen DB writes per client IP |

---

## Query-Log Write Pipeline

The query log uses an async write pipeline to avoid blocking the DNS hot path. Queries are buffered in a channel and flushed to disk in batches.

A full queue drops new entries rather than delaying DNS responses. Overflow warnings are emitted at most once per second, not for every dropped entry: `dropped` counts the entries lost since the previous warning and `total_dropped` counts every entry lost since startup. The first drop of each overload episode warns immediately. This avoids turning an overloaded log pipeline into synchronous warning traffic.

```toml
[database]
query_log_channel_capacity = 10000
query_log_max_batch_size = 500
query_log_flush_interval_ms = 100
query_log_sample_rate = 1
```

| Option | Default | Description |
|:-------|:--------|:------------|
| `query_log_channel_capacity` | `10000` | Channel buffer size (entries). At 100k q/s with `sample_rate=10`, ~200k is needed for a 2s buffer |
| `query_log_max_batch_size` | `500` | Maximum entries per INSERT transaction. Larger = fewer transactions, higher throughput |
| `query_log_flush_interval_ms` | `100` | Milliseconds between flush cycles |
| `query_log_sample_rate` | `1` | Log 1 out of every N queries. `1` = log all. `10` = log 10% |

**High-throughput tuning** (100k+ q/s):

```toml
query_log_channel_capacity = 200000
query_log_max_batch_size = 5000
query_log_flush_interval_ms = 500
query_log_sample_rate = 10           # log 10% — reduces writes 10x
```

---

## Client Tracking Pipeline

```toml
[database]
client_channel_capacity = 4096
```

| Option | Default | Description |
|:-------|:--------|:------------|
| `client_channel_capacity` | `4096` | Async channel buffer for client last-seen updates |

---

## PostgreSQL

```toml
[database]
backend = "postgres"
url = "postgres://ferrous@db:5432/ferrous"
# migrations_url = "postgres://ferrous@db:5432/ferrous"   # only behind PgBouncer
```

| Option | Default | Description |
|:-------|:--------|:------------|
| `url` | — | The PostgreSQL server and database, `postgres://user@host:port/database`. Required with `backend = "postgres"`. URL options such as `?sslmode=require` apply. With the default Docker compose file the server is on the host network, so name `127.0.0.1` and a published port ([example](../operations/database-migration.md#docker-compose-with-postgresql)) |
| `migrations_url` | `url` | A direct connection for the migrations, when `url` goes through a pooler in transaction mode |

The password comes from the environment variable **`FERROUS_POSTGRES_DATABASE_PASSWORD`**, which the server reads at startup and applies to `url` and `migrations_url` when they carry none. It never enters the config: the Settings page, `GET /config` and backups do not show it, and a save from the Settings page leaves `backend`, `url` and `migrations_url` as you wrote them. A password written into the URL still works, but anyone who can read the config file can then read it too.

PostgreSQL 15 or newer is supported. The server creates and upgrades its tables at every start, like SQLite; the user needs to own the database and nothing more. Owning it also lets each start set `plan_cache_mode = force_custom_plan` on the database, so every query is planned for its own time window; a user that does not own it still works, with a warning in the log and slower Query Log counts. Timestamps are stored as `timestamptz` and flags as `boolean`, so the database reads naturally from `psql` or Grafana.

What changes from SQLite:

- **Disk space** is PostgreSQL's job. Autovacuum reclaims the rows the query-log cleanup deletes; `query_log` is set to vacuum after 2% of its rows change instead of the default 20%. `--compact-database` refuses to run.
- **Backups** are `pg_dump` and whatever PostgreSQL backup you already run. `--backup-database` refuses to run ([Backups & Upgrades](../operations/backups-upgrades.md#postgresql)).
- **The [SQLite tuning](#sqlite-tuning) keys** have no effect. The pool sizes below apply to both.
- **Pi-hole's `/api/info/database`** reports the database size from `pg_database_size` and the PostgreSQL server version where Pi-hole puts its SQLite version.

**PgBouncer** in transaction mode works from version 1.21, with `max_prepared_statements` set to 200 or more. Give the migrations a direct connection with `migrations_url`, because they hold a session lock a pooler in transaction mode cannot keep. [Behind PgBouncer](../operations/database-migration.md#behind-pgbouncer) has an example.

One Ferrous DNS server per database: two servers sharing one are not supported yet.

---

## Connection Pools

Ferrous DNS uses separate connection pools for writes and reads to avoid contention. The same keys size the pools on PostgreSQL:

```toml
[database]
write_pool_max_connections = 2
read_pool_max_connections = 4
query_log_pool_max_connections = 2
write_busy_timeout_secs = 30
read_busy_timeout_secs = 15
read_acquire_timeout_secs = 15
```

| Option | Default | Description |
|:-------|:--------|:------------|
| `write_pool_max_connections` | `2` | Write pool size. SQLite WAL serialises writers; extra connections add no throughput |
| `read_pool_max_connections` | `4` | Read pool for dashboard and API endpoints |
| `query_log_pool_max_connections` | `2` | Dedicated read pool for query log endpoint |
| `write_busy_timeout_secs` | `30` | Seconds to wait for the write lock before `SQLITE_BUSY`; on PostgreSQL, for a write connection |
| `read_busy_timeout_secs` | `15` | Seconds a read waits for SQLite's lock; PostgreSQL ignores it |
| `read_acquire_timeout_secs` | `15` | Seconds to acquire a connection from the read pool |

---

## SQLite Tuning

These keys apply to SQLite only.

```toml
[database]
wal_autocheckpoint = 0
wal_checkpoint_interval_secs = 120
sqlite_cache_size_kb = 16384
sqlite_mmap_size_mb = 64
```

| Option | Default | Description |
|:-------|:--------|:------------|
| `wal_autocheckpoint` | `0` | WAL auto-checkpoint interval (pages). `0` = disabled — manual checkpoints via background job |
| `wal_checkpoint_interval_secs` | `120` | Seconds between background WAL checkpoints: a PASSIVE pass, then a TRUNCATE once the WAL has grown past 64 MiB |
| `sqlite_cache_size_kb` | `16384` | SQLite page cache size in KB |
| `sqlite_mmap_size_mb` | `64` | Memory-mapped I/O size in MB |

### Recommended Settings by Hardware

| Hardware | `sqlite_cache_size_kb` | `sqlite_mmap_size_mb` | `wal_checkpoint_interval_secs` |
|:---------|:----------------------|:----------------------|:-------------------------------|
| Raspberry Pi (1GB) | `8192` | `32` | `120` |
| Raspberry Pi (2GB+) | `16384` | `32` | `120` |
| Server (SSD, 4GB+) | `32768` | `64` | `300` |
| Server (SSD, 16GB+) | `65536` | `128` | `600` |

### WAL Mode

Ferrous DNS uses SQLite in **WAL (Write-Ahead Logging)** mode, which allows concurrent readers while a write is in progress. This is critical for keeping the dashboard responsive while the query log is being written.

With `wal_autocheckpoint = 0` (default), checkpointing is handled by a background job at `wal_checkpoint_interval_secs` intervals. This avoids sudden I/O spikes under heavy write load. A PASSIVE checkpoint never waits for readers, so a long-running reader can leave part of the WAL uncopied; the job then logs a warning with the frame counts (`WAL passive checkpoint partial` / `blocked by a busy lock`) instead of reporting completion. A warning that repeats every cycle means something keeps a read transaction open and the WAL file will keep growing.

A PASSIVE checkpoint copies frames back but leaves them in the WAL. Once the WAL has grown past 64 MiB, the job follows with a TRUNCATE checkpoint, which shrinks the file to zero bytes. A TRUNCATE has to wait for readers to leave the WAL and holds new writers off while it waits, so it gives up after 2 s and keeps the passive result. In that case the job logs `blocked by a busy lock`.

The WAL is also bounded across restarts:

- **At startup,** before opening its connection pools, the server copies back and truncates any WAL the previous run left. It uses a connection with no timeout, so a large WAL left by a killed process makes that start slower but never fails it. The log reports the WAL's size and how long the copy took.
- **After migrations,** a start that applied any copies the WAL they wrote back and truncates it the same way, before the ports open. A migration that rewrites the query log, like the response-time indexes added in v1.0.2, therefore never leaves its pages for the checkpoint job or for the next start. Both copies log every 15 s that they are still running. Do not delete the `-wal` file while they do: see [Startup Takes Minutes Before the Ports Open](../troubleshooting.md#startup-takes-minutes).
- **On `SIGTERM` or `SIGINT`,** for example from `docker stop`, the server closes the database. SQLite then copies the WAL back and deletes it.

---

## Disk Space

This section is about SQLite; on PostgreSQL, autovacuum reclaims the space ([PostgreSQL](#postgresql)).

Deleting rows does not shrink an SQLite file by itself: the freed pages stay inside it until they are handed back.

- **A database created by this release** uses incremental auto-vacuum. After each scheduled query-log cleanup, the server gives the freed pages back to the file in 8 MiB steps, pausing between steps as the cleanup does. Lowering `queries_log_stored` therefore shrinks the file at the next cleanup. A Pi-hole API flush (`POST /api/action/flush/logs`) answers as soon as the rows are gone and leaves the pages to that next cleanup.
- **A database created by an earlier release** keeps its free pages until it is rewritten once. At startup, the server logs a warning when such a file holds 64 MiB or more of free space: `The database file holds free space it cannot give back`.

To rewrite it, stop the server and run the binary once with `--compact-database`. It exits when done:

=== "Docker"

    ```bash
    docker compose stop ferrous-dns
    docker compose run --rm ferrous-dns --compact-database
    docker compose start ferrous-dns
    ```

=== "Binary"

    ```bash
    ferrous-dns --config ferrous-dns.toml --compact-database
    ```

The command copies the live data into `<database>.compact` with incremental auto-vacuum, syncs the copy, and then replaces the original with it. It needs free disk space about the size of the data the file holds, not the size of the file. The original is not touched until the copy is complete, and a copy left by an interrupted run is discarded on the next one. If the server still has the database open, the command refuses with `the database is in use; stop the server before compacting it`.

The dashboard's top domains and top clients, the Query Log total, and the Pi-hole API's top lists and database counts read hourly and per-minute aggregates kept beside the query log, so their cost does not grow with the size of the log. A background job adds each hour to the hourly aggregates about five minutes after the hour ends. After an upgrade, it also fills in the hours logged before, newest first, about a day of history every five minutes. An hour it has not reached yet is read from the log itself, so the results are the same either way.

---

## Backups

`--backup-database <PATH>` works on SQLite; on PostgreSQL use `pg_dump` ([Backups & Upgrades](../operations/backups-upgrades.md#postgresql)). It copies the database while the server keeps running, then exits. The server goes on answering and writing during the copy, and the copy holds the database as it stood at one instant:

=== "Docker"

    ```bash
    docker exec ferrous-dns mkdir -p /data/backups
    docker exec ferrous-dns /entrypoint.sh --backup-database /data/backups/ferrous-$(date +%F).db
    ```

=== "Binary"

    ```bash
    ferrous-dns --config ferrous-dns.toml --backup-database /var/backups/ferrous-dns/ferrous-$(date +%F).db
    ```

The copy is written to `<PATH>.partial`, readable by its owner only because it holds the users, sessions and the query log. It is checked with `PRAGMA integrity_check`, and only then renamed to `<PATH>`. An existing `<PATH>` is refused rather than overwritten, and a failed run leaves no file under that name. Like `--compact-database`, the copy has no free pages, so it is usually smaller than the database file. It needs free disk space about the size of the data the database holds. Scheduling, restoring and rolling back are in [Backups & Upgrades](../operations/backups-upgrades.md).

---

## Database File Location

=== "Docker"

    Mount a persistent volume to `/data/`. The bundled config keeps the database at `/data/ferrous-dns.db`:
    ```yaml
    volumes:
      - ferrous-data:/data/
    ```

    To keep it elsewhere in the volume, change `[database] path` in `/data/config/ferrous-dns.toml` or set `FERROUS_DATABASE`. The image creates `/data/db` for this; any other directory must exist and be writable by uid 1000. The server opens an empty database at a new path, so stop it and move the file, with its `-wal` and `-shm`, first. `FERROUS_DATABASE=/data/db/ferrous.db`, the old documented default, is ignored.

=== "Binary"

    ```toml
    [database]
    path = "/var/lib/ferrous-dns/ferrous.db"
    ```

!!! warning "SD Card durability"
    On Raspberry Pi with SD cards, reduce write frequency:
    ```toml
    query_log_sample_rate = 10        # log 10% of queries
    client_tracking_interval = 300    # update clients every 5 minutes
    wal_checkpoint_interval_secs = 300
    ```

---

## Logging

```toml
[logging]
level = "info"
```

| Level | Description |
|:------|:------------|
| `error` | Only critical errors |
| `warn` | Warnings and errors |
| `info` | Normal operation (default) |
| `debug` | Detailed operation logs |
| `trace` | Full trace (very verbose, avoid in production) |

```bash
# Override at runtime (Docker: FERROUS_LOG_LEVEL=debug)
./ferrous-dns --log-level debug
```
