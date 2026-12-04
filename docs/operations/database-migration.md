# Moving Between SQLite and PostgreSQL

Ferrous DNS keeps its data in SQLite by default. It can keep it in PostgreSQL instead, and `ferrous-dns copy-database` moves an existing database from one to the other, in either direction. The query log, its statistics, groups, clients, lists, rules, users, sessions and API tokens all move. The config file and the downloaded blocklists stay where they are.

Use PostgreSQL when the query log outgrows SQLite: many clients, a long `queries_log_stored`, or a database you already back up and monitor. For a home network, SQLite needs nothing extra and is the better default. See [Database](../configuration/database.md#postgresql) for the settings.

Only one Ferrous DNS server may use a database at a time. Two servers on one database are not supported yet.

---

## Before You Start

- **A PostgreSQL 15 or newer server**, with an empty database and a user that owns it. Ferrous DNS creates its tables on the first start; it needs no other rights.

    === "Docker"

        Add PostgreSQL to the compose file as in [Docker Compose with PostgreSQL](#docker-compose-with-postgresql), then start it on its own. The image creates the user and the database:

        ```bash
        docker compose up -d db
        ```

    === "Binary"

        ```sql
        CREATE USER ferrous WITH PASSWORD 'choose-a-password';
        CREATE DATABASE ferrous OWNER ferrous;
        ```

- **A backup of the SQLite file**, taken with `--backup-database` ([Backups](../configuration/database.md#backups)). The copy never writes to its source, but a backup costs little.
- **Free time while the server is stopped.** The copy runs with the server stopped, so DNS stops answering while it runs. It copies about 50,000 query-log rows a second; plan on minutes for a few million rows. `--without-query-log` leaves the query log behind and takes seconds.

---

## SQLite to PostgreSQL

1. **Stop the server.** The copy locks the SQLite file and refuses to start while the server has it open: `the SQLite source is in use; stop the server before copying it`.

    === "Docker"

        ```bash
        docker compose stop ferrous-dns
        ```

    === "Binary"

        ```bash
        sudo systemctl stop ferrous-dns
        ```

2. **Bring the SQLite file up to this release's schema**, if the last server that used it ran an older release. Starting this release once does it, and so does:

    === "Docker"

        ```bash
        docker compose run --rm ferrous-dns migrate-database
        ```

    === "Binary"

        ```bash
        ferrous-dns --config ferrous-dns.toml migrate-database
        ```

3. **Copy.** The password comes from `FERROUS_POSTGRES_DATABASE_PASSWORD`, not from the URL, so it stays out of your shell history:

    === "Docker"

        The `environment:` of the [compose example](#docker-compose-with-postgresql) passes it from `.env`:

        ```bash
        docker compose run --rm ferrous-dns \
          copy-database --from sqlite:/data/ferrous-dns.db \
                        --to postgres://ferrous@127.0.0.1:5432/ferrous
        ```

    === "Binary"

        ```bash
        read -rsp 'PostgreSQL password: ' FERROUS_POSTGRES_DATABASE_PASSWORD
        export FERROUS_POSTGRES_DATABASE_PASSWORD
        ferrous-dns copy-database --from sqlite:/var/lib/ferrous-dns/ferrous.db \
                                  --to postgres://ferrous@db.example:5432/ferrous
        ```

        Run it as the user that owns the database file. Under [systemd](systemd.md) that is `sudo -u ferrous-dns --preserve-env=FERROUS_POSTGRES_DATABASE_PASSWORD ferrous-dns copy-database …`.

    The copy migrates the target, copies every table in one transaction, moves the id sequences past the copied ids, and counts the rows of each table on both ends. It ends with `Database copied and checked`. When it fails, the target keeps the schema but none of the rows, and you can run it again.

4. **Point the config at PostgreSQL**, with the host as the server reaches it:

    ```toml
    [database]
    backend = "postgres"
    url = "postgres://ferrous@127.0.0.1:5432/ferrous"
    ```

    Leave `path` as it is: its directory still holds the blocklist cache. The server reads the password from `FERROUS_POSTGRES_DATABASE_PASSWORD` too: the compose example passes it, and under systemd an `EnvironmentFile=` does ([PostgreSQL password](systemd.md#postgresql)).

5. **Start the server** and check the dashboard: the query counts, the top lists and the Query Log show the history you copied.

    === "Docker"

        ```bash
        docker compose up -d
        ```

    === "Binary"

        ```bash
        sudo systemctl start ferrous-dns
        ```

Keep the SQLite file until you are satisfied. Pointing `backend` back at `"sqlite"` returns to it as it was before the copy, without what was logged since.

---

## PostgreSQL to SQLite

Stop the server first, as above. The SQLite file from before the move still sits at `path`, holding the data as it was then, and the copy refuses a target that holds data. So copy into a new file:

=== "Docker"

    ```bash
    docker compose stop ferrous-dns
    docker compose run --rm ferrous-dns \
      copy-database --from postgres://ferrous@127.0.0.1:5432/ferrous \
                    --to sqlite:/data/ferrous-dns-from-postgres.db
    ```

=== "Binary"

    ```bash
    read -rsp 'PostgreSQL password: ' FERROUS_POSTGRES_DATABASE_PASSWORD
    export FERROUS_POSTGRES_DATABASE_PASSWORD
    umask 077   # the file holds the users, their sessions and the query log
    ferrous-dns copy-database --from postgres://ferrous@db.example:5432/ferrous \
                              --to sqlite:/var/lib/ferrous-dns/ferrous-from-postgres.db
    ```

Then point the config at the new file and start the server:

```toml
[database]
backend = "sqlite"                               # or remove the line
path = "/data/ferrous-dns-from-postgres.db"      # the file you copied into
```

`url` can stay; SQLite ignores it. Delete the old SQLite file, with its `-wal` and `-shm`, once you are satisfied.

---

## Docker Compose with PostgreSQL

The default compose file runs the server on the host network, which mDNS needs. A container on the host network does not resolve Compose service names, so PostgreSQL is published on the host's loopback only, and `url` names `127.0.0.1`:

```yaml
services:
  ferrous-dns:
    image: ferrousnetworking/ferrous-dns:latest
    network_mode: host
    depends_on:
      db:
        condition: service_healthy
    environment:
      - FERROUS_POSTGRES_DATABASE_PASSWORD=${POSTGRES_PASSWORD}
      # FERROUS_CONFIG and the rest as in the default compose file
    volumes:
      - ferrous-data:/data
    # user, cap_add and the rest as in the default compose file

  db:
    image: postgres:18-alpine
    environment:
      POSTGRES_USER: ferrous
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
      POSTGRES_DB: ferrous
    ports:
      - "127.0.0.1:5432:5432"
    volumes:
      - ferrous-pg:/var/lib/postgresql
    healthcheck:
      test: ["CMD", "pg_isready", "-U", "ferrous", "-h", "127.0.0.1"]
      interval: 5s
      retries: 10

volumes:
  ferrous-data:
  ferrous-pg:
```

The password lives in `.env` beside the compose file, which Compose reads. Keep it readable by you only (`chmod 600 .env`):

```bash title=".env"
POSTGRES_PASSWORD=choose-a-password
```

With `/data/config/ferrous-dns.toml` saying:

```toml
[database]
backend = "postgres"
url = "postgres://ferrous@127.0.0.1:5432/ferrous"
```

If the host already runs PostgreSQL on port 5432, publish another host port (`"127.0.0.1:5433:5432"`) and put it in `url`. A server on a bridge network reaches the database by its service name instead, `postgres://ferrous@db:5432/ferrous`, and `db` needs no `ports:`.

---

## Behind PgBouncer

PgBouncer in transaction mode works when it is version 1.21 or newer and keeps prepared statements (`max_prepared_statements = 200` or more). Ferrous DNS keeps no session state, so it needs no other setting. Migrations take a session lock that a pooler in transaction mode cannot hold, so give them a direct connection:

```toml
[database]
backend = "postgres"
url = "postgres://ferrous@pgbouncer.example:6432/ferrous"      # queries, through the pooler
migrations_url = "postgres://ferrous@db.example:5432/ferrous"  # migrations, direct
```

The copy needs a direct connection too: give `copy-database --to` (or `--from`) the database server, not the pooler.

---

## Options

| Command | What it does |
|:--------|:-------------|
| `ferrous-dns copy-database --from <URL> --to <URL>` | Copies every row from one database to the other. One end must be SQLite (`sqlite:<path>`) and the other PostgreSQL (`postgres://…`) |
| `ferrous-dns copy-database … --without-query-log` | Leaves the query log and its statistics behind. The new database starts with an empty Query Log and dashboard history |
| `ferrous-dns migrate-database` | Applies this release's migrations to the configured database, then exits. Under PostgreSQL it uses `migrations_url` when set |
| `ferrous-dns migrate-database --url <URL>` | Migrates the database at `<URL>` instead |

Both read `FERROUS_POSTGRES_DATABASE_PASSWORD` for whichever end is PostgreSQL. `copy-database` reads no config file.

---

## When the Copy Refuses

| Message | Meaning |
|:--------|:--------|
| `the SQLite source is in use; stop the server before copying it` | A server still has the file open. Stop it and run the copy again |
| `the source's schema is not this release's` | The source was last used by another release. Run `ferrous-dns migrate-database --url <source>` first |
| `the target already holds data (<table> has N rows)` | The target is not empty. The copy never mixes two databases: use a new database, or empty this one |
| `<table>.<column> (id N): not a timestamp: …` | A SQLite row holds a value PostgreSQL cannot store, usually left by a crash or a manual edit. Fix or delete that row and copy again |
| `copy-database moves data between SQLite and PostgreSQL` | Both URLs name the same engine. To copy a SQLite file, use `--backup-database`; for PostgreSQL, `pg_dump` |
