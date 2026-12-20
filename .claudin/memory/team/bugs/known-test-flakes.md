---
name: known-test-flakes
description: Rerun first — open: flush at :00, the free_port race, UDP→TCP port reuse; plus the fixed ones and two rules
type: project
paths:
  - crates/infrastructure/tests/query_log_hour_rollup_job_test.rs
  - crates/api-pihole/tests/action_tests.rs
  - crates/infrastructure/tests/conditional_forwarding_test.rs
  - crates/infrastructure/tests/upstream_rcode_test.rs
  - crates/infrastructure/tests/dns_transport_test.rs
  - crates/infrastructure/tests/local_forwarder_spoofing_test.rs
  - crates/infrastructure/tests/database_copy_test.rs
  - crates/cli/tests/server_process/mod.rs
  - crates/cli/tests/ipv4_only_kernel_live_test.rs
  - crates/cli/tests/startup_filtering_live_test.rs
  - crates/infrastructure/src/persistence/sqlite/query_log_repository/rollup.rs
  - crates/infrastructure/src/dns/transport/udp_pool.rs
  - crates/api/tests/helpers/config_file.rs
  - crates/api/tests/config_update_api_tests.rs
---

**Symptom:** CI or `make ci` fails on one of the tests below, and a rerun is green. Rerun before you chase a regression. Two failures in a row usually mean a real failure; the `free_port` race is the exception (twice in a row on 2026-11-05).

**Rules these taught:**
- Never bound an upper time from the spawn of a live test's binary. Measure from an event the server causes. A lower bound from the spawn cannot flake, but a slow start can make it pass vacuously (#389).
- Never make a temp name unique with the clock alone. Use a counter, or a per-test tag like `wal_checkpoint_job_tests.rs` (#406).

**Open (unfiled as of 2026-11-12):**
- **Flush at second :00.** api-pihole `action_tests.rs` `flush_logs_clears_query_log_entries` left one `query_log_minute` row on #348's CI (2026-10-28 15:56:00 UTC). `prune_before` (`rollup.rs`) deletes `bucket < cutoff`, so a flush at :00 keeps the minute bucket that starts at the cutoff. Production has the same edge: a flush at :00 keeps that minute's rollup counts. Again on #421's Test job (2026-11-30, 09:37:00 UTC, a pip-only bump whose base run was green): `left: 1, right: 0` at `action_tests.rs:160`; `gh run rerun --failed` was green the same day.
- **`free_port` race.** `server_process/mod.rs` `free_port` binds a TCP and a UDP socket to find a free port, then drops both before the spawned server binds it, so another process can take the port in between. Seen:
  - `healthcheck_test.rs`: once on each of the #354 and #355 branches (2026-11-01). `test_healthcheck_exits_1_while_the_dns_port_is_taken` failed in 3 of 8 local full runs on 11-05 (twice in a row on #371), and in 2 of 10 solo runs on `main` (`10a78b33`) on 11-13. `test_health_reports_ok_and_the_version_while_dns_listens` got `503 {"status":"unavailable"}` twice on 11-13, which fits the DNS port being taken.
  - `dual_stack_bind_live_test.rs` `test_ipv4_bind_address_still_refuses_ipv6` (11-13, local `make ci`, never on GitHub CI): something answered "DNS over TCP on ::1" at the handed-out port, likely another test's dual-stack server. On #387's branch (11-11) a parallel run got an empty HTTP response once; likely the same race, not confirmed.
  - `startup_filtering_live_test.rs` `test_a_shutdown_during_the_startup_hold_closes_the_database` (#411's Test job, 2026-11-23, a pip-only bump whose main run was green): `ConnectionReset` at `add_blocklist_source` (`:187`) 48 ms after `running 4 tests`, before `start_with`'s 100 ms poll. Its first connect hit a listener that held the web port before the binary bound it. The likely holder is another parallel test's `free_port` probe listener, closed with the POST still in its accept queue (a listener closed with a queued connection resets it, checked); the holder is inferred. `gh run rerun --failed` was green on 2026-11-25.
  - `ipv4_only_kernel_live_test.rs` `test_auto_fallback_covers_dot_doq_and_doh_without_kernel_ipv6` (#434's Test job, 2026-12-10 UTC, a web-only PR): the `FALLBACK_LINE` assert at `:168` failed with an **empty** server log. `start_with` returns once the web port accepts, so something else answered that port before the binary had written a line. Green in a local full run on the same branch on 2026-12-09.
- **UDP→TCP port reuse.** `local_forwarder_spoofing_test.rs` `truncated_answer_is_retried_over_tcp` got `AddrInUse` at `:114` on #433's Test (PostgreSQL 18) job (2026-12-10; the PR only touched the ARP reader, and the Linux stable and PostgreSQL 15 jobs of the same run passed). The fake upstream binds UDP `127.0.0.1:0` (`:58`), then binds TCP on the same port number; only the UDP side was reserved, so a parallel test's TCP socket can already hold it. Fix shape: bind the TCP listener on `:0` first and the UDP socket on its port, retrying on `AddrInUse`.

**Repro:** none on demand for the open ones, since they depend on timing. For the flush at :00, run the test with the clock just before a minute boundary.

**Fixed by #377 (`b2d1821d`, merged 2026-11-09):**
- `conditional_forwarding_test.rs` `test_routed_reverse_zone_beats_the_local_dns_server_for_private_ptrs` got NxDomain on main's coverage job, at `95617f9b` (2026-10-28) and again at `b7904e7b` (2026-11-08).
  - Cause: `UdpSocketPool` is a process static, but a tokio socket only works on the runtime that registered it. A `#[tokio::test]` whose fake upstream reused a finished test's ephemeral port got that test's parked socket. The send then failed with "A Tokio 1.x context was found, but it is being shutdown".
  - Fix: the pool is now keyed by `(runtime id, server)`. Before the fix it reproduced in 1 of 400 runs with `taskset -c 0`; after the fix, 0 of 2,000.
  - TCP never had the problem, because a dead pooled connection reconnects.
- `upstream_rcode_test.rs` `failover_moves_past_a_refusing_server` failed at `:208` on #372's coverage job (2026-11-07) and passed in the Test job. It spawns UDP fake upstreams on `127.0.0.1:0` under `#[tokio::test]`, so it was exposed to the same pool race. That the race caused this failure is inferred, not confirmed.
- `dns_transport_test.rs` `tcp_transport_reconnect_stays_within_the_query_timeout` took 637 ms against a 600 ms bound on #377's coverage job. The bound is now 2× the timeout, the least a broken reconnect costs.

**Fixed in #389 (`4882d489`, 2026-11-12), before merge:**
- `startup_filtering_live_test.rs` `test_a_restart_filters_from_its_first_answer_without_waiting_for_the_host` asserted that the first answer came less than 10 s after the spawn. It failed on the coverage job only, at 11.7 s. Tarpaulin's ptrace made the spawned binary take 9 s to log its first line, and the server answered 0.8 s after it opened its ports.
  - Fix: the test now checks that the list host had not served the list again when the first answer came. It times against an event, not the clock.
  - Repro: wrap the spawn in `sh -c 'sleep 11; exec "$0" "$@"'`. `strace -f` did not slow the start enough here.

**Fixed in #406 (`8e9eaf39`, 2026-11-23, before merge; merged as `13e76d27`):**
- api `config_update_api_tests.rs` `test_reload_keeps_the_running_config_when_the_file_fails_validation` got 200 instead of 500 on #406's Test job (2026-11-22), and passed locally.
  - Cause: the three api config test files named their temp config after `pid + SystemTime nanos`. Parallel tests in one process can read the same tick (Azure runners likely tick in 100 ns), so two tests shared a file and one saved a valid config over the other's invalid one. Inferred from the symptom; forcing a shared name reproduces the exact `200 vs 500` and 14 other failures.
  - Fix: `helpers::empty_config_file(prefix)` names the file after the pid and a process-wide `AtomicU64`. With the counter frozen (`load` instead of `fetch_add`), 15 tests fail; restored, 5 runs in a row passed.

**Why not fixed:** each open one showed up during work on another PR and was out of that PR's scope.

**Fixed in #435 (merged as `42c51346`, 2026-12-10):**
- `database_copy_test.rs` `test_copy_sqlite_to_postgres_and_back_round_trips` failed on #435's Test (PostgreSQL 15) job: `last_synced_at` read `…44.166000+00:00` from SQLite, `…44.166+00:00` from PostgreSQL.
  - Cause: `to_micros` only cut fractions past six digits. SQLite keeps chrono's nine; PostgreSQL keeps microseconds and chrono prints them back with 0/3/6 digits, so a timestamp whose microseconds fall on a whole millisecond (~1 in 1000) mismatched. A test-helper bug; both stores return valid RFC 3339.
  - Fix: every RFC 3339 timestamp in the compared text goes through `normalize` (parse, print with six fraction digits; jiff's `%.6f` since #443). The seed now syncs at `.166000123` and `.000000456` so the edge runs every time (`c1593c2a` was red on it); a PostgreSQL read shifted by 1 µs still fails the test.

**Fixed in #443 (`335cecd6`, squash-merged 2026-12-16 as `b94db72a`):**
- `query_log_hour_rollup_job_test.rs` `test_roll_up_waits_for_the_query_log_writer_instead_of_failing_busy` got `Ok(0)` instead of `Ok(1)`, always on an hour boundary: 18:00 UTC on 2026-10-28, 04:00 UTC on 11-08, 23:00 UTC on 11-09 (#385's full run) and 05:00 UTC on 12-05 (a `feat/postgres-backend` run).
  - Cause (found by a1ien, 2026-12-15): the run fell inside `CLOSE_LAG_SECS` (60 s) after the hour the migration stamped as the empty coverage `[H, H)`. The row's hour was still open, so the job gave the empty range back and returned `Ok(0)`, which is right by its own rule. The test, not the job, depended on the clock. Production cannot hit it on a fresh database, since the job's first tick is 300 s after start.
  - Fix: the test pins the coverage to `first_open_hour(now)` and logs its row in the hour before it (`:55-70`).
