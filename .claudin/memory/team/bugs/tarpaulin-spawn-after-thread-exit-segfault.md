---
name: tarpaulin-spawn-after-thread-exit-segfault
description: Coverage under ptrace — a server spawned right after test threads exit segfaults in __rust_alloc (#450); CI measures with LLVM since #457, where the trap is SIGKILL
type: project
paths:
  - crates/cli/tests/
  - tarpaulin.toml
---

**Since #457 (2026-12-28) CI measures with `engine = "Llvm"`, so what follows applies only to a run with `--engine Ptrace`.** Four full LLVM runs (two local, two on CI) passed with no abort. The LLVM trap is another one: a process writes its coverage when it exits, so a server stopped with SIGKILL counts for nothing. That hid 412 covered lines (85.59% instead of 87.27%) until the `Server` helper in `server_process/mod.rs` sent SIGTERM first when `LLVM_PROFILE_FILE` is set. The percentages of the two engines are not comparable: LLVM counts 24,523 lines, ptrace counted 26,730.

On the Code Coverage job (tarpaulin 0.37.4, ptrace, `follow-exec`), a `ferrous-dns` server that a test spawned **right after threads of the test process exited** died with SIGSEGV before writing its first log line. tarpaulin then aborted the whole run with `A segfault occurred while executing tests`. Test (Linux) passed the same commit. It surfaced on #450 (`upgrade_start_wal_live_test`, 2026-12-19). That test built its database with sqlx in-process, called `conn.close()` (which ends sqlx's connection thread), dropped a multi-thread tokio runtime (its workers exit), and then called `config.start()`.

**Signature:** a core dump of `target/debug/ferrous-dns` on the main thread inside `__rust_alloc` (the `mimalloc` `#[global_allocator]` shim, main.rs), at the same address every time and with an unwindable stack. `server exited with signal: 11 (SIGSEGV) … before serving:` and an empty log follow. Nothing of ours has run by then.

**Measured locally, the test run alone under tarpaulin:** as written, 6 of 6 crashed. With the runtime kept alive, 3 of 6. With a 1 s pause before the spawn, 0 of 6. The fix in #450, which keeps the connection open and idle and uses a current-thread runtime, gave 4 of 4 CI-like runs green, against 2 of 2 red for the old test.

**Two dead ends:**
- Building the database in a child test process (`current_exe`) moved the failure into tarpaulin itself: `Failed to init process … ESRCH`, 3 of 3 runs with `--test-threads=4`.
- With an explicit `--test-threads=4`, every server in that file crashed, T3's included. CI does not run that way: under ptrace, tarpaulin runs a binary's tests one at a time (alphabetical order, as the CI log shows), so reproduce without `--test-threads`.

**How to apply:** a live test that spawns the server must not let threads of its own process exit just before the spawn. Use `tokio::runtime::Builder::new_current_thread()`, keep sqlx connections open (idle) until the server is killed, and declare them before the `Server` so they drop after it. Reproduce with `cargo install cargo-tarpaulin --version <CI's>` and then `cargo tarpaulin --ignore-config -p ferrous-dns --test <file> --follow-exec --engine Ptrace --skip-clean --exclude-files '**/tests/**' --out Stdout`. A crashed run leaves stopped test processes behind: kill them by PID. Related: [[known-test-flakes]].
