# Build and test parallelism

On the host, cargo never gets every core, nor the CPU ahead of what the user is doing. Build jobs and test threads stay at half the logical CPUs, rounded up, and every build runs at the lowest priority, so the machine stays usable. Only CI uses every core at normal priority; CI runs with `CI` set (GitHub Actions sets `CI=true`).

- Prefer the `make` targets, run under `nice -n 19 ionice -c 3`: `nice -n 19 ionice -c 3 make ci`, and the same for `make test`, `make clippy`, `make bench` and `make test-postgres`. The Makefile already exports `CARGO_BUILD_JOBS` and `RUST_TEST_THREADS` at half, or at every core under `CI`.
- Any direct cargo command that compiles or runs tests (`build`, `test`, `clippy`, `bench`, `run`, `tarpaulin`) sets both variables itself and runs under the same priority. That includes the raw commands in `/pre-pr`, `/review-pr` and `/verify`:
  `CARGO_BUILD_JOBS=$(( ($(nproc) + 1) / 2 )) RUST_TEST_THREADS=$(( ($(nproc) + 1) / 2 )) nice -n 19 ionice -c 3 cargo test --workspace --all-features`
- `nice -n 19` is what keeps the desktop responsive: rustc, the linker and the test binaries inherit it. `ionice -c 3` (idle I/O) only acts under the BFQ disk scheduler; this host's disks run kyber, which ignores I/O priorities, so it does nothing until the scheduler changes. Neither needs root.
- On the host, never use `JOBS=all`, or a `-j` or `--test-threads` above half, unless the user asks for it.
- Concurrent builds share the same cores, and two at half already take them all. Run one build at a time, worktree agents included.
