---
name: block-filter-engine-new-returns-before-build
description: Tests: BlockFilterEngine::new returns mid first build — reload() before check() or rows read Allow
type: project
paths: crates/infrastructure/src/dns/block_filter/engine.rs, crates/infrastructure/tests
---

**Symptom:** a test seeds `managed_domains` or `blocked_services`, then builds `BlockFilterEngine::new(stores.block_filter, …)`. Then `engine.check(name, group)` returns `Allow` for a name the rows clearly block. This happens on some runs or on every run, depending on timing.

**Cause:** `BlockFilterEngine::new` is `start` without a list cache. It returns while the first build is still compiling in the background (doc comment on `new`, `engine.rs`). In production that is fine, because `Repositories::new` keeps every listener closed until the `StartupBuild` handle says the build ended. A test has no such gate. A check made before the build ends reads the empty index.

**How to apply:**
- Call `engine.reload().await` after `new` when the rows already exist. `engine_over` in `crates/infrastructure/tests/blocked_service_rules_test.rs` does this.
- Alternatively, create the engine first and seed through a use case that reloads it, as `BlockServiceUseCase` does. `block_filter_disabled_group_test.rs` seeds rows and then calls `reload()` before its checks.
- Found 2026-12-12 on #436: a startup-sync test failed with `Allow` for `www.youtube.com` until the reload was added.
