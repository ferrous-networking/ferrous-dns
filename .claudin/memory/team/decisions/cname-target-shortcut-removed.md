---
name: cname-target-shortcut-removed
description: PR #354 removed the CNAME-target cache shortcut — it overrode names other mechanisms own
type: project
scope: cache
impact: rejected
paths:
  - crates/infrastructure/src/dns/resolver/cache_layer.rs
  - crates/infrastructure/tests/cache_cname_target_test.rs
---

**Decision:** the resolver does not cache an upstream answer under the name of its CNAME chain's target. PR #354 (`975e562e`, merged 2026-11-01, closes #325) removed that shortcut instead of repairing it.

**Why:** the shortcut had never worked. `ResponseParser` kept hickory's trailing dot on chain names (`lb.cdn.example.`), so no cache key matched, and CNAME cloaking never matched a rule on a real answer either. Once #354 normalized chain names (`normalize_wire_name` in `cache/key.rs`), the shortcut would have started writing a public upstream's answer under the target's own name in the shared view. That overrides a name another mechanism owns: a conditional pool's domain for every client, a wildcard local record, a `local_domain` name.

**What changes for a teammate:**
- Don't bring the shortcut back without a guard that consults every owner of a name. `cache_cname_target_test.rs` pins the removal (`should_not_repoint_a_name_a_conditional_pool_answers`, `should_not_override_a_wildcard_local_record`, `should_not_answer_a_local_domain_name_from_a_public_chain`).
- Test chain handling against a real wire answer: `Answer::Cname` in `crates/infrastructure/tests/support/upstream.rs` puts the trailing dot on the wire. Mock chains written without the dot are how the bug hid.
- The chain is cached with the answer (`cname_chain` in `cache/data.rs`), and cached hits re-check it per group, so a reload, the chain's TTL or another group's cached copy cannot serve a cloaked alias unchecked.

**Rejected:** keeping the shortcut behind a per-owner guard — every owner of a name would have to be consulted, and one that is missed silently repoints the name.

**Evidence:** PR #354 and issue #325; the Query Log "CNAME Cloaking" label came with PR #361 (`8d32dcb4`, 2026-11-04).
