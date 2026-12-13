---
name: upstream-nxdomain-spends-rrl-budget
description: Upstream NXDOMAINs spend the subnet NXDOMAIN budget and feed tunneling since #341
type: project
scope: dns, rate-limit, malware detection
impact: functional
paths:
  - crates/application/src/use_cases/dns/handle_dns_query.rs
---

**Decision:** an NXDOMAIN relayed from an upstream (`upstream_nxdomain && !local_dns`, `spends_nxdomain_budget` in `handle_dns_query.rs`) is charged to `rate_limit.nxdomain_per_second` and counts in the tunneling detector's `nxdomain_ratio`. Internal pools and `local_dns_server` are exempt through `local_dns`. The UDP fast path declines such a cached hit while `limits_nxdomain()`, because only `execute` can charge. PR #341 (`343d03bc`, merged 2026-10-27, issue #322).

**Why:** until #305 (2026-10-23) the query log recorded upstream NXDOMAIN and NODATA as NOERROR (old rows keep it), and until #341 only the local path's NXDOMAINs reached the RRL budget and the tunneling ratio. A flood of random names against an upstream escaped both. Charging them changes what gets refused, so it got its own live A/B (shipped `[dns.rate_limit]`: /24, 50/s, slip 2; fake NXDOMAIN upstream; 2026-10-26):
- 300 unique names at full speed: main answered 300 NXDOMAIN; the branch 105, then 98 TC + 97 REFUSED.
- 20 NXDOMAIN/s for 30 s: 600 NXDOMAIN on both, so a legitimate rate stays under the budget.

**What changes for a teammate:**
- The tunneling `nxdomain_ratio` signal (weight 0.10) fires now. Random TXT names under one apex at 10/s score 0.70 and get the apex blocked after about 51 queries (main scored 0.60). DNSBL-style lookups, many unique NXDOMAIN TXT names under one apex, can reach the threshold: suspect this first for a DNSBL false positive.
- A cached non-address upstream NXDOMAIN leaves the fast path while the NXDOMAIN budget is on, so it also spends a general token.
- Gaps left out of #341, still in the code on 2026-12-12 and unfiled: the Safe Search rewrite branch (`cname_for` in `execute`) never charges an upstream NXDOMAIN for the rewritten name, and hits served by `try_cache` emit no tunneling event.
- Any other upstream rcode is `DomainError::UpstreamServerFailure` (`load_balancer/query.rs`), so pools fail over and nothing caches it (#282, 2026-10-12).
- Over-budget stream queries are REFUSED, never slipped: [[rate-limit-stream-budget]].

**Rejected:** charging the budget inside the query-log fix #305. That PR changed reporting only; changing what gets refused waited for the load test above.

**Evidence:** issues #244, #322 and #339; PRs #282, #305 (red tests `53ab8a57`, `b98f5dcd`), #341 (red `89a42108`, fix `c3c8727f`; internal-pool review fix red `e9d06beb`, fix `013a839e`); regression tests `crates/application/tests/rate_limit_nxdomain_test.rs`, `tunneling_test.rs` and `crates/infrastructure/tests/rate_limit_upstream_nxdomain_test.rs`.
