---
name: service-rules-and-firefox-canary
description: Issue 336 — service ||x^ covers subdomains (startup re-sync, CDN apexes exact); mozilla_canary NXDOMAIN
type: project
scope: block-filter, service catalog, dns, config
impact: functional
---

**Decisions (Viudes, 2026-12-12, branch `feat/encrypted-dns-bypass`, issue #336):**
- **Catalog rules mean what AdGuard and our blocklists mean.** `normalize_rule` (`service_catalog/mod.rs`) maps `||x^` to `x` + `*.x`, `||*.x^` to `*.x`, `|x^` to `x`, and `$dnsrewrite=NXDOMAIN` to its base rule (answered per `block_mode`). `$denyallow`, `$dnstype`, a `*` inside a label and regexes stay skipped. Before, every service blocked only its exact names (`www.youtube.com` got through) and iCloud Private Relay matched nothing.
- **Existing blocks are re-synced at startup, once per catalog change.** A block copies its rows when it is made. So `SyncBlockedServicesUseCase` runs in `Repositories::new`, after custom services load and before `BlockFilterEngine::start`.
  - Each block records an FNV-1a digest of the rows it last wrote, in `blocked_services.rules_fingerprint`. Block, custom-service edit and sync all write it, after the rows.
  - A start rewrites only the blocks whose digest differs from what the catalog now gives. Service rows are editable in Managed Domains (toggle, edit, delete, regroup), and comparing stored rows instead undid those edits at every start. The review round on 12-12 found that.
  - Blocks from before the column have no digest, so the first start rewrites them once; the upgrade note says so. This changes what an upgraded install blocks. Viudes accepted that as the fix of a promise the block always made.
- **Shared CDN, hosting and mail apexes stay exact.** These are `|cloudfront.net^`, `|cloudflare.net^`, `|pages.dev^`, `|workers.dev^`, plus Amazon's Elastic Beanstalk, Amplify, Global Accelerator, SES, `awsapps.*` and AWS China names. CNAME cloaking checks CNAME targets against managed denies, so `*.cloudfront.net` would block every site behind CloudFront. Check any new catalog rule on a platform apex whose subdomains are other people's sites or mail the same way.
- **Custom services keep their typed semantics.** A name is exact and `*.x` covers subdomains, as in Managed Domains and the form's placeholder. An unvalidated `*x` keeps the old meaning `*.x` (`composite.rs` `custom_domain`).
- **`[dns] mozilla_canary`** answers `use-application-dns.net` NXDOMAIN while the global blocking toggle is on.
  - It runs ahead of `block_filter.check` and in `cache_gate`. A blocklist naming the canary would otherwise answer `0.0.0.0` under `null_ip`, which Firefox reads as an answer.
  - It is logged as `BlockSource::SpecialDomain` (Pi-hole `SPECIAL_DOMAIN`).
  - Its serde default is `false` and the shipped `ferrous-dns.toml` sets it `true`. That follows [[upgrades-keep-existing-behaviour]], whereas the issue had said "default on".
- **Upstream host names vs the Public DNS resolvers service:** a test plus docs, no guard. A host that resolves through Ferrous itself without `local_dns_server` can get its own upstream name blocked; that is documented in `block-services.md#encrypted-dns-bypass`.

**Rejected:**
- Leaving the subdomain bug to a follow-up and listing `||*.x^` by hand in the new service.
- AdGuard parity on CDN apexes, and taking service rows out of CNAME cloaking (a wider engine change).
- Answering iCloud Private Relay NXDOMAIN as a special domain. It is a follow-up; the rules now answer per `block_mode`.
- A guard that exempts upstream host names from the filter.

**Evidence:**
- Plan: `.claudin/plans/dreamy-doodling-shore.md`.
- Branch commits: `216b3543` (red), `43455d86` (fix), `9bccacfe` (canary), `a5e2ce80` (service), `d13b8fba` (docs), `0cd54654` (audit gaps).
- Review round: red `8c720f28`, then `cc147ee8` (Amazon apexes), `baa42ae6` (digest), `f0e51c3c` (custom `*x`).
- A live main × branch run on 2026-12-12: main blocked `youtube.com` only. The branch's first start rewrote 2 services (179 → 358 rows) and blocked `www.youtube.com` and `mask.icloud.com`. The second start rewrote nothing.
