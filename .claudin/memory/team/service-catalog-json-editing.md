---
name: service-catalog-json-editing
description: catalog.json is one 230 KB line Read refuses — inspect with jq, edit by count-checked replace
type: project
paths: crates/infrastructure/src/service_catalog/catalog.json
---

`crates/infrastructure/src/service_catalog/catalog.json` holds every built-in service on a single line of about 230 KB, with the icons inline as SVG strings. The Read tool refuses it (about 155k tokens), so Edit and Patch can't touch it. Re-serializing it with `jq` rewrites the escapes and makes a noisy diff.

**Recipe (2026-12-12, #436):**
- **Inspect with jq.** For example `jq -r '.[] | select(.id=="amazon") | .rules[]'`, or list every rule whose apex is a shared platform across all services.
- **Edit with a small Python script in the session scratchpad, run with `python3 -I`.** It replaces exact quoted substrings such as `"||cloudfront.net^"`, exits unless each one matches exactly once, and writes the text back untouched otherwise. To add a service, `json.dumps(service, separators=(",", ":"), ensure_ascii=False)` matches the file's style; insert it before a neighbour's `{"id":"…",` to keep ids roughly sorted.
- **Review the change** with `git diff --word-diff=porcelain --word-diff-regex='"[^"]*"'`.
- **Check the file still parses** with `jq length`.

**What the tests enforce:**
- `service_catalog_tests.rs` fails on a duplicate id.
- It also fails on any rule the normalizer drops other than the known inexpressible forms (`$denyallow`, `$dnstype`, a mid-label `*`, a regex), so a typo or a new modifier can't ship inert.
- Any rule on an apex whose subdomains are other people's sites or mail must be exact `|x^`, because CNAME cloaking checks CNAME targets against service rows. The reasons are in [[service-rules-and-firefox-canary]].
- A changed rule reaches existing blocks at the next start through the per-block digest.
