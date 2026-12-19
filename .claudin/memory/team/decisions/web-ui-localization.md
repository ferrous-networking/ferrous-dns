---
name: web-ui-localization
description: Admin UI i18n — per-language catalogs in one script, language+script match, English formats unchanged
type: project
scope: web UI localization (web/static/i18n.js, web/static/i18n/, web.rs i18n_catalogs!)
impact: structural
paths: web/static/i18n.js, web/static/i18n/*
---

**Decision:** the admin UI is localized client-side. English is the source text and the lookup key; every other language is one self-registering catalog in `web/static/i18n/<BCP 47 tag>.js`. `web.rs` concatenates them at compile time (`i18n_catalogs!`) into `/static/i18n/catalogs.js`, which every page loads before `i18n.js`. Built on `feat/web-i18n` (2026-12-18) by merging Lib-LOCALE's PR #373 (French) over main with its commits intact, then adding Simplified Chinese for issue #446.

**Why:**
- **One script for all catalogs.** A page needs its catalog before Alpine starts, and the choice lives in `localStorage`, which the server never sees. Loading only the active catalog takes `document.write` or a synchronous XHR; a script per language means a `<script>` line on 13 pages per new language. The bundle costs every page all catalogs (~100 KB raw each, gzipped by `CompressionLayer`).
- **Language + script matching** (`Intl.Locale(tag).maximize()`): base-language matching would hand `zh-TW` Simplified Chinese. A bare `zh` still gets it, since CLDR reads `zh` as `zh-Hans`.
- **English formats with the browser default** (`formatLocale()` is `undefined`): picking the regional English from `navigator.languages` gave pt-BR and de-DE browsers, which list en-US as a fallback, a 12-hour clock. That was the #373 review's blocker, and it keeps English installs unchanged ([[upgrades-keep-existing-behaviour]]).

**What changes for a teammate:**
- A PR that adds a visible string adds it to **every** catalog: `web/tests/i18n.test.cjs` fails when a literal `t()`/`tn()` key is missing from one, or when the catalogs' key sets differ (the #373 policy, kept). Machine translation is fine as a start; say so in the PR.
- There is no "unused key" check: some keys arrive as server values (service categories, rule kinds, success messages) and never appear as literals. Remove a key by hand when its text leaves the UI.
- A new language is a catalog file plus one `i18n_catalogs!` row; the selectors (login, Settings → Appearance) list whatever is registered. The string rules are in `.claudin/rules/web.md` § Localization.
- A page test that runs page code in a `vm` context needs `t` (and `showToast` where used) in that context.

**Rejected:**
- A server-side locale (cookie + `Accept-Language`): duplicates the detection in Rust and needs `Vary: Cookie` on static files.
- JSON catalogs wrapped by `web.rs`: the language list would live in two places (Rust and the test harness).
- A CI job of its own for the i18n test: `web/tests/*.test.cjs` already runs in the Test job.

**Evidence:** the `formatLocale` red test (`dbbdc246`) and its fix (`b103ca84`); the merge commit `23651936` says how the 21 conflicting files were resolved.
