---
paths: web/**
---

# Web conventions — web/static

## Page structure

- One page = one triple `page.html` + `page.css` + `page.js`, all loading `shared.css`/`shared.js`. To add a page you also register it in `crates/cli/src/server/web.rs` (assets are `include_str!`'d — see the web-architecture rule).
- Each page's JS defines a single `app()` factory returning the Alpine state object; `<body x-data="app()" x-init="init()">`. Keep all state on that object; `init()` starts with `await checkAuth()` and then loads data. (Exception: `stats.js` uses `statsApp()` — when editing an existing page, match its own pattern rather than renaming.)
- Page-specific styles go in the page's own CSS; use the shared design tokens (`var(--...)`, `.card`, `.status-box`) from `shared.css` instead of hardcoding colors/sizes.

## API calls

- Use `apiFetch()` from `shared.js` when the endpoint accepts the API key; plain `fetch(\`${API_BASE}/...\`)` otherwise (cookie session covers it). Canonical pattern (`clients.js:38-45`): `const res = await fetch(...); if (res.ok) this.items = (await res.json()).data;` inside try/catch. A paged list answers `{data, total, limit, offset}` (see `docs/api.md` § Pagination); a short list is a bare array, read with `await res.json()`.
- Never hardcode the base URL — always `${API_BASE}`.

## Rendering & safety

- Render with `x-text` (auto-escapes). `x-html` only with `escapeHtml()` — see the one allowed example in `queries.html:202` + `queries.js:157-161`. Never `innerHTML` with server/user data.
- Tables/lists: `<template x-for>` (see `clients.html:195-246`). Forms are inline `x-show` panels, not modals; errors surface via `alert()` or inline messages — match the page you're editing. (Exception: `queries.html:220-221` has an `x-ref="modal"` details modal — legacy pattern; extend it there but don't replicate it elsewhere.)
- After mutating the DOM outside Alpine's rendering, call the Lucide refresh helper so icons render.

## Localization

- Every visible string goes through `t("English text")`, and a count-dependent one through `tn(singular, plural, count)`; the English is the lookup key and the fallback. Static HTML keeps the English as content and adds `x-text="t(&quot;…&quot;)"`; `title`/`placeholder`/`aria-label` keep the static attribute and add a binding beside it. Text next to child elements (`<code>`, `<a>`) goes in its own `<span x-text>`, since `x-text` replaces the children. Prefer one key with placeholders (`t("Showing {from}–{to} of {total}", {…})`) over fragments: word order differs between languages.
- A new key needs an entry in every catalog in `web/static/i18n/`: `web/tests/i18n.test.cjs` fails on a literal lookup missing from one, and on catalogs whose key sets differ.
- Never translate what reaches the API or config, a value compared in logic, user data or server error text — translate where it is displayed (`t(strategy)`, `t("Failed: ") + await res.text()`). A value the server sends and the UI shows (service categories, rule kinds, success messages) gets a catalog entry under its exact text.
- Numbers and dates go through `FerrousI18n.number`/`decimal`/`date` or `toLocaleString(FerrousI18n.formatLocale(), …)`, never `toFixed` or `toLocaleString(undefined)`.
- Every admin page loads `/static/i18n/catalogs.js`, then `/static/i18n.js`, after `/ferrous-config.js` and before `shared.js`. A page test that runs page code in a `vm` context needs `t` in that context.

## Don't

- Don't add a bundler, npm or framework — Alpine on plain HTML is the architecture.
- Don't load anything from a CDN or other external host — the UI must work offline (#271). A new third-party file goes in `web/static/vendor/` under a versioned name, with a `VENDOR_FILES` row in `crates/cli/src/server/web.rs` and a row in `vendor/README.md`.
- Don't use Tailwind utility classes — only its Preflight reset ships, so they style nothing.
- Don't add a second state object or global mutable variables outside `app()`.
- Don't bypass `checkAuth()` / `apiFetch()` with hand-rolled auth logic.
