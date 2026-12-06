---
name: query-log-domain-column-collapse
description: Issue #235 — the Query Log DOMAIN column shrank to 0px on 1025–1306px-wide windows because column breakpoints ignored the 260px sidebar; fixed with container queries, and the rule for adding a column
type: project
paths: web/static/queries.css, web/static/queries.html, web/static/cache-control.css, web/static/cache-control.html
---

**Symptom:** on laptop-sized windows at 100% zoom the Query Log's DOMAIN column
disappears — the "DOMAIN" header overprints "TYPE" and only the record type is visible
(issue #235, reported 2026-09-22). Zooming the browser out to 80% "fixes" it.

**Where:** `web/static/queries.css` — `table-layout: fixed` with eight fixed-width columns
summing 964px (TIME 120, TYPE 70, PROTOCOL 104, CLIENT 130, SOURCE 200, ANSWER 150,
RESPONSE TIME 110, ACTION 80). DOMAIN is the only flexible column and gets the remainder.
On desktop (≥1025px) the table has `viewport − 342px` (sidebar 260 + `main` padding 48 +
card padding/border 34), so **DOMAIN = viewport − 1306px**, while the column-hiding
`@media` breakpoints (1100/900/820/700/640) compare against the whole viewport.
Crept in with PR #191 (ANSWER, +110px) and PR #205 (PROTOCOL, +104px, shipped in v0.9.13):
at 1280px DOMAIN went 188 → 78 → 0px.

**Repro:** measured on 2026-09-23 against a debug build — 1280x800: 0px plus horizontal
scroll; 1366x768: 60px (one letter); 1440: 134px; 1100 and 1025: 0px.

**Status:** fixed on 2026-09-23 on branch `fix/query-log-domain-column` (commit
4111b78, PR #237 opened the same day). Both the Query Log and the Cache Control table (a copy of
the same pattern) now hide columns with container queries on `.table-card`
(`container-type: inline-size`) instead of viewport `@media` rules. Each threshold is the
visible fixed widths + 220px, the agreed DOMAIN floor. Query Log: RT below 1184, ANSWER
below 1074, TYPE+PROTOCOL below 924, ACTION below 750, phone rules below 670. Cache
Control: HIT below 830, ANSWER below 760, TYPE below 610, phone rules below 560 (the
table's `min-width`), ACTION below 540. The accepted cost is RESPONSE TIME hiding at
1440 and TYPE/PROTOCOL at 1092–1265. There is no automated test because `web/` has no
harness; the PR carries a before/after width table instead.

**When adding a column** to either table, raise every threshold below it by the new
column's width, or DOMAIN loses its 220px floor again. That is how #191 and #205
caused this bug.

**Since PR #377 (`b2d1821d`, merged 2026-11-09)** the Query Log has TIME at 100px and CLIENT at 150px, so
the fixed sum is still 964 and the thresholds above did not move. A `min-width: 1254px`
container rule widens CLIENT to 220px (964 + 70 + 220). Widening any column above the
1184px step means raising that 1254 too.

**Since PR #391 (`1dc49a96`, merged 2026-11-15; measured on its branch 2026-11-14):**
- SOURCE is 220px and RESPONSE TIME 90px. The fixed sum is still 964, so RT still hides below 1184 and CLIENT still widens at 1254.
- SOURCE stays visible below RT's step, so every lower threshold rose by 20: ANSWER below 1094, TYPE+PROTOCOL below 944, ACTION below 770, phone rules below 690.
- `main` padding is 14px on every side, set in `shared.css`. The card's padding is the shared `.card` 24px (it was queries.css's 16px until the 2026-11-14 standardization). On desktop the container is therefore `viewport − 338px`, so every column threshold fires at a viewport 16px wider than with the old 16px card padding. The thresholds themselves are unchanged: they measure the container, not the viewport.
- ACTION stays 80px: the Block/Allow icon plus a ⋯ menu button, 24px each.
- PR #424 (open on 2026-12-02, response-time sort) widens RESPONSE TIME to 110px and moves the first two steps to 1203 and 1274. The lower steps come once RT is hidden, so they stay. Update the numbers above when it merges.

Related: [[mobile-layout-overflow]].
