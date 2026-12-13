---
name: web-layout-overflow-check
description: How to check a web UI change for sideways overflow — widths, real data, box diff, column steps
type: project
paths: web/static/shared.css, web/static/queries.css, web/static/cache-control.css
---

The recipe from the mobile-layout fix (PR #309, `7537fadf`, 2026-10-24: 149 of 270 views overflowed on `main` before it) and the PR #424 review (2026-12-02).

- **Widths:** audit every page and every tab for horizontal overflow at 320, 360, 375, 390, 412, 768, 800, 900, 1024 and 1920px.
- **Real-looking data:** audit again with long domain names, nine-digit cache counts and a DNS Filter Test result. The empty-state audit missed the cache tiles and the Test table.
- **No desktop regressions:** compare against `main` box by box (cards, tables, th, tabs, inputs, buttons) at 1920, 1440, 1280, 1100 and 1025px. Seed both instances identically and send no DNS queries before comparing: client tracking reorders the Clients rows, which reads as a layout change.
- **One headed pass:** desktop scrollbars take 15px that headless overlay scrollbars don't. That pass caught a tab-scroll timing bug.
- **Read computed widths, not the stylesheet.** `shared.css` has `.filter-bar .input { width: auto }`, which outranks a one-class rule in a page's CSS. Give a filter input its width with at least `.filter-bar .input.<class>`; #424's `.response-filter` overflowed at 320 and 375px until it did.
- **Attribute an overflow** by setting `display: none` on the suspects and re-running the audit. On #424, hiding its two new filter items took the 320px page's `scrollWidth` from 338 back to 305, the client width.
- **Table columns:** the Query Log and Cache Control tables hide columns with container queries on `.table-card`; each threshold is the visible fixed widths + 220px for DOMAIN (the comment in `queries.css`). Adding or widening a column means raising every threshold below it, and on the Query Log the CLIENT `min-width` step too. Viewport `@media` breakpoints ignored the 260px sidebar and collapsed DOMAIN to 0px at 1025–1306px (issue #235, fixed by PR #237); PRs #191 and #205 caused it by adding columns.

Related: [[alpine-xshow-drops-inline-display]], [[runtime-live-ui-session]], [[docs-screenshot-recipe]].
