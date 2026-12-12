---
name: alpine-undefined-dotted-binding-disables
description: `:disabled="map[x.id]"` → undefined → "" → disabled; every Block Services switch, v1.0.0 → #434
type: project
paths: web/static/block-services.html
---

**Symptom:** on Block Services, all 7 Safe Search switches and every catalog switch (136) rendered disabled on load. Safe Search could not be turned on from the dashboard at all; catalog services still toggled because the card `div` has its own `@click`.

**Cause:** Alpine 3.13.5's x-bind handler runs `a===void 0&&typeof n=="string"&&n.match(/\./)&&(a="")` (`vendor/alpinejs-3.13.5.min.js`). Only `null`, `undefined` and `false` remove a boolean attribute, so `""` sets `disabled`. `:disabled="ssToggling[engine.id]"` and `:disabled="toggling[svc.id]"` read keys that stay `undefined` until the first toggle. The same expression without a dot (`t['a']`) stays `undefined` and is harmless.

**Origin:** #391 (`1dc49a96`, 2026-11-15) replaced the old `:style="toggling[svc.id] ? … : ''"` (a ternary, never undefined) with the raw lookups. Shipped in v1.0.0 and v1.0.1.

**Fix pattern:** bind something that is always a boolean: a helper returning `!!map[id]` (`serviceBusy`, `ssBusy` in `block-services.js`), `!!map[id]`, or a comparison. On 2026-12-09 every other boolean-attribute binding with a dot in `web/static/*.html` (22 of them) evaluated to a boolean or `null`.

**Status:** fixed by PR #434 (a1ien), open on 2026-12-09, verified live main × branch. Its `web/tests/block-services-switches.test.cjs` guards only these two bindings.

Related: [[alpine-string-style-replaces-inline-style]], [[alpine-xshow-drops-inline-display]].
