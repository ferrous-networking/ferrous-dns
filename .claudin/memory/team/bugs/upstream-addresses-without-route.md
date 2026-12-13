---
name: upstream-addresses-without-route
description: https/h3 per-IP health rows copy one per-URL probe; h3 dials only its first address (open)
type: project
paths:
  - crates/infrastructure/src/dns/transport/route.rs
  - crates/infrastructure/src/dns/load_balancer/health.rs
  - crates/infrastructure/src/dns/load_balancer/upstream_health_adapter.rs
  - crates/infrastructure/src/dns/transport/h3.rs
  - web/static/shared.js
---

**Symptom:** an https or h3 upstream that resolves to several addresses shows one health row per address, but every row carries the same status, latency and error. The checker probes once per URL, and `expand_endpoint_health` (`upstream_health_adapter.rs`) copies that result onto each address, so one address's failure cannot be told from another's. Only a no-route address reads differently. For h3, `resolve_addr` (`transport/h3.rs`) dials only `resolved_addrs.first()`, and the connection pool is keyed by `host:port`, so the other addresses are never used.

**Status:** open and unfiled; Viudes chose not to file it when PR #406 merged (2026-11-23).

**Context, the fixed part (issue #402):** on a host or container without IPv6, hostname upstreams showed Partial forever, because their AAAA addresses failed `connect()` every 30 s. `kernel_has_ipv6()` (bind_address "auto") cannot tell: Docker creates AF_INET6 sockets fine. PR #406 (`13e76d27`) fixed it:
- `transport::route::has_route` connects a UDP socket (nothing is sent). Only `EAFNOSUPPORT` (socket), `EADDRNOTAVAIL`, `ENETUNREACH` and `EHOSTUNREACH` mean no route; other errors count as a route.
- `HealthChecker::check_server` probes each address of `DnsProtocol::addresses()` first. If none has a route, the result is `ServerStatus::NoRoute`: out of rotation at once, with no threshold, nothing sent, one `info!`. When the route is back, the server resets to `Unknown`. For https/h3 (one protocol, many addresses) the unroutable ones go in `ServerHealth.unroutable` for display. `with_route_probe` is the test seam.
- API: `no_route: bool` per `resolved` entry. It is a new field, not a new status value, because `docs/api.md` only promises new fields for v1. The row keeps `status: "Unhealthy"`. The aggregate ignores no-route rows; with none left, it is Unhealthy.
- UI: grey "No route" badge, a line under the server, and a `.notice-info` at the top of the card, on Dashboard and Settings.

**Rejected in #406:** filtering at resolution time (a `skipped` list through the resolver, `ServerGroup`, the refresh compare and the API, and IPv6 coming back only at the next hostname refresh, up to 1 h); a `NoRoute` status value in the API.

**Testing a no-IPv6 host without root:** `crates/cli/tests/upstream_no_route_live_test.rs` runs the binary under the seccomp no-IPv6 filter (`start_without_ipv6`) with a FakeUpstream as both router and upstream. Live: a host binary mounted into `archlinux:latest` on Docker's default bridge (glibc matches the host).

Related: [[upstream-hostname-startup-only-resolution]], [[bind-address-auto-dual-stack]].
