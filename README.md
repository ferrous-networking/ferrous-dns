<div align="center">

<img src="logo.png" alt="Ferrous DNS" width="80" height="80"/>

# Ferrous DNS

**High-performance DNS server with network-wide ad-blocking, written in Rust**

[![CI](https://github.com/ferrous-networking/ferrous-dns/actions/workflows/ci.yml/badge.svg)](https://github.com/ferrous-networking/ferrous-dns/actions/workflows/ci.yml)
[![GitHub release](https://img.shields.io/github/v/release/ferrous-networking/ferrous-dns)](https://github.com/ferrous-networking/ferrous-dns/releases)
[![Docker Pulls](https://img.shields.io/docker/pulls/ferrousnetworking/ferrous-dns?logo=docker)](https://hub.docker.com/r/ferrousnetworking/ferrous-dns)
[![Code size](https://img.shields.io/github/languages/code-size/ferrous-networking/ferrous-dns?logo=rust)](https://github.com/ferrous-networking/ferrous-dns)
[![Coverage](https://codecov.io/gh/ferrous-networking/ferrous-dns/branch/main/graph/badge.svg)](https://codecov.io/gh/ferrous-networking/ferrous-dns)
[![License: MIT / Apache 2.0](https://img.shields.io/badge/License-MIT%20%2F%20Apache%202.0-blue.svg)](https://github.com/ferrous-networking/ferrous-dns#license)

[Documentation](https://ferrous-networking.github.io/ferrous-dns/) • [Quick Start](https://ferrous-networking.github.io/ferrous-dns/getting-started/quick-start/) • [Configuration](https://ferrous-networking.github.io/ferrous-dns/configuration/) • [Benchmarks](https://ferrous-networking.github.io/ferrous-dns/performance/benchmarks/) • [Roadmap](https://github.com/ferrous-networking/ferrous-dns/milestones)

</div>

---

## Documentation

Full documentation is available at **[ferrous-networking.github.io/ferrous-dns](https://ferrous-networking.github.io/ferrous-dns/)**.

## Performance

The benchmark runs three scenarios against a 410,000-name working set, and all three are published — including the query log result, which is the one that still costs.

**Resolving from cache, blocking off** — at **847,711 queries/second** (median of 3 runs, 8-core cpuset) ferrous-dns delivers throughput in the same tier as the resolvers written in C and C++, while running a full feature stack (DNS server, REST API, Web UI, SQLite query log, blocking engine) in a single process, which those resolvers do not have. Against the feature-comparable ad-blocking servers the gap is an order of magnitude: **9.9x Blocky**, **7.2x AdGuard Home**, **43x Pi-hole**.

**With a 1,000,000-rule blocklist enabled, throughput holds at 834,485 q/s** — blocking costs 1.6%, and ferrous-dns runs **7.5x AdGuard Home** (111,238) and **8.5x Blocky** (97,947) on the identical rule set.

**Turning the query log on is what costs.** Throughput falls to **262,298 q/s**, 69% below blocking alone, and the log is not lossless: this run dropped 144,447 entries. The producer uses a non-blocking send on a bounded channel and discards rows when that channel is full, so the number above is the cost of logging *what fit*, not of logging everything.

> Read the median, not a single run: run-to-run variance on this host is ~10–15%. Numbers come from a `RUSTFLAGS="-C target-cpu=native"` build; the published Docker image is generic and will measure lower on the same hardware.

[Full benchmark report](https://ferrous-networking.github.io/ferrous-dns/performance/benchmarks/)

---

## Installation

### Docker

```bash
docker run -d \
  --name ferrous-dns \
  --restart always \
  --network host \
  --user 1000:1000 \
  -e FERROUS_CONFIG=/data/config/ferrous-dns.toml \
  -e FERROUS_DNS_PORT=53 \
  -e FERROUS_WEB_PORT=8080 \
  -e FERROUS_LOG_LEVEL=info \
  -e TZ=America/Sao_Paulo \
  --dns 10.0.0.1 \
  --cap-add NET_BIND_SERVICE \
  ferrousnetworking/ferrous-dns:latest
```

Access the dashboard at `http://localhost:8080`

See [full installation guide](https://ferrous-networking.github.io/ferrous-dns/getting-started/installation/) for Docker Compose, build from source, and Raspberry Pi setup.

Running it for a network that depends on it? [Running in Production](https://ferrous-networking.github.io/ferrous-dns/operations/) covers a systemd service, backups, sizing, monitoring, the dashboard behind a reverse proxy, and a second resolver.

### Docker Compose

```yaml
services:
  ferrous-dns:
    image: ferrousnetworking/ferrous-dns:latest
    container_name: ferrous-dns
    restart: always
    network_mode: host
    user: "1000:1000"
    environment:
      - FERROUS_CONFIG=/data/config/ferrous-dns.toml
      - FERROUS_DNS_PORT=53
      - FERROUS_WEB_PORT=8080
      - FERROUS_LOG_LEVEL=info
      - TZ=America/Sao_Paulo
    dns:
      - 10.0.0.1
    cap_add:
      - NET_BIND_SERVICE
    volumes:
      - ferrous-data:/data/

volumes:
  ferrous-data:
```

```bash
docker compose up -d
```

### Build from Source

```bash
git clone https://github.com/ferrous-networking/ferrous-dns.git
cd ferrous-dns
cargo build --release
./target/release/ferrous-dns --config ferrous-dns.toml
```

### Configuration

See the [full configuration reference](https://ferrous-networking.github.io/ferrous-dns/configuration/) for all options.

#### Environment Variables

| Variable              | Default                               | Description                         |
|:----------------------|:--------------------------------------|:------------------------------------|
| `FERROUS_CONFIG`      | —                                     | Path to TOML config file (optional) |
| `FERROUS_DNS_PORT`    | `53`                                  | DNS server port                     |
| `FERROUS_WEB_PORT`    | `8080`                                | Web dashboard port                  |
| `FERROUS_BIND_ADDRESS`| —                                     | Bind address; when unset, the config file decides (`auto`: IPv4 and IPv6). `0.0.0.0` is ignored: for IPv4 only, set `bind_address = "0.0.0.0"` in the config file |
| `FERROUS_DATABASE`    | —                                     | SQLite database path. When unset, `[database] path` applies (`/data/ferrous-dns.db` in the Docker image) |
| `FERROUS_POSTGRES_DATABASE_PASSWORD` | —                       | PostgreSQL password, with `[database] backend = "postgres"` ([PostgreSQL](https://ferrous-networking.github.io/ferrous-dns/configuration/database/#postgresql)) |
| `FERROUS_LOG_LEVEL`   | `info`                                | Log level: debug, info, warn, error |

> **mDNS client names** (`mdns_enabled`, off by default) listens on UDP **5353** for multicast announcements and names clients after the host name their device announces. It requires host networking (`network_mode: host`) — multicast does not traverse Docker bridge port mapping.

---

## Features

**Performance** — [Cache docs](https://ferrous-networking.github.io/ferrous-dns/configuration/cache/)
- [L1/L2 hierarchical cache](https://ferrous-networking.github.io/ferrous-dns/configuration/cache/) — thread-local lock-free L1 + sharded DashMap L2 with LFUK eviction and Bloom filter for negative lookups
- In-flight coalescing — deduplicates concurrent queries for the same domain to a single upstream request
- Single binary — DNS server, REST API, Web UI, and SQLite query log in one process; no extra dependencies. PostgreSQL is optional, for a large query log

**Dashboard** — [Dashboard docs](https://ferrous-networking.github.io/ferrous-dns/features/dashboard/)
- Real-time query log with block/allow actions
- Query rate, blocked queries, top domains, top clients
- Upstream latency graphs and health status
- Dark mode, built with Alpine.js; every asset is embedded in the binary, so the dashboard works without internet access

**Encrypted DNS** — [Encrypted DNS docs](https://ferrous-networking.github.io/ferrous-dns/features/encrypted-dns/)
- Upstream: plain UDP, [DoH](https://ferrous-networking.github.io/ferrous-dns/features/encrypted-dns/), [DoT](https://ferrous-networking.github.io/ferrous-dns/features/encrypted-dns/), [DoQ](https://ferrous-networking.github.io/ferrous-dns/features/encrypted-dns/), and [HTTP/3](https://ferrous-networking.github.io/ferrous-dns/features/encrypted-dns/)
- Server (listener): [DoH and DoT](https://ferrous-networking.github.io/ferrous-dns/features/encrypted-dns/) — serve encrypted DNS directly to clients
- IPv6 upstreams and DNS-name resolvers (e.g. `dns.google.com` resolved at startup)

**Upstream Management** — [Upstream docs](https://ferrous-networking.github.io/ferrous-dns/features/upstream-management/)
- [Named pools](https://ferrous-networking.github.io/ferrous-dns/features/upstream-management/) with priority-based routing and automatic failover
- Resolution strategies: [Parallel, Balanced, Failover](https://ferrous-networking.github.io/ferrous-dns/features/upstream-management/)
- [Health checks](https://ferrous-networking.github.io/ferrous-dns/features/upstream-management/) with configurable thresholds and global fallback upstreams

**Blocking & Filtering** — [Blocking docs](https://ferrous-networking.github.io/ferrous-dns/features/blocking-filtering/)
- [Blocklists](https://ferrous-networking.github.io/ferrous-dns/features/blocking-filtering/) with regex patterns and wildcard domains (`*.ads.com`)
- [Allowlist](https://ferrous-networking.github.io/ferrous-dns/features/blocking-filtering/)
- [1-click blockable service categories](https://ferrous-networking.github.io/ferrous-dns/features/blocking-filtering/) — Advertising, Analytics, Social Media, Telemetry, Adult Content, Gambling
- [CNAME cloaking detection](https://ferrous-networking.github.io/ferrous-dns/features/blocking-filtering/) — catches trackers hiding behind first-party CNAMEs
- [Safe Search](https://ferrous-networking.github.io/ferrous-dns/features/blocking-filtering/) enforcement for Google, Bing, YouTube, and DuckDuckGo

**Client Management** — [Client docs](https://ferrous-networking.github.io/ferrous-dns/features/client-management/)
- [Auto client detection](https://ferrous-networking.github.io/ferrous-dns/features/client-management/) by IP, MAC address, and hostname
- [Client groups](https://ferrous-networking.github.io/ferrous-dns/features/client-management/) with independent policies (e.g. Kids, Work, IoT, Guest)
- [Parental controls](https://ferrous-networking.github.io/ferrous-dns/features/client-management/) with time-based scheduling per group

**Security** — [Security docs](https://ferrous-networking.github.io/ferrous-dns/features/security/)
- [HTTPS](https://ferrous-networking.github.io/ferrous-dns/features/security/) for dashboard and REST API (single port, automatic HTTP -> HTTPS redirect)
- [Session-based authentication](https://ferrous-networking.github.io/ferrous-dns/features/security/) (login/logout with rate limiting)
- [Named API tokens](https://ferrous-networking.github.io/ferrous-dns/features/security/) (SHA-256 hashed, `X-Api-Key` header)
- [First-run setup wizard](https://ferrous-networking.github.io/ferrous-dns/features/security/) for password configuration
- [Self-signed certificate generation](https://ferrous-networking.github.io/ferrous-dns/features/security/) from the UI
- [DNS rate limiting](https://ferrous-networking.github.io/ferrous-dns/configuration/rate-limiting/) — token bucket per subnet with NXDOMAIN budget, TC=1 slip, and dry-run mode
- [TCP/DoT connection limiting](https://ferrous-networking.github.io/ferrous-dns/configuration/rate-limiting/) — per-IP RAII guards prevent connection exhaustion
- [DNSSEC validation](https://ferrous-networking.github.io/ferrous-dns/features/security/) (RFC 4035)
- [PROXY Protocol v2](https://ferrous-networking.github.io/ferrous-dns/features/security/) support

**Malware Detection** — [Malware Detection docs](https://ferrous-networking.github.io/ferrous-dns/features/malware-detection/)
- [DNS tunneling detection](https://ferrous-networking.github.io/ferrous-dns/features/malware-detection/) — two-phase detection (hot path O(1) + background statistical analysis) catches C2 beaconing, data exfiltration, and DGA malware via entropy, query rate, unique subdomains, TXT proportion, and NXDOMAIN ratio
- [DGA detection](https://ferrous-networking.github.io/ferrous-dns/features/malware-detection/#dga-detection) — identifies Domain Generation Algorithm malware (Conficker, Mirai, Emotet, CryptoLocker, GOZ) by scoring SLD entropy, consonant ratio, digit ratio, and n-gram bigram frequency; self-contained, no external feeds required
- [DNS rebinding protection](https://ferrous-networking.github.io/ferrous-dns/features/malware-detection/) — blocks public domains resolving to private IPs (RFC-1918), preventing browser-based attacks on routers, NAS, and IoT devices
- [NXDomain hijack detection](https://ferrous-networking.github.io/ferrous-dns/features/malware-detection/) — automatically detects and neutralizes ISP NXDOMAIN interception by probing upstreams with `.invalid` domains (RFC 6761) and converting hijacked responses back to proper NXDOMAIN
- [Response IP filtering](https://ferrous-networking.github.io/ferrous-dns/features/malware-detection/) — downloads C2 IP threat feeds (abuse.ch, Feodo Tracker) and blocks DNS responses that resolve to known command-and-control server IPs, stopping malware before it connects

**Compatibility & Deployment**
- [Pi-hole v6 API compatibility](https://ferrous-networking.github.io/ferrous-dns/features/pihole-compat/) — drop-in replacement for existing integrations and third-party apps
- [Docker multi-arch images](https://ferrous-networking.github.io/ferrous-dns/getting-started/installation/) (amd64, arm64)
- RFC 1035 compliant: A, AAAA, CNAME, MX, TXT, PTR, NS, SRV, and [local DNS records](https://ferrous-networking.github.io/ferrous-dns/configuration/dns/)
- Auto PTR generation for local A records

---

## Dashboard

![Dashboard](img.png)

[Dashboard docs](https://ferrous-networking.github.io/ferrous-dns/features/dashboard/)

---

## Contributing

Bug reports, feature requests, and pull requests are welcome.

- Issues: [GitHub Issues](https://github.com/ferrous-networking/ferrous-dns/issues)
- Discussions: [GitHub Discussions](https://github.com/ferrous-networking/ferrous-dns/discussions)
- Docs: [Contributing Guide](https://ferrous-networking.github.io/ferrous-dns/contributing/)

---

## License

Dual-licensed under [MIT](LICENSE-MIT) and [Apache 2.0](LICENSE-APACHE).
