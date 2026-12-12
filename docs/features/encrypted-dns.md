# Encrypted DNS

Ferrous DNS supports encrypted DNS both as a **client** (upstream protocols) and as a **server** (serving encrypted DNS to your devices).

---

## Upstream Protocols

When Ferrous DNS resolves a query, it can communicate with upstream servers using any of these protocols:

| Protocol | Standard | Description |
|:---------|:---------|:------------|
| Plain UDP | — | Traditional DNS, no encryption. Fastest, but exposes queries |
| Plain TCP | — | DNS over TCP. Used for large responses |
| DNS-over-HTTPS (DoH) | RFC 8484 | DNS inside HTTPS. Works through firewalls, hard to block |
| DNS-over-TLS (DoT) | RFC 7858 | DNS over TLS. Clean separation from HTTP traffic |
| DNS-over-QUIC (DoQ) | RFC 9250 | DNS over QUIC. Lowest latency of encrypted options |
| HTTP/3 | RFC 9114 | DoH over HTTP/3 (QUIC). Combines DoH benefits with QUIC performance |

DoH and HTTP/3 upstream responses are limited to 65,535 bytes, as required by
[RFC 8484 §6](https://www.rfc-editor.org/rfc/rfc8484.html#section-6). Oversized
responses are rejected while reading, including when `Content-Length` is absent.
HTTP/3 reconnects once on a connection failure; HTTP error statuses, stream-local
failures, and request timeouts do not by themselves discard a pooled connection.

### Configuring Upstreams

```toml
[[dns.pools]]
name = "secure"
strategy = "Parallel"
priority = 1
servers = [
    # DoQ — lowest latency encrypted
    "doq://dns.adguard-dns.com:853",
    "doq://dns.alidns.com:853",

    # DoH — universal compatibility
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/dns-query",
    "https://dns.quad9.net/dns-query",

    # HTTP/3 (DoH over QUIC)
    "h3://dns.google/dns-query",

    # DoT
    "tls://1.1.1.1:853",
    "tls://8.8.8.8:853",
]
```

### Public Resolver Reference

| Provider | DoH | DoT | DoQ |
|:---------|:----|:----|:----|
| Cloudflare | `https://cloudflare-dns.com/dns-query` | `tls://1.1.1.1:853` | — |
| Google | `https://dns.google/dns-query` | `tls://8.8.8.8:853` | — |
| Quad9 | `https://dns.quad9.net/dns-query` | `tls://dns.quad9.net:853` | — |
| AdGuard | `https://dns.adguard-dns.com/dns-query` | `tls://dns.adguard-dns.com:853` | `doq://dns.adguard-dns.com:853` |
| NextDNS | `https://dns.nextdns.io` | — | — |
| CleanBrowsing | `https://doh.cleanbrowsing.org/doh/security-filter/` | — | — |

DoT and DoQ addresses need the port, usually `:853`. AdGuard's apps and dashboard write DoQ as `quic://host`; here it is `doq://host:853`, and an AdGuard DNS private server is `doq://<device-id>.d.adguard-dns.com:853`. See [Upstream URL Formats](upstream-management.md#upstream-url-formats).

---

## Server-Side Encrypted DNS

Ferrous DNS can serve DNS-over-TLS, DNS-over-HTTPS, and DNS-over-QUIC to clients on your network, so devices can connect to Ferrous DNS securely.

The three protocols terminate TLS differently:

- **DoT** is terminated by Ferrous DNS itself, using the certificate and key in `[server.encrypted_dns]`.
- **DoH** is served as plain HTTP and expects a **reverse proxy** (nginx, Traefik, Caddy) in front of it to terminate TLS, or `[server.web_tls]` when `/dns-query` is co-hosted on `web_port`. Queries are attributed to the connecting address; the proxy's `X-Forwarded-For` / `X-Real-IP` are honoured only when it is listed in `[server].trusted_proxies` (loopback by default). See [DoH client identity](../configuration/server.md#doh-client-identity).
- **DoQ** is terminated by Ferrous DNS itself, same as DoT — QUIC's TLS 1.3 handshake uses the same certificate and key, just over UDP instead of TCP.

### Requirements

- A TLS certificate and private key in PEM format (used by the DoT and DoQ listeners; DoH does not need one)
- A reverse proxy terminating HTTPS for DoH
- Open firewall ports (TCP/853 for DoT, UDP/853 for DoQ — no collision since they're different transports; on the proxy, 443 or custom for DoH)

### Configuration

```toml
[server.encrypted_dns]
dot_enabled   = true
dot_port      = 853
doh_enabled   = true
doh_port      = 8053       # optional: plain-HTTP port for the proxy to forward to; omit to co-host on web_port
doq_enabled   = true
doq_port      = 853        # UDP port for DNS-over-QUIC (standard: 853)
tls_cert_path = "/data/cert.pem"   # certificate for the DoT and DoQ listeners
tls_key_path  = "/data/key.pem"    # private key for the DoT and DoQ listeners
```

Each listener binds to `[server].bind_address`, except DoH co-hosted on `web_port`, which binds wherever the dashboard does. To put one on a different interface, give it its own address:

```toml
[server.encrypted_dns]
dot_bind_address = "[::]"           # DoT dual-stack on every interface
doq_bind_address = "192.168.1.10"   # DoQ only on the LAN address
doh_bind_address = "127.0.0.1"      # DoH reachable only from the local reverse proxy
```

`doh_bind_address` is ignored when `doh_port` is omitted: `/dns-query` is then co-hosted on `web_port` and binds wherever the dashboard does (`web_bind_address`, else `bind_address`). With the dashboard on loopback, LAN clients then reach DoH only through the proxy. See [Per-listener bind addresses](../configuration/server.md#per-listener-bind) for the details.

!!! note "DoH TLS termination"
    `tls_cert_path` / `tls_key_path` apply to the DoT and DoQ listeners only. The DoH endpoint (`/dns-query`) is served over plain HTTP — put it behind a reverse proxy that terminates TLS and forwards to `doh_port` (or to `web_port` if `doh_port` is omitted). DoH starts whether or not those files exist.

### Self-Signed Certificate

```bash
openssl req -x509 -newkey rsa:4096 -nodes \
  -keyout key.pem -out cert.pem \
  -days 365 \
  -subj "/CN=dns.home.local" \
  -addext "subjectAltName=IP:192.168.1.100,DNS:dns.home.local"
```

Copy to your data directory and reference in config.

!!! warning "Browsers and DoH with self-signed certificates"
    For DoH, the certificate is presented by your reverse proxy, not by Ferrous DNS. Browsers will reject DoH requests to a proxy with a self-signed certificate unless the certificate is explicitly trusted by the OS or browser. For browser-based DoH, terminate TLS at the proxy with a Let's Encrypt certificate on a public domain. For DoT on Android and iOS, self-signed certificates are generally accepted.

### Let's Encrypt Certificate

If your server has a public domain, use Certbot:

```bash
certbot certonly --standalone -d dns.yourdomain.com
# Certificate: /etc/letsencrypt/live/dns.yourdomain.com/fullchain.pem
# Key:         /etc/letsencrypt/live/dns.yourdomain.com/privkey.pem
```

```toml
[server.encrypted_dns]
tls_cert_path = "/etc/letsencrypt/live/dns.yourdomain.com/fullchain.pem"
tls_key_path  = "/etc/letsencrypt/live/dns.yourdomain.com/privkey.pem"
```

---

## Client Configuration

### DNS-over-TLS (DoT)

=== "Android"

    Settings > Network > Private DNS > Enter hostname:
    ```text
    192.168.1.100
    ```
    Or with custom hostname:
    ```text
    dns.home.local
    ```

=== "iOS / macOS"

    Use a `.mobileconfig` profile or a DNS app like DNSCloak. Set:
    - Server: `192.168.1.100`
    - Port: `853`
    - Protocol: TLS

=== "Router (Unifi / OPNsense)"

    Under DNS settings, set upstream to:
    ```text
    tls://192.168.1.100:853
    ```

=== "Linux (systemd-resolved)"

    `/etc/systemd/resolved.conf`:
    ```ini
    [Resolve]
    DNS=192.168.1.100
    DNSOverTLS=yes
    ```

### DNS-over-QUIC (DoQ)

=== "Android"

    Settings > Network > Private DNS > Enter hostname (Android 13+ supports DoQ automatically when the resolver advertises it via DDR; otherwise use a DoQ-aware app):
    ```text
    192.168.1.100
    ```

=== "AdGuard Home / dnscrypt-proxy clients"

    Point the client's upstream at:
    ```text
    quic://192.168.1.100:853
    ```

=== "kdig (testing)"

    ```bash
    kdig +quic @192.168.1.100 example.com
    ```

### DNS-over-HTTPS (DoH)

Clients can use `/dns-query` for IP-based identification, or `/dns-query/<ClientID>` for per-device identification across changing networks (see [DoH IDs](client-management.md#doh-ids)).

=== "Firefox"

    Settings > Privacy & Security > DNS over HTTPS > Custom:
    ```text
    https://192.168.1.100/dns-query
    ```
    Or with a per-device Client ID:
    ```text
    https://192.168.1.100/dns-query/alice-laptop
    ```

=== "Chrome / Edge"

    Settings > Privacy > Security > Use secure DNS > Custom:
    ```text
    https://192.168.1.100/dns-query
    ```

=== "curl (testing)"

    ```bash
    curl -s "https://192.168.1.100/dns-query?name=example.com&type=A" \
      --doh-url "https://192.168.1.100/dns-query"
    ```

=== "dig (testing)"

    ```bash
    # Test DoT
    kdig @192.168.1.100 +tls example.com

    # Test DoQ
    kdig @192.168.1.100 +quic example.com

    # Test DoH
    curl -H "accept: application/dns-json" \
      "https://192.168.1.100/dns-query?name=example.com&type=A"
    ```

---

## IPv6 Upstreams

Ferrous DNS fully supports IPv6 upstreams:

```toml
[[dns.pools]]
name = "ipv6-pool"
strategy = "Parallel"
priority = 1
servers = [
    "https://[2606:4700:4700::1111]/dns-query",   # Cloudflare IPv6
    "https://[2001:4860:4860::8888]/dns-query",   # Google IPv6
]
```

---

## DNS Name Resolution for Upstreams

Upstream server hostnames are resolved at startup, so you can use domain names directly:

```toml
servers = [
    "doq://dns.adguard-dns.com:853",     # resolved at startup
    "https://dns.google/dns-query",       # resolved at startup
]
```

Ferrous DNS looks these names up through **Local DNS server** first, then the system resolver, and again whenever an answer's TTL runs out; see [How hostnames are resolved](upstream-management.md#hostname-resolution). A host that resolves through Ferrous DNS itself needs **Local DNS server** set, and should not block the **Public DNS resolvers** service for its own group: see [Encrypted DNS bypass](block-services.md#encrypted-dns-bypass).
