# Block Services & Schedules

Ferrous DNS ships with a curated catalog of pre-defined services (advertising networks, social media platforms, analytics providers, etc.) that you can block with a single click — per group, with optional time-based scheduling.

---

## How It Works

```text
DNS query: graph.facebook.com
         │
         ▼
  1. Identify client group ──► "Kids"
         │
         ▼
  2. Check manual rules ────► allowlist / managed domain / regex filter?
         │                    ├─ allow → ALLOW, final (beats the schedule)
         │                    ├─ deny  → BLOCK, final (beats the schedule)
         │                    └─ none  → continue
         ▼
  3. Check schedule state ──► is there an active schedule override?
         │                    ├─ BlockAll  → BLOCK
         │                    ├─ AllowAll  → ALLOW
         │                    └─ No override → continue
         ▼
  4. Check blocked services ─► is "facebook" blocked for "Kids"?
         │                     ├─ YES → BLOCK (answered as block_mode says)
         │                     └─ NO  → continue
         ▼
  5. Normal blocking pipeline (blocklists, substring rules, CNAME cloaking…)
```

Block Services work **on top of** the standard [Blocking & Filtering](blocking-filtering.md) pipeline. They add managed domains from the service catalog to the block filter engine — no manual domain lists needed.

!!! note "An explicit allow wins over a schedule"
    Step 2 is final. A domain you allowed by hand is served even inside a `BlockAll` window, and a domain you denied by hand stays blocked through an `AllowAll` window or a bypass timer. This is how you carve one exception out of an otherwise blanket schedule — see [What a manual rule outranks](blocking-filtering.md#what-a-manual-rule-outranks).

---

## Service Catalog

The built-in catalog contains over a hundred services organized into categories. Each service maps to a set of domain rules that ship with Ferrous DNS and are updated with each release.

### Categories

| Category | Examples |
|:---------|:---------|
| **AI** | ChatGPT, Claude, Copilot, DeepSeek, Gemini |
| **CDN** | Cloudflare |
| **Dating** | Tinder, Plenty of Fish |
| **Gambling** | Betano, Betfair, Betway |
| **Gaming** | Battle.net, Epic Games, Roblox, Steam |
| **Hosting** | Box, Dropbox, Imgur |
| **Messengers** | Microsoft Teams, Signal, Slack, WhatsApp |
| **Privacy** | iCloud Private Relay, Proton, Public DNS resolvers |
| **Shopping** | AliExpress, Amazon, eBay |
| **Social Networks** | Discord, Facebook, Instagram, Reddit, TikTok |
| **Software** | Google Play Store, Nvidia |
| **Streaming** | Netflix, Twitch, YouTube |

### Viewing the Catalog

=== "Dashboard"

    Navigate to **Services > Service Catalog** tab. Use the category pills to filter and the search bar to find specific services.

    ![Block Services — services blocked for the selected group above the searchable service catalog, blocked entries highlighted](../assets/dashboard/dashboard-block-services.png)

=== "REST API"

    ```bash
    # List all services
    curl http://localhost:8080/ferrous/api/v1/services/catalog

    # Get a specific service
    curl http://localhost:8080/ferrous/api/v1/services/catalog/icloud_private_relay
    ```

    Response:
    ```json
    {
      "id": "icloud_private_relay",
      "name": "iCloud Private Relay",
      "category_id": "privacy",
      "category_name": "Privacy",
      "icon_svg": "<svg …>",
      "rules": [
        "||mask.icloud.com^$dnsrewrite=NXDOMAIN;;",
        "||mask-h2.icloud.com^$dnsrewrite=NXDOMAIN;;",
        "||mask-canary.icloud.com^$dnsrewrite=NXDOMAIN;;"
      ],
      "is_custom": false
    }
    ```

### What a blocked service covers {#what-a-blocked-service-covers}

Catalog rules use the AdGuard syntax. Blocking a service turns each rule into rows of **DNS Filter → Managed Domains** for that group, named after the service:

| Rule | Blocks |
|:-----|:-------|
| <code>&#124;&#124;example.com^</code> | `example.com` and every subdomain of it, as a blocklist reads the same rule |
| <code>&#124;&#124;*.example.com^</code> | The subdomains of `example.com` only |
| <code>&#124;host.example.com^</code> | `host.example.com` only |
| <code>&#124;&#124;example.com^$dnsrewrite=NXDOMAIN;;</code> | The same as <code>&#124;&#124;example.com^</code>, answered as `block_mode` says |
| Any other modifier (`$denyallow`, `$dnstype`), a `*` inside a label, a `/regex/` | Nothing: a managed domain cannot express it |

- **Shared CDN and hosting names stay exact.** Amazon lists `cloudfront.net` and its hosting and mail platforms (Elastic Beanstalk, Amplify, Global Accelerator, SES, AWS China), and Cloudflare lists `cloudflare.net`, `pages.dev` and `workers.dev`, as the name alone. Every site and mail domain those platforms serve has a name under them, and [CNAME cloaking](blocking-filtering.md) checks the names an answer's CNAME chain goes through, so a subdomain rule would block those sites too.
- **Custom services block their domains as typed.** `example.com` blocks that name only; add `*.example.com` for its subdomains, as in Managed Domains.
- **A release that changes a service's rules updates existing blocks.** Each block remembers the rows it last wrote. At startup, before the first answer, Ferrous DNS rewrites the blocks whose service now gives other rows. A block whose rules did not change keeps its rows as you left them in Managed Domains, edits and deletions included.

---

## Blocking a Service

### Quick Block (1-Click)

=== "Dashboard"

    1. Go to **Services > Service Catalog**
    2. Select the target **Group** from the dropdown (e.g. "Kids")
    3. Click the toggle next to the service you want to block
    4. The service is blocked immediately — no restart needed

=== "REST API"

    ```bash
    # Block Facebook for the "Kids" group (group_id = 2)
    curl -X POST http://localhost:8080/ferrous/api/v1/services \
      -H "Content-Type: application/json" \
      -d '{"service_id": "facebook", "group_id": 2}'
    ```

    Response (201 Created):
    ```json
    {
      "id": 42,
      "service_id": "facebook",
      "group_id": 2,
      "created_at": "2026-03-09T12:34:56Z"
    }
    ```

### Unblocking a Service

=== "Dashboard"

    Go to **Services > Blocked Services** tab and click the toggle off, or use the **Service Catalog** tab and toggle the blocked service.

=== "REST API"

    ```bash
    # Unblock Facebook for group 2
    curl -X DELETE http://localhost:8080/ferrous/api/v1/services/facebook/groups/2
    ```

### Listing Blocked Services

```bash
# All blocked services for a group
curl http://localhost:8080/ferrous/api/v1/services?group_id=2

# All blocked services globally
curl http://localhost:8080/ferrous/api/v1/services
```

---

## Custom Services

If the built-in catalog doesn't cover a service you want to block, create a custom service with your own domain rules.

=== "Dashboard"

    1. Go to **Services > Custom Services** tab
    2. Click **New Custom Service**
    3. Fill in:
        - **Name**: e.g. "Internal Analytics"
        - **Category**: e.g. "Analytics & Tracking"
        - **Domains**: one per line — `analytics.internal.com`, `metrics.internal.com`
    4. Click **Save**
    5. The service now appears in the catalog and can be blocked per group like any built-in service

=== "REST API"

    ```bash
    curl -X POST http://localhost:8080/ferrous/api/v1/custom-services \
      -H "Content-Type: application/json" \
      -d '{
        "name": "Internal Analytics",
        "category_name": "Analytics & Tracking",
        "domains": [
          "analytics.internal.com",
          "metrics.internal.com",
          "tracking.internal.com"
        ]
      }'
    ```

!!! tip "Custom vs. Blocklists"
    Use **Custom Services** when you want 1-click per-group control over a set of related domains. Use **Blocklists** when you have large external lists (thousands of domains) that apply globally. Custom Services are easier to manage for small, targeted blocks.

---

## Encrypted DNS bypass {#encrypted-dns-bypass}

A browser or app that sends its queries to a public resolver over DNS over HTTPS (DoH) or DNS over TLS (DoT) skips Ferrous DNS: no blocklists, no Safe Search, no query log. Ferrous DNS cannot see that traffic, since to the network it is ordinary HTTPS. It can do what other DNS filters do: keep Firefox from switching, and stop the resolvers' names from resolving.

### Firefox canary

With `mozilla_canary = true` under `[dns]` (**Settings → Stop Firefox from switching to DNS over HTTPS**), Ferrous DNS answers `use-application-dns.net` with NXDOMAIN while blocking is on. Firefox looks that name up before it turns DoH on by default, and stays on the network's resolver when the name does not resolve.

- The answer is NXDOMAIN whatever `block_mode` says: Firefox would read `0.0.0.0` as an address.
- No allow rule lifts it. Turn the setting off instead. While blocking is paused (`[blocking] enabled = false`, or the Pi-hole API's `POST /api/dns/blocking`), the name resolves as any other.
- The Query Log shows these queries as blocked, with source **Special Domain**. The Pi-hole API reports them as `SPECIAL_DOMAIN`.
- The shipped `ferrous-dns.toml` turns it on. A config file without the key, such as one from an earlier release, keeps it off.
- It does not reach a user who turns DoH on in Firefox's own settings, or a policy that does. Block the resolvers' names, below, for that.

Chrome and Edge switch to DoH only when the system's resolver is a provider they know, so a resolver at a LAN address needs nothing more.

### Public DNS resolvers service

The **Public DNS resolvers** service, in the Privacy category, lists the DoH and DoT host names of the major public resolvers: Google, Cloudflare, Quad9, NextDNS, AdGuard DNS, OpenDNS, CleanBrowsing, Control D, DNS4EU, CIRA Canadian Shield and others, including the ones Firefox ships (`mozilla.cloudflare-dns.com`, `firefox.dns.nextdns.io`). Block it for a group like any service. A client in that group then cannot look those names up, which stops an app that finds its resolver by name.

!!! warning "Ferrous DNS's own upstream servers"
    Ferrous DNS looks up the host names in its upstream URLs outside the filter: through **Local DNS server** first, then the host's system resolver (see [How hostnames are resolved](upstream-management.md#hostname-resolution)). Blocking this service leaves them alone, unless the host itself resolves through Ferrous DNS and no Local DNS server is set. The system lookup is then a filtered query from the host's own address. If that address's group blocks the service, an upstream such as `https://dns.google/dns-query` gets the block answer the next time its name is looked up. Set **Local DNS server**, or keep the host in a group that does not block the service.

### What this does not stop

- **A resolver reached by IP address**, such as `https://1.1.1.1/dns-query` or `tls://8.8.8.8:853`, asks Ferrous DNS for nothing. Only the firewall can stop it.
- **VPNs, Tor and proxies** carry DNS inside their tunnel. Block **iCloud Private Relay** for Apple devices.
- **Every other DoH server.** The service lists the major resolvers, not every endpoint. For thousands more, add HaGeZi's *DoH/VPN/TOR/Proxy Bypass* list from [hagezi/dns-blocklists](https://github.com/hagezi/dns-blocklists) as a blocklist source, in its adblock format.

On the router, refuse plain DNS that bypasses Ferrous DNS and encrypted DNS to known resolvers, from every LAN host but Ferrous DNS itself, whose own upstreams may be among them. An nftables sketch, with the LAN on `lan0`, Ferrous DNS at `192.168.1.2`, and `doh_v4` holding resolver addresses (HaGeZi and [dibdot/DoH-IP-blocklists](https://github.com/dibdot/DoH-IP-blocklists) publish lists of them):

```nft
table inet dns_bypass {
    set doh_v4 {
        type ipv4_addr
        elements = { 1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, 9.9.9.9, 149.112.112.112 }
    }

    chain forward {
        type filter hook forward priority filter; policy accept;
        # Ferrous DNS reaches its own upstreams
        iifname "lan0" ip saddr 192.168.1.2 accept
        # Plain DNS from the LAN goes to Ferrous DNS only
        iifname "lan0" meta l4proto { tcp, udp } th dport 53 reject
        # DoT and DoQ
        iifname "lan0" meta l4proto { tcp, udp } th dport 853 reject
        # DoH and DoH over HTTP/3 to known resolvers
        iifname "lan0" ip daddr @doh_v4 meta l4proto { tcp, udp } th dport 443 reject
    }
}
```

On OPNsense the same takes a host or URL-table alias of resolver addresses and, on the LAN interface, a **pass** rule for Ferrous DNS's own address first, then three **block** rules: TCP/UDP to port 53, TCP/UDP to port 853, and TCP/UDP to the alias on port 443. Add IPv6 counterparts in both.

---

## Per-Group Examples

Different groups can have completely independent blocking policies:

| Group | Blocked Services | Result |
|:------|:----------------|:-------|
| **Kids** | Social Networks, Dating, Gambling, Streaming, Public DNS resolvers | No distractions, and no way around the filter by name |
| **Work** | Gaming, Streaming | Fewer distractions |
| **Guest** | Dating, Gambling | Basic content filtering |
| **Default** | *(none)* | No service blocking, only global blocklists |

!!! note "Default Group"
    Clients not assigned to any group use the **Default** group. See [Client Management](client-management.md) for group setup and client assignment.

---

## Schedule Profiles

Schedule Profiles let you control **when** blocking is active. Assign a schedule to a group and Ferrous DNS automatically enables or disables blocking based on time of day and day of week.

### Concepts

| Concept | Description |
|:--------|:------------|
| **Schedule Profile** | A named set of time-based rules with an IANA timezone such as `America/Sao_Paulo` or `UTC` (e.g. "Kids Weeknight"); unknown names are rejected |
| **Time Slot** | A rule inside a profile: which days, start time, end time, and action. Times are zero-padded 24-hour `HH:MM` (`09:00`, not `9:00`); the slot covers `start_time` up to, but not including, `end_time` |
| **Action** | `block_all` — block every DNS query; `allow_all` — bypass all blocking |
| **Assignment** | A profile is assigned to one or more groups |

```text
Schedule Profile: "Kids Bedtime"
├── Timezone: America/Sao_Paulo
├── Slot 1: Mon–Thu, 21:00–23:59 → block_all
├── Slot 2: Fri–Sat, 23:00–23:59 → block_all
└── Assigned to: group "Kids" (id=2)
```

### How Evaluation Works

The schedule evaluator runs once at startup and then every 60 seconds. For each group with an assigned profile:

1. Determine the current day and time in the profile's timezone
2. Check each time slot against the current day (bitmask) and time
3. If a `block_all` slot matches → set `BlockAll` override for the group
4. If an `allow_all` slot matches (and no `block_all`) → set `AllowAll` override
5. If no slot matches, or the assigned profile no longer exists → remove override (normal blocking rules apply)

!!! warning "Conflict Resolution"
    If a `block_all` and `allow_all` slot overlap for the same time, **`block_all` always wins**. This prevents accidental bypasses.

---

## Schedule Examples

### Example 1: Kids Bedtime

Block all internet for children's devices on school nights:

=== "Dashboard"

    1. Go to **Services > Schedule** tab
    2. Click **New Profile**
    3. Name: `Kids Bedtime`, Timezone: `America/Sao_Paulo`
    4. Add time slots:

    | Days | Start | End | Action |
    |:-----|:------|:----|:-------|
    | Mon, Tue, Wed, Thu | 21:00 | 23:59 | Block All |
    | Fri, Sat | 23:00 | 23:59 | Block All |

    5. Assign to the **Kids** group

=== "REST API"

    ```bash
    # 1. Create the profile
    curl -X POST http://localhost:8080/ferrous/api/v1/schedule-profiles \
      -H "Content-Type: application/json" \
      -d '{
        "name": "Kids Bedtime",
        "timezone": "America/Sao_Paulo",
        "comment": "Block internet on school nights"
      }'
    # Response: { "id": 1, ... }

    # 2. Add slot: Mon–Thu 21:00–23:59 (days bitmask: 1+2+4+8 = 15)
    curl -X POST http://localhost:8080/ferrous/api/v1/schedule-profiles/1/slots \
      -H "Content-Type: application/json" \
      -d '{
        "days": 15,
        "start_time": "21:00",
        "end_time": "23:59",
        "action": "block_all"
      }'

    # 3. Add slot: Fri–Sat 23:00–23:59 (days bitmask: 16+32 = 48)
    curl -X POST http://localhost:8080/ferrous/api/v1/schedule-profiles/1/slots \
      -H "Content-Type: application/json" \
      -d '{
        "days": 48,
        "start_time": "23:00",
        "end_time": "23:59",
        "action": "block_all"
      }'

    # 4. Assign profile to Kids group (group_id = 2)
    curl -X PUT http://localhost:8080/ferrous/api/v1/groups/2/schedule \
      -H "Content-Type: application/json" \
      -d '{"profile_id": 1}'
    ```

### Example 2: Work Hours Focus

Block distracting services during work hours, allow everything outside:

=== "Dashboard"

    Create a profile `Work Focus` with:

    | Days | Start | End | Action |
    |:-----|:------|:----|:-------|
    | Mon–Fri | 09:00 | 18:00 | Block All |

    Assign to the **Work** group.

=== "REST API"

    ```bash
    # Create profile
    curl -X POST http://localhost:8080/ferrous/api/v1/schedule-profiles \
      -H "Content-Type: application/json" \
      -d '{
        "name": "Work Focus",
        "timezone": "America/Sao_Paulo",
        "comment": "Block distractions during work hours"
      }'

    # Add slot: Mon–Fri 09:00–18:00 (days: 1+2+4+8+16 = 31)
    curl -X POST http://localhost:8080/ferrous/api/v1/schedule-profiles/2/slots \
      -H "Content-Type: application/json" \
      -d '{
        "days": 31,
        "start_time": "09:00",
        "end_time": "18:00",
        "action": "block_all"
      }'

    # Assign to Work group (group_id = 3)
    curl -X PUT http://localhost:8080/ferrous/api/v1/groups/3/schedule \
      -H "Content-Type: application/json" \
      -d '{"profile_id": 2}'
    ```

### Example 3: Weekend Allow Window

Children's devices are normally blocked, but allow internet on Saturday afternoons:

=== "Dashboard"

    Create a profile `Kids Weekend` with:

    | Days | Start | End | Action |
    |:-----|:------|:----|:-------|
    | Mon–Sun | 00:00 | 23:59 | Block All |
    | Sat | 14:00 | 18:00 | Allow All |

    Since `block_all` wins on conflicts, the allow window only applies during Saturday 14:00–18:00 when no block slot overlaps.

=== "REST API"

    ```bash
    curl -X POST http://localhost:8080/ferrous/api/v1/schedule-profiles \
      -H "Content-Type: application/json" \
      -d '{
        "name": "Kids Weekend",
        "timezone": "America/Sao_Paulo",
        "comment": "Block everything except Saturday afternoon"
      }'

    # Block all week (days: 127 = all days)
    curl -X POST http://localhost:8080/ferrous/api/v1/schedule-profiles/3/slots \
      -H "Content-Type: application/json" \
      -d '{
        "days": 127,
        "start_time": "00:00",
        "end_time": "13:59",
        "action": "block_all"
      }'

    curl -X POST http://localhost:8080/ferrous/api/v1/schedule-profiles/3/slots \
      -H "Content-Type: application/json" \
      -d '{
        "days": 127,
        "start_time": "18:01",
        "end_time": "23:59",
        "action": "block_all"
      }'

    # Allow Saturday 14:00–18:00 (days: 32 = Saturday)
    curl -X POST http://localhost:8080/ferrous/api/v1/schedule-profiles/3/slots \
      -H "Content-Type: application/json" \
      -d '{
        "days": 32,
        "start_time": "14:00",
        "end_time": "18:00",
        "action": "allow_all"
      }'
    ```

---

## Days Bitmask Reference

Time slots use a bitmask to represent days of the week. Combine values with addition:

| Day | Bit | Value |
|:----|:---:|------:|
| Monday | 0 | 1 |
| Tuesday | 1 | 2 |
| Wednesday | 2 | 4 |
| Thursday | 3 | 8 |
| Friday | 4 | 16 |
| Saturday | 5 | 32 |
| Sunday | 6 | 64 |

**Common combinations:**

| Days | Bitmask | Value |
|:-----|:-------:|------:|
| Mon–Fri (weekdays) | `0011111` | **31** |
| Sat–Sun (weekend) | `1100000` | **96** |
| Every day | `1111111` | **127** |
| Mon, Wed, Fri | `0010101` | **21** |
| Tue, Thu | `0001010` | **10** |

---

## Managing Schedule Profiles

### List All Profiles

```bash
curl http://localhost:8080/ferrous/api/v1/schedule-profiles
```

### Get Profile with Slots

```bash
curl http://localhost:8080/ferrous/api/v1/schedule-profiles/1
```

Response:
```json
{
  "id": 1,
  "name": "Kids Bedtime",
  "timezone": "America/Sao_Paulo",
  "comment": "Block internet on school nights",
  "created_at": "2026-03-09T12:00:00Z",
  "updated_at": "2026-03-09T12:00:00Z",
  "slots": [
    {
      "id": 1,
      "profile_id": 1,
      "days": 15,
      "start_time": "21:00",
      "end_time": "23:59",
      "action": "block_all",
      "created_at": "2026-03-09T12:00:00Z"
    },
    {
      "id": 2,
      "profile_id": 1,
      "days": 48,
      "start_time": "23:00",
      "end_time": "23:59",
      "action": "block_all",
      "created_at": "2026-03-09T12:00:00Z"
    }
  ]
}
```

### Update a Profile

```bash
curl -X PUT http://localhost:8080/ferrous/api/v1/schedule-profiles/1 \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Kids School Night",
    "timezone": "America/Sao_Paulo",
    "comment": "Updated: stricter schedule"
  }'
```

### Delete a Slot

```bash
curl -X DELETE http://localhost:8080/ferrous/api/v1/schedule-profiles/1/slots/2
```

### Delete a Profile

Deleting a profile removes all its slots and group assignments:

```bash
curl -X DELETE http://localhost:8080/ferrous/api/v1/schedule-profiles/1
```

### Check Group Assignment

```bash
# What schedule is assigned to group 2?
curl http://localhost:8080/ferrous/api/v1/groups/2/schedule

# Remove schedule from group
curl -X DELETE http://localhost:8080/ferrous/api/v1/groups/2/schedule
```

---

## API Reference

### Block Services

| Method | Endpoint | Description |
|:-------|:---------|:------------|
| `GET` | `/ferrous/api/v1/services/catalog` | List all services (built-in + custom) |
| `GET` | `/ferrous/api/v1/services/catalog/{id}` | Get a single service definition |
| `GET` | `/ferrous/api/v1/services?group_id={id}` | List blocked services for a group |
| `GET` | `/ferrous/api/v1/services` | List all blocked services |
| `POST` | `/ferrous/api/v1/services` | Block a service for a group |
| `DELETE` | `/ferrous/api/v1/services/{service_id}/groups/{group_id}` | Unblock a service |
| `POST` | `/ferrous/api/v1/custom-services` | Create a custom service |

### Schedule Profiles

| Method | Endpoint | Description |
|:-------|:---------|:------------|
| `GET` | `/ferrous/api/v1/schedule-profiles` | List all profiles |
| `POST` | `/ferrous/api/v1/schedule-profiles` | Create a profile |
| `GET` | `/ferrous/api/v1/schedule-profiles/{id}` | Get profile with time slots |
| `PUT` | `/ferrous/api/v1/schedule-profiles/{id}` | Update a profile |
| `DELETE` | `/ferrous/api/v1/schedule-profiles/{id}` | Delete profile (cascades) |
| `POST` | `/ferrous/api/v1/schedule-profiles/{id}/slots` | Add a time slot |
| `DELETE` | `/ferrous/api/v1/schedule-profiles/{id}/slots/{slot_id}` | Delete a time slot |
| `GET` | `/ferrous/api/v1/groups/{id}/schedule` | Get assigned profile for group |
| `PUT` | `/ferrous/api/v1/groups/{id}/schedule` | Assign profile to group |
| `DELETE` | `/ferrous/api/v1/groups/{id}/schedule` | Remove schedule from group |
