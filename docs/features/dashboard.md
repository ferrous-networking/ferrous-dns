# Web Dashboard

Ferrous DNS includes a built-in web dashboard for monitoring and managing your DNS server. It runs on the same port as the REST API (`web_port`, default `8080`) with no additional setup required.

---

## Accessing the Dashboard

Open your browser and navigate to:

```text
http://<your-server-ip>:8080
```

The dashboard is built with **Alpine.js**, **Chart.js** and **Lucide** icons, and every file it loads — libraries and fonts included — is compiled into the server binary. It makes no request to third-party hosts, so it works on networks without internet access. Serving it requires no Node.js runtime or build step.

---

## Dashboard Pages

### Main Dashboard

The landing page shows a real-time overview of your DNS server:

- **Query rate** — live queries per second with color-coded indicator
- **Total queries** — cumulative count since last restart
- **Blocked queries** — total blocked with percentage
- **Rate limited queries** — count of queries throttled by the rate limiter
- **Block rate** — ratio of blocked to total queries
- **Query timeline** — visual graph of query volume over time (allowed, blocked, and rate-limited)
- **Top queried domains** — most popular DNS lookups
- **Top blocked domains** — most frequently blocked domains
- **Top clients** — most active clients by query count
- **Block filter stats** — blocklist size, total entries
- **Cache Performance** — cache hits over the last 24 hours and the hit rate: the share of answered queries served from cache. Blocked queries never reach the cache, so they count in neither
- **Upstream** — each pool with its strategy and the health of every server; click a server to see its resolved addresses, their latency and the last error
- **Cache Refreshes** — the five cache entries renewed most, plus how many entries expired and how many were stored since the server started, and how many expire within the next 60 seconds

![Main dashboard — counter cards, cache performance, the queries-over-time chart, and the query type and source breakdowns](../assets/dashboard/dashboard-overview.png)

### Queries

Live query log with:

- Domain name, query type (A, AAAA, CNAME, MX, etc.)
- Client IP and hostname
- A merge icon beside the client of a [coalesced](../architecture/overview.md#in-flight-coalescing) query: on the one that went upstream, and on each identical query that arrived meanwhile and got its answer. The tooltip says which
- Transport the client used to reach the resolver (UDP, TCP, DoT, DoH, DoQ)
- A cookie icon after the transport of a query that carried a [DNS Cookie](security.md#dns-cookies): green for a server cookie this server issued, gray for a client cookie alone, amber for a server cookie that is not ours (expired by rotation or a restart, or forged). The tooltip says which
- Response status (allowed, blocked, cached, rate-limited)
- Response time
- Filter by category: allowed, blocked, rate-limited
- Filter by protocol: UDP, TCP, DoT, DoH, DoQ
- Filter by DNS Cookie: with one, valid, client only, invalid, or without one
- **Quick actions**: Block or Allow a domain with one click
- On narrower windows the response time, answer, then type and protocol columns are hidden in turn, so the domain name stays readable

![Query log — one row per query with type, protocol, client, source, answer and response time; blocked rows are highlighted](../assets/dashboard/dashboard-queries.png)

### DNSSEC

Validation outcomes for the last 24 hours, summarised and then listed per query:

- **Validated** — how many answers went through validation, and what share of all queries that is
- **Secure** — signed and cryptographically verified
- **Insecure** — the zone is unsigned, so there was nothing to verify
- **Bogus** — validation failed: signatures or denial proofs are missing or wrong; under `dnssec_mode = "Strict"` these answers become SERVFAIL
- **Indeterminate** — the chain of trust could not be fetched (upstream timeouts); also SERVFAIL under `"Strict"`
- Filter the listing by status, and follow it live with **Live update**

![DNSSEC page — validated, secure, insecure, bogus and indeterminate counters above a per-query listing](../assets/dashboard/dashboard-dnssec.png)

### Clients

- Auto-detected clients with IP, MAC address, and hostname
- Query count and block rate per client
- Group assignment
- Manual client creation
- Client subnet rules (auto-assign by CIDR range)

![Clients page — the add client/subnet form above the known-clients table with hostname, group and query count](../assets/dashboard/dashboard-clients.png)

### Groups

- Create and manage client groups (Kids, Work, IoT, Guest)
- Assign clients to groups
- Each group can have independent blocking policies
- Switch a group off to give its clients the default group's rules until it is switched back on
- Switch Malware Detection off for a group to exempt its clients from the malware detectors (hidden while the master switch in Settings is off)

![Groups page — the add-group form with the Group Enabled and Malware Detection checkboxes, each explained underneath, above the Protected default group plus Guest, IoT, Kids, Servers and Work, each with its client count; Servers has Malware Detection off](../assets/dashboard/dashboard-groups.png)

### DNS Filter

Multi-tab filtering management:

- **Blocklist Sources** — add, enable/disable and remove external blocklist URLs; each row carries a refresh action that re-downloads it on demand
- **Whitelist Sources** — add external allowlist URLs
- **Managed Domains** — individual block/allow domains, added one at a time or pasted in bulk, one per line; each rule can be scoped to a single DNS record type (say, `AAAA` only), and a scoped deny picks its own NXDOMAIN/NODATA response. Bulk adds name one rule after the **Name** field and make every pasted domain part of it — `example.com` and `*.example.com` under one name, say. The table groups rules by name, server-side and paged by group: one row per name, its domains listed in the Domain column, and editing, enabling, moving or deleting a row acts on every domain the name owns, on every page. Rules of one name that disagree on a field (one typed `AAAA`, one not, say) show **Mixed** for it; the editor disables those fields and a save keeps each rule's own value instead of flattening the group. Saving the domain set reports what became of every domain — kept, added, or a conflict with a rule that already holds it — instead of dropping the clashes silently
- **Regex Filters** — pattern-based blocking rules

Both source tabs carry a **Last Sync** column recording when each URL was last
downloaded successfully. An empty value means the source has never been fetched
without error — which is how a dead URL becomes visible, since a failed download
is otherwise only written to the log.

![DNS Filter — the add-source form and the blocklist table, each source showing its status, Last Sync timestamp, groups and per-row refresh action](../assets/dashboard/dashboard-dns-filter.png)

### Block Services

- **Service Catalog** — 1-click block/unblock of pre-defined service categories (Social Media, Ads, Tracking, Gambling, Adult Content)
- **Custom Services** — define your own service categories with domain lists
- **Safe Search** — enforce safe search per group (Google, Bing, YouTube, DuckDuckGo, Yandex, Brave, Ecosia)
- **Schedule Profiles** — time-based blocking with day/time slot management

![Block Services — services blocked for the selected group above the searchable service catalog, blocked entries highlighted](../assets/dashboard/dashboard-block-services.png)

### Local DNS

- Manage static A/AAAA records
- Automatic PTR generation from A records

![Local DNS — the add-record form above the table of static records with FQDN, IP, type and TTL](../assets/dashboard/dashboard-local-dns.png)

### Cache Control

- Lists the entries currently held in the DNS cache: insertion time, remaining TTL, domain (with DNSSEC validation status), record type, answer, hit count, and refresh count (how many times the entry was renewed from upstream)
- Search by domain substring
- Sort by clicking any column header (repeat click reverses the direction)
- Paginated listing with a configurable page size
- **Remove** — drop an individual entry from the cache
- **Flush cache** — drop every cached answer at once, after a confirmation; local DNS records stay and keep answering. Also available as [`POST /ferrous/api/v1/cache/flush`](../api.md#flush-cache)
- On narrower windows the refresh count, hit count, answer, then type columns are hidden in turn, so the domain name stays readable

![Cache Control — the Cached Entries card with a Flush cache button above the table of cached entries, showing insertion time, domain, type, answer, remaining TTL, hit and refresh counts and a per-entry Remove action](../assets/dashboard/dashboard-cache-control.png)

![Cache Control after a flush — only the two local DNS records remain in the table, and a notice reports 48 entries removed and 2 local records kept](../assets/dashboard/dashboard-cache-control-flush.png)

### Settings

- **System Status** — hostname, kernel, CPU load, memory usage, uptime
- **Upstream Health** — per-pool and per-server health status with latency metrics
- **Cache Overview** — entries, hit rate (the Dashboard's 24-hour figure), evictions, compactions, optimistic refreshes
- **DNS Configuration** — upstream pools, strategies, DNSSEC, cache settings
- **Rate Limiting** — enable/disable rate limiting, configure QPS, burst, whitelist, slip ratio, dry-run mode, TCP/DoT connection limits
- **DNS Settings** — non-FQDN blocking, private PTR blocking, local domain, Local DNS server (your router, also used to look up upstream hostnames)
- **API Key** — generate, save, or remove the API key
- **Dashboard Session Key** — authenticate the dashboard for API key-protected servers
- **Pi-hole Compatibility** — toggle Pi-hole v6 API mode

![Settings — the System Status tab with server and performance metrics, upstream pool health, and the cache overview](../assets/dashboard/dashboard-settings.png)

---

## Dark Mode

The dashboard supports light and dark themes. Toggle via the theme button in the top navigation bar. The preference is saved in `localStorage`.

---

## Interface Language

The administration interface is available in **English**, **French** and
**Simplified Chinese**. Use the **Language** selector on the login screen, or
under **Settings → Appearance** next to the theme once signed in. Changing it
reloads the current page, including chart labels and confirmation dialogs; save
any unfinished form before switching. Other open tabs reload into the new
language as well.

The initial language is the first browser language the interface offers,
matched by language and script: `fr-CA` gets French; `zh`, `zh-CN` and `zh-SG`
get Simplified Chinese; `zh-TW` and `zh-HK` (Traditional Chinese) move on to the
next browser language, or English. An explicit choice is stored as
`ferrous_locale` in that browser's
`localStorage` and takes precedence on later visits. It does not change another
user's language or require a server restart. If browser storage is blocked, the
interface still loads using the browser language, but cannot save a preference.

![French dashboard with translated navigation, query metrics and charts](../assets/dashboard/dashboard-french-dashboard.png)

![French login screen with the language selector and translated account fields](../assets/dashboard/dashboard-french-login.png)

The translation includes navigation, help text, forms, validation messages,
authentication and MFA screens, charts, filtering tools, and backup controls.
Plurals follow the selected language. An English interface formats numbers and
timestamps with the browser's defaults, as it always has; any other language
keeps the browser's regional conventions for it, so a fr-CA browser keeps its
own date format in French. DNS record types,
protocols, API enum values, configured names, and user-entered data keep their
original values. Raw technical diagnostics returned by the API and the generated
OpenAPI reference remain in their original language.

### Adding or improving a translation

Translations are compiled into the binary and work offline. Each language other
than English is one file in `web/static/i18n/`, named after its BCP 47 tag
(`fr.js`, `zh-CN.js`): the English source text is the lookup key and the
fallback, and the file registers the language's native name for the selector.

- **Fix a translation**: edit the value in that language's file. Keep
  placeholders such as `{count}` and any leading or trailing space, and write
  plain text, never HTML.
- **Add a language**: copy `fr.js` to `<tag>.js`, change the tag and the native
  `name` it registers, translate every value, and add the file to the
  `i18n_catalogs!` list in `crates/cli/src/server/web.rs`.
- **Add a visible string**: wrap it in `t("English text")`, or
  `tn(singular, plural, count)` when it depends on a count, and add an entry to
  every catalog. Keep bound form values and wire-format identifiers
  untranslated.

`node --test web/tests/*.test.cjs` checks it all without npm: every lookup has
an entry in every catalog, the catalogs translate the same keys, placeholders
and edges survive, and language selection and fallback behave.

---

## Real-Time Updates

The dashboard polls the server at regular intervals:

| Data | Interval |
|:-----|:---------|
| Query rate | 1 second |
| Health status, stats, system info | 10 seconds |

Polling pauses automatically when the browser tab is not visible (via the Page Visibility API) to reduce unnecessary network and server load.

---

## API Key Authentication

When an API key is configured on the server, the dashboard needs the key to perform write operations (saving settings, managing blocklists, etc.).

1. Go to **Settings > Dashboard Session Key**
2. Enter your API key
3. Click **Save**

The key is stored in `localStorage` and sent automatically with all API requests via the `X-Api-Key` header.

!!! tip
    When you generate and save a new API key via the Settings page, the dashboard automatically stores it as the session key.

---

## Pi-hole Compatibility Mode

When `pihole_compat = true`, the dashboard continues to work normally: it talks to the Ferrous API at `/ferrous/api/v1`, which stays there in every mode.

Third-party Pi-hole dashboards can connect to `/api/*` using the Pi-hole v6 session-based authentication.
