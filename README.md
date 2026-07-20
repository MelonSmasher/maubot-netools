# maubot-netools

A [Maubot](https://github.com/maubot/maubot) plugin with a network diagnostics
toolbelt: DNS, TLS cert, HTTP probe, WHOIS, and GeoIP. All callable from
Matrix chat. Sibling to [maubot-netping](https://github.com/MelonSmasher/maubot-netping)
(ping/traceroute), but **does not require `CAP_NET_RAW`**. Everything here
uses TCP/HTTPS, so the plugin runs cleanly in a stock Maubot container.

## Commands

- `!dig [@server] [-x] <host> [type]` — DNS lookup. UDP/53 by default
  (with TCP fallback for truncated responses); auto-switches to DoH
  when `@server` is an `http(s)://` URL. Powered by `dnspython` for the
  UDP/TCP path and `aiohttp` for the DoH JSON path. Mirrors `dig(1)`
  syntax:
  - `!dig example.com` — uses the configured default server (1.1.1.1).
  - `!dig foo.bar MX` — query type defaults to `A`; any record type
    works (`AAAA`, `MX`, `TXT`, `CNAME`, `NS`, `SOA`, `PTR`, `CAA`,
    `SRV`, etc.).
  - `!dig @10.10.10.10 foo.bar` — query a specific server (handy for
    internal DNS, e.g. an AD DC).
  - `!dig @ad-dc.foo.bar foo.bar MX` — server can be a hostname; it's
    resolved via the system resolver before the actual query.
  - `!dig -x 8.8.8.8` — reverse lookup. The IP is converted to its
    `.in-addr.arpa` (or `.ip6.arpa` for IPv6) name and queried as `PTR`.
    Combine with `@server` like normal: `!dig @10.10.10.10 -x 10.0.0.5`.
  - `!dig @https://cloudflare-dns.com/dns-query foo.bar` — when the
    `@server` value starts with `http://` or `https://`, the query goes
    over JSON DoH (`application/dns-json`) instead of UDP/53. Works
    with any server that speaks the JSON DoH shape (Cloudflare, Google,
    etc.).
- `!cert <host>[:port]` — TLS handshake + certificate info: subject,
  issuer, validity dates, days until expiry, SANs. The cert is fetched
  even when untrusted/self-signed; the `verify` line reports whether it
  chains to the system trust store.
  - `!cert watch <host>[:port] <label>` — schedule recurring expiry checks
    for a host. A **label is required** (and must be unique within the
    room); it's shown in alerts so IP-based watches stay identifiable, e.g.
    `!cert watch 10.200.201.218:443 Prod VPN Gateway`. The label may contain
    spaces (everything after the host token). Alerts are posted to the room
    the command was run in.
  - `!cert unwatch <label>` — stop watching, addressed **by label** (aliases:
    `rm`, `remove`, `delete`), e.g. `!cert unwatch Prod VPN Gateway`.
  - `!cert list` — list the certs watched in the current room (label, target,
    last-known state) (aliases: `ls`).
  - `!cert check` — run a check immediately for this room's watches
    (aliases: `scan`, `now`).

  A background task scans every watched cert on a fixed interval and
  posts to the registering room when a cert crosses the **warn** or
  **critical** day thresholds, has **expired**, or fails to be reached —
  and once more when it recovers. Alerts lead with the label and include
  the expiry timestamp in a configurable timezone, e.g.
  `[CERT EXPIRING] Prod VPN Gateway (10.200.201.218:443) expires in 12 days
  (Wed July 20th 2026 at 12:00:00 EDT).` Thresholds, cadence, and the display timezone
  are configured under `cert_check` (see [Config](#config)). Watches live
  in the plugin database, so enabling the instance database is required.
- `!http <url>` — GET the URL, report status, response time, body size,
  and a curated set of headers (`content-type`, `server`, `location`,
  `strict-transport-security`, `x-frame-options`, `cache-control`,
  `set-cookie`). Does **not** follow redirects — a 30x with the
  `location` header is more useful than silently following.
- `!whois <domain>` — WHOIS lookup via the IANA referral chain (queries
  IANA, follows the `refer:` line to the authoritative registrar).
- `!geoip <ip>` — IP geolocation via [ip-api.com](http://ip-api.com)
  (free tier, no auth). Country, region, city, timezone, ISP, ASN.

All output lands in a code block so columns and layout are preserved
in Element.

## Build

`dnspython` is vendored into the `.mbp` at build time so the plugin is
self-contained. No host-side `pip install` of dnspython is required to
run it. Other commands (TLS, HTTP, GeoIP, WHOIS) use only stdlib +
maubot's bundled `aiohttp`.

Set up a venv (the build script needs `pip` available; `mbc` is not
required since the script zips the `.mbp` directly), then build:

```bash
python3 -m venv venv
source venv/bin/activate
pip install maubot
./build.sh
```

Produces `com.melonsmasher.netools-v0.1.0.mbp` in the project root. To
bump bundled `dnspython`, edit `DNSPYTHON_VERSION` in `build.sh` and
rebuild.

`build.sh` runs `pip install --target=. --no-deps dnspython==X.Y.Z` then
zips the .mbp directly (rather than `mbc build`) — same approach as
[maubot-netping](https://github.com/MelonSmasher/maubot-netping); see
that project's README for why.

## Install

In the Maubot UI:

1. **Plugins** tab → upload the `.mbp`. `com.melonsmasher.netools` appears.
2. **Instances** tab → New →
   - **ID**: `netools`
   - **Type**: `com.melonsmasher.netools`
   - **Primary user**: your bot account
   - **Enabled**: yes
3. (Optional) edit the instance config to lock down to specific users.

## Config

| Key                  | Default                  | Description                                                                |
| -------------------- | ------------------------ | -------------------------------------------------------------------------- |
| `default_dns_server` | `1.1.1.1`                | DNS server `!dig` uses when no `@server` is supplied                       |
| `dns_timeout`        | `5`                      | Per-query timeout for `!dig`, in seconds                                   |
| `geoip_url`          | `http://ip-api.com/json` | GeoIP API base; the IP is appended as `/<ip>`                              |
| `http_timeout`       | `10`                     | Timeout for `!http` probes, in seconds                                     |
| `allowed_users`      | `[]`                     | Allowlist of Matrix user IDs; empty = unrestricted                         |
| `cert_check.interval_hours` | `6`               | How often the `!cert watch` scanner runs                                   |
| `cert_check.warn_days`      | `30`              | Alert (`EXPIRING`) when a watched cert has this many days or fewer left    |
| `cert_check.critical_days`  | `7`               | Escalate (`CRITICAL`) when a watched cert has this many days or fewer left |
| `cert_check.renotify_hours` | `24`              | Min hours between repeat reminders while a cert stays in a bad state       |
| `cert_check.display_timezone` | `UTC`           | IANA timezone for expiry timestamps in alerts (e.g. `America/New_York`)    |

## License

MIT — see [LICENSE](LICENSE).
