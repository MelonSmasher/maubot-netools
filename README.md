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
  issuer, validity dates, days until expiry, SANs.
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

## License

MIT — see [LICENSE](LICENSE).
