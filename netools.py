import asyncio
import os
import re
import socket
import ssl
import tempfile
import time
from datetime import datetime, timezone, tzinfo
from typing import Optional, Type, Union
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

import aiohttp
import dns.asyncquery
import dns.exception
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.reversename
from mautrix.util.async_db import Connection, UpgradeTable
from mautrix.util.config import BaseProxyConfig, ConfigUpdateHelper
from maubot import Plugin, MessageEvent
from maubot.handlers import command


# Strict enough to reject shell metacharacters and whitespace; lenient
# enough to accept hostnames + IPv4 + IPv6 textual forms.
HOST_RE = re.compile(r"^[a-zA-Z0-9.\-:]{1,253}$")


# Schema for the !cert watch scheduler. maubot runs these in order against
# whichever backend the instance uses (SQLite or Postgres); `$n` params and
# the SQL below are compatible with both via mautrix's async_db layer.
upgrade_table = UpgradeTable()


@upgrade_table.register(description="Initial cert_watch schema")
async def upgrade_v1(conn: Connection) -> None:
    # This is the initial (v0.2.0) schema. v0.1.1 shipped with no database,
    # so there is nothing to migrate from -- new installs just create this.
    # `label` is a required, per-room-unique display name shown in alerts so
    # IP-based watches are still identifiable.
    await conn.execute(
        """CREATE TABLE cert_watch (
            host          TEXT    NOT NULL,
            port          INTEGER NOT NULL,
            room_id       TEXT    NOT NULL,
            label         TEXT    NOT NULL,
            added_by      TEXT    NOT NULL,
            added_at      BIGINT  NOT NULL,
            last_state    TEXT    NOT NULL DEFAULT 'unknown',
            last_days     INTEGER,
            last_notified BIGINT  NOT NULL DEFAULT 0,
            PRIMARY KEY (host, port, room_id),
            UNIQUE (room_id, label)
        )"""
    )


class _DigError(Exception):
    """User-facing DNS query error. The message is reply-ready (no
    re-wrapping needed); it gets posted verbatim into the room."""


class Config(BaseProxyConfig):
    def do_update(self, helper: ConfigUpdateHelper) -> None:
        helper.copy("default_dns_server")
        helper.copy("dns_timeout")
        helper.copy("geoip_url")
        helper.copy("http_timeout")
        helper.copy("allowed_users")
        helper.copy("cert_check.interval_hours")
        helper.copy("cert_check.warn_days")
        helper.copy("cert_check.critical_days")
        helper.copy("cert_check.renotify_hours")
        helper.copy("cert_check.display_timezone")


class NetToolsPlugin(Plugin):
    async def start(self) -> None:
        await super().start()
        self.config.load_and_update()
        # Kick off the certificate-expiry watcher. run_periodically sleeps
        # first, so schedule a one-off initial scan shortly after start too.
        # Both tasks are owned by self.sched and torn down automatically on
        # plugin stop.
        interval = max(1, int(self._cc("interval_hours", 6))) * 3600
        self.sched.run_periodically(interval, self._scan_certs)
        self.sched.run_later(20, self._scan_certs())

    @classmethod
    def get_config_class(cls) -> Type[BaseProxyConfig]:
        return Config

    @classmethod
    def get_db_upgrade_table(cls) -> UpgradeTable:
        return upgrade_table

    def _cc(self, key: str, default):
        """Read a `cert_check.<key>` config value with a fallback."""
        try:
            val = self.config["cert_check"][key]
        except (KeyError, TypeError):
            val = None
        return default if val is None else val

    def _display_tz(self) -> tzinfo:
        """Resolve the configured display timezone. Defaults to UTC and falls
        back to UTC (with a warning) if the name isn't recognised."""
        name = str(self._cc("display_timezone", "UTC") or "UTC").strip()
        if name.upper() in ("UTC", "GMT", "Z"):
            return timezone.utc
        try:
            return ZoneInfo(name)
        except Exception:
            self.log.warning(
                "cert watch: unknown display_timezone %r; using UTC", name
            )
            return timezone.utc

    def _allowed(self, sender: str) -> bool:
        allowed = self.config["allowed_users"] or []
        return not allowed or sender in allowed

    # ----- !dig -----

    @command.new(
        "dig",
        aliases=("dns",),
        help="DNS lookup. !dig [@server] [-x] <host> [type]. Server can be IP, hostname, or a DoH URL (https://...).",
    )
    @command.argument("args", required=True, pass_raw=True)
    async def dig(self, evt: MessageEvent, args: str) -> None:
        if not self._allowed(evt.sender):
            return

        # Mirror dig(1) syntax loosely: tokens prefixed with `@` are the
        # server, `-x` enables reverse lookup, anything else is positional
        # (host, type). Order is forgiving -- real dig is too.
        server = self.config["default_dns_server"] or "1.1.1.1"
        reverse = False
        positional: list[str] = []
        for tok in (args or "").split():
            if tok.startswith("@"):
                server = tok[1:]
            elif tok == "-x":
                reverse = True
            else:
                positional.append(tok)

        if not positional:
            await evt.reply(
                "Usage: `!dig [@server] [-x] <host> [type]`\n"
                "Examples: `!dig sage.edu`, `!dig -x 8.8.8.8`, "
                "`!dig @10.208.80.42 sage.edu MX`, "
                "`!dig @https://cloudflare-dns.com/dns-query sage.edu`"
            )
            return

        host = positional[0]
        if not HOST_RE.match(host):
            await evt.reply(f"Invalid host: `{host}`")
            return

        # Auto-detect transport: anything starting with http(s):// goes
        # through the DoH JSON path; everything else is plain UDP/53.
        is_doh = server.lower().startswith(("http://", "https://"))
        if is_doh:
            parsed = urlparse(server)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                await evt.reply(f"Invalid DoH URL: `{server}`")
                return
        elif not HOST_RE.match(server):
            await evt.reply(f"Invalid DNS server: `{server}`")
            return

        # `-x` overrides any explicit type (real dig does the same -- with
        # -x the query type is always PTR).
        if reverse:
            try:
                qname = dns.reversename.from_address(host)
            except dns.exception.SyntaxError:
                await evt.reply(f"`-x` needs an IP address, got `{host}`")
                return
            qtype = "PTR"
        else:
            qname = dns.name.from_text(host)
            qtype = (positional[1] if len(positional) > 1 else "A").upper()

        await evt.mark_read()

        try:
            if is_doh:
                rows = await self._query_doh(server, qname, qtype)
            else:
                rows = await self._query_udp(server, qname, qtype)
        except _DigError as e:
            await evt.reply(str(e))
            return

        if not rows:
            target = f"-x {host}" if reverse else host
            await evt.reply(f"No records for `{target}` via `@{server}`.")
            return

        # Width-align so the columns scan cleanly in monospace.
        max_name = max(len(r[0]) for r in rows)
        max_type = max(len(r[2]) for r in rows)
        body = "\n".join(
            f"{name:<{max_name}}  {ttl:>5}  {type_:<{max_type}}  {data}"
            for name, ttl, type_, data in rows
        )
        # For DoH URLs, show the hostname + (DoH) suffix in the heading
        # rather than the full URL -- shorter and signals the transport.
        if is_doh:
            display = f"{urlparse(server).hostname} (DoH)"
        else:
            display = server
        heading = (
            f"**dig -x `{host}` via `@{display}`**" if reverse
            else f"**dig `{host}` {qtype} via `@{display}`**"
        )
        await evt.reply(f"{heading}\n```\n{body}\n```")

    async def _query_udp(
        self, server: str, qname: dns.name.Name, qtype: str
    ) -> list[tuple[str, int, str, str]]:
        try:
            server_ip = await self._resolve_server(server)
        except Exception as e:
            raise _DigError(f"Couldn't resolve DNS server `{server}`: `{e}`")

        timeout = self.config["dns_timeout"] or 5
        try:
            rdtype = dns.rdatatype.from_text(qtype)
            query = dns.message.make_query(qname, rdtype)
            # udp_with_fallback retries over TCP if the UDP response is
            # truncated (TC bit set) -- common for large TXT/MX/etc.
            response, _used_tcp = await dns.asyncquery.udp_with_fallback(
                query, server_ip, timeout=timeout,
            )
        except dns.rdatatype.UnknownRdatatype:
            raise _DigError(f"Unknown record type: `{qtype}`")
        except (dns.exception.DNSException, OSError, asyncio.TimeoutError) as e:
            raise _DigError(f"DNS query failed: `{e}`")

        if response.rcode() != dns.rcode.NOERROR:
            rcode_name = dns.rcode.to_text(response.rcode())
            raise _DigError(
                f"DNS server `{server}` returned `{rcode_name}` for `{qname.to_text()}`."
            )

        rows = []
        for rrset in response.answer:
            type_name = dns.rdatatype.to_text(rrset.rdtype)
            for rdata in rrset:
                rows.append((str(rrset.name), rrset.ttl, type_name, rdata.to_text()))
        return rows

    async def _query_doh(
        self, doh_url: str, qname: dns.name.Name, qtype: str
    ) -> list[tuple[str, int, str, str]]:
        """JSON DoH (the `application/dns-json` shape pioneered by Cloudflare
        and supported by Google). Avoids the `httpx` dep that dnspython's
        own `dns.asyncquery.https()` would require."""
        timeout = self.config["dns_timeout"] or 5
        try:
            async with self.http.get(
                doh_url,
                params={"name": qname.to_text(), "type": qtype},
                headers={"Accept": "application/dns-json"},
                timeout=aiohttp.ClientTimeout(total=timeout),
            ) as resp:
                if resp.status != 200:
                    raise _DigError(f"DoH `{doh_url}` returned HTTP {resp.status}.")
                data = await resp.json(content_type=None)
        except (aiohttp.ClientError, asyncio.TimeoutError) as e:
            raise _DigError(f"DoH request failed: `{e}`")

        status = data.get("Status", -1)
        if status != 0:
            # Map numeric rcode to text where possible (3 = NXDOMAIN, etc.)
            try:
                rcode_name = dns.rcode.to_text(status)
            except Exception:
                rcode_name = str(status)
            raise _DigError(
                f"DoH server returned `{rcode_name}` for `{qname.to_text()}`."
            )

        rows = []
        for a in data.get("Answer", []):
            type_name = dns.rdatatype.to_text(a["type"])
            rows.append((a["name"], a["TTL"], type_name, a["data"]))
        return rows

    async def _resolve_server(self, server: str) -> str:
        """Return an IP literal for `server`. If `server` is already an
        IPv4/IPv6 literal, return it as-is. Otherwise resolve via the
        host's system resolver -- dnspython's asyncquery functions need
        an IP, not a hostname."""
        for family in (socket.AF_INET, socket.AF_INET6):
            try:
                socket.inet_pton(family, server)
                return server
            except OSError:
                continue
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(server, 53, type=socket.SOCK_DGRAM)
        return infos[0][4][0]

    # ----- !cert -----

    # `arg_fallthrough=False` makes maubot try subcommands (watch/unwatch/...)
    # BEFORE parsing `hostport`, so `!cert watch x` dispatches correctly while
    # `!cert example.com` still falls through to the plain cert-info handler.
    # `require_subcommand=False` keeps the bare `!cert <host>` form valid.
    @command.new(
        "cert",
        help="TLS cert info & expiry watch (!cert <host>[:port] | watch|unwatch|list|check)",
        require_subcommand=False,
        arg_fallthrough=False,
    )
    @command.argument("hostport", required=False)
    async def cert(self, evt: MessageEvent, hostport: str) -> None:
        if not self._allowed(evt.sender):
            return
        if not hostport:
            await evt.reply(
                "Usage:\n"
                "`!cert <host>[:port]` — show certificate info\n"
                "`!cert watch <host>[:port] <label>` — monitor expiry (alerts in this room)\n"
                "`!cert unwatch <label>` — stop monitoring\n"
                "`!cert list` — list certs watched in this room\n"
                "`!cert check` — run a check now for this room's watches"
            )
            return
        parsed = _parse_target(hostport)
        if isinstance(parsed, str):
            await evt.reply(parsed)
            return
        host, port = parsed

        await evt.mark_read()
        loop = asyncio.get_running_loop()
        try:
            cert, verify_status = await loop.run_in_executor(None, _fetch_cert, host, port)
        except Exception as e:
            await evt.reply(f"TLS connect failed: `{e}`")
            return

        # cert is a dict-of-tuples-of-tuples; flatten DN fields to "k=v, k=v".
        def join_dn(dn):
            return ", ".join(f"{k}={v}" for tup in dn for k, v in tup)

        tz = self._display_tz()
        not_before = cert.get("notBefore", "")
        not_after = cert.get("notAfter", "")
        days_left = _cert_days_left(cert)

        # notAfter shows days remaining; notBefore shows days since it became
        # valid (signed `+`/`-` so a not-yet-valid cert reads negative).
        expiry = f"{not_after}  ({days_left} days)" if days_left is not None else not_after
        days_since = _cert_days_since(not_before)
        before = f"{not_before}  ({days_since:+d} days)" if days_since is not None else not_before

        # At-a-glance summary: is it trusted, and is it still valid?
        trusted = "trusted" if verify_status == "OK" else "UNTRUSTED"
        if days_left is None:
            expiry_state = "expiry unknown"
        elif days_left < 0:
            expiry_state = f"EXPIRED ({_fmt_days(abs(days_left))} ago)"
        else:
            expiry_state = f"valid ({_fmt_days(days_left)} left)"
        status = f"{trusted}, {expiry_state}"

        sans = ", ".join(v for _, v in cert.get("subjectAltName", []))
        body = (
            f"status      {status}\n"
            f"subject     {join_dn(cert.get('subject', ()))}\n"
            f"issuer      {join_dn(cert.get('issuer', ()))}\n"
            f"not before  {before}\n"
            f"  local     {_format_cert_time(not_before, tz)}\n"
            f"not after   {expiry}\n"
            f"  local     {_format_cert_time(not_after, tz)}\n"
            f"sans        {sans}\n"
            f"verify      {verify_status}"
        )
        await evt.reply(f"**TLS cert `{host}:{port}`**\n```\n{body}\n```")

    @cert.subcommand(
        "watch",
        help="Monitor a host's TLS cert for expiry: !cert watch <host>[:port] <label>",
    )
    @command.argument("args", required=True, pass_raw=True)
    async def cert_watch(self, evt: MessageEvent, args: str) -> None:
        if not self._allowed(evt.sender):
            return
        parsed = _parse_watch_args(args)
        if isinstance(parsed, str):
            await evt.reply(parsed)
            return
        host, port, label = parsed

        dup_endpoint = await self.database.fetchval(
            "SELECT label FROM cert_watch WHERE host=$1 AND port=$2 AND room_id=$3",
            host, port, evt.room_id,
        )
        if dup_endpoint:
            await evt.reply(
                f"Already watching `{host}:{port}` in this room "
                f"(label: **{dup_endpoint}**)."
            )
            return
        dup_label = await self.database.fetchval(
            "SELECT 1 FROM cert_watch WHERE room_id=$1 AND label=$2",
            evt.room_id, label,
        )
        if dup_label:
            await evt.reply(f"The label **{label}** is already in use in this room.")
            return
        await self.database.execute(
            "INSERT INTO cert_watch (host, port, room_id, label, added_by, added_at) "
            "VALUES ($1, $2, $3, $4, $5, $6)",
            host, port, evt.room_id, label, evt.sender, int(time.time()),
        )
        await evt.mark_read()
        # Immediate first check so the user sees current status right away
        # (and gets alerted straight off if it's already expiring/expired).
        status = await self._check_one(label, host, port, evt.room_id, "unknown", 0)
        await evt.reply(f"Now watching **{label}** (`{host}:{port}`).\n```\n{status}\n```")

    @cert.subcommand(
        "unwatch",
        aliases=("rm", "remove", "delete"),
        help="Stop watching a cert by its label: !cert unwatch <label>",
    )
    @command.argument("label", required=True, pass_raw=True)
    async def cert_unwatch(self, evt: MessageEvent, label: str) -> None:
        if not self._allowed(evt.sender):
            return
        label = (label or "").strip()
        if not label:
            await evt.reply("Usage: `!cert unwatch <label>`")
            return

        row = await self.database.fetchrow(
            "SELECT host, port FROM cert_watch WHERE room_id=$1 AND label=$2",
            evt.room_id, label,
        )
        if not row:
            await evt.reply(f"No cert labeled **{label}** is being watched in this room.")
            return
        await self.database.execute(
            "DELETE FROM cert_watch WHERE room_id=$1 AND label=$2",
            evt.room_id, label,
        )
        await evt.reply(f"Stopped watching **{label}** (`{row['host']}:{row['port']}`).")

    @cert.subcommand("list", aliases=("ls",), help="List certs watched in this room")
    async def cert_list(self, evt: MessageEvent) -> None:
        if not self._allowed(evt.sender):
            return
        rows = await self.database.fetch(
            "SELECT label, host, port, last_state, last_days FROM cert_watch "
            "WHERE room_id=$1 ORDER BY label",
            evt.room_id,
        )
        if not rows:
            await evt.reply(
                "No certs are being watched in this room. "
                "Add one with `!cert watch <host>[:port] <label>`."
            )
            return
        body = "\n".join(
            _cert_status_line(
                r["label"], r["host"], r["port"], r["last_state"], r["last_days"], ""
            )
            for r in rows
        )
        await evt.reply(f"**Watched certs ({len(rows)})**\n```\n{body}\n```")

    @cert.subcommand(
        "check",
        aliases=("scan", "now"),
        help="Run a cert check now for this room's watches",
    )
    async def cert_check(self, evt: MessageEvent) -> None:
        if not self._allowed(evt.sender):
            return
        rows = await self.database.fetch(
            "SELECT label, host, port, last_state, last_notified FROM cert_watch "
            "WHERE room_id=$1 ORDER BY label",
            evt.room_id,
        )
        if not rows:
            await evt.reply("No certs are being watched in this room.")
            return
        await evt.mark_read()
        lines = [
            await self._check_one(
                r["label"], r["host"], r["port"], evt.room_id,
                r["last_state"], r["last_notified"],
            )
            for r in rows
        ]
        body = "\n".join(lines)
        await evt.reply(f"**Cert check ({len(rows)})**\n```\n{body}\n```")

    # ----- cert watch scheduler -----

    async def _scan_certs(self) -> None:
        """Periodic sweep of every watched cert across all rooms. Scheduled
        by `start()`; errors are swallowed per-row so one bad host can't kill
        the loop."""
        if self.database is None:
            return
        try:
            rows = await self.database.fetch(
                "SELECT label, host, port, room_id, last_state, last_notified "
                "FROM cert_watch"
            )
        except Exception:
            self.log.exception("cert watch: failed to load watches")
            return
        for r in rows:
            try:
                await self._check_one(
                    r["label"], r["host"], r["port"], r["room_id"],
                    r["last_state"], r["last_notified"],
                )
            except Exception:
                self.log.exception(
                    "cert watch: check failed for %s (%s:%s)",
                    r["label"], r["host"], r["port"],
                )

    async def _check_one(
        self, label: str, host: str, port: int, room_id: str,
        last_state: str, last_notified: int,
    ) -> str:
        """Fetch + evaluate a single watched cert, persist its new state, and
        post an alert to `room_id` when a threshold is crossed (or a reminder
        is due). Returns a one-line status suitable for inline display."""
        warn_days = int(self._cc("warn_days", 30))
        crit_days = int(self._cc("critical_days", 7))
        renotify = int(self._cc("renotify_hours", 24)) * 3600
        now = int(time.time())

        days = None
        detail = ""
        expires_str = ""
        try:
            loop = asyncio.get_running_loop()
            cert, _verify = await loop.run_in_executor(None, _fetch_cert, host, port)
            days = _cert_days_left(cert)
            expires_str = _format_expiry(cert, self._display_tz())
            if days is None:
                state, detail = "error", "couldn't parse expiry date"
            elif days < 0:
                state = "expired"
            elif days <= crit_days:
                state = "critical"
            elif days <= warn_days:
                state = "warn"
            else:
                state = "ok"
        except Exception as e:
            state, detail = "error", str(e)

        # Post on any change into a bad state, on recovery to OK, or as a
        # throttled reminder while a bad state persists.
        bad = state in ("warn", "critical", "expired", "error")
        if state != last_state:
            notify = bad or (
                state == "ok"
                and last_state in ("warn", "critical", "expired", "error")
            )
        else:
            notify = bad and (now - (last_notified or 0)) >= renotify

        if notify:
            try:
                await self.client.send_markdown(
                    room_id,
                    _cert_alert_text(label, host, port, state, days, detail, expires_str),
                )
            except Exception:
                self.log.exception("cert watch: failed to post alert to %s", room_id)

        await self.database.execute(
            "UPDATE cert_watch SET last_state=$1, last_days=$2, last_notified=$3 "
            "WHERE host=$4 AND port=$5 AND room_id=$6",
            state, days, now if notify else last_notified, host, port, room_id,
        )
        return _cert_status_line(label, host, port, state, days, detail)

    # ----- !http -----

    @command.new("http", aliases=("curl",), help="HTTP probe (e.g. !http https://example.com)")
    @command.argument("url", required=True)
    async def http_probe(self, evt: MessageEvent, url: str) -> None:
        if not self._allowed(evt.sender):
            return
        if not (url.startswith("http://") or url.startswith("https://")):
            await evt.reply("URL must start with `http://` or `https://`.")
            return

        await evt.mark_read()
        timeout_s = self.config["http_timeout"] or 10
        start = time.monotonic()
        try:
            async with self.http.get(
                url,
                # Don't follow redirects -- showing the 30x + Location is
                # more useful for diagnostics than silently chasing them.
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=timeout_s),
            ) as resp:
                body_bytes = await resp.read()
                elapsed_ms = (time.monotonic() - start) * 1000
                status, reason = resp.status, resp.reason or ""
                interesting = (
                    "content-type", "content-length", "server", "location",
                    "x-frame-options", "strict-transport-security",
                    "cache-control", "set-cookie",
                )
                hdrs = {h: resp.headers.get(h) for h in interesting if resp.headers.get(h)}
        except asyncio.TimeoutError:
            await evt.reply(f"HTTP request timed out after {timeout_s}s.")
            return
        except Exception as e:
            await evt.reply(f"HTTP request failed: `{e}`")
            return

        out = [
            f"status   {status} {reason}",
            f"time     {elapsed_ms:.0f} ms",
            f"size     {len(body_bytes)} bytes",
        ]
        if hdrs:
            max_h = max(len(h) for h in hdrs)
            out.append("")
            out.extend(f"{h:<{max_h}}  {v}" for h, v in hdrs.items())
        body = "\n".join(out)
        await evt.reply(f"**HTTP `{url}`**\n```\n{body}\n```")

    # ----- !whois -----

    @command.new("whois", help="WHOIS lookup (e.g. !whois example.com)")
    @command.argument("domain", required=True)
    async def whois(self, evt: MessageEvent, domain: str) -> None:
        if not self._allowed(evt.sender):
            return
        if not HOST_RE.match(domain or ""):
            await evt.reply(f"Invalid domain: `{domain}`")
            return

        await evt.mark_read()
        try:
            data = await self._whois_chain(domain)
        except Exception as e:
            await evt.reply(f"WHOIS failed: `{e}`")
            return

        # Matrix has a per-event size limit (~64KB). Truncate aggressively
        # so we don't blow past it on long .com responses.
        if len(data) > 4000:
            data = data[:4000].rstrip() + "\n... (truncated)"
        await evt.reply(f"**whois `{domain}`**\n```\n{data}\n```")

    async def _whois_query(self, query: str, server: str) -> str:
        reader, writer = await asyncio.open_connection(server, 43)
        writer.write(f"{query}\r\n".encode())
        await writer.drain()
        chunks = []
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            chunks.append(chunk)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return b"".join(chunks).decode("utf-8", errors="replace")

    async def _whois_chain(self, domain: str) -> str:
        """Ask IANA for the authoritative whois server, then re-query.
        Falls back to the IANA delegation response if no referral is found."""
        iana_resp = await self._whois_query(domain, "whois.iana.org")
        for line in iana_resp.splitlines():
            line_l = line.strip().lower()
            if line_l.startswith("refer:") or line_l.startswith("whois:"):
                _, _, server = line.partition(":")
                server = server.strip()
                if server:
                    return await self._whois_query(domain, server)
        return iana_resp

    # ----- !geoip -----

    @command.new("geoip", help="IP geolocation (e.g. !geoip 8.8.8.8)")
    @command.argument("ip", required=True)
    async def geoip(self, evt: MessageEvent, ip: str) -> None:
        if not self._allowed(evt.sender):
            return
        if not HOST_RE.match(ip or ""):
            await evt.reply(f"Invalid IP/host: `{ip}`")
            return

        await evt.mark_read()
        url = self.config["geoip_url"]
        try:
            async with self.http.get(
                f"{url}/{ip}",
                params={
                    "fields": (
                        "status,message,country,countryCode,regionName,city,"
                        "isp,org,as,query,lat,lon,timezone"
                    ),
                },
            ) as resp:
                data = await resp.json()
        except Exception as e:
            await evt.reply(f"GeoIP failed: `{e}`")
            return

        if data.get("status") != "success":
            await evt.reply(f"GeoIP error: {data.get('message', 'unknown')}")
            return

        body = (
            f"ip          {data.get('query', '')}\n"
            f"country     {data.get('country', '')} ({data.get('countryCode', '')})\n"
            f"region      {data.get('regionName', '')}\n"
            f"city        {data.get('city', '')}\n"
            f"timezone    {data.get('timezone', '')}\n"
            f"lat,lon     {data.get('lat', '')}, {data.get('lon', '')}\n"
            f"isp         {data.get('isp', '')}\n"
            f"org         {data.get('org', '')}\n"
            f"asn         {data.get('as', '')}"
        )
        await evt.reply(f"**GeoIP `{ip}`**\n```\n{body}\n```")


def _fetch_cert(host: str, port: int) -> tuple[dict, str]:
    """Synchronous TLS handshake + cert read. Wrapped in run_in_executor
    by the caller; lives at module scope so the executor doesn't pickle
    `self`.

    Returns (cert_dict, verify_status). The cert is always fetched, even
    when it is self-signed or otherwise untrusted, so we can still show
    its details. `verify_status` is "OK" when the chain and hostname
    verify against the system trust store, otherwise the reason it failed.
    """
    # Fetch the cert without verification so untrusted/self-signed certs
    # still return details instead of raising during the handshake.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=5) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            der = ssock.getpeercert(binary_form=True)

    # With verification disabled getpeercert() returns {}, so decode the
    # DER ourselves into the same dict shape via the stdlib parser.
    pem = ssl.DER_cert_to_PEM_cert(der)
    tmp = tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False)
    try:
        tmp.write(pem)
        tmp.close()
        cert = ssl._ssl._test_decode_cert(tmp.name)
    finally:
        os.unlink(tmp.name)

    # Separately determine whether the cert actually verifies.
    verify_status = "OK"
    try:
        vctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=5) as sock:
            with vctx.wrap_socket(sock, server_hostname=host):
                pass
    except ssl.SSLCertVerificationError as e:
        verify_status = e.verify_message or str(e)
    except Exception as e:
        verify_status = str(e)

    return cert, verify_status


def _parse_target(raw: str) -> Union[tuple, str]:
    """Parse a `!cert` target. Accepts `host`, `host:port`, or `host port`.
    Returns `(host, port)` on success or a reply-ready error string."""
    toks = (raw or "").split()
    if not toks:
        return "No host given."
    host, _, port_str = toks[0].partition(":")
    if not port_str and len(toks) > 1:
        port_str = toks[1]
    if not HOST_RE.match(host or ""):
        return f"Invalid host: `{host}`"
    if port_str:
        try:
            port = int(port_str)
        except ValueError:
            return f"Invalid port: `{port_str}`"
        if not (1 <= port <= 65535):
            return f"Port out of range: `{port}`"
    else:
        port = 443
    return host, port


def _parse_watch_args(raw: str) -> Union[tuple, str]:
    """Parse `!cert watch <host>[:port] <label>`. The first whitespace token
    is the endpoint (port defaults to 443, or use `host:port`); everything
    after it is the required, free-form label (spaces allowed). Returns
    `(host, port, label)` or a reply-ready error string."""
    parts = (raw or "").strip().split(None, 1)
    if not parts:
        return "Usage: `!cert watch <host>[:port] <label>`"
    target = _parse_target(parts[0])
    if isinstance(target, str):
        return target
    host, port = target
    label = parts[1].strip() if len(parts) > 1 else ""
    if not label:
        return "A label is required: `!cert watch <host>[:port] <label>`"
    if len(label) > 100:
        return "Label too long (max 100 characters)."
    return host, port, label


def _cert_days_left(cert: dict) -> Optional[int]:
    """Whole days until the cert's notAfter (negative if already expired).
    Returns None if the date can't be parsed."""
    not_after = cert.get("notAfter", "")
    try:
        return int((ssl.cert_time_to_seconds(not_after) - time.time()) / 86400)
    except Exception:
        return None


def _cert_days_since(time_str: str) -> Optional[int]:
    """Whole days since an OpenSSL cert time (positive if in the past, i.e.
    already valid; negative if not yet valid). None if it can't be parsed."""
    try:
        return int((time.time() - ssl.cert_time_to_seconds(time_str)) / 86400)
    except Exception:
        return None


def _ordinal(n: int) -> str:
    """1 -> '1st', 2 -> '2nd', 3 -> '3rd', 11 -> '11th', 21 -> '21st', ..."""
    if 11 <= (n % 100) <= 13:
        suffix = "th"
    else:
        suffix = {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
    return f"{n}{suffix}"


def _fmt_days(n: int) -> str:
    """Pluralise a day count: 1 -> '1 day', 12 -> '12 days'."""
    return f"{n} day" if n == 1 else f"{n} days"


def _format_cert_time(time_str: str, tz: tzinfo) -> str:
    """Render an OpenSSL cert time (notBefore/notAfter) as e.g.
    'Wed July 20th 2026 at 12:00:00 EDT' in `tz`. Returns the raw string
    (or '') if it can't be parsed."""
    try:
        secs = ssl.cert_time_to_seconds(time_str)
    except Exception:
        return time_str or ""
    dt = datetime.fromtimestamp(secs, tz=timezone.utc).astimezone(tz)
    tzname = dt.strftime("%Z") or "UTC"
    return (
        f"{dt.strftime('%a')} {dt.strftime('%B')} {_ordinal(dt.day)} "
        f"{dt.year} at {dt.strftime('%H:%M:%S')} {tzname}"
    )


def _format_expiry(cert: dict, tz: tzinfo) -> str:
    """Human-readable notAfter for `cert` in `tz`."""
    return _format_cert_time(cert.get("notAfter", ""), tz)


def _cert_alert_text(
    label: str, host: str, port: int, state: str,
    days: Optional[int], detail: str, expires: str,
) -> str:
    """Room-facing alert message for a watched cert's current state. Leads
    with the human label so IP-based watches are still identifiable."""
    tgt = f"**{label}** (`{host}:{port}`)"
    when = f" ({expires})" if expires else ""
    if state == "expired":
        ago = f"{_fmt_days(abs(days))} ago" if days is not None else "some time ago"
        return f"**[CERT EXPIRED]** {tgt} expired {ago}{when}."
    if state == "critical":
        return f"**[CERT CRITICAL]** {tgt} expires in {_fmt_days(days)}{when}."
    if state == "warn":
        return f"**[CERT EXPIRING]** {tgt} expires in {_fmt_days(days)}{when}."
    if state == "error":
        return f"**[CERT CHECK FAILED]** {tgt}: {detail}"
    return f"**[CERT OK]** {tgt} is valid again — {_fmt_days(days)} left{when}."


def _cert_status_line(
    label: str, host: str, port: int, state: str, days: Optional[int], detail: str
) -> str:
    """Compact one-line status for `!cert list` / `!cert check` code blocks."""
    tgt = f"{host}:{port}"
    state_lbl = {
        "ok": "OK", "warn": "EXPIRING", "critical": "CRITICAL",
        "expired": "EXPIRED", "error": "ERROR", "unknown": "PENDING",
    }.get(state, state)
    base = f"{label:<24}  {tgt:<24}  {state_lbl:<9}"
    if state == "error":
        return f"{base}  {detail}"
    if state == "expired":
        n = abs(days) if days is not None else "?"
        return f"{base}  expired {n}d ago"
    if days is not None:
        return f"{base}  {days}d left"
    return f"{label:<24}  {tgt:<24}  {state_lbl}"
