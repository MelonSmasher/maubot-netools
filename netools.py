import asyncio
import os
import re
import socket
import ssl
import tempfile
import time
from typing import Type
from urllib.parse import urlparse

import aiohttp
import dns.asyncquery
import dns.exception
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.reversename
from mautrix.util.config import BaseProxyConfig, ConfigUpdateHelper
from maubot import Plugin, MessageEvent
from maubot.handlers import command


# Strict enough to reject shell metacharacters and whitespace; lenient
# enough to accept hostnames + IPv4 + IPv6 textual forms.
HOST_RE = re.compile(r"^[a-zA-Z0-9.\-:]{1,253}$")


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


class NetToolsPlugin(Plugin):
    async def start(self) -> None:
        await super().start()
        self.config.load_and_update()

    @classmethod
    def get_config_class(cls) -> Type[BaseProxyConfig]:
        return Config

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

    @command.new("cert", help="TLS cert info (e.g. !cert example.com[:443])")
    @command.argument("hostport", required=True)
    async def cert(self, evt: MessageEvent, hostport: str) -> None:
        if not self._allowed(evt.sender):
            return
        host, _, port_str = hostport.partition(":")
        if not HOST_RE.match(host or ""):
            await evt.reply(f"Invalid host: `{host}`")
            return
        try:
            port = int(port_str) if port_str else 443
        except ValueError:
            await evt.reply(f"Invalid port: `{port_str}`")
            return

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

        not_after = cert.get("notAfter", "")
        try:
            days_left = int((ssl.cert_time_to_seconds(not_after) - time.time()) / 86400)
            expiry = f"{not_after}  ({days_left} days)"
        except Exception:
            expiry = not_after

        sans = ", ".join(v for _, v in cert.get("subjectAltName", []))
        body = (
            f"subject     {join_dn(cert.get('subject', ()))}\n"
            f"issuer      {join_dn(cert.get('issuer', ()))}\n"
            f"not before  {cert.get('notBefore', '')}\n"
            f"not after   {expiry}\n"
            f"sans        {sans}\n"
            f"verify      {verify_status}"
        )
        await evt.reply(f"**TLS cert `{host}:{port}`**\n```\n{body}\n```")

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
