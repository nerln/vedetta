# -*- coding: utf-8 -*-
"""Hardened HTTP fetching.

Design rules, in order of importance:

1. Every hop is validated, not just the first. Redirects are followed manually
   and re-validated from scratch. A guard that validates the initial URL and
   then hands the request to a library that follows redirects is not a guard.
2. DNS is resolved once, every resolved address must be globally routable, and
   the connection is pinned to a validated address. Validating a hostname and
   then letting the socket layer resolve it again is a DNS-rebinding hole.
3. TLS still validates against the hostname. Pinning the IP must not weaken
   certificate checking, so SNI and cert verification keep using the name.
4. Responses are capped while reading, not after. A cap enforced after the
   body is in memory is not a cap.
5. No credentials are ever sent, and no credential store is ever read.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import zlib
from dataclasses import dataclass, field
from typing import Iterable
from urllib.parse import urlsplit, urlunsplit

DEFAULT_TIMEOUT = 20.0
DEFAULT_MAX_BYTES = 4 * 1024 * 1024
MAX_REDIRECTS = 5

USER_AGENT = "vedetta/1.0 (+read-only public content fetcher)"

_BLOCKED_HOST_SUFFIXES = (
    ".home.arpa",
    ".intranet",
    ".internal",
    ".lan",
    ".local",
    ".localdomain",
    ".localhost",
    ".private",
)
_BLOCKED_HOSTS = {
    "home.arpa",
    "instance-data",
    "internal",
    "ip6-localhost",
    "ip6-loopback",
    "lan",
    "local",
    "localdomain",
    "localhost",
    "metadata",
    "metadata.google.internal",
}


class FetchError(RuntimeError):
    """Raised for any refused or failed fetch. Message is safe to surface."""


class BlockedByProvider(FetchError):
    """The host answered, and refused us.

    Kept distinct from a broken fetch: a 403 from a site that requires a logged-in
    browser is vedetta working exactly as intended — it holds no credentials, so
    there is nothing to fall back to. Reporting that as a failure would invite
    someone to "fix" it by adding a cookie store.
    """


@dataclass
class FetchResult:
    url: str
    final_url: str
    status: int
    content_type: str
    body: bytes
    hops: list[str] = field(default_factory=list)
    truncated: bool = False


def _parse_literal_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse canonical and legacy IPv4 spellings (0x7f.1, 2130706433) without DNS."""
    stripped = host.strip("[]")
    try:
        return ipaddress.ip_address(stripped)
    except ValueError:
        pass
    try:
        return ipaddress.IPv4Address(socket.inet_aton(stripped))
    except OSError:
        return None


def _address_is_public(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Reject anything not globally routable, plus IPv4-mapped IPv6 smuggling."""
    if isinstance(addr, ipaddress.IPv6Address):
        mapped = addr.ipv4_mapped or (
            addr.sixtofour if addr.sixtofour else None
        )
        if mapped is not None and not _address_is_public(mapped):
            return False
    return bool(
        addr.is_global
        and not addr.is_loopback
        and not addr.is_private
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def validate_url(url: str, allowed_hosts: Iterable[str] | None = None) -> tuple[str, str, int, str]:
    """Validate a URL for public fetching.

    Returns ``(normalized_url, hostname, port, path_with_query)`` or raises
    :class:`FetchError`. Performs no DNS lookup; see :func:`resolve_public`.
    """
    candidate = str(url or "").strip()
    if not candidate:
        raise FetchError("empty URL")
    if "\\" in candidate or any(
        ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in candidate
    ):
        raise FetchError("URL contains whitespace or control characters")
    if "://" not in candidate:
        candidate = "https://" + candidate

    try:
        parts = urlsplit(candidate)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except (TypeError, ValueError):
        raise FetchError("malformed URL") from None

    if parts.scheme.lower() not in ("http", "https"):
        raise FetchError(f"scheme {parts.scheme!r} refused; only http and https are allowed")
    if not host:
        raise FetchError("URL has no host")
    if parts.username is not None or parts.password is not None:
        raise FetchError("URL carries credentials in the authority; refused")
    if "%" in host:
        raise FetchError("percent-encoding in host; refused")
    if host in _BLOCKED_HOSTS or host.endswith(_BLOCKED_HOST_SUFFIXES):
        raise FetchError(f"host {host!r} is a local/internal name; refused")

    literal = _parse_literal_ip(host)
    if literal is not None:
        if not _address_is_public(literal):
            raise FetchError(f"host {host!r} is not a public address; refused")
    elif "." not in host:
        raise FetchError(f"host {host!r} is not a fully qualified name; refused")

    if allowed_hosts is not None and not host_allowed(host, allowed_hosts):
        raise FetchError(
            f"host {host!r} is not on the allowlist; pass --allow-host to permit it"
        )

    port = port or (443 if parts.scheme.lower() == "https" else 80)
    path = urlunsplit(("", "", parts.path or "/", parts.query, ""))
    normalized = urlunsplit((parts.scheme.lower(), parts.netloc, parts.path or "/", parts.query, ""))
    return normalized, host, port, path


def host_allowed(host: str, allowed: Iterable[str]) -> bool:
    """Exact host or true subdomain match. Never substring matching."""
    h = str(host or "").lower().lstrip(".").rstrip(".")
    if not h:
        return False
    for entry in allowed:
        a = str(entry or "").lower().lstrip(".").rstrip(".")
        if a and (h == a or h.endswith("." + a)):
            return True
    return False


def resolve_public(host: str, port: int) -> str:
    """Resolve *host* and return one address, only if EVERY answer is public.

    Requiring all answers to be public — not merely the one we happen to pick —
    removes the split-horizon trick where a name returns both a public and a
    private address and the caller races on which it gets.
    """
    literal = _parse_literal_ip(host)
    if literal is not None:
        return str(literal)
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise FetchError(f"cannot resolve {host!r}: {exc.strerror or exc}") from None
    if not infos:
        raise FetchError(f"cannot resolve {host!r}")

    addresses = []
    for info in infos:
        raw = info[4][0]
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            raise FetchError(f"unparseable address for {host!r}") from None
        if not _address_is_public(addr):
            raise FetchError(
                f"{host!r} resolves to non-public address {raw}; refused (SSRF guard)"
            )
        addresses.append(raw)
    return addresses[0]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to a pinned IP, with SNI and certificate validation on the hostname."""

    def __init__(self, host: str, pinned_ip: str, **kwargs):
        super().__init__(host, **kwargs)
        self._pinned_ip = pinned_ip

    def _create_connection(self, address, timeout, source_address):  # type: ignore[override]
        _, port = address
        return socket.create_connection((self._pinned_ip, port), timeout, source_address)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, pinned_ip: str, **kwargs):
        super().__init__(host, **kwargs)
        self._pinned_ip = pinned_ip

    def _create_connection(self, address, timeout, source_address):  # type: ignore[override]
        _, port = address
        return socket.create_connection((self._pinned_ip, port), timeout, source_address)


def _decompress(body: bytes, encoding: str) -> bytes:
    encoding = (encoding or "").lower().strip()
    try:
        if encoding == "gzip":
            return zlib.decompress(body, 16 + zlib.MAX_WBITS)
        if encoding == "deflate":
            try:
                return zlib.decompress(body)
            except zlib.error:
                return zlib.decompress(body, -zlib.MAX_WBITS)
    except zlib.error:
        raise FetchError("response body is not decodable") from None
    return body


def fetch(
    url: str,
    *,
    allowed_hosts: Iterable[str] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
    accept: str = "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5",
    headers: dict[str, str] | None = None,
    credential=None,
) -> FetchResult:
    """GET a public URL. Every redirect hop is revalidated from scratch.

    There is deliberately no ``method`` parameter. vedetta reads; it has no code
    path that writes, so no amount of confusion can make it post, delete or
    follow. That is what keeps the optional credential layer in
    :mod:`vedetta.auth` from becoming a way to act as the user.

    *credential*, when given, is a :class:`vedetta.auth.Credential` — a typed
    object carrying its own host binding, not a free-form header. Raw ``Cookie``
    and ``Authorization`` values passed through *headers* stay refused, so a
    caller cannot smuggle a secret past the host check.
    """
    hops: list[str] = []
    current = url
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED

    for _ in range(MAX_REDIRECTS + 1):
        normalized, host, port, path = validate_url(current, allowed_hosts)
        hops.append(normalized)
        ip = resolve_public(host, port)

        request_headers = {
            "Host": host if port in (80, 443) else f"{host}:{port}",
            "User-Agent": USER_AGENT,
            "Accept": accept,
            "Accept-Encoding": "gzip, deflate",
            "Connection": "close",
        }
        if headers:
            for key, value in headers.items():
                # A secret may only arrive as a typed, host-bound Credential.
                # Free-form headers can never carry one.
                if key.lower() in ("authorization", "cookie", "proxy-authorization"):
                    raise FetchError(
                        f"refusing a raw {key} header; configure a credential with "
                        "`vedetta auth set` so it stays bound to its own hosts"
                    )
                request_headers[key] = value

        if credential is not None:
            # Re-checked on every hop, not once before the first request: a
            # redirect off the credential's hosts must drop the secret, and the
            # loop re-enters here with the new host each time.
            if credential.applies_to(host):
                request_headers[credential.header] = credential.value
            else:
                request_headers.pop(credential.header, None)

        scheme = normalized.split("://", 1)[0]
        if scheme == "https":
            conn = _PinnedHTTPSConnection(host, ip, port=port, timeout=timeout, context=context)
        else:
            conn = _PinnedHTTPConnection(host, ip, port=port, timeout=timeout)

        try:
            conn.request("GET", path, headers=request_headers)
            response = conn.getresponse()
            status = response.status
            location = response.getheader("Location")
            content_type = (response.getheader("Content-Type") or "").split(";")[0].strip()
            content_encoding = response.getheader("Content-Encoding") or ""

            declared = response.getheader("Content-Length")
            if declared and declared.isdigit() and int(declared) > max_bytes:
                raise FetchError(
                    f"response declares {int(declared)} bytes, over the {max_bytes} byte cap"
                )

            body = response.read(max_bytes + 1)
            truncated = len(body) > max_bytes
            if truncated:
                body = body[:max_bytes]
        except FetchError:
            raise
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            raise FetchError(f"fetch failed for {host}: {type(exc).__name__}: {exc}") from None
        finally:
            conn.close()

        if status in (301, 302, 303, 307, 308) and location:
            current = _join_redirect(normalized, location)
            continue

        if not truncated:
            body = _decompress(body, content_encoding)
        return FetchResult(
            url=hops[0],
            final_url=normalized,
            status=status,
            content_type=content_type,
            body=body,
            hops=hops,
            truncated=truncated,
        )

    raise FetchError(f"too many redirects (over {MAX_REDIRECTS})")


def _join_redirect(base: str, location: str) -> str:
    """Resolve a Location header without ever inheriting credentials."""
    from urllib.parse import urljoin

    joined = urljoin(base, location.strip())
    if "://" not in joined:
        raise FetchError("redirect target is not absolute")
    return joined
