"""Fetch URLs that come from scanned (untrusted) repositories without becoming an SSRF proxy.

Rules: https only, every resolved address must be public (no loopback, private, link-local such
as the cloud metadata endpoint, or reserved ranges), redirects are re-validated, size and time are
capped. Known limit: DNS can change between this check and the connection (rebinding). Run the
agent in a network environment without access to internal services as the second line of defense.
"""

from __future__ import annotations

import ipaddress
import socket
import urllib.error
import urllib.parse
import urllib.request

MAX_BYTES = 500_000
MAX_REDIRECTS = 3
TIMEOUT = 15


class UnsafeURL(ValueError):
    pass


def validate_public_https(url: str) -> None:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise UnsafeURL("only https URLs are allowed")
    if parts.username or parts.password:
        raise UnsafeURL("credentials in URL are not allowed")
    try:
        infos = socket.getaddrinfo(parts.hostname, parts.port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise UnsafeURL(f"cannot resolve {parts.hostname}") from exc
    for info in infos:
        addr = ipaddress.ip_address(info[4][0].split("%")[0])
        if not addr.is_global:
            raise UnsafeURL(f"{parts.hostname} resolves to a non-public address")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # we follow redirects manually, with validation
        return None


def open_https(req: urllib.request.Request, timeout: float):
    """urlopen for our own fixed API hosts (GitHub, PyPI, npm, ...), https only.

    urllib also supports file:// and ftp://. Refusing every other scheme here keeps a dynamic
    value from reading local files, so this is the one place the semgrep rule is suppressed.
    """
    if urllib.parse.urlsplit(req.full_url).scheme != "https":
        raise UnsafeURL("only https URLs are allowed")
    return urllib.request.urlopen(  # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
        req, timeout=timeout
    )


def fetch_text(url: str) -> str:
    """GET `url` and return up to MAX_BYTES of text. Raises UnsafeURL or URLError."""
    opener = urllib.request.build_opener(_NoRedirect)
    for _ in range(MAX_REDIRECTS + 1):
        validate_public_https(url)
        req = urllib.request.Request(url, headers={"User-Agent": "vibecheck (homepage check)"})
        try:
            with opener.open(req, timeout=TIMEOUT) as resp:
                return resp.read(MAX_BYTES).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            location = exc.headers.get("Location")
            if exc.code in (301, 302, 303, 307, 308) and location:
                url = urllib.parse.urljoin(url, location)
                continue
            raise
    raise UnsafeURL("too many redirects")
