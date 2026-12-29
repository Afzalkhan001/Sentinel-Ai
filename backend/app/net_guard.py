"""Stops user-supplied URLs from reaching private or internal addresses (SSRF).

Every outbound request to a URL that a user can influence goes through
GuardedTransport. It resolves the host, refuses the request if any address is
not public, and connects to the address it checked. Because the transport runs
for each hop, redirects are checked too, and a second DNS answer cannot swap
in a private address after the check.

Set ALLOW_PRIVATE_TARGETS=true only on a machine you run for yourself, for
example to test a local Ollama model.
"""
import asyncio
import ipaddress
import socket
from urllib.parse import urlparse

import httpx

from .config import settings


class BlockedTargetError(httpx.RequestError):
    """The target resolves to an address that is not public."""


def _is_public(ip: str) -> bool:
    addr = ipaddress.ip_address(ip.split("%", 1)[0])
    if isinstance(addr, ipaddress.IPv6Address):
        embedded = addr.ipv4_mapped or addr.sixtofour or (addr.teredo[1] if addr.teredo else None)
        if embedded is not None:
            addr = embedded
        elif addr in ipaddress.ip_network("64:ff9b::/96"):
            addr = ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return addr.is_global and not addr.is_multicast


def resolve_public(host: str, port: int) -> str:
    """Return one public address for host, or raise if any address is not public."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as e:
        raise BlockedTargetError("Target host could not be resolved.") from e
    ips = [info[4][0] for info in infos]
    if not ips or not all(_is_public(ip) for ip in ips):
        raise BlockedTargetError("Target is not a public address.")
    return ips[0]


def check_repo_url(url: str) -> None:
    """Raise if a git URL points at a host that is not public."""
    if settings.allow_private_targets:
        return
    if url.startswith("git@"):
        host, port = url[4:].split(":", 1)[0], 22
    else:
        parsed = urlparse(url)
        host, port = parsed.hostname or "", parsed.port or (443 if parsed.scheme == "https" else 80)
    resolve_public(host, port)


class GuardedTransport(httpx.AsyncHTTPTransport):
    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if not settings.allow_private_targets:
            host = request.url.host
            port = request.url.port or (443 if request.url.scheme == "https" else 80)
            ip = await asyncio.to_thread(resolve_public, host, port)
            # Connect to the checked address. The Host header is already set, and
            # sni_hostname keeps certificate checks on the original name.
            request = httpx.Request(
                request.method, request.url.copy_with(host=ip), headers=request.headers,
                stream=request.stream, extensions={**request.extensions, "sni_hostname": host},
            )
        return await super().handle_async_request(request)
