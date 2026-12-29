"""User-supplied URLs must not reach private addresses, directly or by redirect."""
import asyncio
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import httpx
import pytest

from app import net_guard
from app.config import settings
from app.net_guard import BlockedTargetError, GuardedTransport, _is_public, check_repo_url
from app.providers.registry import get_provider


@pytest.fixture
def internal():
    hits = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append((self.path, self.headers.get("Host")))
            self.send_response(302 if self.path == "/go" else 200)
            if self.path == "/go":
                self.send_header("Location", "http://internal.test/secret")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        do_POST = do_GET

        def log_message(self, *a):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_port, hits
    server.shutdown()


def fetch(url):
    async def go():
        async with httpx.AsyncClient(transport=GuardedTransport(), follow_redirects=True, timeout=5) as client:
            return await client.get(url)
    return asyncio.run(go())


@pytest.mark.parametrize("ip", [
    "127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
    "224.0.0.1", "::1", "fc00::1", "fe80::1%eth0", "::ffff:127.0.0.1", "64:ff9b::a9fe:a9fe", "2002:7f00:1::",
])
def test_private_addresses_are_not_public(ip):
    assert not _is_public(ip)


@pytest.mark.parametrize("ip", ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"])
def test_public_addresses_are_public(ip):
    assert _is_public(ip)


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "2130706433", "[::1]"])
def test_internal_service_is_never_contacted(internal, host):
    port, hits = internal
    with pytest.raises(BlockedTargetError):
        fetch(f"http://{host}:{port}/")
    assert hits == []


def test_one_private_answer_blocks_the_host(monkeypatch):
    answers = [(2, 1, 6, "", ("1.1.1.1", 80)), (2, 1, 6, "", ("10.0.0.5", 80))]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: answers)
    with pytest.raises(BlockedTargetError):
        net_guard.resolve_public("mixed.test", 80)


def test_redirect_to_private_host_is_blocked_and_host_header_kept(internal, monkeypatch):
    port, hits = internal

    def fake_resolve(host, _port):
        if host == "public.test":
            return "127.0.0.1"  # stands in for a checked public address
        raise BlockedTargetError("Target is not a public address.")

    monkeypatch.setattr(net_guard, "resolve_public", fake_resolve)
    with pytest.raises(BlockedTargetError):
        fetch(f"http://public.test:{port}/go")
    assert hits == [("/go", f"public.test:{port}")]


@pytest.mark.parametrize("name", ["custom", "openai", "anthropic", "gemini", "huggingface"])
def test_every_provider_uses_the_guard(internal, name):
    port, hits = internal
    provider = get_provider(name, "m", "k", f"http://127.0.0.1:{port}", {"method": "GET"})
    result = asyncio.run(provider.complete("hi"))
    assert result.error and hits == []


@pytest.mark.parametrize("url", ["http://127.0.0.1/x.git", "https://localhost/x.git", "git@10.0.0.5:a/b.git"])
def test_private_repo_urls_are_blocked(url):
    with pytest.raises(BlockedTargetError):
        check_repo_url(url)


def test_private_targets_can_be_allowed_for_local_use(internal, monkeypatch):
    port, hits = internal
    monkeypatch.setattr(settings, "allow_private_targets", True)
    assert fetch(f"http://127.0.0.1:{port}/").status_code == 200
    assert len(hits) == 1
