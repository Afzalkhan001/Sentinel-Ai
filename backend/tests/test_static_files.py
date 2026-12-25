"""The SPA route must never serve files from outside the built frontend."""
import asyncio
from urllib.parse import unquote

import pytest
from fastapi import FastAPI

from app.main import mount_spa

SECRET = b"file-outside-static"


@pytest.fixture
def site(tmp_path):
    static = tmp_path / "static"
    (static / "assets").mkdir(parents=True)
    (static / "index.html").write_bytes(b"index")
    (static / "favicon.svg").write_bytes(b"icon")
    (static / "assets" / "app.js").write_bytes(b"js")
    (tmp_path / "secret.txt").write_bytes(SECRET)
    # Shares the "static" prefix, so a plain startswith() check would let it through.
    (tmp_path / "static-backup").mkdir()
    (tmp_path / "static-backup" / "secret.txt").write_bytes(SECRET)
    app = FastAPI()
    mount_spa(app, str(static))
    return app, tmp_path


def get(app, raw_path):
    """Call the app directly: HTTP clients tidy up "../" before sending it."""
    sent = []
    incoming = [{"type": "http.request", "body": b"", "more_body": False}]
    finished = asyncio.Event()

    async def receive():
        if incoming:
            return incoming.pop()
        await finished.wait()  # stay connected until the whole response is out
        return {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)
        if message["type"] == "http.response.body" and not message.get("more_body"):
            finished.set()

    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET",
        "scheme": "http", "path": unquote(raw_path), "raw_path": raw_path.encode(),
        "root_path": "", "query_string": b"", "headers": [],
        "client": ("test", 1), "server": ("test", 80),
    }
    asyncio.run(app(scope, receive, send))
    return sent[0]["status"], b"".join(m.get("body", b"") for m in sent[1:])


@pytest.mark.parametrize("path", [
    "/../secret.txt",
    "/..%2fsecret.txt",
    "/%2e%2e/secret.txt",
    "/assets/../../secret.txt",
    "/../static-backup/secret.txt",
])
def test_traversal_never_returns_the_file(site, path):
    app, _ = site
    status, body = get(app, path)
    assert SECRET not in body
    assert (status, body) == (200, b"index") or status == 404


def test_absolute_path_gets_index_not_the_file(site):
    app, tmp_path = site
    assert get(app, "/" + str(tmp_path / "secret.txt")) == (200, b"index")


def test_null_byte_gets_index(site):
    app, _ = site
    assert get(app, "/favicon.svg%00") == (200, b"index")


@pytest.mark.parametrize("path,body", [
    ("/", b"index"),
    ("/scan/repo", b"index"),
    ("/favicon.svg", b"icon"),
    ("/assets/app.js", b"js"),
])
def test_normal_pages_still_work(site, path, body):
    app, _ = site
    assert get(app, path) == (200, body)
