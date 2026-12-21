import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tip.config import Config  # noqa: E402
from tip.context import Context  # noqa: E402

FIX = Path(__file__).parent / "fixtures"


class FakeFetcher:
    """Serves canned bytes by URL substring; records requests."""
    routes = {}
    seen = []

    def __init__(self, ctx, source, **kw):
        self.ctx, self.source, self.min_interval = ctx, source, 0

    def get(self, url, headers=None, params=None, **kw):
        FakeFetcher.seen.append((url, params, headers))
        for needle, body in FakeFetcher.routes.items():
            if needle in url:
                return body() if callable(body) else body
        raise RuntimeError(f"no fixture for {url}")


@pytest.fixture
def ctx(tmp_path):
    return Context(Config(data_dir=tmp_path / "data"))


@pytest.fixture
def fake():
    FakeFetcher.routes, FakeFetcher.seen = {}, []
    return FakeFetcher


def fixture_bytes(name):
    """Fixtures are written for fixed dates; shift them so 12-12 is always 'today'."""
    from datetime import datetime, timedelta, timezone
    data = (FIX / name).read_bytes()
    if name.endswith(".gz"):
        import gzip
        data = gzip.decompress(data)
        gz = True
    else:
        gz = False
    today = datetime.now(timezone.utc)
    for day in (12, 11, 10, 9):
        d = today - timedelta(days=12 - day)
        data = data.replace(f"2026-12-{day:02d}".encode(), d.strftime("%Y-%m-%d").encode())
        data = data.replace(f"{day} Dec 2026".encode(), d.strftime("%d %b %Y").encode())
    if gz:
        import gzip
        data = gzip.compress(data)
    return data


import socket
import threading
import time

import requests
import uvicorn


class Client:
    def __init__(self, base):
        self.base, self.s = base, requests.Session()

    def req(self, method, path, **kw):
        headers = kw.pop("headers", {})
        if method != "GET" and "Authorization" not in headers:
            headers.setdefault("X-Requested-With", "tip")
        return self.s.request(method, self.base + path, headers=headers, timeout=30, **kw)

    def get(self, path, **kw): return self.req("GET", path, **kw)
    def post(self, path, **kw): return self.req("POST", path, **kw)
    def patch(self, path, **kw): return self.req("PATCH", path, **kw)
    def put(self, path, **kw): return self.req("PUT", path, **kw)
    def delete(self, path, **kw): return self.req("DELETE", path, **kw)

    def login(self, user, password):
        r = self.post("/api/auth/login", json={"username": user, "password": password})
        assert r.status_code == 200, r.text
        return self


@pytest.fixture
def server(ctx):
    from tip import auth
    from tip.api import create_app
    auth.create_user(ctx, "admin", "correct-horse-battery", "admin")
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    srv = uvicorn.Server(uvicorn.Config(create_app(ctx, start_scheduler=False), host="127.0.0.1", port=port,
                                        log_level="error"))
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    srv.should_exit = True
    thread.join(5)


@pytest.fixture
def admin(server):
    return Client(server).login("admin", "correct-horse-battery")


@pytest.fixture
def populated(ctx, fake):
    from tip import runner
    runner.seed_sources(ctx)
    ctx.set_setting("OTX_API_KEY", "x" * 20, secret=True)
    for name, route, fx in [("blocklist_de", "lists.blocklist.de", "blocklist_de.txt"),
                            ("feodo", "feodotracker", "feodo.json"), ("openphish", "openphish", "openphish.txt"),
                            ("phishing_database", "Phishing.Database", "phish_domains.txt"),
                            ("otx", "otx.alienvault.com", "otx.json"), ("cisa_kev", "known_exploited", "kev.json"),
                            ("nvd", "services.nvd.nist.gov", "nvd.json"), ("epss", "epss", "epss.csv.gz"),
                            ("cisa_advisories", "cisa.gov", "feed.xml")]:
        fake.routes[route] = fixture_bytes(fx)
        out = runner.run_source(ctx, name, fetcher_factory=lambda c, n: fake(c, n))
        assert out["ok"], (name, out["error"])
    return ctx
