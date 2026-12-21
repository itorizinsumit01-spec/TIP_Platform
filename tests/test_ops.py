import gzip
import json
import sqlite3
from datetime import timedelta

from conftest import fixture_bytes

from tip import alerts, integrations, maintenance, runner, scoring
from tip.util import ago, iso, now


class Sess:
    def __init__(self, status=200, body=None):
        self.calls, self.status, self.body = [], status, body or {}

    def post(self, url, **kw):
        self.calls.append((url, kw))
        outer = self

        class R:
            status_code = outer.status
            def json(self): return outer.body
        return R()


def add_channel(ctx, kind="webhook", events="ioc,kev", floor=50):
    ctx.db.insert("INSERT INTO channels(name,kind,config,events,min_confidence) VALUES(?,?,?,?,?)",
                  ("c", kind, ctx.box.seal({"url": "https://h.example/x", "secret": "k"}), events, floor))


def test_alert_dispatch_marks_only_on_success_and_retries(populated, monkeypatch):
    ctx = populated
    sent = []
    monkeypatch.setattr(alerts, "send", lambda ch, cfg, title, lines, payload: sent.append((title, payload)))
    assert alerts.dispatch(ctx) == 0                        # no channel -> nothing happens, nothing marked
    assert ctx.db.scalar("SELECT COUNT(*) FROM iocs WHERE alerted=0") > 0
    add_channel(ctx)
    ctx.db.execute("UPDATE cves SET alerted=0 WHERE cve_id='CVE-2024-3400'")
    n_before = ctx.db.scalar("SELECT COUNT(*) FROM iocs WHERE alerted=0 AND confidence>=50 AND is_fp=0")
    alerts.dispatch(ctx)
    assert [t for t, _ in sent if "KEV" in t] and [t for t, _ in sent if "indicator" in t]
    assert ctx.db.scalar("SELECT COUNT(*) FROM iocs WHERE alerted=0 AND confidence>=50") == 0
    count = sum(len(p["items"]) for t, p in sent if "indicator" in t)
    assert count == n_before
    sent.clear()
    alerts.dispatch(ctx)
    assert sent == []                                       # nothing repeated

    def boom(*a):
        raise RuntimeError("HTTP 500")
    ctx.db.execute("UPDATE iocs SET alerted=0 WHERE id=(SELECT MIN(id) FROM iocs WHERE confidence>=50)")
    monkeypatch.setattr(alerts, "send", boom)
    alerts.dispatch(ctx)
    assert ctx.db.scalar("SELECT COUNT(*) FROM iocs WHERE alerted=0 AND confidence>=50") == 1   # kept for retry
    assert ctx.db.scalar("SELECT COUNT(*) FROM delivery_log WHERE ok=0") >= 1


def test_webhook_signature(monkeypatch):
    import hashlib, hmac
    captured = {}

    class R:
        status_code = 200
    monkeypatch.setattr(alerts.requests, "post", lambda url, data=None, headers=None, **kw: captured.update(d=data, h=headers) or R())
    alerts.send({"kind": "webhook"}, {"url": "https://h.example", "secret": "s"}, "t", [], {"a": 1})
    expect = "sha256=" + hmac.new(b"s", captured["d"], hashlib.sha256).hexdigest()
    assert captured["h"]["X-TIP-Signature"] == expect


def test_integration_payloads(populated):
    ctx = populated
    rows = ctx.db.query("SELECT id,type,value,first_seen,last_seen,confidence,severity,tags,description,country FROM iocs WHERE confidence>=50 LIMIT 5")
    from tip.query import attach_details
    attach_details(ctx.db, rows)
    s = Sess()
    cfg = {"url": "https://siem.example"}
    integrations.push({"kind": "misp"}, {**cfg, "api_key": "K"}, rows, s)
    ev = s.calls[-1][1]["json"]["Event"]
    assert s.calls[-1][0].endswith("/events/add") and s.calls[-1][1]["headers"]["Authorization"] == "K"
    assert {a["type"] for a in ev["Attribute"]} <= {"ip-dst", "domain", "url", "md5", "sha1", "sha256"}
    integrations.push({"kind": "splunk"}, {**cfg, "token": "T"}, rows, s)
    assert s.calls[-1][1]["headers"]["Authorization"] == "Splunk T"
    assert json.loads(s.calls[-1][1]["data"].splitlines()[0])["sourcetype"] == "tip:ioc"
    integrations.push({"kind": "qradar"}, {**cfg, "token": "T", "reference_set": "TIP IPs/bad"}, rows, s)
    assert "TIP%20IPs%2Fbad" in s.calls[-1][0]
    integrations.push({"kind": "elastic"}, {**cfg, "api_key": "E"}, rows, Sess(body={"errors": False}))
    try:
        integrations.push({"kind": "elastic"}, {**cfg, "api_key": "E"}, rows, Sess(body={"errors": True}))
        assert False
    except RuntimeError:
        pass
    integrations.push({"kind": "thehive"}, {**cfg, "api_key": "H"}, rows[:2], s)
    assert s.calls[-1][0].endswith("/api/v1/alert")


def test_integration_cursor_advances_and_failure_keeps_cursor(populated):
    ctx = populated
    ctx.db.insert("INSERT INTO integrations(name,kind,config,min_confidence,last_cursor) VALUES(?,?,?,?,?)",
                  ("m", "misp", ctx.box.seal({"url": "https://m.example", "api_key": "k"}), 50, "0"))
    bad = Sess(status=500)
    assert integrations.run_all(ctx, session=bad) == 0
    row = ctx.db.one("SELECT * FROM integrations")
    assert row["last_cursor"] == "0" and row["last_status"].startswith("error")
    good = Sess()
    assert integrations.run_all(ctx, session=good) > 0
    cursor = int(ctx.db.one("SELECT last_cursor FROM integrations")["last_cursor"])
    assert cursor > 0
    assert integrations.run_all(ctx, session=good) == 0     # nothing new -> nothing resent


def test_scoring_age_penalty_and_hash_exempt(ctx):
    old = ago(days=40)
    assert scoring.compute([("a", 80)], old, False, False, {}, "ip") == 55
    assert scoring.compute([("a", 80)], old, False, False, {}, "hash") == 80
    assert scoring.compute([("a", 80), ("b", 50)], iso(), False, False, {}, "ip") == 92
    assert scoring.compute([("a", 99), ("b", 99), ("c", 99)], iso(), True, False, {}, "ip") == 100
    assert scoring.compute([("a", 80)], iso(), False, True, {}, "ip") == 0
    assert scoring.severity(90) == "critical" and scoring.severity(49) == "low"


def test_retention_archives_then_purges_to_disk(populated):
    ctx = populated
    ctx.db.execute("UPDATE iocs SET last_seen=? WHERE value='bank-verify.xyz'", (ago(days=100),))
    ctx.db.execute("UPDATE iocs SET last_seen=?, archived=1 WHERE value='secure-metro-login.com'", (ago(days=400),))
    ctx.db.execute("UPDATE iocs SET last_seen=?, blocklisted=1 WHERE value='8.8.4.4'", (ago(days=200),))
    r = maintenance.retention(ctx)
    assert r["purged"] == 1
    assert ctx.db.one("SELECT archived FROM iocs WHERE value='bank-verify.xyz'")["archived"] == 1
    assert ctx.db.one("SELECT archived FROM iocs WHERE value='8.8.4.4'")["archived"] == 0      # curated entries stay
    assert ctx.db.one("SELECT 1 AS x FROM iocs WHERE value='secure-metro-login.com'") is None
    file = next((ctx.config.data_dir / "archive").glob("*.jsonl.gz"))
    assert "secure-metro-login.com" in gzip.open(file, "rt").read()
    assert ctx.db.scalar("SELECT COUNT(*) FROM ioc_sources WHERE ioc_id NOT IN (SELECT id FROM iocs)") == 0


def test_new_sighting_revives_archived(ctx, fake):
    fake.routes["lists.blocklist.de"] = fixture_bytes("blocklist_de.txt")
    runner.seed_sources(ctx)
    runner.run_source(ctx, "blocklist_de", fetcher_factory=lambda c, n: fake(c, n))
    ctx.db.execute("UPDATE iocs SET archived=1")
    ctx.db.execute("UPDATE source_state SET running_since=NULL")
    runner.run_source(ctx, "blocklist_de", fetcher_factory=lambda c, n: fake(c, n))
    assert ctx.db.scalar("SELECT COUNT(*) FROM iocs WHERE archived=1") == 0


def test_backup_is_restorable_and_pruned(populated):
    ctx = populated
    ctx.set_setting("backup_keep", 2)
    for _ in range(3):
        path = maintenance.backup(ctx)
        import time; time.sleep(1.1)
    assert len(list((ctx.config.data_dir / "backups").glob("tip-*"))) == 2
    restored = path.parent / "restored.db"
    restored.write_bytes(gzip.decompress(path.read_bytes()))
    assert sqlite3.connect(restored).execute("SELECT COUNT(*) FROM iocs").fetchone()[0] > 0
    assert oct(path.stat().st_mode & 0o777) == "0o600"


def test_scheduled_export_runs_and_reschedules(populated):
    ctx = populated
    ctx.db.insert("INSERT INTO schedules(name,kind,format,filters,frequency,hour,next_run) VALUES(?,?,?,?,?,?,?)",
                  ("daily blocklist", "iocs", "xlsx", json.dumps({"types": ["ip"]}), "daily", 6, ago(minutes=1)))
    maintenance.run_schedules(ctx)
    row = ctx.db.one("SELECT * FROM schedules")
    assert row["next_run"] > iso() and row["last_run"]
    f = ctx.db.one("SELECT * FROM export_files")
    assert f["stored"] == 1 and (ctx.config.data_dir / "exports" / f["filename"]).exists()
    assert maintenance.next_run("weekly", 6) > maintenance.next_run("daily", 6)


def test_offline_mode_reads_import_folder(ctx, fake):
    ctx.config.offline = True
    folder = ctx.config.data_dir / "import" / "blocklist_de"
    folder.mkdir(parents=True)
    (folder / "list.txt").write_bytes(fixture_bytes("blocklist_de.txt"))
    runner.seed_sources(ctx)
    out = runner.run_source(ctx, "blocklist_de")            # real Fetcher
    assert out["ok"] is True and out["result"].created == 4


def test_rate_limit_cooldown_respected(ctx):
    from tip.http import Fetcher, RateLimited

    class R:
        status_code = 429
        headers = {"Retry-After": "120"}
    class S:
        n = 0
        def request(self, *a, **k):
            S.n += 1
            return R()
    f = Fetcher(ctx, "x", session=S(), sleep=lambda s: None)
    for _ in range(2):
        try:
            f.get("https://a.example")
            assert False
        except RateLimited:
            pass
    assert S.n == 1                                         # second call never reached the network


def test_fetcher_retries_5xx_and_never_leaks_key(ctx):
    from tip.http import Fetcher, FetchError

    class R:
        status_code = 503
        headers = {}
    class S:
        n = 0
        def request(self, *a, **k):
            S.n += 1
            return R()
    f = Fetcher(ctx, "y", session=S(), sleep=lambda s: None)
    try:
        f.get("https://a.example/SECRETKEY/x")
    except FetchError as e:
        assert "SECRETKEY" not in str(e)
    assert S.n == 3


def test_concurrent_run_is_claimed_once(ctx, fake):
    runner.seed_sources(ctx)
    ctx.db.execute("UPDATE source_state SET running_since=? WHERE name='greensnow'", (iso(),))
    assert runner.run_source(ctx, "greensnow", fetcher_factory=lambda c, n: fake(c, n)) is None


def test_geoip_enrichment_from_local_csv(ctx, fake):
    (ctx.config.data_dir / "geoip" / "dbip-country-lite-2026-12.csv").write_text("45.61.0.0,45.61.255.255,US\n185.220.0.0,185.220.255.255,DE\n")
    (ctx.config.data_dir / "geoip" / "dbip-asn-lite-2026-12.csv").write_text('45.61.0.0,45.61.255.255,14061,"DIGITALOCEAN"\n')
    fake.routes["lists.blocklist.de"] = fixture_bytes("blocklist_de.txt")
    runner.seed_sources(ctx)
    runner.run_source(ctx, "blocklist_de", fetcher_factory=lambda c, n: fake(c, n))
    r = ctx.db.one("SELECT country, asn, as_org FROM iocs WHERE value='45.61.136.5'")
    assert (r["country"], r["asn"], r["as_org"]) == ("US", "AS14061", "DIGITALOCEAN")
    assert ctx.db.one("SELECT country FROM iocs WHERE value='185.220.101.4'")["country"] == "DE"


def test_secret_box_wrong_key_fails_loudly(ctx):
    from tip.secrets_box import SecretBox
    token = ctx.box.seal({"a": 1})
    try:
        SecretBox("other-key").open(token)
        assert False
    except ValueError as e:
        assert "TIP_SECRET_KEY" in str(e)


def test_cache_memory_and_redis_protocol():
    import socket, threading
    from tip.cache import Cache
    c = Cache()
    c.set("a", {"x": 1}, 5)
    assert c.get("a") == {"x": 1} and c.incr("n") == 1 and c.incr("n") == 2
    # minimal fake redis to prove the RESP client really speaks the protocol
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
    store = {}
    def serve():
        conn, _ = srv.accept(); f = conn.makefile("rb")
        while True:
            line = f.readline()
            if not line: return
            args = []
            for _ in range(int(line[1:])):
                n = int(f.readline()[1:]); args.append(f.read(n + 2)[:-2].decode())
            cmd = args[0]
            if cmd == "SET": store[args[1]] = args[2]; conn.sendall(b"+OK\r\n")
            elif cmd == "GET":
                v = store.get(args[1]); conn.sendall(b"$-1\r\n" if v is None else b"$%d\r\n%s\r\n" % (len(v), v.encode()))
            elif cmd == "INCR": store[args[1]] = str(int(store.get(args[1], 0)) + 1); conn.sendall(b":%s\r\n" % store[args[1]].encode())
            else: conn.sendall(b":1\r\n")
    threading.Thread(target=serve, daemon=True).start()
    rc = Cache(f"redis://127.0.0.1:{srv.getsockname()[1]}/0")
    rc.set("k", [1, 2], 10)
    assert rc.get("k") == [1, 2] and rc.incr("c") == 1
    dead = Cache("redis://127.0.0.1:1/0")                    # unreachable redis must not crash the platform
    dead.set("z", 1); assert dead.get("z") == 1
