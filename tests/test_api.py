import io
import json

import pytest
import requests
from openpyxl import load_workbook

from conftest import Client


def test_auth_required_and_login_throttle(server):
    c = Client(server)
    assert c.get("/api/overview").status_code == 401
    assert c.get("/healthz").json() == {"status": "ok"}
    for _ in range(8):
        assert c.post("/api/auth/login", json={"username": "admin", "password": "wrong-password-1"}).status_code == 400
    assert c.post("/api/auth/login", json={"username": "admin", "password": "correct-horse-battery"}).status_code == 429


def test_security_headers_and_cookie_flags(server):
    r = requests.post(server + "/api/auth/login", json={"username": "admin", "password": "correct-horse-battery"})
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["cache-control"] == "no-store"


def test_csrf_header_required_for_cookie_writes(admin):
    r = admin.s.post(admin.base + "/api/views", json={"name": "x", "page": "iocs"})
    assert r.status_code == 403


def test_rbac_matrix(admin, server):
    for name, role in (("viewer1", "viewer"), ("analyst1", "analyst"), ("senior1", "senior")):
        assert admin.post("/api/users", json={"username": name, "password": "a-long-password-1", "role": role}).status_code == 200
    viewer = Client(server).login("viewer1", "a-long-password-1")
    analyst = Client(server).login("analyst1", "a-long-password-1")
    senior = Client(server).login("senior1", "a-long-password-1")
    assert viewer.get("/api/iocs").status_code == 200
    assert viewer.post("/api/exports", json={"format": "csv"}).status_code == 403
    assert viewer.post("/api/iocs/bulk", json={"action": "fp", "ids": [1]}).status_code == 403
    assert analyst.post("/api/exports", json={"format": "csv"}).status_code == 200
    assert analyst.post("/api/allowlist", json={"pattern": "*.example.com"}).status_code == 403
    assert senior.post("/api/allowlist", json={"pattern": "*.example.com"}).status_code == 200
    assert senior.get("/api/users").status_code == 403 and senior.get("/api/audit").status_code == 403
    assert admin.get("/api/audit").status_code == 200


def test_cannot_remove_last_admin(admin):
    me = admin.get("/api/users").json()["items"][0]
    assert admin.patch(f"/api/users/{me['id']}", json={"role": "viewer"}).status_code == 400
    assert admin.delete(f"/api/users/{me['id']}").status_code == 400


def test_password_change_invalidates_old_session(admin, server):
    other = Client(server).login("admin", "correct-horse-battery")
    assert admin.post("/api/auth/password", json={"current": "correct-horse-battery", "new": "another-long-pass-2"}).status_code == 200
    assert other.get("/api/overview").status_code == 401
    assert admin.get("/api/overview").status_code == 200       # this session was reissued


def test_overview_matches_plan(admin, populated):
    o = admin.get("/api/overview").json()
    assert o["new_24h"]["ip"] >= 3 and o["new_24h"]["url"] == 2 and o["new_24h"]["hash"] >= 1
    assert o["critical_cves_today"]["count"] >= 1
    assert {s["label"] for s in o["top_sources"]} & {"Blocklist.de", "Feodo Tracker"}
    assert len(o["timeline"]) == 24
    health = {c["name"]: c["health"] for c in o["collectors"]}
    assert health["feodo"] == "grey"                           # disabled by default (frozen upstream)
    assert health["malwarebazaar"] == "yellow" and health["urlhaus"] == "yellow"   # no key -> yellow, not red
    assert len(o["collectors"]) == 22


def test_ioc_filters_search_and_detail(admin, populated):
    r = admin.get("/api/iocs", params={"types": "ip", "sources": "feodo,blocklist_de", "seen_hours": 24}).json()
    assert r["total"] >= 3 and all(i["type"] == "ip" for i in r["items"])
    both = admin.get("/api/iocs", params={"q": "45.61.136"}).json()["items"][0]
    assert {s["source"] for s in both["sources"]} >= {"feodo", "blocklist_de", "otx"}
    assert admin.get("/api/iocs", params={"min_confidence": 90}).json()["total"] >= 1
    assert admin.get("/api/iocs", params={"cve": "CVE-2024-3400"}).json()["total"] >= 3
    assert admin.get("/api/iocs", params={"q": "%"}).json()["total"] == 0         # LIKE wildcard is escaped
    assert admin.get("/api/iocs", params={"q": "' OR 1=1 --"}).json()["total"] == 0
    detail = admin.get(f"/api/iocs/{both['id']}").json()
    assert detail["related"] and detail["cve_details"][0]["cve_id"] == "CVE-2024-3400"
    url = admin.get("/api/iocs", params={"types": "url", "q": "evil-login"}).json()["items"][0]
    assert admin.get(f"/api/iocs/{url['id']}").status_code == 200
    # a URL whose host is also an indicator links to it, and vice versa
    admin.post("/api/iocs", json={"items": ["evil-login.example.net"]})
    linked = admin.get(f"/api/iocs/{url['id']}").json()["related"]
    assert [r["relation"] for r in linked] == ["host of this URL"]
    dom = admin.get("/api/iocs", params={"q": "evil-login.example.net", "types": "domain"}).json()["items"][0]
    assert [r["relation"] for r in admin.get(f"/api/iocs/{dom['id']}").json()["related"]] == ["URL on this domain"]


def test_sort_whitelist(admin, populated):
    assert admin.get("/api/iocs", params={"sort": "id; DROP TABLE iocs"}).status_code == 200
    assert admin.get("/api/iocs").json()["total"] > 0


def test_xlsx_export_columns_attribution_and_injection(admin, populated, ctx):
    admin.post("/api/iocs", json={"items": ["=cmd|' /C calc'!A0.evil.example.org"], "description": "=HYPERLINK(\"http://x\")"})
    r = admin.post("/api/exports", json={"kind": "iocs", "format": "xlsx", "filters": {"types": ["ip"], "sources": ["feodo", "blocklist_de"], "seen_hours": 24}})
    assert r.status_code == 200 and "spreadsheetml" in r.headers["content-type"]
    wb = load_workbook(io.BytesIO(r.content))
    ws = wb["IOCs"]
    header = [c.value for c in ws[1]]
    assert header[:2] == ["IOC Value", "Type"] and "Sources" in header and "Related CVE" in header and "Export Timestamp" in header
    rows = {row[0].value: row for row in ws.iter_rows(min_row=2)}
    assert "Feodo Tracker" in rows["45.61.136.5"][2].value and "Blocklist.de" in rows["45.61.136.5"][2].value
    assert "CVE-2024-3400" in rows["45.61.136.5"][8].value
    assert wb["Export Info"]["B4"].value == len(rows)
    # injection: nothing in the file is stored as a formula
    full = load_workbook(io.BytesIO(admin.post("/api/exports", json={"format": "xlsx", "filters": {}}).content))["IOCs"]
    assert not any(c.data_type == "f" for row in full.iter_rows() for c in row)


def test_multirow_layout_and_csv_injection(admin, populated):
    admin.post("/api/iocs", json={"items": ["evil.example.org"], "description": "=1+1"})
    r = admin.post("/api/exports", json={"format": "csv", "layout": "rows", "filters": {"q": "45.61.136.5"}})
    lines = r.text.strip().splitlines()
    assert lines[0].startswith("IOC Value,Type,Source,") and len(lines) >= 4        # one row per source
    csvall = admin.post("/api/exports", json={"format": "csv", "filters": {"q": "evil.example.org"}}).text
    assert ",=1+1" not in csvall and "'=1+1" in csvall


def test_json_and_stix_exports(admin, populated):
    j = admin.post("/api/exports", json={"format": "json", "filters": {"types": ["ip"]}}).json()
    assert j["indicators"][0]["sources"][0]["name"]
    s = admin.post("/api/exports", json={"format": "stix", "filters": {"types": ["ip", "hash", "domain", "url"]}}).json()
    kinds = {o["type"] for o in s["objects"]}
    assert kinds == {"identity", "indicator"}
    pats = [o["pattern"] for o in s["objects"] if o["type"] == "indicator"]
    assert any("ipv4-addr:value" in p for p in pats) and any("file:hashes.'SHA-256'" in p for p in pats)
    assert all(o["spec_version"] == "2.1" for o in s["objects"])
    again = admin.post("/api/exports", json={"format": "stix", "filters": {"types": ["ip"]}}).json()
    ids1 = {o["id"] for o in s["objects"] if o["type"] == "indicator"}
    assert {o["id"] for o in again["objects"] if o["type"] == "indicator"} <= ids1   # deterministic ids


def test_patch_priority_report(admin, populated):
    r = admin.post("/api/exports", json={"kind": "patch-report", "format": "xlsx"})
    wb = load_workbook(io.BytesIO(r.content))
    assert wb.sheetnames[:3] == ["Summary", "Patch Priority (all)", "CISA KEV"]
    rows = list(wb["Patch Priority (all)"].iter_rows(min_row=2, values_only=True))
    assert rows[0][0] == "P1" and rows[0][1] == "CVE-2024-3400" and rows[0][7] == "Yes"
    assert "CISA" in rows[0][13]                                               # linked advisory


def test_export_history_audit_and_rate_limit(admin, populated):
    for _ in range(12):
        assert admin.post("/api/exports", json={"format": "csv"}).status_code == 200
    assert admin.post("/api/exports", json={"format": "csv"}).status_code == 429
    hist = admin.get("/api/exports").json()["items"]
    assert admin.get(f"/api/exports/{hist[0]['id']}/download").status_code == 200
    assert any(a["action"] == "export" for a in admin.get("/api/audit").json()["items"])


def test_bulk_blocklist_fp_and_feed(admin, populated, server):
    ip = admin.get("/api/iocs", params={"q": "45.61.136.5"}).json()["items"][0]
    assert admin.post("/api/iocs/bulk", json={"action": "blocklist", "ids": [ip["id"]]}).json()["updated"] == 1
    tok = admin.post("/api/tokens", json={"name": "fw", "role": "viewer"}).json()["token"]
    txt = requests.get(server + "/feeds/blocklist.txt", params={"type": "ip", "curated": 1, "token": tok}).text
    assert txt.split() == ["45.61.136.5"]
    assert requests.get(server + "/feeds/blocklist.txt").status_code == 401
    assert requests.get(server + "/feeds/blocklist.txt", headers={"Authorization": "Bearer " + tok}).status_code == 200
    assert requests.get(server + "/api/iocs", params={"token": tok}).status_code == 401   # query tokens only on /feeds
    admin.post("/api/iocs/bulk", json={"action": "fp", "ids": [ip["id"]], "reason": "scanner"})
    assert ip["value"] not in requests.get(server + "/feeds/blocklist.txt", params={"type": "ip", "token": tok, "min_confidence": 0}).text
    assert admin.get("/api/iocs", params={"q": "45.61.136.5"}).json()["total"] == 0
    fp = admin.get("/api/iocs", params={"q": "45.61.136.5", "fp": "only"}).json()["items"][0]
    assert fp["confidence"] == 0 and fp["fp_reason"] == "scanner"
    stix = requests.get(server + "/feeds/iocs.stix", headers={"Authorization": "Bearer " + tok}).json()
    assert stix["type"] == "bundle"


def test_allowlist_flags_and_new_matches_flagged(admin, populated, ctx, fake):
    r = admin.post("/api/allowlist", json={"pattern": "*.test-site.org"}).json()
    assert r["flagged"] == 1                                # openphish URL on that domain
    assert admin.post("/api/allowlist", json={"pattern": "0.0.0.0/0"}).status_code == 400
    assert admin.post("/api/allowlist", json={"pattern": "8.0.0.0/8"}).json()["flagged"] == 1     # 8.8.4.4
    assert admin.post("/api/allowlist", json={"pattern": "two words"}).status_code == 400


def test_false_positive_feedback_lowers_source_reliability(ctx, populated):
    from tip import scoring
    rows = ctx.db.query("SELECT i.id FROM iocs i JOIN ioc_sources s ON s.ioc_id=i.id WHERE s.source='blocklist_de'")
    from tip.allowlist import mark_fp
    before = scoring.source_reliability(ctx.db)["blocklist_de"]
    mark_fp(ctx, [r["id"] for r in rows], True, "test")
    assert scoring.source_reliability(ctx.db)["blocklist_de"] < before


def test_manual_add_validates(admin):
    r = admin.post("/api/iocs", json={"items": ["8.8.8.8", "192.168.0.1", "garbage", "hxxp://bad[.]example.org/x"]}).json()
    assert r["created"] == 2 and "garbage" in r["invalid"]


def test_cve_views_heatmap_and_counts(admin, populated):
    k = admin.get("/api/cves", params={"view": "kev"}).json()
    assert k["counts"]["kev"] == 2 and k["items"][0]["cve_id"] == "CVE-2024-3400"
    assert k["items"][0]["priority"] == "P1" and k["items"][0]["advisories"] and k["items"][0]["ioc_count"] >= 3
    c = admin.get("/api/cves", params={"view": "critical", "days": 7}).json()
    assert {i["cve_id"] for i in c["items"]} == {"CVE-2024-3400", "CVE-2026-9999"}
    assert admin.get("/api/cves", params={"sort": "epss"}).json()["items"][0]["cve_id"] == "CVE-2024-3400"
    h = admin.get("/api/cves/heatmap").json()
    assert sum(x["count"] for x in h["cells"]) == 3
    assert admin.get("/api/cves/CVE-2024-3400").json()["iocs"]
    assert admin.get("/api/cves/not-a-cve").status_code == 400


def test_advisories_filters(admin, populated):
    a = admin.get("/api/advisories", params={"cve": "CVE-2024-3400"}).json()
    assert a["total"] == 1 and a["items"][0]["label"] == "CISA Advisories"
    assert admin.get("/api/advisories", params={"sources": "msrc"}).json()["total"] == 0


def test_settings_keys_are_encrypted_and_never_returned(admin, ctx):
    admin.put("/api/settings", json={"keys": {"OTX_API_KEY": "secret-otx-key-123"}})
    raw = ctx.db.one("SELECT value FROM settings WHERE key='OTX_API_KEY'")["value"]
    assert "secret-otx-key-123" not in raw
    body = json.dumps(admin.get("/api/settings").json())
    assert "secret-otx-key-123" not in body and '"set": true' in body
    assert admin.put("/api/settings", json={"keys": {"EVIL": "x"}}).status_code == 400
    assert admin.put("/api/settings", json={"retention": {"retention_days": 0}}).status_code == 400
    assert admin.put("/api/settings", json={"local_feeds": [{"name": "CERT-In", "kind": "rss", "url": "file:///etc/passwd"}]}).status_code == 400


def test_channel_secrets_masked_and_baseline(admin, populated, ctx):
    r = admin.post("/api/channels", json={"name": "soc", "kind": "slack", "config": {"url": "https://hooks.example/abc"}})
    assert r.status_code == 200
    assert ctx.db.scalar("SELECT COUNT(*) FROM iocs WHERE alerted=0") == 0           # backlog not alerted
    assert admin.post("/api/channels", json={"name": "bad", "kind": "slack", "config": {"url": "javascript:x"}}).status_code == 400
    admin.post("/api/channels", json={"name": "wh", "kind": "webhook", "config": {"url": "https://x.example/h", "secret": "s3cret"}})
    out = json.dumps(admin.get("/api/channels").json())
    assert "s3cret" not in out and "********" in out


def test_path_traversal_and_unknown_routes(server):
    assert requests.get(server + "/../../etc/passwd").status_code in (200, 404, 503)
    r = requests.get(server + "/%2e%2e/%2e%2e/etc/passwd")
    assert "root:" not in r.text
    assert requests.get(server + "/api/nope").status_code == 404


def test_metrics_endpoint(admin, populated, server):
    assert requests.get(server + "/metrics").status_code == 401
    tok = admin.post("/api/tokens", json={"name": "prom", "role": "viewer"}).json()["token"]
    body = requests.get(server + "/metrics", headers={"Authorization": "Bearer " + tok}).text
    assert 'tip_collector_health{source="openphish"}' in body and "tip_iocs_total" in body
    assert "tip_collector_last_success_age_seconds" in body and "tip_data_disk_free_bytes" in body


def test_sso_header_only_from_trusted_peer(ctx, monkeypatch, server):
    monkeypatch.setenv("TIP_SSO_HEADER", "X-Forwarded-User")
    monkeypatch.setenv("TIP_SSO_TRUSTED_PROXIES", "10.9.9.9")
    assert requests.get(server + "/api/auth/me", headers={"X-Forwarded-User": "mallory"}).status_code == 401
    monkeypatch.setenv("TIP_SSO_TRUSTED_PROXIES", "127.0.0.1")
    r = requests.get(server + "/api/auth/me", headers={"X-Forwarded-User": "alice"})
    assert r.json() == {"username": "alice", "role": "viewer", "kind": "sso"}


def _stamp(db, value, first_seen, source="blocklist_de", kind="ip"):
    db.execute("INSERT INTO iocs(type,value,created,first_seen,last_seen,confidence) VALUES(?,?,?,?,?,60)",
               (kind, value, first_seen, first_seen, first_seen))
    iid = db.scalar("SELECT id FROM iocs WHERE value=?", (value,))
    db.execute("INSERT INTO ioc_sources(ioc_id,source,weight,first_seen,last_seen) VALUES(?,?,?,?,?)", (iid, source, 55, first_seen, first_seen))
    return iid


def test_time_range_everywhere(admin, ctx):
    from tip.util import ago
    old, new = ago(days=20), ago(days=2)
    _stamp(ctx.db, "9.9.9.1", old)
    _stamp(ctx.db, "9.9.9.2", new)
    _stamp(ctx.db, "evil-range.example", new, source="openphish", kind="domain")
    ctx.db.execute("INSERT INTO advisories(source,guid,title,url,summary,published,cve_ids,fetched) VALUES('cisa_advisories','g1','New one','http://x','',?,',',?)", (new, new))
    ctx.db.execute("INSERT INTO advisories(source,guid,title,url,summary,published,cve_ids,fetched) VALUES('cisa_advisories','g2','Old one','http://y','',?,',',?)", (old, old))
    frm = ago(days=7)
    # indicators identified in the range, by any source and by one named source
    got = admin.get("/api/iocs", params={"identified_from": frm, "active": "false"}).json()
    assert {i["value"] for i in got["items"]} == {"9.9.9.2", "evil-range.example"}
    one = admin.get("/api/iocs", params={"identified_from": frm, "sources": "openphish"}).json()
    assert [i["value"] for i in one["items"]] == ["evil-range.example"]
    assert admin.get("/api/iocs", params={"identified_to": ago(days=10)}).json()["total"] == 1
    # advisories, overview and the per-source summary agree
    adv = admin.get("/api/advisories", params={"from": frm}).json()
    assert [a["title"] for a in adv["items"]] == ["New one"]
    o = admin.get("/api/overview", params={"from": frm}).json()
    assert o["in_range"]["ip"] == 1 and o["in_range"]["domain"] == 1 and o["advisory_count"] == 1
    assert o["range"]["ranged"] and o["range"]["granularity"] == "day"
    s = admin.get("/api/range/summary", params={"from": frm}).json()
    rows = {r["source"]: r for r in s["items"]}
    assert rows["blocklist_de"]["ip"] == 1 and rows["openphish"]["domain"] == 1 and rows["cisa_advisories"]["advisories"] == 1
    assert s["unique"]["ip"] == 1 and s["advisories"] == 1
    wide = admin.get("/api/range/summary", params={"from": ago(days=30)}).json()
    assert {r["source"]: r for r in wide["items"]}["blocklist_de"]["ip"] == 2


def test_range_report_workbook(admin, ctx):
    import io
    from openpyxl import load_workbook
    from tip.util import ago
    _stamp(ctx.db, "9.9.9.3", ago(days=1))
    ctx.db.execute("INSERT INTO advisories(source,guid,title,url,summary,published,cve_ids,fetched) VALUES('cisa_advisories','g3','Fresh','http://x','',?,',',?)", (ago(days=1), ago(days=1)))
    res = admin.post("/api/exports", json={"kind": "range-report", "format": "xlsx", "from": ago(days=3)})
    assert res.status_code == 200
    wb = load_workbook(io.BytesIO(res.content))
    assert wb.sheetnames == ["Summary by source", "Indicators", "Advisories", "Vulnerabilities"]
    assert [r[0] for r in wb["Indicators"].iter_rows(min_row=2, values_only=True)].count("9.9.9.3") == 1
    assert [r[2] for r in wb["Advisories"].iter_rows(min_row=2, values_only=True)] == ["Fresh"]


def test_hunt_queries_hold_the_indicators(admin, ctx):
    from tip.util import ago
    for value, kind in (("9.9.9.1", "ip"), ("9.9.9.2", "ip"), ("evil-hunt.example", "domain"), ("http://drop-hunt.example/x.exe", "url")):
        _stamp(ctx.db, value, ago(days=1), kind=kind)
    _stamp(ctx.db, "9.9.9.99", ago(days=40))                         # outside the range
    _stamp(ctx.db, "a" * 64, ago(days=1), kind="hash")
    _stamp(ctx.db, "B" * 32, ago(days=1), kind="hash")
    res = admin.get("/api/hunt", params={"from": ago(days=7)}).json()
    assert res["counts"] == {"ip": 2, "domain": 1, "url": 1, "hash": 2}
    sentinel = {s["id"]: s for s in res["siems"]}["sentinel"]["queries"]
    assert '"9.9.9.1"' in sentinel["ip"]["text"] and "9.9.9.99" not in sentinel["ip"]["text"]
    assert "SigninLogs" in sentinel["ip"]["text"] and "AADRiskyUsers" not in sentinel["ip"]["text"]      # no IP column there
    assert '"evil-hunt.example"' in sentinel["web"]["text"] and '"drop-hunt.example/x.exe"' in sentinel["web"]["text"]
    assert "drop-hunt.example" in sentinel["web"]["text"] and "http://" not in sentinel["web"]["text"]
    assert "b" * 32 in sentinel["hash"]["text"] and "B" * 32 not in sentinel["hash"]["text"]             # hashes are lower-cased
    cs = {s["id"]: s for s in res["siems"]}["crowdstrike"]["queries"]
    assert 'in(field="RemoteAddressIP4"' in cs["ip"]["text"]
    assert '"drop-hunt.example"' in cs["web"]["text"]                  # URLs are searched by host in EDR DNS events
    assert 'SHA256HashData' in cs["hash"]["text"] and "MD5HashData" in cs["hash"]["text"] and "SHA1HashData" not in cs["hash"]["text"]
    assert admin.get("/api/hunt", params={"from": ago(days=7), "max": 1}).json()["counts"]["ip"] == 1


def test_hunt_custom_siem_template(admin, ctx):
    from tip.util import ago
    _stamp(ctx.db, "9.9.9.5", ago(days=1))
    _stamp(ctx.db, "worse-domain.example", ago(days=1), kind="domain")
    tpl = {"name": "Seceon", "ip": 'dst_ip IN ({{IPS}}) OR src_ip IN ({{IPS}})', "web": "host IN ({{HOSTS_RAW}})", "hash": ""}
    assert admin.put("/api/hunt/templates", json={"templates": [tpl]}).status_code == 200
    res = admin.get("/api/hunt", params={"from": ago(days=7)}).json()
    custom = [s for s in res["siems"] if s["name"] == "Seceon"][0]["queries"]
    assert custom["ip"]["text"].strip() == 'dst_ip IN ("9.9.9.5") OR src_ip IN ("9.9.9.5")'
    assert custom["web"]["text"].strip() == "host IN (worse-domain.example)"
    assert custom["hash"]["configured"] is False and custom["hash"]["text"] == ""
    assert admin.put("/api/hunt/templates", json={"templates": [{"name": "", "ip": "x"}]}).status_code == 400
