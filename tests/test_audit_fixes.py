from tip import integrations, scoring, maintenance


def test_splunk_time_is_epoch_seconds():
    assert integrations._epoch("2026-12-01T10:00:00Z") == 1796119200.0
    assert integrations._epoch("not a date") is None


def test_rescore_all_runs_on_a_populated_database(populated):
    scoring.rescore_all(populated.db)


def test_allowlisted_rows_do_not_lower_source_reliability(ctx):
    db = ctx.db
    now = "2026-12-01T00:00:00Z"
    for i in range(60):
        db.execute("INSERT INTO iocs(type,value,created,first_seen,last_seen,is_fp,fp_reason) VALUES('ip',?,?,?,?,1,'allowlisted')",
                   (f"10.9.{i}.1x", now, now, now))
        iid = db.query("SELECT id FROM iocs WHERE value=?", (f"10.9.{i}.1x",))[0]["id"]
        db.execute("INSERT INTO ioc_sources(ioc_id,source,weight,first_seen,last_seen) VALUES(?,?,?,?,?)",
                   (iid, "demo", 80, now, now))
    assert scoring.source_reliability(db)["demo"] == 1.0


def test_active_filter_limits_window_and_count(ctx):
    from tip import query
    from tip.util import ago
    db = ctx.db
    fresh, stale = ago(days=1), ago(days=20)
    for i in range(30):
        seen = fresh if i < 20 else stale
        db.execute("INSERT INTO iocs(type,value,created,first_seen,last_seen,confidence) VALUES('ip',?,?,?,?,?)",
                   (f"10.8.0.{i}", seen, seen, seen, i))
    total, rows = query.list_iocs(db, {"active": True, "active_days": 7, "active_max": 5, "types": ["ip"]})
    assert total == 5 and len(rows) == 5
    assert all(r["last_seen"] >= ago(days=7) for r in rows)
    assert [r["confidence"] for r in rows] == sorted((r["confidence"] for r in rows), reverse=True)
    assert max(r["confidence"] for r in rows) == 19       # best of the 20 fresh ones; stale ones never qualify
    assert query.list_iocs(db, {"active": True, "active_days": 7, "active_max": 0})[0] == 20
    assert query.list_iocs(db, {})[0] == 30                # off unless asked for


def test_active_cap_is_shared_between_types(ctx):
    from tip import query
    from tip.util import ago
    db, seen = ctx.db, ago(days=1)
    for kind, base in (("ip", 90), ("domain", 60), ("url", 50), ("hash", 40)):
        for i in range(30):
            db.execute("INSERT INTO iocs(type,value,created,first_seen,last_seen,confidence) VALUES(?,?,?,?,?,?)",
                       (kind, f"{kind}-{i}", seen, seen, seen, base))
    _, rows = query.list_iocs(db, {"active": True, "active_days": 7, "active_max": 40}, limit=500)
    kinds = [r["type"] for r in rows]
    assert len(rows) == 40 and all(kinds.count(k) == 10 for k in ("ip", "domain", "url", "hash"))


def test_active_cap_is_exact_and_spare_slots_are_reused(ctx):
    from tip import query
    from tip.util import ago
    db, seen = ctx.db, ago(days=1)
    plan = {"ip": 300, "domain": 300, "url": 300, "hash": 8}          # hashes cannot fill their share
    for kind, n in plan.items():
        for i in range(n):
            db.execute("INSERT INTO iocs(type,value,created,first_seen,last_seen,confidence) VALUES(?,?,?,?,?,?)",
                       (kind, f"{kind}-{i}", seen, seen, seen, 50 + i % 40))
    total, rows = query.list_iocs(db, {"active": True, "active_days": 0, "active_max": 250}, limit=500)
    kinds = [r["type"] for r in rows]
    assert total == 250 and len(rows) == 250                          # not 252
    assert kinds.count("hash") == 8 and all(abs(kinds.count(k) - 81) <= 1 for k in ("ip", "domain", "url"))
