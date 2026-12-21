from conftest import fixture_bytes

from tip import runner
from tip.collectors import REGISTRY


def run(ctx, fake, name, route, fixture, **kw):
    fake.routes[route] = fixture_bytes(fixture)
    runner.seed_sources(ctx)
    out = runner.run_source(ctx, name, fetcher_factory=lambda c, n: fake(c, n))
    assert out["ok"] is not False, out["error"]
    return out


def ioc(ctx, value):
    return ctx.db.one("SELECT * FROM iocs WHERE value=?", (value,))


def test_all_plan_sources_registered():
    wanted = {"feodo", "blocklist_de", "emerging_threats", "cins_army", "greensnow", "openphish", "phishing_database",
              "otx", "malwarebazaar", "cisa_kev", "nvd", "epss", "cisa_advisories", "msrc", "sans_isc",
              "hackernews", "bleepingcomputer", "krebs", "local"}
    assert wanted <= set(REGISTRY)


def test_ip_text_feed_validates_and_dedupes(ctx, fake):
    out = run(ctx, fake, "blocklist_de", "lists.blocklist.de", "blocklist_de.txt")
    assert out["result"].created == 4          # private/invalid rejected
    assert ioc(ctx, "192.168.1.1") is None and ioc(ctx, "not-an-ip") is None
    assert ioc(ctx, "45.61.136.5")["type"] == "ip"


def test_multi_source_confidence_rises(ctx, fake):
    run(ctx, fake, "blocklist_de", "lists.blocklist.de", "blocklist_de.txt")
    single = ioc(ctx, "45.61.136.5")["confidence"]
    run(ctx, fake, "feodo", "feodotracker", "feodo.json")
    both = ioc(ctx, "45.61.136.5")
    assert both["confidence"] > single and both["source_count"] == 2
    srcs = {r["source"] for r in ctx.db.query("SELECT source FROM ioc_sources WHERE ioc_id=?", (both["id"],))}
    assert srcs == {"blocklist_de", "feodo"}
    assert ctx.db.scalar("SELECT COUNT(*) FROM iocs WHERE value='45.61.136.5'") == 1   # type+value dedup
    assert "qakbot" in both["tags"]


def test_feodo_empty_list_is_not_an_error(ctx, fake):
    fake.routes["feodotracker"] = b"[]"
    runner.seed_sources(ctx)
    out = runner.run_source(ctx, "feodo", fetcher_factory=lambda c, n: fake(c, n))
    assert out["ok"] is True


def test_openphish_refang_and_private_rejected(ctx, fake):
    run(ctx, fake, "openphish", "openphish", "openphish.txt")
    assert ioc(ctx, "https://phish.test-site.org/a") is not None
    assert ioc(ctx, "http://10.1.1.1/x") is None
    assert ioc(ctx, "https://evil-login.example.net/bank/login.php")["host"] == "evil-login.example.net"


def test_phishing_domains(ctx, fake):
    run(ctx, fake, "phishing_database", "Phishing.Database", "phish_domains.txt")
    assert ioc(ctx, "secure-metro-login.com")["type"] == "domain"
    assert ioc(ctx, "localhost") is None


def test_malwarebazaar_needs_key_then_parses(ctx, fake):
    runner.seed_sources(ctx)
    out = runner.run_source(ctx, "malwarebazaar", fetcher_factory=lambda c, n: fake(c, n))
    assert out["ok"] is None and "ABUSECH_AUTH_KEY" in out["error"]
    ctx.set_setting("ABUSECH_AUTH_KEY", "k" * 20, secret=True)
    run(ctx, fake, "malwarebazaar", "mb-api.abuse.ch", "mb.csv")
    assert ioc(ctx, "a" * 64)["type"] == "hash"
    assert "agenttesla" in ioc(ctx, "a" * 64)["tags"]
    assert ioc(ctx, "b" * 32) is None and ioc(ctx, "c" * 40) is None        # one file, one indicator: SHA256 only
    assert fake.seen[-1][0].count("k" * 20) == 1       # key in URL path as abuse.ch requires
    raw = ctx.db.one("SELECT url FROM raw_fetches WHERE source='malwarebazaar'")
    assert "k" * 20 not in raw["url"]                  # never stored


def test_otx_extracts_cves_and_groups(ctx, fake):
    ctx.set_setting("OTX_API_KEY", "x" * 20, secret=True)
    run(ctx, fake, "otx", "otx.alienvault.com", "otx.json")
    assert fake.seen[-1][2]["X-OTX-API-KEY"] == "x" * 20
    row = ioc(ctx, "evil-c2.example.org")
    cves = {r["cve_id"] for r in ctx.db.query("SELECT cve_id FROM ioc_cves WHERE ioc_id=?", (row["id"],))}
    assert cves == {"CVE-2024-3400"}
    groups = ctx.db.query("SELECT DISTINCT group_key FROM ioc_sources")
    assert len(groups) == 1


def test_kev_nvd_epss_pipeline_and_kev_boost(ctx, fake):
    run(ctx, fake, "blocklist_de", "lists.blocklist.de", "blocklist_de.txt")
    ctx.set_setting("OTX_API_KEY", "x" * 20, secret=True)
    run(ctx, fake, "otx", "otx.alienvault.com", "otx.json")
    before = ioc(ctx, "evil-c2.example.org")["confidence"]
    run(ctx, fake, "cisa_kev", "known_exploited", "kev.json")
    run(ctx, fake, "nvd", "services.nvd.nist.gov", "nvd.json")
    run(ctx, fake, "epss", "epss", "epss.csv.gz")
    c = ctx.db.one("SELECT * FROM cves WHERE cve_id='CVE-2024-3400'")
    assert c["kev"] == 1 and c["cvss"] == 10.0 and c["epss"] == 0.94 and c["kev_ransomware"] == 1
    assert c["vendor"] == "Palo Alto Networks"          # KEV vendor wins over CPE slug
    assert ctx.db.one("SELECT cvss FROM cves WHERE cve_id='CVE-2026-9999'")["cvss"] == 9.3   # v4 > v3.1
    assert ctx.db.one("SELECT 1 AS x FROM cves WHERE cve_id='CVE-2026-1000'") is None        # below 9.0
    assert ctx.db.one("SELECT 1 AS x FROM cves WHERE cve_id='CVE-2026-2000'") is None        # rejected
    assert ioc(ctx, "evil-c2.example.org")["confidence"] == before + 10                      # KEV-linked
    assert ctx.db.scalar("SELECT alerted FROM cves WHERE cve_id='CVE-2024-3400'") == 1       # no backlog alert on first load


def test_advisories_rss_atom_and_html_stripped(ctx, fake):
    run(ctx, fake, "cisa_advisories", "cisa.gov", "feed.xml")
    a = ctx.db.one("SELECT * FROM advisories WHERE guid='g1'")
    assert "<" not in a["title"] and ",CVE-2024-3400," in a["cve_ids"]
    assert ctx.db.one("SELECT url FROM advisories WHERE guid='g2'")["url"] is None      # javascript: link dropped
    run(ctx, fake, "msrc", "msrc.microsoft.com", "atom.xml")
    assert ctx.db.one("SELECT url FROM advisories WHERE guid='a1'")["url"] == "https://example.org/a"


def test_rss_rejects_xml_entity_bombs(ctx, fake):
    bomb = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><rss><channel><item><title>&b;</title></channel></rss>'
    fake.routes["krebsonsecurity"] = bomb
    runner.seed_sources(ctx)
    out = runner.run_source(ctx, "krebs", fetcher_factory=lambda c, n: fake(c, n))
    assert out["ok"] is False


def test_failure_backoff_and_health(ctx, fake):
    runner.seed_sources(ctx)
    ctx.db.execute("UPDATE source_state SET enabled=1 WHERE name='greensnow'")      # off by default
    for _ in range(3):
        ctx.db.execute("UPDATE source_state SET running_since=NULL")
        runner.run_source(ctx, "greensnow", fetcher_factory=lambda c, n: fake(c, n))
    row = ctx.db.one("SELECT * FROM source_state WHERE name='greensnow'")
    assert row["consecutive_failures"] == 3
    assert runner.health(row, REGISTRY["greensnow"], ctx)[0] == "red"
    assert row["next_run"] > row["last_run"]


def test_frozen_feodo_flagged_yellow(ctx, fake):
    fake.routes["feodotracker"] = b'[{"ip_address":"45.61.136.5","port":443,"status":"offline","first_seen":"2026-01-01 00:00:00","last_online":"2026-03-04","malware":"x"}]'
    runner.seed_sources(ctx)
    ctx.db.execute("UPDATE source_state SET enabled=1 WHERE name='feodo'")          # off by default
    runner.run_source(ctx, "feodo", fetcher_factory=lambda c, n: fake(c, n))
    row = ctx.db.one("SELECT * FROM source_state WHERE name='feodo'")
    colour, reason = runner.health(row, REGISTRY["feodo"], ctx)
    assert colour == "yellow" and "frozen" in reason


def test_local_feeds_atom_and_stix_and_file_drop(ctx, fake):
    import json
    ctx.set_setting("local_feeds", json.dumps([
        {"name": "CERT-In", "kind": "rss", "url": "https://cert-in.example/rss.xml"},
        {"name": "FS-ISAC", "kind": "stix", "url": "https://isac.example/stix.json"}]))
    stix = {"type": "bundle", "objects": [{"type": "indicator", "name": "bad", "pattern": "[domain-name:value = 'stix-bad.example.org'] OR [ipv4-addr:value = '91.92.109.50']", "valid_from": "2026-12-01T00:00:00Z", "labels": ["c2"]}]}
    fake.routes["cert-in.example"] = fixture_bytes("atom.xml")
    fake.routes["isac.example"] = json.dumps(stix).encode()
    drop = ctx.config.data_dir / "import" / "local"
    drop.mkdir(parents=True, exist_ok=True)
    (drop / "CERT-In-alert__2026.txt").write_text("91.92.109.77\nhttps://x-evil.example.org/p\n")
    runner.seed_sources(ctx)
    out = runner.run_source(ctx, "local", fetcher_factory=lambda c, n: fake(c, n))
    assert out["ok"] is True, out["error"]
    assert ioc(ctx, "stix-bad.example.org") and ioc(ctx, "91.92.109.50") and ioc(ctx, "91.92.109.77")
    assert ctx.db.scalar("SELECT COUNT(*) FROM advisories WHERE source LIKE 'local:%'") == 1
    assert (drop / "CERT-In-alert__2026.txt.done").exists()


def test_urlhaus_keeps_online_urls_only(ctx, fake):
    ctx.set_setting("ABUSECH_AUTH_KEY", "testkey", secret=True)
    out = run(ctx, fake, "urlhaus", "urlhaus-api.abuse.ch", "urlhaus.json")
    assert out["result"].created == 1
    row = ioc(ctx, "http://45.61.136.9/bins/mirai.x86")
    assert row["type"] == "url" and "mirai" in row["tags"] and ioc(ctx, "http://old.example.net/x.exe") is None
    assert fake.seen[-1][2]["Auth-Key"] == "testkey"          # key travels in a header, never in the URL


def test_threatfox_maps_every_type_and_strips_the_port(ctx, fake):
    ctx.set_setting("ABUSECH_AUTH_KEY", "testkey", secret=True)
    out = run(ctx, fake, "threatfox", "threatfox-api.abuse.ch", "threatfox.json")
    assert out["result"].created == 4
    assert ioc(ctx, "45.61.136.7")["type"] == "ip"
    assert ioc(ctx, "c2.evil-example.com")["type"] == "domain"
    assert ioc(ctx, "http://c2.evil-example.com/gate.php")["type"] == "url"
    assert ioc(ctx, "b325c92fa540edeb89b95dbfd4400c1cb33599c66859a87aead820e568a2ebe7")["type"] == "hash"


def test_noisy_sources_are_off_by_default(ctx):
    runner.seed_sources(ctx)
    for name in ("blocklist_de", "cins_army", "greensnow", "feodo"):
        assert ctx.db.one("SELECT enabled FROM source_state WHERE name=?", (name,))["enabled"] == 0
    for name in ("urlhaus", "threatfox", "emerging_threats", "openphish"):
        assert ctx.db.one("SELECT enabled FROM source_state WHERE name=?", (name,))["enabled"] == 1
