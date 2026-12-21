"""Load SAMPLE data so the dashboard can be explored without internet access.

Runs the real collectors against the test fixtures, then adds clearly labelled filler indicators
under the source "local:demo-sample". Never run this against a production database.
"""
import random
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root))
sys.path.insert(0, str(root / "tests"))

from conftest import FakeFetcher, fixture_bytes  # noqa: E402
from tip import runner  # noqa: E402
from tip.context import Context  # noqa: E402
from tip.ingest import ingest  # noqa: E402
from tip.normalize import Indicator  # noqa: E402
from tip.util import iso, now  # noqa: E402

ctx = Context()
runner.seed_sources(ctx)
ctx.set_setting("OTX_API_KEY", "sample-key", secret=True)
for name, route, fx in [("blocklist_de", "lists.blocklist.de", "blocklist_de.txt"), ("feodo", "feodotracker", "feodo.json"),
                        ("openphish", "openphish", "openphish.txt"), ("phishing_database", "Phishing.Database", "phish_domains.txt"),
                        ("otx", "otx.alienvault.com", "otx.json"), ("cisa_kev", "known_exploited", "kev.json"),
                        ("nvd", "services.nvd.nist.gov", "nvd.json"), ("epss", "epss", "epss.csv.gz"), ("cisa_advisories", "cisa.gov", "feed.xml")]:
    FakeFetcher.routes[route] = fixture_bytes(fx)
    ctx.db.execute("UPDATE source_state SET running_since=NULL")
    runner.run_source(ctx, name, fetcher_factory=lambda c, n: FakeFetcher(c, n))

rnd = random.Random(7)
countries = ["US", "DE", "NL", "RU", "CN", "IN", "BR", "FR", "GB", "SG", "UA", "VN", "KR", "TR", "ID", "ZA", "AU", "JP"]
items = []
for i in range(1500):
    when = iso(now().replace(microsecond=0) - __import__("datetime").timedelta(minutes=rnd.randint(1, 1400)))
    kind = rnd.choice(["ip"] * 6 + ["domain"] * 2 + ["url", "hash"])
    if kind == "ip":
        value, extra = f"{rnd.randint(11, 220)}.{rnd.randint(1, 250)}.{rnd.randint(1, 250)}.{rnd.randint(1, 250)}", {"country": rnd.choice(countries)}
    elif kind == "domain":
        value, extra = f"sample-{rnd.randint(1000, 99999)}.example-demo.net", {}
    elif kind == "url":
        value, extra = f"http://sample-{rnd.randint(1000, 99999)}.example-demo.org/login.php", {}
    else:
        value, extra = "".join(rnd.choice("0123456789abcdef") for _ in range(64)), {}
    items.append(Indicator(kind, value, tags=["demo-sample"], description="Sample data, not a real indicator", first_seen=when, last_seen=when, weight=rnd.choice([45, 55, 65, 80]), **extra))
print(ingest(ctx, "local:demo-sample", 60, items))
ctx.db.execute("UPDATE iocs SET alerted=1")
