"""FIRST EPSS: daily exploit-probability scores (bulk CSV), applied to CVEs we track."""
import csv
import io

from .base import Collector, Result


class Epss(Collector):
    name = "epss"
    label = "FIRST EPSS"
    category = "Vulnerability"
    interval = 360
    weight = 80
    default_url = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
    stale_after_days = 4

    def run(self, state):
        text = self.fetch(self.url)
        score_date = None
        first = text.split("\n", 1)[0]
        if first.startswith("#") and "score_date:" in first:
            score_date = first.split("score_date:")[1][:10]
        body = "\n".join(ln for ln in text.splitlines() if not ln.startswith("#"))
        db = self.ctx.db
        wanted = {r["cve_id"] for r in db.query("SELECT cve_id FROM cves")}
        wanted |= {r["cve_id"] for r in db.query("SELECT DISTINCT cve_id FROM ioc_cves")}
        updates, rows = [], 0
        for row in csv.DictReader(io.StringIO(body)):
            rows += 1
            if row.get("cve") in wanted:
                updates.append((float(row["epss"]), float(row["percentile"]), score_date, row["cve"]))
        if not rows:
            raise ValueError("EPSS file had no rows")
        with db.tx():
            db.executemany("UPDATE cves SET epss=?, epss_percentile=?, epss_date=? WHERE cve_id=?", updates)
        return Result(fetched=len(updates), data_updated_at=f"{score_date}T00:00:00Z" if score_date else None)
