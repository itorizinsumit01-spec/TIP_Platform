"""NIST NVD CVE API 2.0.

We pull everything *modified* in the window and keep CVSS >= 9.0 locally, taking the highest
score from any v3.x/v4.0 assessor, so CNA-scored CVEs that NVD has not analysed are not lost.
"""
import json
from datetime import timedelta

from ..normalize import CVE_RE, clean_text
from ..util import iso, now, parse_time
from .base import Collector, Result

THRESHOLD = 9.0


def best_score(metrics):
    best = (None, None)
    for key, version in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
        for metric in metrics.get(key, []):
            score = metric.get("cvssData", {}).get("baseScore")
            if score is not None and (best[0] is None or score > best[0]):
                best = (float(score), version)
    return best


class NistNvd(Collector):
    name = "nvd"
    label = "NIST NVD (CVSS 9.0+)"
    category = "Vulnerability"
    interval = 60
    weight = 90
    default_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    backfill_days = 30

    def parse(self, data):
        rows = []
        for entry in data.get("vulnerabilities", []):
            cve = entry.get("cve", {})
            cve_id = cve.get("id", "")
            score, version = best_score(cve.get("metrics", {}))
            if not CVE_RE.fullmatch(cve_id) or cve.get("vulnStatus") == "Rejected":
                continue
            description = next((d["value"] for d in cve.get("descriptions", [])
                                if d.get("lang") == "en"), "")
            vendor = product = ""
            for config in cve.get("configurations", []):
                for node in config.get("nodes", []):
                    for match in node.get("cpeMatch", []):
                        parts = match.get("criteria", "").split(":")
                        if len(parts) > 4:
                            vendor, product = parts[3], parts[4]
                            break
                    if vendor:
                        break
                if vendor:
                    break
            refs = [r["url"] for r in cve.get("references", [])
                    if str(r.get("url", "")).startswith(("http://", "https://"))][:15]
            rows.append({"cve_id": cve_id, "score": score, "version": version,
                         "published": parse_time(cve.get("published")),
                         "modified": parse_time(cve.get("lastModified")),
                         "description": clean_text(description, 4000), "vendor": vendor,
                         "product": product, "refs": json.dumps(refs)})
        return rows

    def store_cves(self, rows):
        db = self.ctx.db
        known = {r["cve_id"] for r in db.query("SELECT cve_id FROM cves")}
        keep = [r for r in rows if (r["score"] or 0) >= THRESHOLD or r["cve_id"] in known]
        with db.tx():
            db.executemany(
                "INSERT INTO cves(cve_id, first_seen, published, modified, cvss, cvss_version, severity, "
                "description, vendor, product, refs) VALUES(?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(cve_id) DO UPDATE SET published=excluded.published, "
                "modified=excluded.modified, cvss=COALESCE(excluded.cvss, cves.cvss), cvss_version=COALESCE(excluded.cvss_version, cves.cvss_version), "
                "severity=COALESCE(excluded.severity, cves.severity), description=excluded.description, refs=excluded.refs, "
                "vendor=COALESCE(NULLIF(cves.vendor,''), excluded.vendor), "
                "product=COALESCE(NULLIF(cves.product,''), excluded.product)",
                [(r["cve_id"], iso(), r["published"], r["modified"], r["score"], r["version"],
                  "CRITICAL" if (r["score"] or 0) >= THRESHOLD else None, r["description"],
                  r["vendor"], r["product"], r["refs"]) for r in keep])
        return len(keep), len([r for r in keep if r["cve_id"] not in known])

    def _page(self, params):
        headers = {"apiKey": self.ctx.api_key("NVD_API_KEY")} if self.ctx.api_key("NVD_API_KEY") else {}
        # published limits: 5 requests / 30 s without a key, 50 with one
        self.http.min_interval = 0.7 if headers else 6.5
        return json.loads(self.fetch(self.url, params=params, headers=headers, offline_name="*.json"))

    def run(self, state):
        end = now()
        start = end - timedelta(days=self.backfill_days)
        cursor = parse_time(state.get("cursor"))
        if cursor:
            from datetime import datetime
            start = max(end - timedelta(days=119), datetime.fromisoformat(cursor.replace("Z", "+00:00"))
                        - timedelta(hours=2))
        fmt = "%Y-%m-%dT%H:%M:%S.000Z"
        index, total = 0, Result()
        while True:
            data = self._page({"lastModStartDate": start.strftime(fmt), "lastModEndDate": end.strftime(fmt),
                               "startIndex": index, "resultsPerPage": 2000})
            kept, new = self.store_cves(self.parse(data))
            total.fetched += kept
            total.created += new
            index += data.get("resultsPerPage", 0)
            if self.ctx.config.offline or index >= data.get("totalResults", 0) \
                    or not data.get("resultsPerPage"):
                break
        # KEV entries older than the window still need a CVSS score; fill a few per run
        missing = self.ctx.db.query(
            "SELECT cve_id FROM cves WHERE kev=1 AND cvss IS NULL ORDER BY kev_added DESC LIMIT 10")
        if not self.ctx.config.offline:
            for row in missing:
                rows = self.parse(self._page({"cveId": row["cve_id"]}))
                self.store_cves(rows)
        state["cursor"] = iso(end)
        total.data_updated_at = iso(end)
        return total
