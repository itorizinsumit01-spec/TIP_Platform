"""CISA Known Exploited Vulnerabilities catalogue."""
import json

from ..normalize import CVE_RE, clean_text
from ..util import iso
from .base import Collector, Result


class CisaKev(Collector):
    name = "cisa_kev"
    label = "CISA KEV"
    category = "Vulnerability"
    interval = 360
    weight = 95
    default_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    def run(self, state):
        data = json.loads(self.fetch(self.url))
        entries = [v for v in data.get("vulnerabilities", []) if CVE_RE.fullmatch(v.get("cveID", ""))]
        if not entries:
            raise ValueError("KEV catalogue was empty")
        db = self.ctx.db
        have = {r["cve_id"] for r in db.query("SELECT cve_id FROM cves WHERE kev=1")}
        first_load = not have
        rows = []
        for v in entries:
            rows.append((
                v["cveID"], iso(), clean_text(v.get("shortDescription"), 4000),
                clean_text(v.get("vendorProject"), 120), clean_text(v.get("product"), 120),
                v.get("dateAdded"), v.get("dueDate"), clean_text(v.get("requiredAction"), 2000),
                int(v.get("knownRansomwareCampaignUse") == "Known"),
                # do not alert on the historical backlog the first time we load it
                int(first_load)))
        with db.tx():
            db.executemany(
                "INSERT INTO cves(cve_id, first_seen, description, vendor, product, kev, kev_added, "
                "kev_due, kev_action, kev_ransomware, alerted) VALUES(?,?,?,?,?,1,?,?,?,?,?) "
                "ON CONFLICT(cve_id) DO UPDATE SET kev=1, kev_added=excluded.kev_added, "
                "kev_due=excluded.kev_due, kev_action=excluded.kev_action, "
                "kev_ransomware=excluded.kev_ransomware, "
                "vendor=excluded.vendor, product=excluded.product, "
                "description=COALESCE(cves.description, excluded.description), "
                "alerted=CASE WHEN cves.kev=1 THEN cves.alerted ELSE excluded.alerted END", rows)
        new = len({v["cveID"] for v in entries} - have)
        return Result(fetched=len(rows), created=new,
                      data_updated_at=str(data.get("dateReleased") or "")[:19] + "Z")
