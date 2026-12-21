"""Monthly download of the free DB-IP Lite country and ASN databases (CC BY 4.0, db-ip.com).

Disabled by default; enable it in Administration, or place CSV files in <data>/geoip/ yourself.
"""
from ..util import now
from .base import Collector, Result


class GeoIpDownload(Collector):
    name = "geoip"
    label = "GeoIP / ASN database (DB-IP Lite)"
    category = "Enrichment"
    interval = 60 * 24 * 7
    weight = 0
    enabled_by_default = False
    default_url = "https://download.db-ip.com/free/dbip-{kind}-lite-{month}.csv.gz"

    def run(self, state):
        month = now().strftime("%Y-%m")
        folder = self.ctx.config.data_dir / "geoip"
        for kind in ("country", "asn"):
            body = self.http.get(self.url.replace("{kind}", kind).replace("{month}", month),
                                 offline_name=f"*{kind}*")
            for old in folder.glob(f"*{kind}*.csv*"):
                old.unlink()
            (folder / f"dbip-{kind}-lite-{month}.csv.gz").write_bytes(body)
        return Result(fetched=self.ctx.enricher.enrich_missing())
