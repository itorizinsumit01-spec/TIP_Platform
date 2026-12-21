"""Optional GeoIP/ASN enrichment from local CSV databases (no per-IP lookups leave the network).

Expected files in <data>/geoip/ (DB-IP "lite" layout, CSV or CSV.GZ):
  *country*.csv[.gz] : start_ip,end_ip,country_code
  *asn*.csv[.gz]     : start_ip,end_ip,asn,organisation
"""
import bisect
import csv
import gzip
import ipaddress


class RangeTable:
    def __init__(self, path):
        rows = []
        opener = gzip.open if path.suffix == ".gz" else open
        with opener(path, "rt", encoding="utf-8", errors="replace", newline="") as fh:
            for row in csv.reader(fh):
                try:
                    start = ipaddress.ip_address(row[0])
                    end = ipaddress.ip_address(row[1])
                except (ValueError, IndexError):
                    continue
                if start.version == 4:
                    rows.append((int(start), int(end), row[2:]))
        rows.sort(key=lambda r: r[0])
        self.starts = [r[0] for r in rows]
        self.rows = rows

    def lookup(self, ip):
        address = ipaddress.ip_address(ip)
        if address.version != 4:
            return None
        i = bisect.bisect_right(self.starts, int(address)) - 1
        if i >= 0 and self.rows[i][1] >= int(address):
            return self.rows[i][2]
        return None


class Enricher:
    def __init__(self, ctx):
        self.ctx = ctx
        self.tables = {}

    def _table(self, kind):
        files = sorted((self.ctx.config.data_dir / "geoip").glob(f"*{kind}*.csv*"))
        if not files:
            return None
        path = files[-1]
        stamp = (str(path), path.stat().st_mtime)
        cached = self.tables.get(kind)
        if not cached or cached[0] != stamp:
            cached = self.tables[kind] = (stamp, RangeTable(path))
        return cached[1]

    def enrich_missing(self, limit=200000):
        country, asn = self._table("country"), self._table("asn")
        if not country and not asn:
            return 0
        db = self.ctx.db
        rows = db.query("SELECT id, value, country, asn, as_org FROM iocs WHERE type='ip' AND "
                        "(country IS NULL OR asn IS NULL) LIMIT ?", (limit,))
        updates = []
        for row in rows:
            cc, number, org = row["country"], row["asn"], row["as_org"]
            if country and not cc:
                hit = country.lookup(row["value"])
                cc = hit[0] if hit else None
            if asn and not number:
                hit = asn.lookup(row["value"])
                if hit:
                    number, org = f"AS{hit[0]}", hit[1] if len(hit) > 1 else org
            if (cc, number) != (row["country"], row["asn"]):
                updates.append((cc, number, org, row["id"]))
        with db.tx():
            db.executemany("UPDATE iocs SET country=?, asn=?, as_org=? WHERE id=?", updates)
        return len(updates)
