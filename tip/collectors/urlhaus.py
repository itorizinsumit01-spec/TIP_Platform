"""URLhaus (abuse.ch): URLs currently serving malware (free Auth-Key, same key as MalwareBazaar)."""
import json

from .base import Collector, Indicator, parse_time


class UrlHaus(Collector):
    name = "urlhaus"
    label = "URLhaus"
    category = "IOC"
    interval = 60
    weight = 80
    requires_key = "ABUSECH_AUTH_KEY"
    default_url = "https://urlhaus-api.abuse.ch/v1/urls/recent/"     # last 3 days, newest first

    def parse(self, text):
        data = json.loads(text)
        status = data.get("query_status")
        if status == "no_results":
            return []
        if status != "ok":
            raise ValueError(f"URLhaus answered {status!r}; check the abuse.ch Auth-Key")
        items = []
        for row in data.get("urls") or []:
            if row.get("url_status") == "offline":        # already taken down: no use for blocking
                continue
            threat = row.get("threat") or "malware_download"
            items.append(Indicator(
                "url", row.get("url", ""), tags=["malware-distribution", threat, *(row.get("tags") or [])],
                description=f"URLhaus: {threat} ({row.get('url_status') or 'unknown'})",
                first_seen=parse_time(row.get("date_added")), reference=row.get("urlhaus_reference")))
        return items

    def run(self, state):
        body = self.fetch(self.url, headers={"Auth-Key": self.key() or ""}, offline_name="*.json")
        return self.store(self.parse(body))       # an empty list is legitimate
