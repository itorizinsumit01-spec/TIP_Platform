"""Feodo Tracker (abuse.ch): botnet command-and-control IPs."""
import json

from .base import Collector, Indicator, parse_time


class FeodoTracker(Collector):
    name = "feodo"
    label = "Feodo Tracker"
    category = "IOC"
    enabled_by_default = False       # bulk scanner list / stale feed: off unless you want it
    interval = 15
    weight = 80
    default_url = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
    stale_after_days = 30

    def parse(self, text):
        items, newest = [], None
        for row in json.loads(text):
            last = parse_time(row.get("last_online"))
            first = parse_time(row.get("first_seen"))
            newest = max(filter(None, (newest, last, first)), default=None)
            malware = row.get("malware") or "botnet"
            items.append(Indicator(
                "ip", row.get("ip_address", ""), tags=["botnet-c2", malware],
                description=f"{malware} C2 on port {row.get('port')} ({row.get('status', 'unknown')})",
                first_seen=first, country=row.get("country"),
                asn=f"AS{row['as_number']}" if row.get("as_number") else None,
                as_org=row.get("as_name"),
                reference=f"https://feodotracker.abuse.ch/browse/host/{row.get('ip_address')}/"))
        return items, newest

    def run(self, state):
        items, newest = self.parse(self.fetch(self.url))
        result = self.store(items)          # an empty list is legitimate for this source
        result.data_updated_at = newest
        return result
