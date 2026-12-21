"""ThreatFox (abuse.ch): IPs, domains, URLs and hashes tied to a malware family (free Auth-Key)."""
import json

from .base import Collector, Indicator, parse_time

KINDS = {"url": "url", "domain": "domain", "ip:port": "ip"}


def _split(ioc_type, value):
    """ThreatFox lists addresses as ip:port; the platform stores the bare address."""
    if ioc_type.endswith("_hash"):
        return "hash", value
    kind = KINDS.get(ioc_type)
    if kind == "ip":
        value = value[1:].split("]")[0] if value.startswith("[") else value.rsplit(":", 1)[0]
    return kind, value


class ThreatFox(Collector):
    name = "threatfox"
    label = "ThreatFox"
    category = "IOC"
    interval = 60
    weight = 75
    requires_key = "ABUSECH_AUTH_KEY"
    default_url = "https://threatfox-api.abuse.ch/api/v1/"
    days = 7                                    # the API serves at most the last 7 days

    def parse(self, text):
        data = json.loads(text)
        status = data.get("query_status")
        if status == "no_result":
            return []
        if status != "ok":
            raise ValueError(f"ThreatFox answered {status!r}; check the abuse.ch Auth-Key")
        items = []
        for row in data.get("data") or []:
            kind, value = _split(row.get("ioc_type") or "", row.get("ioc") or "")
            if not kind:
                continue
            malware = row.get("malware_printable") or row.get("malware") or "unknown"
            threat = row.get("threat_type") or "malicious"
            confidence = row.get("confidence_level") or 0
            items.append(Indicator(
                kind, value, tags=[malware, threat, *(row.get("tags") or [])],
                description=f"ThreatFox: {malware} ({threat})", first_seen=parse_time(row.get("first_seen")),
                reference=row.get("reference") or (f"https://threatfox.abuse.ch/ioc/{row['id']}/" if row.get("id") else None),
                weight=85 if confidence >= 75 else None, group=f"tf:{malware.lower()}"))
        return items

    def run(self, state):
        body = self.fetch(self.url, method="POST", data=json.dumps({"query": "get_iocs", "days": self.days}),
                          headers={"Auth-Key": self.key() or ""}, offline_name="*.json")
        return self.store(self.parse(body))
