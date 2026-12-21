"""AlienVault OTX: indicators from subscribed pulses (free API key)."""
import json

from ..normalize import clean_text, extract_cves
from ..util import ago, iso
from .base import Collector, Indicator, Result, parse_time

TYPES = {"IPv4": "ip", "IPv6": "ip", "domain": "domain", "hostname": "domain", "URL": "url",
         "FileHash-MD5": "hash", "FileHash-SHA1": "hash", "FileHash-SHA256": "hash"}


class AlienVaultOTX(Collector):
    name = "otx"
    label = "AlienVault OTX"
    category = "IOC"
    interval = 60
    weight = 60
    requires_key = "OTX_API_KEY"
    default_url = "https://otx.alienvault.com/api/v1/pulses/subscribed"
    max_pages = 40

    def parse(self, pulses):
        items = []
        for pulse in pulses:
            name = clean_text(pulse.get("name"), 200)
            tags = [*(pulse.get("tags") or [])[:10], pulse.get("adversary") or ""]
            cves = extract_cves(name, pulse.get("description"), " ".join(pulse.get("references") or []))
            cves += [i["indicator"].upper() for i in pulse.get("indicators", []) if i.get("type") == "CVE"]
            # widely subscribed pulses are treated as high-reputation
            popular = (pulse.get("subscriber_count") or 0) >= 1000
            for ind in pulse.get("indicators", []):
                kind = TYPES.get(ind.get("type"))
                if kind:
                    items.append(Indicator(
                        kind, ind.get("indicator", ""), tags=tags, description=f"OTX pulse: {name}",
                        first_seen=parse_time(ind.get("created")), group=f"otx:{pulse.get('id')}",
                        reference=f"https://otx.alienvault.com/pulse/{pulse.get('id')}",
                        cves=cves, weight=75 if popular else None))
        return items

    def run(self, state):
        started = iso()
        url, params = self.url, {"modified_since": state.get("cursor") or ago(days=7), "limit": 50}
        total = Result()
        first_mod = last_mod = None
        for _ in range(self.max_pages):
            page = json.loads(self.fetch(url, params=params, headers={"X-OTX-API-KEY": self.key() or ""},
                                         offline_name="*.json"))
            stamps = [r.get("modified") for r in page.get("results", []) if r.get("modified")]
            if stamps:
                first_mod = first_mod or stamps[0]
                last_mod = stamps[-1]
            part = self.store(self.parse(page.get("results", [])))
            total.fetched += part.fetched
            total.created += part.created
            total.rejected += part.rejected
            url, params = page.get("next"), None
            if not url or self.ctx.config.offline:
                break
            if not url.startswith("https://otx.alienvault.com/"):
                raise ValueError("OTX pagination pointed at an unexpected host")
        else:
            if first_mod and last_mod and first_mod <= last_mod:
                # oldest first: resume where this run stopped, the rest is picked up next run
                state["cursor"] = last_mod
                total.note = "page limit reached; continuing from the last pulse next run"
            else:
                # newest first: the newest pulses are in; drop the older backlog rather than re-reading it forever
                state["cursor"] = started
                total.note = "page limit reached; the newest pulses were ingested and the older backlog was skipped"
            return total
        state["cursor"] = started
        return total
