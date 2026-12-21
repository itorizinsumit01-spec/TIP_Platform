"""CERT-In, sector ISAC and other local feeds.

CERT-In and ISACs have no single public machine-readable endpoint, so feeds are configured by
an administrator (RSS/Atom advisories, plain indicator lists, or STIX 2.x bundles by URL), and
files can be dropped into <data>/import/local/ (bulletins received by e-mail or portal).
"""
import json
import re

from ..normalize import extract_cves
from ..util import iso
from .base import Indicator, Result, indicators_from_text, parse_time
from .rss import FeedCollector, parse_feed

STIX_PATTERN = re.compile(r"(ipv4-addr|ipv6-addr|domain-name|url|file):([\w.'\-]+)\s*=\s*'((?:[^'\\]|\\.)*)'")
STIX_TYPES = {"ipv4-addr": "ip", "ipv6-addr": "ip", "domain-name": "domain", "url": "url", "file": "hash"}


def parse_stix(text, tags):
    items = []
    for obj in json.loads(text).get("objects", []):
        if obj.get("type") != "indicator" or obj.get("revoked"):
            continue
        for kind, _, value in STIX_PATTERN.findall(obj.get("pattern", "")):
            items.append(Indicator(
                STIX_TYPES[kind], value.replace("\\'", "'").replace("\\\\", "\\"),
                tags=[*tags, *obj.get("labels", [])], description=obj.get("name") or obj.get("description", ""),
                first_seen=parse_time(obj.get("valid_from")), cves=extract_cves(json.dumps(obj))))
    return items


class LocalFeeds(FeedCollector):
    name = "local"
    label = "CERT-In / ISAC / Local"
    category = "Local"
    interval = 60
    weight = 80

    def feeds(self):
        return json.loads(self.ctx.setting("local_feeds", "[]"))

    def _load(self, label, kind, text, total):
        slug = "local:" + re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")[:40]
        if kind == "rss":
            part = self.store_entries(parse_feed(text), source=slug)
        else:
            items = parse_stix(text, [slug]) if kind == "stix" else indicators_from_text(
                text, tags=[slug], description=f"Listed by {label}")
            from ..ingest import ingest
            part = Result(**ingest(self.ctx, slug, self.weight, items, self.raw_id))
        total.fetched += part.fetched
        total.created += part.created

    def run(self, state):
        total, errors = Result(data_updated_at=iso()), []
        for feed in self.feeds():
            try:
                if not self.ctx.config.offline:
                    self._load(feed["name"], feed["kind"], self.fetch(feed["url"]), total)
            except Exception as exc:
                errors.append(f"{feed.get('name')}: {exc}")
        folder = self.ctx.config.data_dir / "import" / "local"
        for path in sorted(folder.glob("*")) if folder.is_dir() else []:
            if not path.is_file() or path.suffix == ".done":
                continue
            try:
                body = path.read_bytes()
                self.store_raw(f"file://{path.name}", body)
                kind = {".xml": "rss", ".rss": "rss", ".json": "stix"}.get(path.suffix.lower(), "list")
                self._load(path.name.split("__")[0].rsplit(".", 1)[0], kind,
                           body.decode("utf-8", errors="replace"), total)
                path.rename(path.with_name(path.name + ".done"))
            except Exception as exc:
                errors.append(f"{path.name}: {exc}")
        if errors:
            raise ValueError("; ".join(errors)[:900])
        return total
