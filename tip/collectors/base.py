"""Base classes. Every source lives in its own module and only implements parsing + URLs."""
import base64
import gzip
import hashlib
import logging
import os
from dataclasses import dataclass, field

from ..http import maybe_gunzip
from ..ingest import ingest
from ..normalize import Indicator, canonical, classify
from ..util import iso, parse_time

log = logging.getLogger("tip.collect")
RAW_LIMIT = 25 * 1024 * 1024


@dataclass
class Result:
    fetched: int = 0
    created: int = 0
    rejected: int = 0
    data_updated_at: str = None      # newest timestamp the source itself reports
    note: str = ""


class Collector:
    name = ""
    label = ""
    category = ""                    # IOC / Vulnerability / Advisory / Local / Enrichment
    interval = 60                    # minutes
    weight = 50                      # source reputation, 0-100
    requires_key = None
    default_url = ""
    min_interval = 1.0               # seconds between requests to this source
    stale_after_days = None          # warn when the source's own data stops moving

    def __init__(self, ctx, fetcher):
        self.ctx = ctx
        self.http = fetcher
        self.raw_id = None

    @property
    def url(self):
        return os.getenv(f"TIP_URL_{self.name.upper()}") or self.default_url

    def key(self):
        return self.ctx.api_key(self.requires_key) if self.requires_key else None

    def fetch(self, url, **kw):
        """Fetch, archive the raw response (audit trail) and return decoded text."""
        body = maybe_gunzip(self.http.get(url, **kw))
        self.store_raw(url, body)
        return body.decode("utf-8", errors="replace")

    def store_raw(self, url, body):
        key = self.key()
        if key:
            url = url.replace(key, "***")
        digest = hashlib.sha256(body).hexdigest()
        previous = self.ctx.db.one(
            "SELECT id FROM raw_fetches WHERE source=? AND sha256=? ORDER BY id DESC LIMIT 1",
            (self.name, digest))
        if previous:
            self.raw_id = previous["id"]
            return
        stored = base64.b64encode(gzip.compress(body, 5)).decode() if len(body) <= RAW_LIMIT else None
        self.raw_id = self.ctx.db.insert(
            "INSERT INTO raw_fetches(source, fetched_at, url, sha256, size, body) VALUES(?,?,?,?,?,?)",
            (self.name, iso(), url, digest, len(body), stored))

    def store(self, items):
        counts = ingest(self.ctx, self.name, self.weight, items, self.raw_id)
        return Result(**counts)

    def run(self, state):
        raise NotImplementedError


class TextListCollector(Collector):
    """One indicator per line; '#' and ';' start comments."""
    ioc_type = "ip"
    tags = ()
    description = ""

    def parse(self, text):
        items = []
        for line in text.splitlines():
            line = line.strip()
            if not line or line[0] in "#;":
                continue
            value = line if self.ioc_type == "url" else line.split()[0]
            items.append(Indicator(self.ioc_type, value, tags=list(self.tags),
                                   description=self.description))
        return items

    def run(self, state):
        items = self.parse(self.fetch(self.url))
        if not items:
            raise ValueError("source returned no indicators (format change or block page?)")
        result = self.store(items)
        if result.fetched == 0:
            raise ValueError("every line was rejected as invalid; check the feed format")
        return result


def indicators_from_text(text, tags=(), description=""):
    """Mixed list of IPs/domains/URLs/hashes (local feeds, manual imports)."""
    items = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        found = classify(line.split(",")[0].strip().strip('"'))
        if found:
            items.append(Indicator(found[0], found[1], tags=list(tags), description=description))
    return items


__all__ = ["Collector", "TextListCollector", "Result", "Indicator", "canonical", "classify",
           "parse_time", "indicators_from_text", "log"]
