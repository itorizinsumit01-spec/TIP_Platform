"""Shared RSS/Atom handling for advisory and news sources."""
import html
import re

from defusedxml import ElementTree

from ..normalize import clean_text, extract_cves
from ..util import iso
from .base import Collector, Result, parse_time

TAG_RE = re.compile(r"<[^>]+>")


def local(tag):
    return tag.rsplit("}", 1)[-1].lower()


def plain(value, limit):
    return clean_text(html.unescape(TAG_RE.sub(" ", html.unescape(value or ""))), limit)


def parse_feed(text):
    # drop the encoding declaration: the text is already decoded
    text = re.sub(r"^\s*<\?xml[^>]*\?>", "", text.lstrip("﻿"))
    root = ElementTree.fromstring(text)
    entries = []
    for node in root.iter():
        if local(node.tag) not in ("item", "entry"):
            continue
        fields, link, full = {}, None, []
        for child in node:
            name = local(child.tag)
            value = "".join(child.itertext()).strip()
            if name == "link":
                href = child.get("href")
                if href and child.get("rel", "alternate") == "alternate":
                    link = href
                elif value:
                    link = value
            else:
                fields.setdefault(name, value)
            full.append(value)
        if link and not link.startswith(("http://", "https://")):
            link = None
        title = plain(fields.get("title"), 300)
        if not title:
            continue
        body = fields.get("description") or fields.get("summary") or fields.get("encoded") \
            or fields.get("content") or ""
        published = parse_time(fields.get("pubdate") or fields.get("published")
                               or fields.get("updated") or fields.get("date"))
        entries.append({"guid": clean_text(fields.get("guid") or fields.get("id") or link or title, 500),
                        "title": title, "url": link, "summary": plain(body, 600),
                        "published": published, "cves": extract_cves(*full)})
    return entries


class FeedCollector(Collector):
    category = "Advisory"
    interval = 720

    def store_entries(self, entries, source=None):
        db = self.ctx.db
        source = source or self.name
        have = {r["guid"] for r in db.query("SELECT guid FROM advisories WHERE source=?", (source,))}
        fetched = iso()
        with db.tx():
            db.executemany(
                "INSERT INTO advisories(source, guid, title, url, summary, published, fetched, cve_ids) "
                "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(source, guid) DO UPDATE SET title=excluded.title, "
                "url=excluded.url, summary=excluded.summary, cve_ids=excluded.cve_ids",
                [(source, e["guid"], e["title"], e["url"], e["summary"], e["published"] or fetched,
                  fetched, "," + ",".join(e["cves"][:200]) + "," if e["cves"] else "") for e in entries])
        return Result(fetched=len(entries), created=len({e["guid"] for e in entries} - have),
                      data_updated_at=max((e["published"] for e in entries if e["published"]), default=None))

    def run(self, state):
        entries = parse_feed(self.fetch(self.url))
        if not entries:
            raise ValueError("feed had no entries")
        return self.store_entries(entries)
