"""Normalise, deduplicate (type + value) and store indicators with per-source history."""
from . import scoring
from .normalize import canonical, clean_tag, clean_text, extract_cves, host_of
from .util import chunks, iso

MAX_TAGS = 30


def merge_tags(existing, new):
    tags = [t for t in existing.split(",") if t]
    for tag in map(clean_tag, new):
        if tag and tag not in tags and len(tags) < MAX_TAGS:
            tags.append(tag)
    return "," + ",".join(tags) + "," if tags else ""


def _dedupe_batch(items):
    merged, rejected = {}, 0
    for item in items:
        value = canonical(item.type, item.value)
        if value is None:
            rejected += 1
            continue
        item.value = value
        key = (item.type, value)
        if key in merged:
            first = merged[key]
            first.tags = list(first.tags) + list(item.tags)
            first.cves = list(first.cves) + list(item.cves)
            continue
        merged[key] = item
    return merged, rejected


def ingest(ctx, source, weight, items, raw_id=None):
    """Upsert indicators from one source. Returns counts."""
    db = ctx.db
    merged, rejected = _dedupe_batch(items)
    seen_at = iso()
    reliability = scoring.source_reliability(db)
    created_total = 0
    for batch in chunks(list(merged.items()), 500):
        with db.tx():
            marks = ",".join("?" * len(batch))
            values = [value for (_, value), _ in batch]
            select = (f"SELECT id, type, value, tags, description, country, asn, as_org, "
                      f"first_seen, last_seen FROM iocs WHERE value IN ({marks})")
            known = {(r["type"], r["value"]): r for r in db.query(select, values)}
            new_rows = []
            for key, item in batch:
                if key in known:
                    continue
                first = item.first_seen or seen_at
                new_rows.append((item.type, item.value, host_of(item.type, item.value), seen_at,
                                 first, item.last_seen or seen_at))
            db.executemany(
                "INSERT INTO iocs(type, value, host, created, first_seen, last_seen) "
                "VALUES(?,?,?,?,?,?) ON CONFLICT(type, value) DO NOTHING", new_rows)
            created_total += len(new_rows)
            known = {(r["type"], r["value"]): r for r in db.query(select, values)}
            updates, links, cve_links, ids = [], [], [], []
            for key, item in batch:
                row = known[key]
                first = item.first_seen or row["first_seen"]
                last = item.last_seen or seen_at
                description = row["description"] or clean_text(item.description)
                updates.append((
                    min(row["first_seen"], first), max(row["last_seen"], last),
                    merge_tags(row["tags"], item.tags), description,
                    row["country"] or item.country, row["asn"] or item.asn,
                    row["as_org"] or clean_text(item.as_org, 120) or None, row["id"]))
                links.append((row["id"], source, item.first_seen or seen_at, last,
                              item.weight or weight, clean_text(item.reference, 1000) or None,
                              clean_text(item.description), item.group, raw_id))
                for cve in item.cves or extract_cves(item.description, " ".join(item.tags)):
                    cve_links.append((row["id"], cve.upper(), source))
                ids.append(row["id"])
            # a fresh sighting brings an archived indicator back into the hot set
            db.executemany(
                "UPDATE iocs SET first_seen=?, last_seen=?, tags=?, description=?, country=?, "
                "asn=?, as_org=?, archived=0 WHERE id=?", updates)
            db.executemany(
                "INSERT INTO ioc_sources(ioc_id, source, first_seen, last_seen, weight, reference, "
                "context, group_key, raw_id) VALUES(?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(ioc_id, source) DO UPDATE SET "
                "last_seen=CASE WHEN excluded.last_seen>ioc_sources.last_seen "
                "THEN excluded.last_seen ELSE ioc_sources.last_seen END, "
                "times_seen=ioc_sources.times_seen+1, weight=excluded.weight, "
                "reference=COALESCE(excluded.reference, ioc_sources.reference), "
                "context=excluded.context, group_key=COALESCE(excluded.group_key, ioc_sources.group_key), "
                "raw_id=excluded.raw_id", links)
            db.executemany(
                "INSERT INTO ioc_cves(ioc_id, cve_id, source) VALUES(?,?,?) ON CONFLICT DO NOTHING",
                cve_links)
            scoring.rescore(db, ids, reliability)
    if ctx.enricher is not None:
        ctx.enricher.enrich_missing()
    return {"fetched": len(merged), "created": created_total, "rejected": rejected}
