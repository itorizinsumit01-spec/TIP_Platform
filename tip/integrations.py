"""Push connectors for MISP, Splunk (HEC), Elastic, QRadar and TheHive, plus generic webhooks.

Pull is served by the /feeds/* endpoints (see api.py) so SIEMs can poll with an API token.
"""
import json
import logging
from urllib.parse import quote, urlsplit

import requests

from .collectors import label_for
from .query import attach_details
from .util import iso

log = logging.getLogger("tip.integrations")
KINDS = ("misp", "splunk", "elastic", "qradar", "thehive", "webhook")
BATCH = 1000
MISP_TYPES = {"ip": "ip-dst", "domain": "domain", "url": "url"}
MISP_HASH = {32: "md5", 40: "sha1", 64: "sha256"}


def _epoch(stamp):
    """Splunk HEC wants epoch seconds, not an ISO string."""
    from datetime import datetime, timezone
    try:
        return datetime.fromisoformat(str(stamp).replace("Z", "+00:00")).replace(tzinfo=timezone.utc).timestamp() \
            if "+" not in str(stamp)[10:] else datetime.fromisoformat(str(stamp)).timestamp()
    except ValueError:
        return None


def validate_config(kind, config):
    if kind not in KINDS:
        raise ValueError("unknown integration kind")
    parts = urlsplit(str(config.get("url", "")))
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("a valid http(s) URL is required")
    need = {"misp": "api_key", "splunk": "token", "elastic": "api_key", "qradar": "token", "thehive": "api_key"}
    if kind in need and not config.get(need[kind]):
        raise ValueError(f"{kind} needs '{need[kind]}'")
    if kind == "qradar" and not config.get("reference_set"):
        raise ValueError("qradar needs 'reference_set'")
    return config


def misp_event(rows, info="TIP SOC import"):
    attrs = []
    for r in rows:
        kind = MISP_TYPES.get(r["type"]) or MISP_HASH[len(r["value"])]
        comment = f"score {r['confidence']}; sources: {', '.join(s['label'] for s in r['sources'])}"
        attrs.append({"type": kind, "value": r["value"], "category": "Network activity" if r["type"] != "hash" else
                      "Payload delivery", "to_ids": r["confidence"] >= 70, "comment": comment[:250]})
    return {"Event": {"info": info, "distribution": 0, "threat_level_id": 2, "analysis": 0, "Attribute": attrs,
                      "Tag": [{"name": "tlp:amber"}, {"name": 'source:"TIP SOC"'}]}}


def push(integration, config, rows, session=requests):
    """Send one batch. Raises on failure."""
    kind, base = integration["kind"], config["url"].rstrip("/")
    verify = config.get("verify_tls", True)
    common = {"timeout": 30, "verify": verify, "allow_redirects": False}
    if kind == "misp":
        r = session.post(f"{base}/events/add", json=misp_event(rows), headers={
            "Authorization": config["api_key"], "Accept": "application/json"}, **common)
    elif kind == "splunk":
        body = "\n".join(json.dumps({"time": _epoch(r["last_seen"]), "sourcetype": "tip:ioc", "index": config.get("index", "main"),
                                     "event": event(r)}) for r in rows)
        r = session.post(f"{base}/services/collector/event", data=body,
                         headers={"Authorization": f"Splunk {config['token']}"}, **common)
    elif kind == "elastic":
        index = config.get("index", "tip-iocs")
        lines = []
        for row in rows:
            lines += [json.dumps({"index": {"_index": index, "_id": f"{row['type']}:{row['value']}"}}),
                      json.dumps({"@timestamp": row["last_seen"], **event(row)})]
        r = session.post(f"{base}/_bulk", data="\n".join(lines) + "\n", headers={
            "Authorization": f"ApiKey {config['api_key']}", "Content-Type": "application/x-ndjson"}, **common)
        if r.status_code < 400 and r.json().get("errors"):
            raise RuntimeError("elastic bulk reported item errors")
    elif kind == "qradar":
        ref = quote(config["reference_set"], safe="")
        r = session.post(f"{base}/api/reference_data/sets/bulk_load/{ref}", json=[x["value"] for x in rows],
                         headers={"SEC": config["token"], "Version": config.get("version", "17.0"),
                                  "Accept": "application/json"}, **common)
    elif kind == "thehive":
        r = None
        for row in rows:
            r = session.post(f"{base}/api/v1/alert", json={
                "type": "tip-ioc", "source": "TIP SOC", "sourceRef": f"{row['type']}:{row['value']}"[:200],
                "title": f"{row['type'].upper()} {row['value']}"[:200],
                "description": (row["description"] or "Indicator from TIP SOC")[:1000],
                "severity": {"low": 1, "medium": 2, "high": 3, "critical": 4}[row["severity"]], "tlp": 2,
                "tags": row["tags"][:10], "observables": [{"dataType": {"ip": "ip", "domain": "domain", "url": "url",
                                                                         "hash": "hash"}[row["type"]], "data": row["value"]}]},
                headers={"Authorization": f"Bearer {config['api_key']}"}, **common)
            if r.status_code >= 400 and r.status_code != 409:      # 409 = already exists
                break
        if r is not None and r.status_code == 409:
            return
    else:
        r = session.post(base, json={"indicators": [event(x) for x in rows]}, **common)
    if r is not None and r.status_code >= 400:
        raise RuntimeError(f"HTTP {r.status_code}")


def event(row):
    return {"type": row["type"], "value": row["value"], "confidence": row["confidence"], "severity": row["severity"],
            "first_seen": row["first_seen"], "last_seen": row["last_seen"], "tags": row["tags"],
            "sources": [s["label"] for s in row["sources"]], "cves": row["cves"], "country": row["country"]}


def run_all(ctx, session=requests, only=None):
    """Push new indicators (by id cursor) to every enabled integration."""
    db, done = ctx.db, 0
    for integ in db.query("SELECT * FROM integrations WHERE enabled=1" + (" AND id=?" if only else ""),
                          (only,) if only else ()):
        config = ctx.box.open(integ["config"])
        cursor, status = int(integ["last_cursor"] or 0), "ok"
        try:
            while True:
                rows = db.query(
                    "SELECT id, type, value, first_seen, last_seen, confidence, severity, tags, description, country "
                    "FROM iocs WHERE id>? AND is_fp=0 AND archived=0 AND confidence>=? ORDER BY id LIMIT ?",
                    (cursor, integ["min_confidence"], BATCH))
                if not rows:
                    break
                attach_details(db, rows)
                push(integ, config, rows, session)
                cursor = rows[-1]["id"]
                done += len(rows)
                db.execute("UPDATE integrations SET last_cursor=? WHERE id=?", (str(cursor), integ["id"]))
                if len(rows) < BATCH:
                    break
        except Exception as exc:
            status = f"error: {type(exc).__name__}: {exc}"[:300]
            log.warning("integration push failed", extra={"ctx": {"integration": integ["name"], "error": status}})
        db.execute("UPDATE integrations SET last_run=?, last_status=? WHERE id=?", (iso(), status, integ["id"]))
        db.execute("INSERT INTO delivery_log(at, target, event, items, ok, error) VALUES(?,?,?,?,?,?)",
                   (iso(), f"integration:{integ['name']}", "ioc", done, int(status == "ok"),
                    None if status == "ok" else status))
    return done
