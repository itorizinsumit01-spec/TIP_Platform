"""Alert channels (email, Slack, Teams, generic webhook) for new high-confidence IOCs and KEV entries."""
import hashlib
import hmac
import json
import logging
import smtplib
from email.message import EmailMessage
from urllib.parse import urlsplit

import requests

from .collectors import label_for
from .util import iso

log = logging.getLogger("tip.alerts")
KINDS = ("email", "slack", "teams", "webhook")
EVENTS = ("ioc", "kev")
MAX_LINES = 25


def validate_config(kind, config):
    if kind not in KINDS:
        raise ValueError("unknown channel kind")
    if kind == "email":
        for key in ("host", "from", "to"):
            if not config.get(key):
                raise ValueError(f"email channel needs '{key}'")
        config["port"] = int(config.get("port") or 587)
    else:
        parts = urlsplit(str(config.get("url", "")))
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("a valid http(s) URL is required")
    return config


def post(url, payload, headers=None):
    r = requests.post(url, json=payload, headers={"User-Agent": "TIP-SOC", **(headers or {})}, timeout=15,
                      allow_redirects=False)
    if r.status_code >= 400:
        raise RuntimeError(f"HTTP {r.status_code}")


def send(channel, config, title, lines, payload):
    kind, text = channel["kind"], title + "\n" + "\n".join(lines)
    if kind == "email":
        msg = EmailMessage()
        msg["Subject"], msg["From"], msg["To"] = title, config["from"], config["to"]
        msg.set_content(text)
        with smtplib.SMTP(config["host"], config["port"], timeout=20) as smtp:
            if config.get("starttls", True):
                smtp.starttls()
            if config.get("username"):
                smtp.login(config["username"], config.get("password", ""))
            smtp.send_message(msg)
    elif kind == "slack":
        post(config["url"], {"text": f"*{title}*\n" + "\n".join(lines)})
    elif kind == "teams":
        post(config["url"], {"type": "message", "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {"type": "AdaptiveCard", "version": "1.4", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "body": [{"type": "TextBlock", "text": title, "weight": "Bolder", "wrap": True},
                                 {"type": "TextBlock", "text": "\n\n".join(lines), "wrap": True}]}}]})
    else:
        body = json.dumps(payload, default=str).encode()
        headers = {"Content-Type": "application/json"}
        if config.get("secret"):
            headers["X-TIP-Signature"] = "sha256=" + hmac.new(config["secret"].encode(), body, hashlib.sha256).hexdigest()
        r = requests.post(config["url"], data=body, headers={"User-Agent": "TIP-SOC", **headers}, timeout=15,
                          allow_redirects=False)
        if r.status_code >= 400:
            raise RuntimeError(f"HTTP {r.status_code}")


def dispatch(ctx):
    """Send pending alerts. Items are marked alerted only when every enabled interested channel accepted."""
    db = ctx.db
    channels = db.query("SELECT * FROM channels WHERE enabled=1")
    if not channels:
        return 0
    sent = 0
    for event in EVENTS:
        interested = [c for c in channels if event in c["events"].split(",")]
        if not interested:
            continue
        if event == "ioc":
            floor = min(c["min_confidence"] for c in interested)
            rows = db.query("SELECT id, type, value, confidence, severity, tags, country FROM iocs WHERE alerted=0 "
                            "AND is_fp=0 AND archived=0 AND confidence>=? ORDER BY confidence DESC LIMIT 500", (floor,))
            ids = [r["id"] for r in rows]
            for r in rows:
                r["sources"] = [label_for(s["source"]) for s in db.query(
                    "SELECT source FROM ioc_sources WHERE ioc_id=?", (r["id"],))]
        else:
            rows = db.query("SELECT cve_id, vendor, product, cvss, epss, kev_due, kev_ransomware, description FROM cves "
                            "WHERE kev=1 AND alerted=0 ORDER BY kev_added DESC LIMIT 200")
            ids = [r["cve_id"] for r in rows]
        if not rows:
            continue
        all_ok = True
        for channel in interested:
            mine = [r for r in rows if event != "ioc" or r["confidence"] >= channel["min_confidence"]]
            if not mine:
                continue
            config = ctx.box.open(channel["config"])
            if event == "ioc":
                title = f"[TIP] {len(mine)} new high-confidence indicator(s)"
                lines = [f"{r['type'].upper()} {r['value']} - score {r['confidence']} ({r['severity']}) - "
                         f"{', '.join(r['sources'])}" for r in mine[:MAX_LINES]]
            else:
                title = f"[TIP] {len(mine)} new CISA KEV vulnerability(ies) - patch now"
                lines = [f"{r['cve_id']} {r['vendor']} {r['product']} - due {r['kev_due']}"
                         f"{' - ransomware use' if r['kev_ransomware'] else ''}" for r in mine[:MAX_LINES]]
            if len(mine) > MAX_LINES:
                lines.append(f"... and {len(mine) - MAX_LINES} more in the dashboard")
            error = None
            try:
                send(channel, config, title, lines, {"event": event, "at": iso(), "items": mine})
            except Exception as exc:
                error = f"{type(exc).__name__}: {exc}"[:300]
                all_ok = False
            db.execute("INSERT INTO delivery_log(at, target, event, items, ok, error) VALUES(?,?,?,?,?,?)",
                       (iso(), f"channel:{channel['name']}", event, len(mine), int(error is None), error))
            sent += error is None
        if all_ok:
            table, col = ("iocs", "id") if event == "ioc" else ("cves", "cve_id")
            # IOCs below every channel floor stay unalerted and are re-checked when a floor changes
            for start in range(0, len(ids), 500):
                batch = ids[start:start + 500]
                db.execute(f"UPDATE {table} SET alerted=1 WHERE {col} IN ({','.join('?' * len(batch))})", batch)
    return sent


def baseline(ctx):
    """When the first channel is created, existing items must not be alerted as if they were new."""
    ctx.db.execute("UPDATE iocs SET alerted=1 WHERE alerted=0")
    ctx.db.execute("UPDATE cves SET alerted=1 WHERE alerted=0")
