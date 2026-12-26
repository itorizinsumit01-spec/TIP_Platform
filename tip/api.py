"""REST API, SIEM feeds and static dashboard (Starlette)."""
import json
import logging
import re
import threading
import time
from collections import Counter, deque
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from pathlib import Path

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.middleware.gzip import GZipMiddleware
from starlette.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from starlette.routing import Route

from . import alerts, allowlist, auth, exports, hunt, integrations, maintenance, metrics, query, runner
from .collectors import REGISTRY, label_for
from .context import DEFAULTS, KEY_SETTINGS, Context
from .ingest import ingest
from .normalize import Indicator, classify
from .util import ago, iso, now

log = logging.getLogger("tip.api")
STATIC = Path(__file__).parent / "static"
MAX_BODY = 2 * 1024 * 1024
ROUTES = []
ROUTE_DOCS = []   # (path, methods, minimum role, first docstring line) for docs/API.md
CAP = {"read": "viewer", "act": "analyst", "manage": "senior", "admin": "admin"}
_STARTED_AT = time.monotonic()
_API_LOGS = deque(maxlen=250)


class ApiError(Exception):
    def __init__(self, status, message):
        self.status, self.message = status, message


def route(path, methods=("GET",), need="read", public=False):
    def deco(fn):
        async def endpoint(request):
            ctx = request.app.state.ctx
            try:
                principal = None
                if not public:
                    principal = await run_in_threadpool(auth.authenticate, ctx, request)
                    if principal is None:
                        raise ApiError(401, "authentication required")
                    if not principal.allows(CAP[need]):
                        raise ApiError(403, "your role does not permit this action")
                    if (principal.kind == "session" and request.method not in ("GET", "HEAD")
                            and request.headers.get("x-requested-with") != "tip"):
                        raise ApiError(403, "missing CSRF header")
                body = {}
                if request.method in ("POST", "PUT", "PATCH", "DELETE"):
                    raw = await request.body()
                    if len(raw) > MAX_BODY:
                        raise ApiError(413, "request body too large")
                    if raw:
                        try:
                            body = json.loads(raw)
                        except ValueError:
                            raise ApiError(400, "invalid JSON")
                        if not isinstance(body, dict):
                            raise ApiError(400, "JSON object expected")
                result = await run_in_threadpool(fn, Req(ctx, request, principal, body))
                if isinstance(result, Response):
                    return result
                return JSONResponse(result)
            except ApiError as exc:
                return JSONResponse({"error": exc.message}, status_code=exc.status)
            except PermissionError as exc:
                return JSONResponse({"error": str(exc)}, status_code=429)
            except ValueError as exc:
                return JSONResponse({"error": str(exc)}, status_code=400)
            except Exception:
                log.exception("unhandled error on %s", request.url.path)
                return JSONResponse({"error": "internal error"}, status_code=500)
        ROUTES.append(Route(path, endpoint, methods=list(methods)))
        ROUTE_DOCS.append((path, list(methods), "public" if public else CAP[need], ((fn.__doc__ or "").strip().split("\n")[0] or fn.__name__.replace("_", " "))))
        return fn
    return deco


class Req:
    def __init__(self, ctx, request, principal, body):
        self.ctx, self.request, self.p, self.body = ctx, request, principal, body
        self.db, self.q = ctx.db, request.query_params
        self.args = request.path_params

    @property
    def ip(self):
        return self.request.client.host if self.request.client else ""

    @property
    def who(self):
        return self.p.name if self.p else "anonymous"

    def audit(self, action, target="", detail=""):
        self.ctx.audit(self.who, action, target, detail, self.ip)

    def int(self, name, default, lo=0, hi=10 ** 9):
        try:
            return min(max(int(self.q.get(name, default)), lo), hi)
        except ValueError:
            return default

    def span(self):
        """The time range chosen in the dashboard: (since, until) as UTC ISO strings, either may be None."""
        return query.parse_bound(self.q.get("from")), query.parse_bound(self.q.get("to"), end=True)

    def filters(self):
        raw = {}
        for key in ("q", "country", "asn", "cve", "fp", "new_hours", "seen_hours", "min_confidence", "min_sources",
                    "first_seen_from", "first_seen_to", "last_seen_from", "last_seen_to", "blocklisted", "archived",
                    "active", "active_days", "identified_from", "identified_to", "multi_source_ip"):
            if key in self.q:
                raw[key] = self.q[key]
        for key in ("types", "sources", "severity", "tags"):
            if key in self.q:
                raw[key] = self.q[key]
        return with_active(self.ctx, raw)


def with_active(ctx, raw):
    """Fill the admin-configured window and cap into an 'active' filter."""
    raw = dict(raw)
    if raw.get("active") in (True, "true", "1", 1):
        raw.setdefault("active_days", ctx.setting("active_days"))
        raw.setdefault("active_max", ctx.setting("active_max"))
    return raw


def need_body(req, *keys):
    for key in keys:
        if req.body.get(key) in (None, ""):
            raise ApiError(400, f"'{key}' is required")


# ------------------------------------------------------------------ auth

@route("/api/auth/login", ["POST"], public=True)
def login(req):
    need_body(req, "username", "password")
    token, user = auth.login(req.ctx, str(req.body["username"]), str(req.body["password"]), req.ip)
    resp = JSONResponse({"username": user["username"], "role": user["role"]})
    resp.set_cookie(auth.COOKIE, token, max_age=auth.SESSION_HOURS * 3600, httponly=True, samesite="strict",
                    secure=req.ctx.config.secure_cookies, path="/")
    return resp


@route("/api/auth/logout", ["POST"], public=True)
def logout(req):
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(auth.COOKIE, path="/")
    return resp


@route("/api/auth/me")
def me(req):
    return {"username": req.p.name, "role": req.p.role, "kind": req.p.kind}


@route("/api/auth/password", ["POST"])
def change_password(req):
    if req.p.kind != "session":
        raise ApiError(400, "only interactive users can change a password")
    need_body(req, "current", "new")
    user = req.db.one("SELECT * FROM users WHERE id=?", (req.p.user_id,))
    if not auth.verify_password(str(req.body["current"]), user["password_hash"] or ""):
        raise ApiError(403, "current password is wrong")
    auth.check_password_policy(str(req.body["new"]))
    req.db.execute("UPDATE users SET password_hash=?, token_version=token_version+1 WHERE id=?",
                   (auth.hash_password(str(req.body["new"])), user["id"]))
    req.audit("password_change")
    user = req.db.one("SELECT * FROM users WHERE id=?", (user["id"],))
    resp = JSONResponse({"ok": True})
    resp.set_cookie(auth.COOKIE, auth.issue_session(req.ctx, user), httponly=True, samesite="strict",
                    secure=req.ctx.config.secure_cookies, path="/", max_age=auth.SESSION_HOURS * 3600)
    return resp


# ------------------------------------------------------------------ overview

@route("/api/overview")
def overview(req):
    db = req.db
    since, until = req.span()
    ranged = bool(since or until)
    cached = None if ranged else req.ctx.cache.get("overview")
    if cached:
        return cached
    live = "archived=0 AND is_fp=0"
    if ranged:                      # identified in the range = first reported by a source inside it
        lo, hi = since or "2000-01-01T00:00:00Z", until or iso()
        col = "first_seen"
    else:
        lo, hi, col = ago(hours=24), iso(), "created"
    lo_day, hi_day = lo[:10], hi[:10]
    new_by_type = {r["type"]: r["n"] for r in db.query(
        f"SELECT type, COUNT(*) AS n FROM iocs WHERE {col}>=? AND {col}<=? AND {live} GROUP BY type", (lo, hi))}
    total_by_type = {r["type"]: r["n"] for r in db.query(f"SELECT type, COUNT(*) AS n FROM iocs WHERE {live} GROUP BY type")}
    src_col = "s.first_seen" if ranged else "i.created"
    top = db.query(
        f"SELECT s.source, COUNT(*) AS n FROM ioc_sources s JOIN iocs i ON i.id=s.ioc_id "
        f"WHERE {src_col}>=? AND {src_col}<=? AND i.is_fp=0 AND i.archived=0 GROUP BY s.source ORDER BY n DESC LIMIT 10", (lo, hi))
    top_all = db.query(
        "SELECT s.source, COUNT(*) AS n FROM ioc_sources s JOIN iocs i ON i.id=s.ioc_id "
        "WHERE i.archived=0 AND i.is_fp=0 GROUP BY s.source ORDER BY n DESC LIMIT 10")
    crit_where = ("(published>=? AND published<=? AND cvss>=9.0) OR (kev_added>=? AND kev_added<=?)")
    crit_args = (lo, hi, lo_day, hi_day)
    crit_today = db.query(
        "SELECT cve_id, vendor, product, cvss, epss, kev, kev_ransomware, kev_due FROM cves WHERE "
        f"{crit_where} ORDER BY kev DESC, epss DESC LIMIT 8", crit_args)
    crit_count = db.scalar(f"SELECT COUNT(*) FROM cves WHERE {crit_where}", crit_args)
    kev_total = db.scalar("SELECT COUNT(*) FROM cves WHERE kev=1")
    # timeline buckets: hours for up to two days, days up to a year, months beyond that
    first = db.scalar(f"SELECT MIN({col}) FROM iocs WHERE {col}>=? AND {live}", (lo,)) if ranged else ago(hours=23)
    start = max(lo, first) if (first and not since) else lo      # a chosen start is shown in full; "all time" begins at the data
    span_hours = max(1, (datetime.fromisoformat(hi.replace("Z", "+00:00")) - datetime.fromisoformat(start.replace("Z", "+00:00"))).total_seconds() / 3600)
    gran, width = ("hour", 13) if span_hours <= 48 else ("day", 10) if span_hours <= 24 * 366 else ("month", 7)
    counts = {r["b"]: r["n"] for r in db.query(
        f"SELECT SUBSTR({col},1,{width}) AS b, COUNT(*) AS n FROM iocs WHERE {col}>=? AND {col}<=? AND {live} "
        f"GROUP BY SUBSTR({col},1,{width})", (lo, hi))}
    cursor = datetime.fromisoformat(start.replace("Z", "+00:00")).replace(minute=0, second=0, microsecond=0)
    end_at = datetime.fromisoformat(hi.replace("Z", "+00:00"))
    labels = []
    while cursor <= end_at and len(labels) < 400:
        labels.append(cursor.strftime({"hour": "%Y-%m-%dT%H", "day": "%Y-%m-%d", "month": "%Y-%m"}[gran]))
        cursor = (cursor + timedelta(hours=1) if gran == "hour" else cursor + timedelta(days=1) if gran == "day"
                  else (cursor.replace(day=1) + timedelta(days=32)).replace(day=1))
    labels = list(dict.fromkeys(labels))
    adv_where, adv_args = ("published>=? AND published<=?", (lo, hi)) if ranged else ("1=1", ())
    advisories = db.query(f"SELECT source, title, url, published FROM advisories WHERE {adv_where} ORDER BY published DESC LIMIT 6", adv_args)
    in_range = {t: new_by_type.get(t, 0) for t in ("ip", "domain", "url", "hash")}
    result = {
        "new_24h": in_range, "in_range": in_range,
        "range": {"since": since, "until": until, "ranged": ranged, "granularity": gran},
        "totals": {t: total_by_type.get(t, 0) for t in ("ip", "domain", "url", "hash")},
        "severity": {r["severity"]: r["n"] for r in db.query(f"SELECT severity, COUNT(*) AS n FROM iocs WHERE {live} GROUP BY severity")},
        "critical_cves_today": {"count": crit_count, "items": crit_today, "kev_total": kev_total},
        "top_sources": [{"source": r["source"], "label": label_for(r["source"]), "count": r["n"]} for r in top],
        "top_sources_all": [{"source": r["source"], "label": label_for(r["source"]), "count": r["n"]} for r in top_all],
        "timeline": [{"hour": (b + ":00:00Z") if gran == "hour" else b, "count": counts.get(b, 0)} for b in labels],
        "collectors": collector_health(req.ctx),
        "advisories": advisories,
        "advisory_count": db.scalar(f"SELECT COUNT(*) FROM advisories WHERE {adv_where}", adv_args),
        "generated": iso()}
    for a in result["advisories"]:
        a["label"] = label_for(a["source"])
    if not ranged:
        req.ctx.cache.set("overview", result, 30)
    return result


def collector_health(ctx):
    out = []
    for row in ctx.db.query("SELECT * FROM source_state ORDER BY name"):
        cls = REGISTRY.get(row["name"])
        if cls is None:
            continue
        colour, reason = runner.health(row, cls, ctx)
        out.append({"name": row["name"], "label": cls.label, "category": cls.category, "health": colour,
                    "reason": reason, "enabled": bool(row["enabled"]), "interval_minutes": row["interval_minutes"],
                    "last_run": row["last_run"], "last_success": row["last_success"], "next_run": row["next_run"],
                    "last_count": row["last_count"], "last_new": row["last_new"],
                    "consecutive_failures": row["consecutive_failures"], "data_updated_at": row["data_updated_at"],
                    "running": bool(row["running_since"]), "requires_key": cls.requires_key,
                    "key_set": bool(cls.requires_key and ctx.api_key(cls.requires_key))})
    return out


# ------------------------------------------------------------------ IOCs

@route("/api/iocs")
def iocs(req):
    total, rows = query.list_iocs(req.db, req.filters(), req.q.get("sort", "last_seen"), req.q.get("order", "desc"),
                                  req.int("limit", 100, 1, 500), req.int("offset", 0))
    return {"total": total, "items": rows}


@route("/api/iocs/facets")
def facets(req):
    db = req.db
    sources = [{"source": r["source"], "label": label_for(r["source"]), "count": r["n"]} for r in db.query(
        "SELECT s.source, COUNT(*) AS n FROM ioc_sources s JOIN iocs i ON i.id=s.ioc_id WHERE i.archived=0 "
        "GROUP BY s.source ORDER BY n DESC")]
    for name, cls in REGISTRY.items():                      # all IOC sources stay selectable even when empty
        if cls.category == "IOC" and not any(s["source"] == name for s in sources):
            sources.append({"source": name, "label": cls.label, "count": 0})
    tags = Counter()
    for r in db.query("SELECT tags FROM iocs WHERE archived=0 ORDER BY id DESC LIMIT 20000"):
        tags.update(t for t in r["tags"].split(",") if t)
    countries = db.query("SELECT country AS code, COUNT(*) AS n FROM iocs WHERE country IS NOT NULL AND archived=0 "
                         "GROUP BY country ORDER BY n DESC LIMIT 60")
    return {"sources": sources, "tags": [t for t, _ in tags.most_common(40)], "countries": countries}


@route("/api/iocs/map")
def ioc_map(req):
    filters = {**req.filters(), "types": ["ip"]}
    where, params = query.ioc_where(filters)
    rows = req.db.query(f"SELECT country, COUNT(*) AS n, MAX(confidence) AS top FROM iocs WHERE {where} "
                        f"AND country IS NOT NULL GROUP BY country ORDER BY n DESC", params)
    unknown = req.db.scalar(f"SELECT COUNT(*) FROM iocs WHERE {where} AND country IS NULL", params)
    return {"countries": rows, "unlocated": unknown}


@route("/api/iocs/ingested")
def ioc_ingested(req):
    db = req.db
    since, until = req.span()
    summary = {
        "h1": db.scalar("SELECT COUNT(*) FROM iocs WHERE archived=0 AND created>=?", (ago(hours=1),)),
        "h24": db.scalar("SELECT COUNT(*) FROM iocs WHERE archived=0 AND created>=?", (ago(hours=24),)),
        "d7": db.scalar("SELECT COUNT(*) FROM iocs WHERE archived=0 AND created>=?", (ago(days=7),)),
    }
    if since or until:
        w, p = ["archived=0"], []
        if since:
            w.append("created>=?")
            p.append(since)
        if until:
            w.append("created<=?")
            p.append(until)
        summary["range"] = db.scalar(f"SELECT COUNT(*) FROM iocs WHERE {' AND '.join(w)}", p)
    ioc_sources = [k for k, cls in REGISTRY.items() if cls.category == "IOC"]
    marks = ",".join("?" * len(ioc_sources)) if ioc_sources else "''"
    runs = db.query(
        f"SELECT source, started, ok, fetched, created, duration_ms FROM collector_runs "
        f"WHERE source IN ({marks}) AND created > 0 ORDER BY started DESC LIMIT 20",
        ioc_sources,
    )
    for r in runs:
        r["label"] = label_for(r["source"])
    return {"summary": summary, "runs": runs}


@route("/api/iocs/{id:int}")
def ioc_detail(req):
    row = req.db.one("SELECT * FROM iocs WHERE id=?", (req.args["id"],))
    if not row:
        raise ApiError(404, "not found")
    query.attach_details(req.db, [row])
    db, related = req.db, []
    for r in db.query(
            "SELECT DISTINCT i.id, i.type, i.value, i.confidence FROM ioc_sources a JOIN ioc_sources b "
            "ON a.group_key=b.group_key AND a.ioc_id<>b.ioc_id JOIN iocs i ON i.id=b.ioc_id "
            "WHERE a.ioc_id=? AND a.group_key IS NOT NULL AND i.is_fp=0 LIMIT 60", (row["id"],)):
        related.append({**r, "relation": "same report / sample"})
    if row["type"] == "url" and row["host"]:
        related += [{**r, "relation": "host of this URL"} for r in db.query(
            "SELECT id, type, value, confidence FROM iocs WHERE value=? AND is_fp=0", (row["host"],))]
    if row["type"] == "domain":
        related += [{**r, "relation": "URL on this domain"} for r in db.query(
            "SELECT id, type, value, confidence FROM iocs WHERE host=? AND type='url' AND is_fp=0 LIMIT 40", (row["value"],))]
    seen, unique = set(), []
    for r in related:
        if r["id"] not in seen:
            seen.add(r["id"])
            unique.append(r)
    _, cves = query.list_cves(db, ids=row["cves"] or ["CVE-0000-0000"], limit=50)
    return {**row, "related": unique, "cve_details": cves}


@route("/api/iocs", ["POST"], need="act")
def add_manual(req):
    lines = req.body.get("items")
    if isinstance(lines, str):
        lines = lines.splitlines()
    if not lines or len(lines) > 5000:
        raise ApiError(400, "provide 1-5000 indicators")
    items, bad = [], []
    for line in lines:
        found = classify(str(line).strip())
        if found:
            items.append(Indicator(found[0], found[1], tags=[*(req.body.get("tags") or [])][:10],
                                   description=str(req.body.get("description") or "Added manually")[:300]))
        elif str(line).strip():
            bad.append(str(line)[:80])
    counts = ingest(req.ctx, f"manual:{req.p.name}", 85, items)
    allowlist.apply_allowlist(req.ctx, since=ago(minutes=5))
    req.audit("ioc_add", f"{len(items)} items")
    return {**counts, "invalid": bad[:50]}


@route("/api/iocs/bulk", ["POST"], need="act")
def bulk(req):
    action = req.body.get("action")
    if action not in ("blocklist", "unblocklist", "fp", "unfp"):
        raise ApiError(400, "unknown action")
    if req.body.get("ids"):
        ids = [int(i) for i in req.body["ids"][:100000]]
    elif req.body.get("filters") is not None:
        where, params = query.ioc_where(with_active(req.ctx, req.body["filters"]))
        ids = [r["id"] for r in req.db.query(f"SELECT id FROM iocs WHERE {where} LIMIT 100000", params)]
    else:
        raise ApiError(400, "ids or filters required")
    if not ids:
        return {"updated": 0}
    if action in ("fp", "unfp") and not req.p.allows("analyst"):
        raise ApiError(403, "forbidden")
    if action in ("blocklist", "unblocklist"):
        flag = 1 if action == "blocklist" else 0
        with req.db.tx():
            for i in range(0, len(ids), 800):
                batch = ids[i:i + 800]
                extra = " AND is_fp=0" if flag else ""
                req.db.execute(f"UPDATE iocs SET blocklisted={flag} WHERE id IN ({','.join('?' * len(batch))}){extra}", batch)
    else:
        allowlist.mark_fp(req.ctx, ids, action == "fp", str(req.body.get("reason") or f"marked by {req.who}"))
    req.ctx.cache.delete("overview")
    req.audit(f"ioc_{action}", f"{len(ids)} indicators", json.dumps(req.body.get("filters") or {})[:500])
    return {"updated": len(ids)}


# ------------------------------------------------------------------ vulnerabilities & advisories

@route("/api/cves")
def cves(req):
    ids = [i for i in req.q.get("ids", "").split(",") if re.fullmatch(r"CVE-\d{4}-\d{4,7}", i)][:500]
    view = req.q.get("view", "both")
    days = req.int("days", 0, 0, 3650)
    q = req.q.get("q", "")[:200]
    min_epss = float(req.q.get("min_epss", 0) or 0)
    industry = req.q.get("industry", "").strip()
    since, until = req.span()
    total, rows = query.list_cves(
        req.db, view, days, q, min_epss, req.q.get("sort", "priority"), req.q.get("order", "desc"),
        req.int("limit", 100, 1, 500), req.int("offset", 0), ids or None, since, until, industry)
    counts = {"kev": req.db.scalar("SELECT COUNT(*) FROM cves WHERE kev=1"),
              "critical": req.db.scalar("SELECT COUNT(*) FROM cves WHERE cvss>=9.0"),
              "critical_7d": req.db.scalar("SELECT COUNT(*) FROM cves WHERE cvss>=9.0 AND published>=?", (ago(days=7),)),
              "critical_30d": req.db.scalar("SELECT COUNT(*) FROM cves WHERE cvss>=9.0 AND published>=?", (ago(days=30),)),
              "kev_7d": req.db.scalar("SELECT COUNT(*) FROM cves WHERE kev=1 AND kev_added>=?", (ago(days=7)[:10],))}
    industries = query.cve_industry_counts(req.db, view, days, q, min_epss, ids or None, since, until)
    return {"total": total, "items": rows, "counts": counts, "industries": industries}


@route("/api/cves/heatmap")
def heatmap(req):
    epss_rows = [("≥ 50%", 0.5, 2), ("10-50%", 0.1, 0.5), ("1-10%", 0.01, 0.1), ("< 1%", 0, 0.01)]
    cvss_cols = [("CVSS 10.0", 10.0, 10.1), ("9.5-9.9", 9.5, 10.0), ("9.0-9.4", 9.0, 9.5), ("KEV below 9.0 / unscored", -1, 9.0)]
    grid = {}
    for c in req.db.query("SELECT cve_id, cvss, epss, kev FROM cves WHERE kev=1 OR cvss>=9.0"):
        ri = next((i for i, (_, lo, hi) in enumerate(epss_rows) if c["epss"] is not None and lo <= c["epss"] < hi), None)
        score = -0.5 if c["cvss"] is None else c["cvss"]
        ci = next((i for i, (_, lo, hi) in enumerate(cvss_cols) if lo <= score < hi), None)
        key = (len(epss_rows) if ri is None else ri, ci)
        cell = grid.setdefault(key, {"count": 0, "kev": 0, "ids": []})
        cell["count"] += 1
        cell["kev"] += c["kev"]
        if len(cell["ids"]) < 300:
            cell["ids"].append(c["cve_id"])
    return {"rows": [r[0] for r in epss_rows] + ["EPSS not yet available"], "cols": [c[0] for c in cvss_cols],
            "cells": [{"row": r, "col": c, **v} for (r, c), v in grid.items()]}


@route("/api/cves/{cve}")
def cve_detail(req):
    cve = req.args["cve"].upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve):
        raise ApiError(400, "bad CVE id")
    _, rows = query.list_cves(req.db, ids=[cve], limit=1)
    if not rows:
        raise ApiError(404, "not tracked")
    iocs_ = req.db.query("SELECT i.id, i.type, i.value, i.confidence FROM ioc_cves x JOIN iocs i ON i.id=x.ioc_id "
                         "WHERE x.cve_id=? AND i.is_fp=0 LIMIT 100", (cve,))
    return {**rows[0], "iocs": iocs_}


@route("/api/advisories")
def advisories(req):
    since, until = req.span()
    clause, params, base_clause, base_params = query.advisory_where({
        "sources": req.q.get("sources", ""), "q": req.q.get("q", ""), "cve": req.q.get("cve", ""),
        "days": req.int("days", 0, 0, 3650), "since": since, "until": until, "industry": req.q.get("industry", ""),
    })
    rows = req.db.query(f"SELECT id, source, title, url, summary, published, cve_ids FROM advisories WHERE {clause} "
                        f"ORDER BY published DESC LIMIT ? OFFSET ?", [*params, req.int("limit", 50, 1, 200), req.int("offset", 0)])
    for r in rows:
        r["label"] = label_for(r["source"])
        r["cves"] = [c for c in r.pop("cve_ids").split(",") if c]
        r["industries"] = query.classify_industries(r["title"], r["summary"])
    sources_all = [{"source": r["source"], "label": label_for(r["source"]), "count": r["n"]} for r in req.db.query(
        "SELECT source, COUNT(*) AS n FROM advisories GROUP BY source ORDER BY n DESC")]
    ind_counts = {k: 0 for k, _, _ in query.INDUSTRIES}
    for r in req.db.query(f"SELECT title, summary FROM advisories WHERE {base_clause}", base_params):
        for k in query.classify_industries(r["title"], r["summary"]):
            ind_counts[k] += 1
    industries = [{"id": k, "label": label, "count": ind_counts[k]} for k, label, _ in query.INDUSTRIES]
    return {"total": req.db.scalar(f"SELECT COUNT(*) FROM advisories WHERE {clause}", params), "items": rows,
            "sources": sources_all, "industries": industries}


@route("/api/hunt")
def hunt_queries(req):
    """Ready-to-paste SIEM hunt queries (IPs, domains + URLs, hashes) holding the indicators of the chosen time range."""
    since, until = req.span()
    if not since and not until:
        since = ago(days=7)
    templates = json.loads(req.ctx.setting("hunt_templates", "[]") or "[]")
    result = hunt.build(req.db, since, until, req.int("max", 250, 1, hunt.MAX_PER_TYPE), req.int("min_score", 80, 0, 100),
                        req.int("lookback", 30, 1, 365), templates, req.int("min_sources", 2, 1, 50))
    result["templates"] = templates
    return result


@route("/api/hunt/templates", ["PUT"], need="admin")
def hunt_templates(req):
    items = req.body.get("templates")
    if not isinstance(items, list) or len(items) > 8:
        raise ApiError(400, "templates must be a list of up to 8 SIEM templates")
    clean = []
    for t in items:
        name = str(t.get("name", "")).strip()[:40]
        if not name:
            raise ApiError(400, "each SIEM template needs a name")
        entry = {"name": name}
        for key in ("ip", "web", "hash"):
            text = str(t.get(key, ""))
            if len(text) > 20000:
                raise ApiError(400, f"the {key} template is too long (20000 characters at most)")
            entry[key] = text
        clean.append(entry)
    req.ctx.set_setting("hunt_templates", json.dumps(clean))
    req.audit("hunt_templates_change", "", f"{len(clean)} templates")
    return {"ok": True, "templates": clean}


@route("/api/range/summary")
def range_summary(req):
    """What each source identified inside the chosen time range: indicators by type and advisories."""
    since, until = req.span()
    lo, hi = since or "2000-01-01T00:00:00Z", until or iso()
    out = {}

    def row(name):
        return out.setdefault(name, {"source": name, "label": label_for(name), "ip": 0, "domain": 0, "url": 0, "hash": 0,
                                     "iocs": 0, "advisories": 0})
    for r in req.db.query(
            "SELECT s.source, i.type, COUNT(*) AS n FROM ioc_sources s JOIN iocs i ON i.id=s.ioc_id "
            "WHERE s.first_seen>=? AND s.first_seen<=? AND i.is_fp=0 AND i.archived=0 GROUP BY s.source, i.type", (lo, hi)):
        item = row(r["source"])
        item[r["type"]] = r["n"]
        item["iocs"] += r["n"]
    for r in req.db.query("SELECT source, COUNT(*) AS n FROM advisories WHERE published>=? AND published<=? GROUP BY source", (lo, hi)):
        row(r["source"])["advisories"] = r["n"]
    for name, cls in REGISTRY.items():          # enabled feeds that found nothing are still listed
        if cls.category in ("IOC", "Local", "Advisory"):
            state = req.db.one("SELECT enabled FROM source_state WHERE name=?", (name,))
            if state and state["enabled"]:
                row(name)
    unique = {r["type"]: r["n"] for r in req.db.query(
        "SELECT i.type, COUNT(*) AS n FROM iocs i WHERE i.is_fp=0 AND i.archived=0 AND EXISTS (SELECT 1 FROM ioc_sources s "
        "WHERE s.ioc_id=i.id AND s.first_seen>=? AND s.first_seen<=?) GROUP BY i.type", (lo, hi))}
    cves = {"kev": req.db.scalar("SELECT COUNT(*) FROM cves WHERE kev_added>=? AND kev_added<=?", (lo[:10], hi[:10])),
            "critical": req.db.scalar("SELECT COUNT(*) FROM cves WHERE cvss>=9.0 AND published>=? AND published<=?", (lo, hi))}
    items = sorted(out.values(), key=lambda x: (-(x["iocs"] + x["advisories"]), x["label"]))
    return {"since": since, "until": until, "items": items, "cves": cves,
            "unique": {t: unique.get(t, 0) for t in ("ip", "domain", "url", "hash")},
            "advisories": req.db.scalar("SELECT COUNT(*) FROM advisories WHERE published>=? AND published<=?", (lo, hi))}


# ------------------------------------------------------------------ exports and feeds

def _export_limit(req):
    if req.ctx.cache.incr(f"export:{req.who}", 60) > 12:
        raise PermissionError("too many exports; wait a minute")


@route("/api/exports", ["POST"], need="act")
def make_export(req):
    _export_limit(req)
    kind = req.body.get("kind", "iocs")
    fmt = req.body.get("format", "xlsx")
    if kind not in ("iocs", "cves", "advisories", "advisory-report", "patch-report", "range-report") or fmt not in ("xlsx", "csv", "json", "stix", "pdf"):
        raise ApiError(400, "unsupported kind or format")
    if kind in ("cves", "advisories") and fmt == "stix":
        raise ApiError(400, "STIX format is only supported for IOC exports")
    if kind == "advisory-report":
        fmt = "pdf"
    import time
    t0 = time.monotonic()
    layout = "rows" if req.body.get("layout") == "rows" else "columns"
    since, until = query.parse_bound(req.body.get("from")), query.parse_bound(req.body.get("to"), end=True)
    if kind == "range-report":
        fmt = "xlsx"
    path, mime, count = exports.build(req.ctx, kind, fmt, with_active(req.ctx, req.body.get("filters") or {}), layout, req.who,
                                      int(req.body.get("days") or (30 if kind == "patch-report" else 0)), since, until)
    ms = int((time.monotonic() - t0) * 1000)
    req.db.execute("INSERT INTO export_files(filename, format, kind, items, created, created_by, duration_ms, stored) "
                   "VALUES(?,?,?,?,?,?,?,1)", (path.name, fmt, kind, count, iso(), req.who, ms))
    req.audit("export", f"{kind}.{fmt}", f"{count} items; filters={json.dumps(req.body.get('filters') or {})[:800]}")
    name = {"iocs": "tip-iocs", "cves": "tip-cves", "advisories": "tip-advisories",
            "advisory-report": "cyber-threat-advisory",
            "patch-report": "tip-patch-priority", "range-report": "tip-range-report"}[kind] + \
        f"-{now().strftime('%Y%m%d-%H%M')}.{path.suffix[1:] if fmt != 'stix' else 'stix.json'}"
    return FileResponse(path, media_type=mime, filename=name, headers={"X-Export-Count": str(count),
                                                                         "X-Export-Ms": str(ms), "Cache-Control": "no-store"})


@route("/api/exports")
def export_history(req):
    return {"items": req.db.query("SELECT * FROM export_files ORDER BY id DESC LIMIT 100")}


@route("/api/exports/{id:int}/download", need="act")
def export_download(req):
    row = req.db.one("SELECT * FROM export_files WHERE id=?", (req.args["id"],))
    path = req.ctx.config.data_dir / "exports" / Path(row["filename"]).name if row else None
    if not row or not path.exists():
        raise ApiError(404, "file no longer available (exports are kept 14 days)")
    req.audit("export_download", row["filename"])
    return FileResponse(path, filename=row["filename"], headers={"Cache-Control": "no-store"})


@route("/api/schedules")
def schedules(req):
    return {"items": req.db.query("SELECT * FROM schedules ORDER BY id")}


@route("/api/schedules", ["POST"], need="manage")
def schedule_add(req):
    need_body(req, "name", "kind", "format", "frequency")
    if req.body["kind"] not in ("iocs", "cves", "patch-report") or req.body["format"] not in ("xlsx", "csv", "json", "stix"):
        raise ApiError(400, "unsupported kind or format")
    if req.body["frequency"] not in ("hourly", "daily", "weekly"):
        raise ApiError(400, "frequency must be hourly, daily or weekly")
    hour = min(max(int(req.body.get("hour", 6)), 0), 23)
    filters = query.normalize_filters(with_active(req.ctx, req.body.get("filters") or {}))
    filters["layout"] = req.body.get("layout", "columns")
    sid = req.db.insert(
        "INSERT INTO schedules(name, kind, format, filters, frequency, hour, channel_id, next_run, created_by) "
        "VALUES(?,?,?,?,?,?,?,?,?)",
        (str(req.body["name"])[:80], req.body["kind"], req.body["format"], json.dumps(filters), req.body["frequency"],
         hour, req.body.get("channel_id"), maintenance.next_run(req.body["frequency"], hour), req.who))
    req.audit("schedule_add", req.body["name"])
    return {"id": sid}


@route("/api/schedules/{id:int}", ["DELETE"], need="manage")
def schedule_delete(req):
    req.db.execute("DELETE FROM schedules WHERE id=?", (req.args["id"],))
    req.audit("schedule_delete", req.args["id"])
    return {"ok": True}


@route("/feeds/blocklist.txt")
def feed_blocklist(req):
    req.audit("feed pull", "blocklist.txt")
    kind = req.q.get("type", "ip")
    if kind not in ("ip", "domain", "url", "hash"):
        raise ApiError(400, "type must be ip, domain, url or hash")
    if req.q.get("curated") == "1":
        rows = req.db.query("SELECT value FROM iocs WHERE type=? AND blocklisted=1 AND is_fp=0 AND archived=0 "
                            "ORDER BY id DESC LIMIT 500000", (kind,))
        lines = [r["value"] for r in rows]
    else:
        lines = exports.blocklist_lines(
            req.db, kind, req.int("min_confidence", req.ctx.setting("blocklist_min_confidence"), 0, 100),
            req.int("max_age_days", req.ctx.setting("blocklist_max_age_days"), 1, 3650),
            [s for s in req.q.get("sources", "").split(",") if s])
    return PlainTextResponse("\n".join(lines) + ("\n" if lines else ""), headers={"X-Count": str(len(lines))})


@route("/feeds/iocs.{fmt}")
def feed_iocs(req):
    import io
    req.audit("feed pull", "iocs." + req.args["fmt"])
    fmt, buf = req.args["fmt"], io.StringIO()
    filters = {"min_confidence": req.ctx.setting("blocklist_min_confidence"), **req.filters()}
    limit = req.int("limit", 100000, 1, 1000000)
    if fmt == "json":
        exports.write_json(buf, req.db, filters, limit)
        mime = "application/json"
    elif fmt == "csv":
        exports.write_csv(buf, req.db, filters, req.q.get("layout", "columns"), limit)
        mime = "text/csv"
    elif fmt in ("stix", "stix.json"):
        exports.write_stix(buf, req.db, filters, limit)
        mime = "application/stix+json;version=2.1"
    else:
        raise ApiError(404, "unknown format")
    return Response(buf.getvalue(), media_type=mime)


@route("/feeds/cves.json")
def feed_cves(req):
    import io
    req.audit("feed pull", "cves.json")
    buf = io.StringIO()
    exports.write_cves(buf, req.db, "json", req.q.get("view", "both"), req.int("days", 0, 0, 3650))
    return Response(buf.getvalue(), media_type="application/json")


# ------------------------------------------------------------------ alerting & integrations

def _mask(config):
    return {k: ("********" if re.search(r"key|token|password|secret", k, re.I) and v else v) for k, v in config.items()}


@route("/api/channels", need="manage")
def channels(req):
    out = req.db.query("SELECT * FROM channels ORDER BY id")
    for c in out:
        c["config"] = _mask(req.ctx.box.open(c["config"]))
        c["events"] = c["events"].split(",")
    return {"items": out}


@route("/api/channels", ["POST"], need="manage")
def channel_add(req):
    need_body(req, "name", "kind")
    config = alerts.validate_config(req.body["kind"], dict(req.body.get("config") or {}))
    events = [e for e in req.body.get("events", ["ioc", "kev"]) if e in alerts.EVENTS] or ["ioc", "kev"]
    first = not req.db.scalar("SELECT COUNT(*) FROM channels")
    cid = req.db.insert("INSERT INTO channels(name, kind, config, events, min_confidence) VALUES(?,?,?,?,?)",
                        (str(req.body["name"])[:80], req.body["kind"], req.ctx.box.seal(config), ",".join(events),
                         min(max(int(req.body.get("min_confidence", 80)), 0), 100)))
    if first:
        alerts.baseline(req.ctx)
    req.audit("channel_add", f"{req.body['name']} ({req.body['kind']})")
    return {"id": cid}


@route("/api/channels/{id:int}", ["DELETE"], need="manage")
def channel_delete(req):
    req.db.execute("DELETE FROM channels WHERE id=?", (req.args["id"],))
    req.audit("channel_delete", req.args["id"])
    return {"ok": True}


@route("/api/channels/{id:int}", ["PATCH"], need="manage")
def channel_update(req):
    if "enabled" in req.body:
        req.db.execute("UPDATE channels SET enabled=? WHERE id=?", (int(bool(req.body["enabled"])), req.args["id"]))
    if "min_confidence" in req.body:
        req.db.execute("UPDATE channels SET min_confidence=? WHERE id=?",
                       (min(max(int(req.body["min_confidence"]), 0), 100), req.args["id"]))
    req.audit("channel_update", req.args["id"], json.dumps(req.body)[:300])
    return {"ok": True}


@route("/api/channels/{id:int}/test", ["POST"], need="manage")
def channel_test(req):
    ch = req.db.one("SELECT * FROM channels WHERE id=?", (req.args["id"],))
    if not ch:
        raise ApiError(404, "not found")
    try:
        alerts.send(ch, req.ctx.box.open(ch["config"]), "[TIP] Test alert", ["This is a test from the TIP dashboard."],
                    {"event": "test", "at": iso()})
        return {"ok": True}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300]}


@route("/api/integrations", need="manage")
def integrations_list(req):
    out = req.db.query("SELECT * FROM integrations ORDER BY id")
    for i in out:
        i["config"] = _mask(req.ctx.box.open(i["config"]))
    return {"items": out, "kinds": list(integrations.KINDS)}


@route("/api/integrations", ["POST"], need="manage")
def integration_add(req):
    need_body(req, "name", "kind")
    config = integrations.validate_config(req.body["kind"], dict(req.body.get("config") or {}))
    start = req.db.scalar("SELECT MIN(id) FROM iocs WHERE created>=?", (ago(days=1),))
    cursor = (start - 1) if start else (req.db.scalar("SELECT COALESCE(MAX(id),0) FROM iocs") or 0)
    iid = req.db.insert("INSERT INTO integrations(name, kind, config, min_confidence, last_cursor) VALUES(?,?,?,?,?)",
                        (str(req.body["name"])[:80], req.body["kind"], req.ctx.box.seal(config),
                         min(max(int(req.body.get("min_confidence", 70)), 0), 100), str(cursor)))
    req.audit("integration_add", f"{req.body['name']} ({req.body['kind']})")
    return {"id": iid}


@route("/api/integrations/{id:int}", ["DELETE"], need="manage")
def integration_delete(req):
    req.db.execute("DELETE FROM integrations WHERE id=?", (req.args["id"],))
    req.audit("integration_delete", req.args["id"])
    return {"ok": True}


@route("/api/integrations/{id:int}/push", ["POST"], need="manage")
def integration_push(req):
    count = integrations.run_all(req.ctx, only=req.args["id"])
    row = req.db.one("SELECT last_status FROM integrations WHERE id=?", (req.args["id"],))
    req.audit("integration_push", req.args["id"])
    return {"pushed": count, "status": row["last_status"] if row else "gone"}


@route("/api/delivery", need="manage")
def delivery(req):
    return {"items": req.db.query("SELECT * FROM delivery_log ORDER BY id DESC LIMIT 100")}


# ------------------------------------------------------------------ false positives, views

@route("/api/allowlist")
def allowlist_list(req):
    return {"items": req.db.query("SELECT * FROM allowlist ORDER BY id DESC")}


@route("/api/allowlist", ["POST"], need="manage")
def allowlist_add(req):
    need_body(req, "pattern")
    pattern = allowlist.validate_pattern(str(req.body["pattern"]))
    req.db.execute("INSERT INTO allowlist(pattern, note, created_by, created) VALUES(?,?,?,?) ON CONFLICT DO NOTHING",
                   (pattern, str(req.body.get("note") or "")[:200], req.who, iso()))
    flagged = allowlist.apply_allowlist(req.ctx)
    req.audit("allowlist_add", pattern, f"{flagged} indicators flagged")
    return {"flagged": flagged}


@route("/api/allowlist/{id:int}", ["DELETE"], need="manage")
def allowlist_delete(req):
    req.db.execute("DELETE FROM allowlist WHERE id=?", (req.args["id"],))
    req.audit("allowlist_delete", req.args["id"])
    return {"ok": True}


@route("/api/views")
def views_list(req):
    rows = req.db.query("SELECT * FROM saved_views WHERE owner=? OR shared=1 ORDER BY name", (req.who,))
    for r in rows:
        r["filters"] = json.loads(r["filters"])
    return {"items": rows}


@route("/api/views", ["POST"])
def view_add(req):
    need_body(req, "name", "page")
    shared = int(bool(req.body.get("shared")) and req.p.allows("manage"))
    vid = req.db.insert("INSERT INTO saved_views(owner, name, page, filters, shared) VALUES(?,?,?,?,?)",
                        (req.who, str(req.body["name"])[:60], str(req.body["page"])[:30],
                         json.dumps(req.body.get("filters") or {})[:4000], shared))
    return {"id": vid}


@route("/api/views/{id:int}", ["DELETE"])
def view_delete(req):
    row = req.db.one("SELECT owner FROM saved_views WHERE id=?", (req.args["id"],))
    if row and (row["owner"] == req.who or req.p.allows("admin")):
        req.db.execute("DELETE FROM saved_views WHERE id=?", (req.args["id"],))
    return {"ok": True}


# ------------------------------------------------------------------ administration

@route("/api/sources")
def sources(req):
    return {"items": collector_health(req.ctx)}


@route("/api/sources/{name}", ["PATCH"], need="admin")
def source_update(req):
    name = req.args["name"]
    if name not in REGISTRY:
        raise ApiError(404, "unknown source")
    if "enabled" in req.body:
        req.db.execute("UPDATE source_state SET enabled=? WHERE name=?", (int(bool(req.body["enabled"])), name))
    if "interval_minutes" in req.body:
        minutes = min(max(int(req.body["interval_minutes"]), 5), 10080)
        req.db.execute("UPDATE source_state SET interval_minutes=?, next_run=? WHERE name=?", (minutes, iso(), name))
    req.audit("source_update", name, json.dumps(req.body)[:200])
    return {"ok": True}


@route("/api/sources/{name}/run", ["POST"], need="manage")
def source_run(req):
    name = req.args["name"]
    if name not in REGISTRY:
        raise ApiError(404, "unknown source")
    req.db.execute("UPDATE source_state SET next_run=? WHERE name=?", (iso(), name))
    threading.Thread(target=runner.run_source, args=(req.ctx, name), daemon=True).start()
    req.audit("source_run", name)
    return {"started": True}


@route("/api/settings", need="admin")
def settings_get(req):
    keys = {k: {"set": bool(req.ctx.api_key(k)),
                "from": "dashboard" if req.db.one("SELECT 1 AS x FROM settings WHERE key=?", (k,)) else
                ("environment" if req.ctx.api_key(k) else None)} for k in KEY_SETTINGS}
    return {"keys": keys, "retention": {k: req.ctx.setting(k) for k in DEFAULTS},
            "local_feeds": json.loads(req.ctx.setting("local_feeds", "[]")),
            "geoip": {"files": sorted(p.name for p in (req.ctx.config.data_dir / "geoip").glob("*.csv*"))}}


@route("/api/settings", ["PUT"], need="admin")
def settings_put(req):
    for key, value in (req.body.get("keys") or {}).items():
        if key not in KEY_SETTINGS:
            raise ApiError(400, f"unknown key {key}")
        value = str(value or "").strip()
        if len(value) > 300 or re.search(r"\s", value):
            raise ApiError(400, f"{key} looks malformed")
        req.ctx.set_setting(key, value or None, secret=True)
        req.audit("api_key_change", key, "cleared" if not value else "updated")
    for key, value in (req.body.get("retention") or {}).items():
        if key not in DEFAULTS:
            raise ApiError(400, f"unknown setting {key}")
        number = int(value)
        if not (0 if key == "active_max" else 1) <= number <= 3650:
            raise ApiError(400, f"{key} must be between 1 and 3650")
        req.ctx.set_setting(key, number)
        req.audit("setting_change", key, str(number))
    if "local_feeds" in req.body:
        feeds = req.body["local_feeds"]
        if not isinstance(feeds, list) or len(feeds) > 30:
            raise ApiError(400, "local_feeds must be a list of up to 30 feeds")
        for f in feeds:
            if f.get("kind") not in ("rss", "list", "stix") or not str(f.get("url", "")).startswith(("http://", "https://")) \
                    or not f.get("name"):
                raise ApiError(400, "each local feed needs name, kind (rss|list|stix) and an http(s) url")
        req.ctx.set_setting("local_feeds", json.dumps([{k: f[k] for k in ("name", "kind", "url")} for f in feeds]))
        req.audit("local_feeds_change", "", f"{len(feeds)} feeds")
    return {"ok": True}


@route("/api/admin/retention", ["POST"], need="admin")
def run_retention(req):
    result = maintenance.retention(req.ctx)
    req.audit("retention_run", "", json.dumps(result))
    return result


@route("/api/admin/backups", need="admin")
def backups(req):
    return {"items": [{"name": p.name, "size": p.stat().st_size,
                       "created": iso(__import__("datetime").datetime.fromtimestamp(p.stat().st_mtime, __import__("datetime").timezone.utc))}
                      for p in sorted((req.ctx.config.data_dir / "backups").glob("tip-*"), reverse=True)]}


@route("/api/admin/backups", ["POST"], need="admin")
def backup_now(req):
    path = maintenance.backup(req.ctx)
    req.audit("backup", path.name)
    return {"name": path.name}


@route("/api/users", need="admin")
def users(req):
    return {"items": req.db.query("SELECT id, username, role, active, created, sso_subject FROM users ORDER BY username"),
            "roles": list(auth.ROLES)}


@route("/api/users", ["POST"], need="admin")
def user_add(req):
    need_body(req, "username", "password", "role")
    uid = auth.create_user(req.ctx, str(req.body["username"]), str(req.body["password"]), req.body["role"])
    req.audit("user_add", req.body["username"], req.body["role"])
    return {"id": uid}


def _last_admin(req, uid):
    admins = req.db.query("SELECT id FROM users WHERE role='admin' AND active=1")
    return len(admins) == 1 and admins[0]["id"] == uid


@route("/api/users/{id:int}", ["PATCH"], need="admin")
def user_update(req):
    uid = req.args["id"]
    user = req.db.one("SELECT * FROM users WHERE id=?", (uid,))
    if not user:
        raise ApiError(404, "not found")
    if _last_admin(req, uid) and (req.body.get("role", "admin") != "admin" or req.body.get("active") is False):
        raise ApiError(400, "cannot remove the last active administrator")
    if "role" in req.body:
        if req.body["role"] not in auth.ROLES:
            raise ApiError(400, "unknown role")
        req.db.execute("UPDATE users SET role=?, token_version=token_version+1 WHERE id=?", (req.body["role"], uid))
    if "active" in req.body:
        req.db.execute("UPDATE users SET active=?, token_version=token_version+1 WHERE id=?", (int(bool(req.body["active"])), uid))
    if req.body.get("password"):
        auth.check_password_policy(str(req.body["password"]))
        req.db.execute("UPDATE users SET password_hash=?, token_version=token_version+1 WHERE id=?",
                       (auth.hash_password(str(req.body["password"])), uid))
    req.audit("user_update", user["username"], json.dumps({k: v for k, v in req.body.items() if k != "password"}))
    return {"ok": True}


@route("/api/users/{id:int}", ["DELETE"], need="admin")
def user_delete(req):
    uid = req.args["id"]
    if _last_admin(req, uid):
        raise ApiError(400, "cannot delete the last active administrator")
    row = req.db.one("SELECT username FROM users WHERE id=?", (uid,))
    req.db.execute("DELETE FROM users WHERE id=?", (uid,))
    req.audit("user_delete", row["username"] if row else uid)
    return {"ok": True}


@route("/api/tokens", need="admin")
def tokens(req):
    return {"items": req.db.query("SELECT id, name, role, created, created_by, last_used FROM api_tokens ORDER BY id DESC")}


@route("/api/tokens", ["POST"], need="admin")
def token_add(req):
    need_body(req, "name", "role")
    if req.body["role"] not in auth.ROLES:
        raise ApiError(400, "unknown role")
    token = auth.new_api_token(req.ctx, str(req.body["name"])[:60], req.body["role"], req.who)
    req.audit("token_create", req.body["name"], req.body["role"])
    return {"token": token, "note": "shown once; store it securely"}


@route("/api/tokens/{id:int}", ["DELETE"], need="admin")
def token_delete(req):
    req.db.execute("DELETE FROM api_tokens WHERE id=?", (req.args["id"],))
    req.audit("token_revoke", req.args["id"])
    return {"ok": True}


@route("/api/audit", need="admin")
def audit_log(req):
    where, params = ["1=1"], []
    for key in ("actor", "action"):
        if req.q.get(key):
            where.append(f"{key}=?")
            params.append(req.q[key])
    clause = " AND ".join(where)
    return {"total": req.db.scalar(f"SELECT COUNT(*) FROM audit_log WHERE {clause}", params),
            "items": req.db.query(f"SELECT * FROM audit_log WHERE {clause} ORDER BY id DESC LIMIT ? OFFSET ?",
                                  [*params, req.int("limit", 100, 1, 500), req.int("offset", 0)])}


# ------------------------------------------------------------------ health, metrics, static

@route("/api/admin/api-health", need="manage")
def api_health(req):
    """API health status, DB/cache/source diagnostics, recent API request logs, and collector run logs."""
    db_ok = True
    db_counts = {}
    try:
        req.db.scalar("SELECT 1")
        db_counts = {
            "iocs": req.db.scalar("SELECT COUNT(*) FROM iocs WHERE archived=0") or 0,
            "cves": req.db.scalar("SELECT COUNT(*) FROM cves") or 0,
            "advisories": req.db.scalar("SELECT COUNT(*) FROM advisories") or 0,
        }
    except Exception:
        db_ok = False

    cache_ok = True
    try:
        req.ctx.cache.set("health:ping", "1", 10)
        cache_ok = req.ctx.cache.get("health:ping") == "1"
    except Exception:
        cache_ok = False

    rows = req.db.query("SELECT * FROM source_state")
    healthy = attention = disabled = 0
    for r in rows:
        if r["name"] not in REGISTRY:
            continue
        color, _ = runner.health(r, REGISTRY[r["name"]], req.ctx)
        if color == "green":
            healthy += 1
        elif color == "grey":
            disabled += 1
        else:
            attention += 1

    q_filter = req.q.get("q", "").strip().lower()
    status_filter = req.q.get("status", "").strip()
    logs = list(_API_LOGS)
    if q_filter:
        logs = [x for x in logs if q_filter in x["path"].lower() or q_filter in x["method"].lower()]
    if status_filter == "4xx5xx":
        logs = [x for x in logs if x["status"] >= 400]
    elif status_filter.isdigit():
        logs = [x for x in logs if x["status"] == int(status_filter)]

    runs = [
        {**dict(r), "started_at": r["started"], "status": "ok" if r["ok"] else "failed", "label": label_for(r["source"])}
        for r in req.db.query("SELECT id, source, started, ok, fetched, created, duration_ms, error FROM collector_runs ORDER BY id DESC LIMIT 30")
    ]

    return {
        "status": "ok" if (db_ok and cache_ok) else "degraded",
        "uptime_seconds": int(time.monotonic() - _STARTED_AT),
        "db": {"ok": db_ok, **db_counts},
        "cache": {"ok": cache_ok, "backend": "redis" if req.ctx.config.redis_url else "memory"},
        "sources": {"total": healthy + attention + disabled, "healthy": healthy, "attention": attention, "disabled": disabled},
        "ai_models": {
            "gemini": bool(req.ctx.api_key("GEMINI_API_KEY")),
            "openai": bool(req.ctx.api_key("OPENAI_API_KEY")),
            "xai": bool(req.ctx.api_key("XAI_API_KEY")),
        },
        "logs": logs[:100],
        "runs": runs,
    }


@route("/healthz", public=True)
def healthz(req):
    return {"status": "ok"}


@route("/readyz", public=True)
def readyz(req):
    req.db.scalar("SELECT 1")
    return {"status": "ready"}


@route("/metrics", public=True)
def metrics_endpoint(req):
    token = req.ctx.config.metrics_token
    given = req.request.headers.get("authorization", "")[7:].strip()
    principal = auth.authenticate(req.ctx, req.request) if given else None
    if not ((token and given == token) or principal):
        return Response("unauthorized", status_code=401)
    return PlainTextResponse(metrics.render(req.ctx), media_type="text/plain; version=0.0.4")


async def spa(request):
    rel = request.path_params.get("path", "")
    if rel.startswith(("api/", "feeds/")):
        return JSONResponse({"error": "not found"}, status_code=404)
    target = (STATIC / rel).resolve()
    if rel and STATIC.resolve() in target.parents and target.is_file():
        return FileResponse(target, headers={"Cache-Control": "no-cache"})
    index = STATIC / "index.html"
    if not index.exists():
        return PlainTextResponse("Dashboard not built. Run: make frontend", status_code=503)
    return FileResponse(index, headers={"Cache-Control": "no-cache"})


class SecurityHeaders:
    CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; "
           "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        t0 = time.monotonic()
        status_code = 500
        path = scope.get("path", "")
        method = scope.get("method", "GET")
        client = scope.get("client")
        ip = client[0] if client else ""

        async def wrapped(message):
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = message.get("status", 200)
                headers = message.setdefault("headers", [])
                extra = {b"content-security-policy": self.CSP.encode(), b"x-content-type-options": b"nosniff",
                         b"x-frame-options": b"DENY", b"referrer-policy": b"no-referrer",
                         b"permissions-policy": b"geolocation=(), camera=(), microphone=()"}
                if path.startswith(("/api/", "/feeds/")):
                    extra[b"cache-control"] = b"no-store"
                present = {k.lower() for k, _ in headers}
                headers.extend((k, v) for k, v in extra.items() if k not in present)
            await send(message)
        try:
            await self.app(scope, receive, wrapped)
        finally:
            if path.startswith(("/api/", "/feeds/", "/healthz", "/readyz", "/metrics")):
                _API_LOGS.appendleft({
                    "at": iso(),
                    "method": method,
                    "path": path,
                    "status": status_code,
                    "ms": round((time.monotonic() - t0) * 1000, 1),
                    "ip": ip,
                })


def create_app(ctx=None, start_scheduler=True):
    ctx = ctx or Context()

    @asynccontextmanager
    async def lifespan(app):
        path = auth.ensure_admin(ctx)
        if path:
            log.warning("first start: initial admin credentials written to %s", path)
        scheduler = None
        runner.seed_sources(ctx)
        if start_scheduler:
            scheduler = runner.Scheduler(ctx)
            scheduler.start()
        yield
        if scheduler:
            scheduler.shutdown()

    app = Starlette(routes=[*ROUTES, Route("/{path:path}", spa)], lifespan=lifespan)
    app.state.ctx = ctx
    app.add_middleware(GZipMiddleware, minimum_size=1024)
    app.add_middleware(SecurityHeaders)
    return app
