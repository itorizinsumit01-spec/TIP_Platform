"""One filter model shared by the explorer, exports, feeds and bulk actions."""
import re

from .collectors import label_for
from .normalize import extract_cves
from .util import ago

SORTS = {"last_seen": "last_seen", "first_seen": "first_seen", "created": "created",
         "confidence": "confidence", "value": "value", "type": "type", "sources": "source_count"}
LIST_KEYS = ("types", "sources", "severity", "tags")

INDUSTRIES = [
    ("finance", "Finance & Banking", ("bank", "banking", "financial", "finserv", "payment", "fintech", "swift", "atm", "credit union", "insurance", "trading")),
    ("healthcare", "Healthcare", ("health", "hospital", "medical", "clinic", "pharma", "hipaa", "patient", "ehr", "biotech")),
    ("energy_ics", "Energy & ICS/OT", ("energy", "power grid", "electric", "substation", "oil", "gas", "pipeline", "water", "scada", "ics", "plc", "hmi", "industrial", "siemens", "schneider", "rockwell", "utility", "utilities")),
    ("government", "Government & Defense", ("government", "federal", "cisa", "defense", "military", "agency", "public sector", "municipal", "ministry", "state-sponsored", "nation-state", "espionage")),
    ("tech_cloud", "Tech & Cloud", ("microsoft", "azure", "aws", "google cloud", "gcp", "cloud", "saas", "kubernetes", "docker", "linux", "windows", "apple", "cisco", "fortinet", "palo alto", "vmware", "oracle", "sap", "github", "chrome", "exchange", "sharepoint", "active directory")),
    ("telecom", "Telecom", ("telecom", "telecommunications", "5g", "carrier", "isp", "bgp", "router", "modem", "mobile network", "voip")),
    ("retail_mfg", "Retail & Manufacturing", ("retail", "e-commerce", "ecommerce", "point of sale", "supply chain", "manufacturing", "factory", "warehouse", "logistics", "automotive", "shipping", "erp")),
    ("education", "Education", ("education", "university", "school", "college", "academic", "campus", "student", "research institute")),
    ("transport_aviation", "Transportation & Aviation", ("aviation", "airline", "airport", "maritime", "rail", "railway", "transit", "freight", "transport", "transportation", "vessel")),
    ("media_gaming", "Media & Gaming", ("media", "broadcast", "publishing", "streaming", "gaming", "entertainment")),
    ("crypto_web3", "Crypto & Web3", ("crypto", "cryptocurrency", "blockchain", "wallet", "defi", "bitcoin", "ethereum", "web3", "nft")),
    ("legal_services", "Legal & Consulting", ("legal", "law firm", "consulting", "accounting", "audit", "compliance")),
]
INDUSTRY_MAP = {k: (label, kws) for k, label, kws in INDUSTRIES}


def classify_industries(*parts):
    text = " ".join(str(p or "") for p in parts).lower()
    return [k for k, _, kws in INDUSTRIES if any(kw in text for kw in kws)]


def advisory_where(filters):
    f = filters or {}
    where, params = ["1=1"], []
    sources = _as_list(f.get("sources"))
    if sources:
        where.append(f"source IN ({','.join('?' * len(sources))})")
        params += sources
    q = str(f.get("q") or "").strip()[:100]
    if q:
        where.append("(LOWER(title) LIKE ? ESCAPE '\\' OR LOWER(summary) LIKE ? ESCAPE '\\')")
        params += [_like(q)] * 2
    cve = str(f.get("cve") or "").strip().upper()[:20]
    if cve:
        where.append("cve_ids LIKE ?")
        params.append(f"%,{cve},%")
    days = int(f.get("days") or 0)
    if days:
        where.append("published>=?")
        params.append(ago(days=days))
    for bound, op in ((f.get("since"), ">="), (f.get("until"), "<=")):
        if bound:
            where.append(f"published{op}?")
            params.append(bound)
    base_clause, base_params = " AND ".join(where), list(params)
    selected = _industries_list(f.get("industry"))
    if selected:
        kws = list(dict.fromkeys(kw for k in selected for kw in INDUSTRY_MAP[k][1]))
        kw_clauses = " OR ".join(["(LOWER(title) LIKE ? ESCAPE '\\' OR LOWER(summary) LIKE ? ESCAPE '\\')"] * len(kws))
        where.append(f"({kw_clauses})")
        for kw in kws:
            like = _like(kw)
            params += [like, like]
    return " AND ".join(where), params, base_clause, base_params


def _industries_list(value):
    items = value if isinstance(value, (list, tuple)) else str(value or "").split(",")
    return list(dict.fromkeys(s for s in (str(x).strip() for x in items) if s in INDUSTRY_MAP))


def parse_bound(value, end=False):
    """Normalise a range bound (a date or a UTC date-time) to YYYY-MM-DDTHH:MM:SSZ, or None if it is not one."""
    v = str(value or "").strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
        return v + ("T23:59:59Z" if end else "T00:00:00Z")
    m = re.fullmatch(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2})(:\d{2})?(\.\d+)?Z?", v)
    return m.group(1) + (m.group(2) or ":00") + "Z" if m else None


def _as_list(value):
    if value in (None, ""):
        return []
    if isinstance(value, str):
        return [v.strip() for v in value.split(",") if v.strip()]
    return [str(v) for v in value]


def normalize_filters(raw):
    f = {k: _as_list(raw.get(k)) for k in LIST_KEYS}
    for key in ("q", "country", "asn", "cve"):
        f[key] = str(raw.get(key) or "").strip()[:300]
    for key in ("new_hours", "seen_hours", "min_confidence", "min_sources"):
        try:
            f[key] = max(0, int(raw.get(key) or 0))
        except (TypeError, ValueError):
            f[key] = 0
    for key in ("first_seen_from", "last_seen_from", "first_seen_to", "last_seen_to"):
        value = str(raw.get(key) or "")[:20]
        f[key] = value if re.fullmatch(r"\d{4}-\d{2}-\d{2}(T[\d:]+Z?)?", value) else ""
    # "identified in the range": at least one source first reported the indicator inside it
    f["identified_from"] = parse_bound(raw.get("identified_from")) or ""
    f["identified_to"] = parse_bound(raw.get("identified_to"), end=True) or ""
    f["fp"] = raw.get("fp") if raw.get("fp") in ("exclude", "only", "include") else "exclude"
    f["blocklisted"] = raw.get("blocklisted") in (True, "true", "1", 1)
    f["archived"] = raw.get("archived") in (True, "true", "1", 1)
    f["multi_source_ip"] = raw.get("multi_source_ip") in (True, "true", "1", 1)
    # "active" = seen in the last N days, then only the top-scoring M (the settings supply N and M)
    f["active"] = raw.get("active") in (True, "true", "1", 1)
    for key, default in (("active_days", 7), ("active_max", 250)):
        try:
            f[key] = min(max(0, int(raw.get(key, default))), 3650)
        except (TypeError, ValueError):
            f[key] = default
    return f


def _like(text):
    return "%" + text.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def ioc_where(filters):
    f = normalize_filters(filters)
    where, params = ["1=1"], []
    if not f["archived"]:
        where.append("iocs.archived=0")
    if f["fp"] == "exclude":
        where.append("iocs.is_fp=0")
    elif f["fp"] == "only":
        where.append("iocs.is_fp=1")
    if f["types"]:
        where.append(f"iocs.type IN ({','.join('?' * len(f['types']))})")
        params += f["types"]
    if f["severity"]:
        where.append(f"iocs.severity IN ({','.join('?' * len(f['severity']))})")
        params += f["severity"]
    if f["min_confidence"]:
        where.append("iocs.confidence>=?")
        params.append(f["min_confidence"])
    if f["q"]:
        where.append("LOWER(iocs.value) LIKE ? ESCAPE '\\'")
        params.append(_like(f["q"]))
    if f["new_hours"]:
        where.append("iocs.created>=?")
        params.append(ago(hours=f["new_hours"]))
    for key, column, op in (("first_seen_from", "first_seen", ">="), ("first_seen_to", "first_seen", "<="),
                            ("last_seen_from", "last_seen", ">="), ("last_seen_to", "last_seen", "<=")):
        if f[key]:
            where.append(f"iocs.{column}{op}?")
            params.append(f[key] if "T" in f[key] or op == ">=" else f[key] + "T23:59:59Z")
    if f["seen_hours"] and not f["sources"]:
        where.append("iocs.last_seen>=?")
        params.append(ago(hours=f["seen_hours"]))
    if f["sources"]:
        sub = f"EXISTS (SELECT 1 FROM ioc_sources s WHERE s.ioc_id=iocs.id AND s.source IN ({','.join('?' * len(f['sources']))})"
        params += f["sources"]
        if f["identified_from"]:
            sub += " AND s.first_seen>=?"
            params.append(f["identified_from"])
        if f["identified_to"]:
            sub += " AND s.first_seen<=?"
            params.append(f["identified_to"])
        if f["seen_hours"]:       # "from Feodo in the last 24h" means that source saw it recently
            sub += " AND s.last_seen>=?"
            params.append(ago(hours=f["seen_hours"]))
        where.append(sub + ")")
    elif f["identified_from"] or f["identified_to"]:
        sub = "EXISTS (SELECT 1 FROM ioc_sources s WHERE s.ioc_id=iocs.id"
        for key, op in (("identified_from", ">="), ("identified_to", "<=")):
            if f[key]:
                sub += f" AND s.first_seen{op}?"
                params.append(f[key])
        where.append(sub + ")")
    for tag in f["tags"]:
        where.append("iocs.tags LIKE ? ESCAPE '\\'")
        params.append(f"%,{tag.lower().replace('%', '').replace('_', chr(92) + '_')},%")
    if f["country"]:
        where.append("iocs.country=?")
        params.append(f["country"].upper())
    if f["asn"]:
        where.append("(UPPER(iocs.asn)=? OR LOWER(iocs.as_org) LIKE ? ESCAPE '\\')")
        asn = f["asn"].upper()
        params += [asn if asn.startswith("AS") else "AS" + asn, _like(f["asn"])]
    if f["cve"]:
        cves = extract_cves(f["cve"]) or [f["cve"].upper()]
        where.append("EXISTS (SELECT 1 FROM ioc_cves x WHERE x.ioc_id=iocs.id AND x.cve_id=?)")
        params.append(cves[0])
    if f["blocklisted"]:
        where.append("iocs.blocklisted=1")
    if f["multi_source_ip"]:
        where.append("iocs.source_count>1")
    if f["min_sources"]:
        where.append("iocs.source_count>=?")
        params.append(f["min_sources"])
    if f["active"]:
        if f["active_days"]:
            where.append("iocs.last_seen>=?")
            params.append(ago(hours=24 * f["active_days"]))
        base = " AND ".join(where)
        if f["active_max"]:
            # take the best of each type in turn (rank 1 of every type, then rank 2 of every type, ...) until the
            # cap is reached: exactly N rows, an even split between the types, and a type with few rows leaves its
            # unused slots to the others
            order = "confidence DESC, source_count DESC, last_seen DESC, id DESC"
            top = (f"iocs.id IN (SELECT id FROM (SELECT id, confidence, source_count, last_seen, ROW_NUMBER() OVER "
                   f"(PARTITION BY type ORDER BY {order}) AS rn FROM iocs WHERE {base}) ranked ORDER BY rn, {order} LIMIT ?)")
            return base + " AND " + top, [*params, *params, f["active_max"]]
        return base, params
    return " AND ".join(where), params


def attach_details(db, rows):
    """Add per-source attribution and related CVEs to indicator rows."""
    if not rows:
        return rows
    ids = [r["id"] for r in rows]
    marks = ",".join("?" * len(ids))
    sources, cves = {}, {}
    for r in db.query(f"SELECT ioc_id, source, first_seen, last_seen, times_seen, reference FROM ioc_sources "
                      f"WHERE ioc_id IN ({marks}) ORDER BY weight DESC, source", ids):
        r["label"] = label_for(r["source"])
        sources.setdefault(r.pop("ioc_id"), []).append(r)
    for r in db.query(f"SELECT DISTINCT ioc_id, cve_id FROM ioc_cves WHERE ioc_id IN ({marks}) ORDER BY cve_id", ids):
        cves.setdefault(r["ioc_id"], []).append(r["cve_id"])
    for row in rows:
        row["sources"] = sources.get(row["id"], [])
        row["cves"] = cves.get(row["id"], [])
        row["tags"] = [t for t in row["tags"].split(",") if t]
    return rows


def list_iocs(db, filters, sort="last_seen", order="desc", limit=100, offset=0):
    where, params = ioc_where(filters)
    column = SORTS.get(sort, "last_seen")
    direction = "ASC" if order == "asc" else "DESC"
    total = db.scalar(f"SELECT COUNT(*) FROM iocs WHERE {where}", params)
    rows = db.query(
        f"SELECT id, type, value, created, first_seen, last_seen, confidence, severity, tags, description, "
        f"country, asn, as_org, source_count, is_fp, fp_reason, blocklisted FROM iocs WHERE {where} "
        f"ORDER BY {column} {direction}, id DESC LIMIT ? OFFSET ?",
        [*params, min(max(limit, 1), 1000), max(offset, 0)])
    return total, attach_details(db, rows)


CVE_SORTS = {"cvss": "cvss", "epss": "epss", "published": "published", "kev_added": "kev_added",
             "cve": "cve_id", "priority": "priority"}


def priority_tier(row):
    """P1 patch now, P2 patch soon, P3 scheduled."""
    epss = row.get("epss") or 0
    if row.get("kev") and (row.get("kev_ransomware") or epss >= 0.5 or (row.get("kev_due") or "9") <= ago(days=-7)[:10]):
        return "P1"
    if row.get("kev") or epss >= 0.1:
        return "P2"
    return "P3"


def cve_where(view="all", days=0, q="", min_epss=0.0, ids=None, since=None, until=None, industry=""):
    where, params = ["1=1"], []
    if ids:
        where.append(f"cve_id IN ({','.join('?' * len(ids))})")
        params += ids
    if view == "kev":
        where.append("kev=1")
    elif view == "critical":
        where.append("cvss>=9.0")
    elif view == "both":
        where.append("(kev=1 OR cvss>=9.0)")
    if days:
        cutoff = ago(days=days)
        where.append("(published>=? OR kev_added>=?)" if view != "kev" else "kev_added>=?")
        params += [cutoff, cutoff[:10]] if view != "kev" else [cutoff[:10]]
    if since or until:                  # identified in the range: published (NVD) or added to KEV
        pub, kev = [], []
        for bound, op in ((since, ">="), (until, "<=")):
            if bound:
                pub.append((f"published{op}?", bound))
                kev.append((f"kev_added{op}?", bound[:10]))
        parts = [" AND ".join(c for c, _ in kev)] if view == "kev" else [" AND ".join(c for c, _ in pub), " AND ".join(c for c, _ in kev)]
        where.append("(" + " OR ".join(f"({x})" for x in parts) + ")")
        params += [v for _, v in kev] if view == "kev" else [v for _, v in pub] + [v for _, v in kev]
    if q:
        where.append("(cve_id LIKE ? ESCAPE '\\' OR LOWER(description) LIKE ? ESCAPE '\\' "
                     "OR LOWER(vendor) LIKE ? ESCAPE '\\' OR LOWER(product) LIKE ? ESCAPE '\\')")
        params += [_like(q).upper() if q.upper().startswith("CVE") else _like(q)] + [_like(q)] * 3
    if min_epss:
        where.append("epss>=?")
        params.append(min_epss)
    base_clause, base_params = " AND ".join(where), list(params)
    selected = _industries_list(industry)
    if selected:
        kws = list(dict.fromkeys(kw for k in selected for kw in INDUSTRY_MAP[k][1]))
        kw_clauses = " OR ".join(["(LOWER(COALESCE(vendor,'')) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(product,'')) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(description,'')) LIKE ? ESCAPE '\\')"] * len(kws))
        where.append(f"({kw_clauses})")
        for kw in kws:
            like = _like(kw)
            params += [like, like, like]
    return " AND ".join(where), params, base_clause, base_params


def cve_industry_counts(db, view="all", days=0, q="", min_epss=0.0, ids=None, since=None, until=None):
    _, _, base_clause, base_params = cve_where(view, days, q, min_epss, ids, since, until)
    counts = {k: 0 for k, _, _ in INDUSTRIES}
    for r in db.query(f"SELECT vendor, product, description FROM cves WHERE {base_clause}", base_params):
        for k in classify_industries(r["vendor"], r["product"], r["description"]):
            counts[k] += 1
    return [{"id": k, "label": label, "count": counts[k]} for k, label, _ in INDUSTRIES]


def list_cves(db, view="all", days=0, q="", min_epss=0.0, sort="priority", order="desc", limit=100, offset=0, ids=None,
              since=None, until=None, industry=""):
    clause, params, _, _ = cve_where(view, days, q, min_epss, ids, since, until, industry)
    direction = "ASC" if order == "asc" else "DESC"
    key = CVE_SORTS.get(sort, "priority")
    order_sql = ("(kev*1000 + kev_ransomware*500 + COALESCE(epss,0)*100 + COALESCE(cvss,0)) " if key == "priority"
                 else f"{key} ")
    total = db.scalar(f"SELECT COUNT(*) FROM cves WHERE {clause}", params)
    rows = db.query(f"SELECT * FROM cves WHERE {clause} ORDER BY {order_sql}{direction}, cve_id DESC "
                    f"LIMIT ? OFFSET ?", [*params, min(max(limit, 1), 1000), max(offset, 0)])
    attach_cve_links(db, rows)
    return total, rows


def attach_cve_links(db, rows):
    if not rows:
        return rows
    ids = [r["cve_id"] for r in rows]
    marks = ",".join("?" * len(ids))
    adv = {}
    for a in db.query(f"SELECT source, title, url, published, cve_ids FROM advisories WHERE "
                      + " OR ".join(["cve_ids LIKE ?"] * len(ids)) + " ORDER BY published DESC", [f"%,{i},%" for i in ids]):
        for cve in ids:
            if f",{cve}," in a["cve_ids"]:
                adv.setdefault(cve, []).append({"source": label_for(a["source"]), "title": a["title"],
                                                "url": a["url"], "published": a["published"]})
    counts = {r["cve_id"]: r["n"] for r in db.query(
        f"SELECT cve_id, COUNT(DISTINCT ioc_id) AS n FROM ioc_cves WHERE cve_id IN ({marks}) GROUP BY cve_id", ids)}
    import json
    for row in rows:
        row["advisories"] = adv.get(row["cve_id"], [])[:6]
        row["ioc_count"] = counts.get(row["cve_id"], 0)
        row["priority"] = priority_tier(row)
        row["industries"] = classify_industries(row.get("vendor"), row.get("product"), row.get("description"))
        try:
            row["refs"] = json.loads(row["refs"] or "[]")
        except ValueError:
            row["refs"] = []
    return rows
