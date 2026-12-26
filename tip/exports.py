"""Exports: XLSX (primary), CSV, JSON, STIX 2.1, plain blocklists, and the patch-priority report.

Source attribution is always preserved. Filters apply to every format.
"""
import csv
import io
import json
import uuid
from datetime import datetime

from openpyxl import Workbook
from openpyxl.cell import WriteOnlyCell
from openpyxl.styles import Alignment, Font, PatternFill

from .collectors import label_for
from .query import INDUSTRY_MAP, advisory_where, attach_details, classify_industries, ioc_where, list_cves, normalize_filters
from .util import iso, now

MAX_ROWS = 1_000_000
XLSX_ROW_LIMIT = 1_048_000
COLUMNS = ["IOC Value", "Type", "Sources", "First Seen", "Last Seen", "Confidence / Score", "Severity",
           "Tags / Description", "Related CVE", "Country", "ASN", "Export Timestamp"]
ROW_COLUMNS = ["IOC Value", "Type", "Source", "Source First Seen", "Source Last Seen", "Source Reference",
               "First Seen", "Last Seen", "Confidence / Score", "Severity", "Tags / Description",
               "Related CVE", "Country", "ASN", "Export Timestamp"]
TYPE_LABEL = {"ip": "IP", "domain": "Domain", "url": "URL", "hash": "Hash"}
STIX_NS = uuid.UUID("5b2e0c5e-91c1-4f0e-9b46-2b4d0f6e7a11")


def safe_cell(value):
    """Neutralise spreadsheet formula injection from untrusted feed data (CSV)."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def iter_iocs(db, filters, limit=MAX_ROWS, batch=5000):
    where, params = ioc_where(filters)
    sent, last = 0, None
    while sent < limit:
        # keyset pagination on the id keeps memory flat and avoids OFFSET scans
        rows = db.query(
            f"SELECT id, type, value, created, first_seen, last_seen, confidence, severity, tags, description, "
            f"country, asn, as_org, source_count, is_fp, blocklisted FROM iocs WHERE {where} "
            f"{'AND id<?' if last else ''} ORDER BY id DESC LIMIT ?",
            [*params, *([last] if last else []), min(batch, limit - sent)])
        if not rows:
            return
        last = rows[-1]["id"]
        attach_details(db, rows)
        yield from rows
        sent += len(rows)


def describe(row):
    tags = ", ".join(row["tags"])
    text = row["description"]
    return f"{tags} | {text}" if tags and text else tags or text


def flat_row(row, stamp, layout="columns"):
    base = [row["value"], TYPE_LABEL[row["type"]]]
    tail = [row["first_seen"], row["last_seen"], row["confidence"], row["severity"], describe(row),
            ", ".join(row["cves"]), row["country"] or "", row["asn"] or "", stamp]
    if layout == "rows":
        sources = row["sources"] or [{"label": "", "first_seen": "", "last_seen": "", "reference": ""}]
        return [base + [s["label"], s["first_seen"], s["last_seen"], s.get("reference") or ""] + tail for s in sources]
    return [base + [", ".join(s["label"] for s in row["sources"])] + tail]


def write_xlsx(path, db, filters, layout="columns", title="IOC Export", user="", limit=MAX_ROWS):
    stamp = iso()
    wb = Workbook(write_only=True)
    ws = wb.create_sheet("IOCs")
    headers = ROW_COLUMNS if layout == "rows" else COLUMNS
    widths = [48, 9, 30, 21, 21, 12, 10, 50, 26, 9, 12, 21] if layout != "rows" else \
        [48, 9, 24, 21, 21, 40, 21, 21, 12, 10, 50, 26, 9, 12, 21]
    for i, w in enumerate(widths, 1):
        ws.column_dimensions[chr(64 + i)].width = w
    ws.freeze_panes = "A2"
    head = []
    for name in headers:
        cell = WriteOnlyCell(ws, value=name)
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="1F2937")
        head.append(cell)
    ws.append(head)
    count = lines = 0
    by_type = {}
    for row in iter_iocs(db, filters, min(limit, XLSX_ROW_LIMIT)):
        by_type[TYPE_LABEL[row["type"]]] = by_type.get(TYPE_LABEL[row["type"]], 0) + 1
        for flat in flat_row(row, stamp, layout):
            lines += 1
            cells = []
            for value in flat:
                cell = WriteOnlyCell(ws, value=value)
                if isinstance(value, str):
                    cell.data_type = "s"          # never interpret feed text as a formula
                cells.append(cell)
            ws.append(cells)
        count += 1
    ws.auto_filter.ref = f"A1:{chr(64 + len(headers))}{max(lines, 1) + 1}"
    info = wb.create_sheet("Export Info")
    info.column_dimensions["A"].width = 26
    info.column_dimensions["B"].width = 90
    f = normalize_filters(filters)
    for line in [("Report", title), ("Export Timestamp", stamp), ("Exported by", user or "system"),
                 ("Indicators exported", count),
                 ("Indicators by type", ", ".join(f"{k}: {v}" for k, v in sorted(by_type.items())) or "none"),
                 ("Layout", "one row per source" if layout == "rows" else "one row per indicator"),
                 ("Filters", json.dumps({k: v for k, v in f.items() if v not in ("", [], 0, False)})),
                 ("Attribution", "Every indicator lists the feeds that reported it. Confidence is 0-100: "
                                 "strongest source reputation + 12 per extra independent source, +10 if tied to a CISA KEV CVE, "
                                 "reduced for stale sightings; false positives score 0.")]:
        info.append([line[0], line[1] if not isinstance(line[1], str) else line[1]])
    wb.save(path)
    return count


def write_csv(fh, db, filters, layout="columns", limit=MAX_ROWS):
    stamp = iso()
    out = csv.writer(fh, lineterminator="\n")
    out.writerow(ROW_COLUMNS if layout == "rows" else COLUMNS)
    count = 0
    for row in iter_iocs(db, filters, limit):
        for flat in flat_row(row, stamp, layout):
            out.writerow([safe_cell(v) for v in flat])
        count += 1
    return count


def write_json(fh, db, filters, limit=MAX_ROWS):
    stamp, count = iso(), 0
    fh.write('{"exported_at":%s,"indicators":[' % json.dumps(stamp))
    for row in iter_iocs(db, filters, limit):
        item = {"value": row["value"], "type": row["type"], "first_seen": row["first_seen"],
                "last_seen": row["last_seen"], "confidence": row["confidence"], "severity": row["severity"],
                "tags": row["tags"], "description": row["description"], "cves": row["cves"],
                "country": row["country"], "asn": row["asn"],
                "sources": [{"name": s["label"], "id": s["source"], "first_seen": s["first_seen"],
                             "last_seen": s["last_seen"], "reference": s.get("reference")} for s in row["sources"]]}
        fh.write(("," if count else "") + json.dumps(item))
        count += 1
    fh.write("]}")
    return count


def stix_pattern(ioc_type, value):
    esc = value.replace("\\", "\\\\").replace("'", "\\'")
    if ioc_type == "ip":
        return f"[{'ipv6-addr' if ':' in value else 'ipv4-addr'}:value = '{esc}']"
    if ioc_type == "domain":
        return f"[domain-name:value = '{esc}']"
    if ioc_type == "url":
        return f"[url:value = '{esc}']"
    algo = {32: "MD5", 40: "'SHA-1'", 64: "'SHA-256'"}[len(value)]
    return f"[file:hashes.{algo} = '{esc}']"


def stix_time(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00")).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def write_stix(fh, db, filters, limit=MAX_ROWS):
    """STIX 2.1 bundle. Object ids are deterministic, so re-exports update rather than duplicate."""
    identity = f"identity--{uuid.uuid5(STIX_NS, 'tip')}"
    fh.write('{"type":"bundle","id":"bundle--%s","objects":[' % uuid.uuid4())
    fh.write(json.dumps({"type": "identity", "spec_version": "2.1", "id": identity, "name": "TIP SOC",
                         "identity_class": "system", "created": stix_time(iso()), "modified": stix_time(iso())}))
    count = 0
    for row in iter_iocs(db, filters, limit):
        refs = [{"source_name": s["label"], **({"url": s["reference"]} if str(s.get("reference") or "").startswith("http") else {})}
                for s in row["sources"]]
        obj = {"type": "indicator", "spec_version": "2.1",
               "id": f"indicator--{uuid.uuid5(STIX_NS, row['type'] + ':' + row['value'])}",
               "created_by_ref": identity, "created": stix_time(row["first_seen"]),
               "modified": stix_time(row["last_seen"]), "name": f"{TYPE_LABEL[row['type']]} {row['value']}"[:200],
               "description": describe(row)[:1000], "pattern": stix_pattern(row["type"], row["value"]),
               "pattern_type": "stix", "valid_from": stix_time(row["first_seen"]),
               "confidence": row["confidence"], "labels": row["tags"][:15] or ["malicious-activity"],
               "indicator_types": ["malicious-activity"], "external_references": refs[:20]}
        fh.write("," + json.dumps(obj))
        count += 1
    fh.write("]}")
    return count


def blocklist_lines(db, ioc_type, min_confidence, max_age_days, sources=None, limit=MAX_ROWS):
    """Plain one-per-line list for firewalls/proxies/DNS. Only analyst-curated or high-confidence, never FP."""
    from .util import ago
    filters = {"types": [ioc_type], "min_confidence": min_confidence, "sources": sources or [],
               "last_seen_from": ago(days=max_age_days)}
    where, params = ioc_where(filters)
    rows = db.query(f"SELECT value FROM iocs WHERE {where} ORDER BY confidence DESC, id DESC LIMIT ?", [*params, limit])
    return [r["value"] for r in rows]


# ---- vulnerability reports ----

CVE_COLUMNS = ["Priority", "CVE", "Vendor", "Product", "CVSS", "EPSS", "EPSS Percentile", "In CISA KEV",
               "KEV Added", "KEV Due", "Ransomware Use", "Published", "Required Action / Description",
               "Linked Advisories", "Linked IOCs", "Sources"]


def cve_row(c):
    sources = ["NIST NVD"] if c["cvss"] else []
    if c["kev"]:
        sources.append("CISA KEV")
    if c["epss"] is not None:
        sources.append("FIRST EPSS")
    return [c["priority"], c["cve_id"], c["vendor"] or "", c["product"] or "", c["cvss"], c["epss"],
            c["epss_percentile"], "Yes" if c["kev"] else "No", c["kev_added"] or "", c["kev_due"] or "",
            "Known" if c["kev_ransomware"] else "", c["published"] or "",
            (c["kev_action"] or c["description"] or "")[:1000],
            "; ".join(f"{a['source']}: {a['title']}" for a in c["advisories"][:4]), c["ioc_count"],
            ", ".join(sources)]


def all_cves(db, **kw):
    out, offset = [], 0
    while True:
        _, rows = list_cves(db, limit=1000, offset=offset, **kw)
        out += rows
        if len(rows) < 1000:
            return out
        offset += 1000


def _sheet(wb, name, rows, widths):
    ws = wb.create_sheet(name)
    ws.append(CVE_COLUMNS)
    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="1F2937")
    for r in rows:
        ws.append([v if not isinstance(v, str) else safe_cell(v) for v in cve_row(r)])
    for i, w in enumerate(widths, 1):
        ws.column_dimensions[chr(64 + i)].width = w
    ws.freeze_panes = "C2"
    ws.auto_filter.ref = ws.dimensions
    fills = {"P1": "FECACA", "P2": "FED7AA", "P3": "E5E7EB"}
    for row in ws.iter_rows(min_row=2):
        row[0].fill = PatternFill("solid", fgColor=fills.get(row[0].value, "FFFFFF"))
        row[12].alignment = Alignment(wrap_text=True, vertical="top")
    return ws


def write_patch_report(path, db, days=30, user=""):
    """Patch priority report: P1 = KEV with ransomware use, EPSS>=0.5 or due within 7 days."""
    kev = all_cves(db, view="kev", sort="priority")
    crit = all_cves(db, view="critical", days=days, sort="priority")
    combined = {c["cve_id"]: c for c in kev + crit}
    ordered = sorted(combined.values(), key=lambda c: (c["priority"], -(c["epss"] or 0), -(c["cvss"] or 0)))
    wb = Workbook()
    summary = wb.active
    summary.title = "Summary"
    counts = {t: sum(1 for c in ordered if c["priority"] == t) for t in ("P1", "P2", "P3")}
    for line in [["Patch Priority Report", ""], ["Generated", iso()], ["Generated by", user or "system"],
                 ["Window for NVD critical CVEs", f"last {days} days"], ["", ""],
                 ["P1 - patch now", counts["P1"]], ["P2 - patch soon", counts["P2"]],
                 ["P3 - scheduled", counts["P3"]], ["Total CVEs", len(ordered)], ["", ""],
                 ["Method", "P1: in CISA KEV and (ransomware use, EPSS >= 0.5, or KEV due date within 7 days). "
                            "P2: in KEV, or EPSS >= 0.1. P3: other CVSS >= 9.0."],
                 ["Sources", "CISA KEV, NIST NVD (CVSS 9.0+), FIRST EPSS, CISA/MSRC advisories"]]:
        summary.append(line)
    summary["A1"].font = Font(bold=True, size=14)
    summary.column_dimensions["A"].width = 32
    summary.column_dimensions["B"].width = 100
    widths = [9, 18, 18, 20, 7, 8, 10, 10, 12, 12, 11, 21, 70, 60, 9, 30]
    _sheet(wb, "Patch Priority (all)", ordered, widths)
    _sheet(wb, "CISA KEV", kev, widths)
    _sheet(wb, f"NVD Critical {days}d", crit, widths)
    wb.save(path)
    return len(ordered)


RANGE_IOC_LIMIT = 50000


def write_range_report(path, db, since, until, filters=None, user=""):
    """Everything the sources identified inside a time range: summary per source, indicators, advisories, CVEs."""
    lo, hi = since or "2000-01-01T00:00:00Z", until or iso()
    filters = {**(filters or {}), "identified_from": lo, "identified_to": hi, "active": False}
    wb = Workbook()
    summary = wb.active
    summary.title = "Summary by source"
    by_source = {}
    for r in db.query("SELECT s.source, i.type, COUNT(*) AS n FROM ioc_sources s JOIN iocs i ON i.id=s.ioc_id WHERE "
                      "s.first_seen>=? AND s.first_seen<=? AND i.is_fp=0 AND i.archived=0 GROUP BY s.source, i.type", (lo, hi)):
        by_source.setdefault(r["source"], {"adv": 0})[r["type"]] = r["n"]
    adv_rows = db.query("SELECT source, title, url, summary, published, cve_ids FROM advisories WHERE published>=? AND published<=? "
                        "ORDER BY published DESC", (lo, hi))
    for a in adv_rows:
        by_source.setdefault(a["source"], {"adv": 0})["adv"] += 1
    unique = db.scalar("SELECT COUNT(*) FROM iocs i WHERE i.is_fp=0 AND i.archived=0 AND EXISTS (SELECT 1 FROM ioc_sources s "
                       "WHERE s.ioc_id=i.id AND s.first_seen>=? AND s.first_seen<=?)", (lo, hi))
    for line in [["Threat intelligence report for a time range", ""], ["From (UTC)", lo], ["To (UTC)", hi],
                 ["Generated", iso()], ["Generated by", user or "system"], ["Unique indicators", unique], ["", ""]]:
        summary.append(line)
    summary["A1"].font = Font(bold=True, size=14)
    head = ["Source", "IPs", "Domains", "URLs", "Hashes", "Indicators", "Advisories"]
    summary.append(head)
    for cell in summary[summary.max_row]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="1F2937")
    for name, d in sorted(by_source.items(), key=lambda kv: -(sum(kv[1].get(t, 0) for t in TYPE_LABEL) + kv[1]["adv"])):
        counts = [d.get(t, 0) for t in ("ip", "domain", "url", "hash")]
        summary.append([label_for(name), *counts, sum(counts), d["adv"]])
    summary.append(["", "", "", "", "", "", ""])
    summary.append(["Counts are what each source first reported inside the range. An indicator reported by several sources "
                    "appears once per source here. The Indicators sheet lists every indicator once, with all of its sources."])
    summary.column_dimensions["A"].width = 34
    for col in "BCDEFG":
        summary.column_dimensions[col].width = 12
    ws = wb.create_sheet("Indicators")
    ws.append(COLUMNS)
    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="1F2937")
    stamp, count = iso(), 0
    for row in iter_iocs(db, filters, RANGE_IOC_LIMIT):
        in_range = [s for s in row["sources"] if lo <= (s["first_seen"] or "") <= hi]     # who found it inside the range
        for flat in flat_row({**row, "sources": in_range}, stamp, "columns"):
            ws.append([safe_cell(v) if isinstance(v, str) else v for v in flat])
        count += 1
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions
    for i, w in enumerate([48, 9, 30, 21, 21, 12, 10, 50, 26, 9, 12, 21], 1):
        ws.column_dimensions[chr(64 + i)].width = w
    wa = wb.create_sheet("Advisories")
    wa.append(["Source", "Published", "Title", "CVEs", "Link", "Summary"])
    for cell in wa[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="1F2937")
    for a in adv_rows:
        wa.append([safe_cell(label_for(a["source"])), a["published"], safe_cell(a["title"] or ""),
                   ", ".join(c for c in (a["cve_ids"] or "").split(",") if c), safe_cell(a["url"] or ""),
                   safe_cell((a["summary"] or "")[:500])])
    for col, w in zip("ABCDEF", (22, 21, 70, 30, 60, 80)):
        wa.column_dimensions[col].width = w
    wa.freeze_panes = "A2"
    cves = all_cves(db, view="both", since=since, until=until, sort="priority")
    _sheet(wb, "Vulnerabilities", cves, [9, 18, 18, 20, 7, 8, 10, 10, 12, 12, 11, 21, 70, 60, 9, 30])
    wb.save(path)
    return count + len(adv_rows)


def write_cves(path_or_fh, db, fmt, view="both", days=0, filters=None, since=None, until=None):
    f = filters or {}
    kw = {
        "view": f.get("view", view),
        "days": int(f.get("days", days) or 0),
        "q": f.get("q", ""),
        "min_epss": float(f.get("min_epss", 0) or 0),
        "ids": f.get("ids") or None,
        "since": since or f.get("since"),
        "until": until or f.get("until"),
        "industry": f.get("industry", ""),
    }
    rows = all_cves(db, sort="priority", **kw)
    if fmt == "xlsx":
        wb = Workbook()
        wb.remove(wb.active)
        _sheet(wb, "Vulnerabilities", rows, [9, 18, 18, 20, 7, 8, 10, 10, 12, 12, 11, 21, 70, 60, 9, 30])
        wb.save(path_or_fh)
        return len(rows)
    if fmt == "json":
        json.dump({"exported_at": iso(), "vulnerabilities": rows}, path_or_fh, default=str)
    else:
        out = csv.writer(path_or_fh, lineterminator="\n")
        out.writerow(CVE_COLUMNS)
        for r in rows:
            out.writerow([safe_cell(v) for v in cve_row(r)])
    return len(rows)


ADV_COLUMNS = ["Source", "Published", "Title", "Industries", "CVEs", "Link", "Summary"]


def write_advisories(path_or_fh, db, fmt, filters=None, since=None, until=None):
    f = {**(filters or {}), "since": since or (filters or {}).get("since"), "until": until or (filters or {}).get("until")}
    clause, params, _, _ = advisory_where(f)
    rows = db.query(f"SELECT id, source, title, url, summary, published, cve_ids FROM advisories WHERE {clause} "
                    f"ORDER BY published DESC", params)
    for r in rows:
        r["label"] = label_for(r["source"])
        r["cves"] = [c for c in (r.pop("cve_ids") or "").split(",") if c]
        r["industries"] = [INDUSTRY_MAP[k][0] for k in classify_industries(r["title"], r["summary"]) if k in INDUSTRY_MAP]
    if fmt == "xlsx":
        wb = Workbook()
        ws = wb.active
        ws.title = "Advisories"
        ws.append(ADV_COLUMNS)
        for cell in ws[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="1F2937")
        for r in rows:
            ws.append([safe_cell(r["label"]), r["published"] or "", safe_cell(r["title"] or ""),
                       ", ".join(r["industries"]), ", ".join(r["cves"]), safe_cell(r["url"] or ""),
                       safe_cell((r["summary"] or "")[:1000])])
        for col, w in zip("ABCDEFG", (24, 21, 70, 32, 30, 60, 80)):
            ws.column_dimensions[col].width = w
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = ws.dimensions
        wb.save(path_or_fh)
        return len(rows)
    if fmt == "json":
        json.dump({"exported_at": iso(), "advisories": rows}, path_or_fh, default=str)
    else:
        out = csv.writer(path_or_fh, lineterminator="\n")
        out.writerow(ADV_COLUMNS)
        for r in rows:
            out.writerow([safe_cell(v) for v in (r["label"], r["published"] or "", r["title"] or "",
                          ", ".join(r["industries"]), ", ".join(r["cves"]), r["url"] or "", (r["summary"] or "")[:1000])])
    return len(rows)


def build(ctx, kind, fmt, filters, layout="columns", user="", days=30, since=None, until=None):
    """Write an export to a file under <data>/exports and return (path, mimetype, count)."""
    from .util import iso as _iso
    folder = ctx.config.data_dir / "exports"
    stem = f"{kind}-{now().strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
    mime = {"xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "csv": "text/csv; charset=utf-8", "json": "application/json", "stix": "application/json",
            "pdf": "application/pdf"}
    if kind == "advisory-report":
        from .advisory_report import build_advisory_pdf
        path = folder / f"{stem}.pdf"
        f = filters or {}
        inc = f.get("include_exploits", True) in (True, "true", "1", 1)
        use_ai = f.get("use_ai", True) in (True, "true", "1", 1)
        return path, mime["pdf"], build_advisory_pdf(
            path, ctx.db, industry=f.get("industry", ""), since=since, until=until,
            include_exploits=inc, ctx=ctx, ai_prompt=f.get("ai_prompt", ""), use_ai=use_ai,
        )
    if kind == "range-report":
        path = folder / f"{stem}.xlsx"
        return path, mime["xlsx"], write_range_report(path, ctx.db, since, until, filters, user)
    if kind == "patch-report":
        path = folder / f"{stem}.xlsx"
        return path, mime["xlsx"], write_patch_report(path, ctx.db, days, user)
    ext = "json" if fmt == "stix" else fmt
    path = folder / f"{stem}.{ext}"
    if kind == "cves":
        if fmt == "xlsx":
            return path, mime["xlsx"], write_cves(path, ctx.db, "xlsx", days=days, filters=filters, since=since, until=until)
        with open(path, "w", encoding="utf-8", newline="") as fh:
            return path, mime[fmt if fmt in mime else "csv"], write_cves(fh, ctx.db, fmt, days=days, filters=filters, since=since, until=until)
    if kind == "advisories":
        if fmt == "xlsx":
            return path, mime["xlsx"], write_advisories(path, ctx.db, "xlsx", filters=filters, since=since, until=until)
        with open(path, "w", encoding="utf-8", newline="") as fh:
            return path, mime[fmt if fmt in mime else "csv"], write_advisories(fh, ctx.db, fmt, filters=filters, since=since, until=until)
    if fmt == "xlsx":
        return path, mime["xlsx"], write_xlsx(path, ctx.db, filters, layout, user=user)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        count = {"csv": lambda: write_csv(fh, ctx.db, filters, layout), "json": lambda: write_json(fh, ctx.db, filters),
                 "stix": lambda: write_stix(fh, ctx.db, filters)}[fmt]()
    return path, mime[fmt], count
