"""Weekly Cyber Threat Advisory PDF report generator (16:9 presentation format)."""
import html
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfgen import canvas
from reportlab.platypus import Paragraph, Table, TableStyle

from .collectors import label_for
from .query import INDUSTRIES, INDUSTRY_MAP, advisory_where, classify_industries, list_cves
from .util import ago, iso

W, H = 960.0, 540.0  # 16:9 widescreen slide (13.333 x 7.5 in)

C_BLUE = colors.HexColor("#4A80B4")
C_BLUE_DARK = colors.HexColor("#2E659E")
C_BLUE_LIGHT = colors.HexColor("#6899CC")
C_NAVY = colors.HexColor("#102542")
C_ORANGE = colors.HexColor("#E05A00")
C_AMBER_BG = colors.HexColor("#FFF2D6")
C_AMBER_FG = colors.HexColor("#B45309")
C_BORDER = colors.HexColor("#94A3B8")
C_TEXT = colors.HexColor("#1E293B")
C_MUTED = colors.HexColor("#475569")
C_RED = colors.HexColor("#B91C1C")
C_GREEN = colors.HexColor("#15803D")
C_BG_SLIDE = colors.HexColor("#F8FAFC")

S_BODY = ParagraphStyle("body", fontName="Helvetica", fontSize=10, leading=13.5, textColor=C_TEXT, alignment=TA_LEFT)
S_SMALL = ParagraphStyle("small", fontName="Helvetica", fontSize=9, leading=12, textColor=C_TEXT, alignment=TA_LEFT)
S_CELL = ParagraphStyle("cell", fontName="Helvetica", fontSize=8.5, leading=11, textColor=C_TEXT, alignment=TA_LEFT)
S_CELL_BOLD = ParagraphStyle("cellb", fontName="Helvetica-Bold", fontSize=8.5, leading=11, textColor=colors.white, alignment=TA_LEFT)
S_TITLE_BANNER = ParagraphStyle("tban", fontName="Helvetica-Bold", fontSize=13, leading=16.5, textColor=C_AMBER_FG, alignment=TA_LEFT)
S_TOC = ParagraphStyle("toc", fontName="Helvetica", fontSize=9.5, leading=13, textColor=C_BLUE_DARK, alignment=TA_LEFT)


def _clean(text, limit=0):
    s = re.sub(r"<[^>]+>", " ", html.unescape(str(text or "")))
    s = re.sub(r"\s+", " ", s).strip()
    if limit and len(s) > limit:
        s = s[: limit - 1].rstrip() + "…"
    return s


def _p(text, style=S_BODY):
    return Paragraph(escape(_clean(text)), style)


def _fmt_day(iso_str):
    try:
        dt = datetime.fromisoformat(str(iso_str).replace("Z", "+00:00"))
        return dt.strftime("%d %b %Y")
    except ValueError:
        return str(iso_str or "")[:10]


def _defang_ioc(value, ioc_type=""):
    s = _clean(value, 64)
    s = re.sub(r"^https?://", lambda m: "hxxps://" if m.group(0).lower().startswith("https") else "hxxp://", s, flags=re.I)
    if ioc_type in ("ip", "domain", "url") or "." in s:
        s = s.replace(".", "[.]")
    return s


def _impact_and_recommendation(a, cve_map, inds):
    linked = [cve_map[cid] for cid in a.get("cves", []) if cid in cve_map]
    text = f"{a.get('title', '')} {a.get('summary', '')}".lower()

    # Detailed Impact
    imp_parts = []
    if any(v.get("kev_ransomware") for v in linked) or "ransomware" in text:
        imp_parts.append(
            "Confirmed or high risk of ransomware deployment, data encryption, double-extortion, "
            "and prolonged operational downtime across enterprise environments."
        )
    if any(v.get("kev") for v in linked) or any(k in text for k in ("actively exploited", "zero-day", "0-day", "in the wild")):
        imp_parts.append(
            "Active exploitation has been observed in the wild, significantly elevating the likelihood "
            "of rapid weaponization and opportunistic targeting."
        )
    cvss_vals = [v["cvss"] for v in linked if v.get("cvss") is not None]
    epss_vals = [v["epss"] for v in linked if v.get("epss") is not None]
    if cvss_vals or epss_vals:
        sev = []
        if cvss_vals:
            sev.append(f"CVSS up to {max(cvss_vals)}")
        if epss_vals:
            sev.append(f"EPSS up to {round(max(epss_vals) * 100, 1)}%")
        imp_parts.append(f"Technical severity is rated critical/high ({', '.join(sev)}), enabling potential privilege escalation, lateral movement, or unauthorized data access.")
    prods = list(dict.fromkeys(_clean(f"{v.get('vendor') or ''} {v.get('product') or ''}", 45) for v in linked if v.get("vendor") or v.get("product")))
    if prods:
        imp_parts.append(f"Exposed technologies include {', '.join(prods[:4])}.")
    if not imp_parts:
        if any(k in text for k in ("rce", "remote code", "arbitrary code", "command execution")):
            imp_parts.append(
                "Successful exploitation may allow remote code execution, persistent backdoor installation, "
                "and full compromise of affected hosts without user interaction."
            )
        elif any(k in text for k in ("phish", "credential", "stealer", "session", "token", "mfa")):
            imp_parts.append(
                "Threat actors can harvest credentials, hijack active sessions, and bypass standard authentication controls "
                "to gain unauthorized access to internal applications and cloud tenants."
            )
        elif any(k in text for k in ("dos", "denial of service", "ddos")):
            imp_parts.append(
                "Exploitation can exhaust system resources and degrade availability of customer-facing and internal services."
            )
        else:
            imp_parts.append(
                "Organizations face heightened risk of unauthorized system access, sensitive data exposure, "
                "and downstream service disruption if vulnerable assets remain unmitigated."
            )
    imp_parts.append(f"Primary affected sectors: {inds}.")
    impact = " ".join(imp_parts)

    # Detailed Recommendation
    rec_parts = []
    kev_actions = list(dict.fromkeys(_clean(v.get("kev_action"), 180) for v in linked if v.get("kev_action")))
    if kev_actions:
        rec_parts.append("Immediate Remediation: " + " ".join(kev_actions[:2]))
    elif a.get("cves"):
        rec_parts.append(
            f"Immediate Remediation: Prioritize patching or applying vendor-supplied mitigations for {', '.join(a['cves'][:5])}, "
            f"and inventory all internet-facing and internal instances to verify exposure."
        )
    else:
        rec_parts.append(
            "Immediate Remediation: Review the vendor advisory, apply available security updates or configuration workarounds, "
            "and restrict exposure of affected services to trusted networks only."
        )

    if "ransomware" in text or any(v.get("kev_ransomware") for v in linked):
        rec_parts.append(
            "Hardening & Resilience: Validate offline/immutable backups, enforce phishing-resistant MFA on privileged and remote access, "
            "and segment critical workloads to contain lateral movement."
        )
    elif any(k in text for k in ("phish", "credential", "stealer", "session", "token")):
        rec_parts.append(
            "Identity & Access Controls: Enforce phishing-resistant MFA, revoke suspicious active sessions/tokens, "
            "and block malicious sender domains and URLs at email and web gateways."
        )
    else:
        rec_parts.append(
            "SOC Detection & Hunting: Hunt across EDR, firewall, and authentication logs for exploitation artifacts, "
            "unexpected child processes, and outbound C2 connections linked to this campaign."
        )
    rec = " ".join(rec_parts)

    return impact, rec


def _draw_logo(c, x, y, size=18, dark=False):
    c.saveState()
    c.setFont("Helvetica-Bold", size)
    c.setFillColor(C_ORANGE)
    c.drawString(x, y, "i")
    c.setFillColor(colors.HexColor("#93C5FD") if dark else C_BLUE_DARK)
    c.drawString(x + size * 0.28, y, "t")
    c.setFillColor(colors.HexColor("#60A5FA") if dark else C_BLUE)
    c.drawString(x + size * 0.62, y, "o")
    c.setFillColor(colors.white if dark else C_NAVY)
    c.drawString(x + size * 1.18, y, "rizin")
    c.restoreState()


def _draw_chrome(c, title, page_num):
    c.saveState()
    # Subtle light background + angled left triangle accent
    c.setFillColor(colors.white)
    c.rect(0, 0, W, H, stroke=0, fill=1)
    c.setFillColor(C_BG_SLIDE)
    p = c.beginPath()
    p.moveTo(0, 0)
    p.lineTo(310, 0)
    p.lineTo(80, H)
    p.lineTo(0, H)
    p.close()
    c.drawPath(p, stroke=0, fill=1)

    # Top-left orange + navy angled stripes
    p1 = c.beginPath()
    p1.moveTo(0, H - 52)
    p1.lineTo(66, H - 52)
    p1.lineTo(44, H)
    p1.lineTo(0, H)
    p1.close()
    c.setFillColor(C_ORANGE)
    c.drawPath(p1, stroke=0, fill=1)

    p2 = c.beginPath()
    p2.moveTo(68, H - 52)
    p2.lineTo(78, H - 52)
    p2.lineTo(56, H)
    p2.lineTo(46, H)
    p2.close()
    c.setFillColor(C_NAVY)
    c.drawPath(p2, stroke=0, fill=1)

    # Top blue header bar
    p3 = c.beginPath()
    p3.moveTo(80, H - 52)
    p3.lineTo(W - 82, H - 52)
    p3.lineTo(W - 96, H)
    p3.lineTo(58, H)
    p3.close()
    c.setFillColor(C_BLUE)
    c.drawPath(p3, stroke=0, fill=1)

    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 20)
    c.drawString(82, H - 34, title)
    _draw_logo(c, W - 76, H - 33, size=17)

    # Bottom footer bar
    pf = c.beginPath()
    pf.moveTo(310, 0)
    pf.lineTo(W, 0)
    pf.lineTo(W, 24)
    pf.lineTo(294, 24)
    pf.close()
    c.setFillColor(C_BLUE)
    c.drawPath(pf, stroke=0, fill=1)

    c.setFillColor(colors.white)
    c.setFont("Helvetica", 9)
    c.drawString(324, 8, "Cyber Threat Advisory")
    c.drawRightString(W - 16, 8, str(page_num))
    c.restoreState()


def _draw_cover(c, date_label, industry_label):
    c.saveState()
    # Right dark cyber panel
    c.setFillColor(C_NAVY)
    c.rect(0, 0, W, H, stroke=0, fill=1)

    # Geometric security grid & shield motif on right
    c.setStrokeColor(colors.HexColor("#1E3A5F"))
    c.setLineWidth(1)
    for gx in range(360, int(W), 36):
        c.line(gx, 0, gx, H)
    for gy in range(0, int(H), 36):
        c.line(340, gy, W, gy)

    cx, cy = W * 0.72, H * 0.50
    for r, col in ((130, "#1E40AF"), (98, "#2563EB"), (68, "#38BDF8")):
        c.setStrokeColor(colors.HexColor(col))
        c.setLineWidth(1.5)
        c.circle(cx, cy, r, stroke=1, fill=0)

    # Padlock icon in center of rings
    c.setFillColor(colors.HexColor("#38BDF8"))
    c.roundRect(cx - 26, cy - 30, 52, 40, 6, stroke=0, fill=1)
    c.setStrokeColor(colors.HexColor("#BAE6FD"))
    c.setLineWidth(4)
    c.arc(cx - 17, cy - 2, cx + 17, cy + 32, 0, 180)
    c.setFillColor(C_NAVY)
    c.circle(cx, cy - 10, 5, stroke=0, fill=1)

    # Left diagonal blue panel
    pl = c.beginPath()
    pl.moveTo(0, 0)
    pl.lineTo(310, 0)
    pl.lineTo(540, H)
    pl.lineTo(0, H)
    pl.close()
    c.setFillColor(C_BLUE_LIGHT)
    c.drawPath(pl, stroke=0, fill=1)

    # Top white brand strip
    c.setFillColor(colors.HexColor("#EFF6FF"))
    c.rect(0, H - 78, 502, 34, stroke=0, fill=1)
    _draw_logo(c, 128, H - 68, size=24)

    # Title
    c.setFont("Helvetica-Bold", 36)
    c.setFillColor(colors.HexColor("#1E3A5F"))
    c.drawString(38, H * 0.58 - 2, "Cyber Threat Advisory")
    c.setFillColor(colors.HexColor("#FEF3C7"))
    c.drawString(36, H * 0.58, "Cyber Threat Advisory")

    # Date banner
    pb = c.beginPath()
    pb.moveTo(0, 56)
    pb.lineTo(342, 56)
    pb.lineTo(360, 88)
    pb.lineTo(0, 88)
    pb.close()
    c.setFillColor(C_BLUE_DARK)
    c.drawPath(pb, stroke=0, fill=1)

    c.setFillColor(colors.HexColor("#FDE68A"))
    c.setFont("Helvetica-Bold", 13)
    c.drawString(36, 68, f"Date :  {date_label}")
    c.restoreState()


def _draw_thank_you(c, page_num, generated_at):
    _draw_chrome(c, "Cyber Threat Advisory", page_num)
    c.saveState()
    c.setFont("Helvetica-Bold", 44)
    c.setFillColor(C_BLUE)
    c.drawString(84, H * 0.56, "Thank")
    c.drawString(84, H * 0.44, "You")

    c.setFont("Helvetica", 11)
    c.setFillColor(C_MUTED)
    c.drawString(84, H * 0.34, f"Generated: {generated_at} UTC")

    # Right summary card
    c.setFillColor(C_NAVY)
    c.roundRect(360, 100, 540, 320, 12, stroke=0, fill=1)
    _draw_logo(c, 400, 360, size=26, dark=True)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 16)
    c.drawString(400, 315, "Weekly Threat Intelligence & Advisory Briefing")
    c.setFont("Helvetica", 11)
    c.setFillColor(colors.HexColor("#CBD5E1"))
    c.drawString(400, 285, "Actionable cyber threat intelligence, vulnerability prioritization,")
    c.drawString(400, 267, "and proactive defense guidance curated for your security operations.")
    c.setFillColor(colors.HexColor("#7DD3FC"))
    c.setFont("Helvetica-Bold", 11)
    c.drawString(400, 222, "Recommended Cadence: Weekly Review & Patch Prioritization")
    c.restoreState()


def _draw_table_slide(c, title, page_num, col_widths, headers, rows_data, header_bg=C_BLUE_DARK):
    _draw_chrome(c, title, page_num)
    data = [[Paragraph(escape(h), S_CELL_BOLD) for h in headers]] + rows_data
    tbl = Table(data, colWidths=col_widths, repeatRows=1)
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), header_bg),
        ("GRID", (0, 0), (-1, -1), 0.6, colors.HexColor("#64748B")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
    ]))
    _, th = tbl.wrapOn(c, W - 96, H - 110)
    tbl.drawOn(c, 48, H - 72 - th)


def build_advisory_pdf(path, db, industry="", since=None, until=None, include_exploits=True, max_advisories=40, ctx=None, ai_prompt="", use_ai=True):
    """Build a 16:9 Cyber Threat Advisory PDF for the chosen industry & 1-week window."""
    lo = since or ago(days=7)
    hi = until or iso()
    from .query import _industries_list
    selected_inds = _industries_list(industry)
    ai_info = {"provider": None, "industries": selected_inds, "executive_note": "", "priority_advisory_ids": [], "priority_cves": [], "custom_advisories": []}
    if use_ai and (ai_prompt or (ctx is not None and not ctx.config.offline)):
        try:
            from .ai_report import analyze_for_report
            ai_info = analyze_for_report(ctx, db, ai_prompt=ai_prompt, selected_inds=selected_inds, lo=lo, hi=hi)
            if ai_info.get("industries"):
                selected_inds = ai_info["industries"]
        except Exception:
            pass

    industry_label = ", ".join(INDUSTRY_MAP[k][0] for k in selected_inds)
    industry_param = ",".join(selected_inds)
    date_label = f"{_fmt_day(lo)} to {_fmt_day(hi)}"

    clause, params, _, _ = advisory_where({"since": lo, "until": hi, "industry": industry_param})
    adv_rows = db.query(
        f"SELECT id, source, title, url, summary, published, cve_ids FROM advisories WHERE {clause} "
        f"ORDER BY CASE WHEN source='cisa_advisories' THEN 0 WHEN source='grok' THEN 1 ELSE 2 END, published DESC LIMIT ?",
        [*params, max_advisories],
    )
    # Ensure industry-matched CISA advisories are prioritized even if published before the selected window
    cisa_clause, cisa_params, _, _ = advisory_where({"industry": industry_param})
    seen_adv = {r["id"] for r in adv_rows}
    cisa_extra = [
        r for r in db.query(
            f"SELECT id, source, title, url, summary, published, cve_ids FROM advisories "
            f"WHERE {cisa_clause} AND source='cisa_advisories' ORDER BY published DESC LIMIT 12",
            cisa_params,
        )
        if r["id"] not in seen_adv
    ]
    if cisa_extra:
        cisa_in_range = [r for r in adv_rows if r["source"] == "cisa_advisories"]
        others = [r for r in adv_rows if r["source"] != "cisa_advisories"]
        adv_rows = (cisa_in_range + cisa_extra + others)[:max_advisories]

    # Prioritize AI-selected advisories and prepend any AI-generated advisories
    ai_prio_set = set(ai_info.get("priority_advisory_ids") or [])
    if ai_prio_set:
        adv_rows = sorted(adv_rows, key=lambda r: 0 if r["id"] in ai_prio_set else 1)

    # Collect linked CVEs from advisories + AI priority CVEs + industry-matched CVEs
    linked_cve_ids = list(ai_info.get("priority_cves") or [])
    for a in adv_rows:
        a["label"] = label_for(a["source"])
        a["cves"] = [c for c in (a["cve_ids"] or "").split(",") if c]
        a["industries"] = classify_industries(a["title"], a["summary"])
        for cid in a["cves"]:
            if cid not in linked_cve_ids:
                linked_cve_ids.append(cid)

    if ai_info.get("custom_advisories"):
        for ca in ai_info["custom_advisories"]:
            for cid in ca.get("cves", []):
                if cid not in linked_cve_ids:
                    linked_cve_ids.append(cid)
        adv_rows = (ai_info["custom_advisories"] + adv_rows)[:max_advisories]

    cve_map = {}
    if linked_cve_ids:
        _, linked_cves = list_cves(db, ids=linked_cve_ids[:300], limit=300)
        for v in linked_cves:
            cve_map[v["cve_id"]] = v

    exploit_rows = []
    if include_exploits:
        # 1. CISA KEV (Must Patch) for the selected industry (range first, then overall top KEVs for industry)
        _, kev_range = list_cves(db, view="kev", since=lo, until=hi, industry=industry_param, sort="priority", limit=35)
        kev_all = []
        if len(kev_range) < 25:
            _, kev_all = list_cves(db, view="kev", industry=industry_param, sort="priority", limit=35)
        # 2. Critical (CVSS 9.0+) for the selected industry (range first, then recent 30d fallback)
        _, crit_range = list_cves(db, view="critical", since=lo, until=hi, industry=industry_param, sort="priority", limit=35)
        crit_fallback = []
        if len(crit_range) < 20:
            _, crit_fallback = list_cves(db, view="critical", days=30, industry=industry_param, sort="priority", limit=30)

        merged = {}
        for v in list(cve_map.values()) + kev_range + kev_all + crit_range + crit_fallback:
            merged[v["cve_id"]] = v

        exploit_rows = sorted(
            merged.values(),
            key=lambda x: (
                0 if x.get("kev_ransomware") else 1,
                0 if x.get("kev") else 1,
                x["priority"],
                -(x["epss"] or 0),
                -(x["cvss"] or 0),
            ),
        )[:50]

    # Collect related IOCs (linked to those CVEs first, then balanced across IP/Domain/URL/Hash with max 2 URLs per host)
    ioc_rows = []
    seen_iocs = set()
    host_counts = {}

    def _add_ioc(r, context_str):
        if r["id"] in seen_iocs:
            return False
        if r["type"] == "url":
            host = urlsplit(r["value"]).netloc.lower()
            if host and host_counts.get(host, 0) >= 2:
                return False
            if host:
                host_counts[host] = host_counts.get(host, 0) + 1
        seen_iocs.add(r["id"])
        ioc_rows.append({"value": r["value"], "type": r["type"], "context": context_str, "confidence": r["confidence"], "id": r["id"]})
        return True

    if cve_map:
        marks = ",".join("?" * len(cve_map))
        for r in db.query(
            f"SELECT DISTINCT i.id, i.type, i.value, i.confidence, i.tags, x.cve_id "
            f"FROM ioc_cves x JOIN iocs i ON i.id=x.ioc_id "
            f"WHERE x.cve_id IN ({marks}) AND i.is_fp=0 AND i.archived=0 "
            f"ORDER BY i.confidence DESC LIMIT 120",
            list(cve_map.keys()),
        ):
            _add_ioc(r, r["cve_id"])
            if len(ioc_rows) >= 42:
                break

    for ioc_type in ("ip", "domain", "url", "hash"):
        added_for_type = 0
        for r in db.query(
            "SELECT id, type, value, confidence, tags FROM iocs "
            "WHERE type=? AND is_fp=0 AND archived=0 AND last_seen>=? "
            "ORDER BY source_count DESC, confidence DESC, last_seen DESC, id DESC LIMIT 120",
            (ioc_type, lo),
        ):
            ctx_str = ", ".join(t for t in (r["tags"] or "").split(",") if t)[:60] or "Active Threat IOC"
            if _add_ioc(r, ctx_str):
                added_for_type += 1
            if added_for_type >= 14 or len(ioc_rows) >= 70:
                break

    # Attach source labels to IOCs
    if ioc_rows:
        marks = ",".join("?" * len(ioc_rows))
        src_map = {}
        for sr in db.query(f"SELECT ioc_id, source FROM ioc_sources WHERE ioc_id IN ({marks})", [r["id"] for r in ioc_rows]):
            src_map.setdefault(sr["ioc_id"], []).append(label_for(sr["source"]))
        for r in ioc_rows:
            r["sources"] = ", ".join(dict.fromkeys(src_map.get(r["id"], []))) or "TIP"

    # Build PDF
    c = canvas.Canvas(str(path), pagesize=(W, H))
    c.setTitle(f"Cyber Threat Advisory ({date_label})")

    # Page 1: Cover
    _draw_cover(c, date_label, industry_label)
    c.showPage()
    page_num = 2

    # Pages 2+: Table of Contents
    toc_items = ["Executive Summary"] + [a["title"] for a in adv_rows]
    if include_exploits and exploit_rows:
        toc_items.append(f"Related Exploits & Vulnerabilities ({len(exploit_rows)})")
    if ioc_rows:
        toc_items.append(f"Indicators of Compromise ({len(ioc_rows)})")
    toc_items.append("Closing Summary")

    per_toc = 22
    for idx in range(0, len(toc_items), per_toc):
        chunk = toc_items[idx: idx + per_toc]
        _draw_chrome(c, "Table Of Contents", page_num)
        c.saveState()
        c.setFillColor(colors.white)
        c.setStrokeColor(C_BORDER)
        c.setLineWidth(1.2)
        c.rect(72, 62, W - 144, H - 142, stroke=1, fill=1)
        c.restoreState()
        half = (len(chunk) + 1) // 2
        for col_i, col_items in enumerate((chunk[:half], chunk[half:])):
            x0 = 94 + col_i * 412
            y0 = H - 102
            for item in col_items:
                p = Paragraph(f"<b>&#10070;</b> {escape(_clean(item, 88))}", S_TOC)
                _, ph = p.wrapOn(c, 385, 36)
                if y0 - ph < 72:
                    break
                p.drawOn(c, x0, y0 - ph)
                y0 -= max(ph + 7, 22)
        c.showPage()
        page_num += 1

    # Executive Summary
    src_counts = {}
    ind_counts = {}
    for a in adv_rows:
        src_counts[a["label"]] = src_counts.get(a["label"], 0) + 1
        for k in a["industries"]:
            lbl = INDUSTRY_MAP[k][0]
            ind_counts[lbl] = ind_counts.get(lbl, 0) + 1

    kev_n = sum(1 for v in exploit_rows if v.get("kev"))
    p1_n = sum(1 for v in exploit_rows if v.get("priority") == "P1")
    recs = [v["kev_action"] for v in exploit_rows if v.get("kev_action")][:3]
    if not recs:
        recs = ["Review advisories in this briefing, prioritize patching for any KEV-listed CVEs, and ingest the listed IOCs into SIEM/EDR blocklists."]

    exec_rows = [
        [Paragraph("<b>Reporting Period</b>", S_CELL_BOLD), _p(f"{date_label} (Weekly Briefing)")],
        [Paragraph("<b>Target Sector</b>", S_CELL_BOLD), _p(industry_label or (", ".join(f"{k} ({v})" for k, v in sorted(ind_counts.items(), key=lambda x: -x[1])[:8]) or "All Sectors"))],
        [Paragraph("<b>Advisories</b>", S_CELL_BOLD), _p(f"{len(adv_rows)} advisories — " + (", ".join(f"{k} × {v}" for k, v in sorted(src_counts.items(), key=lambda x: -x[1])[:6]) or "None in range"))],
        [Paragraph("<b>Exploits & CVEs</b>", S_CELL_BOLD), _p(f"{len(exploit_rows)} tracked vulnerabilities ({kev_n} in CISA KEV, {p1_n} Priority P1)" if include_exploits else "Exploits section omitted")],
        [Paragraph("<b>Threat Intel IOC</b>", S_CELL_BOLD), _p(f"{len(ioc_rows)} high-confidence indicators included in this report")],
        [Paragraph("<b>Recommendations</b>", S_CELL_BOLD), _p(" | ".join(recs))],
    ]
    if ai_info.get("executive_note"):
        exec_rows.insert(2, [Paragraph(f"<b>AI Threat Brief ({escape((ai_info.get('provider') or 'AI').upper())})</b>", S_CELL_BOLD), _p(ai_info["executive_note"])])
    _draw_chrome(c, "Executive Summary", page_num)
    etbl = Table(exec_rows, colWidths=[185, W - 325])
    etbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), C_BLUE),
        ("BACKGROUND", (1, 0), (1, -1), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.8, C_TEXT),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 12),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
    ]))
    _, eth = etbl.wrapOn(c, W - 140, H - 140)
    etbl.drawOn(c, 70, H - 88 - eth)
    c.showPage()
    page_num += 1

    # Advisory Details (1 per slide)
    for a in adv_rows:
        _draw_chrome(c, "Advisory Details", page_num)
        # Amber title box
        c.saveState()
        c.setFillColor(C_AMBER_BG)
        c.rect(70, H - 118, W - 140, 44, stroke=0, fill=1)
        c.restoreState()
        tp = Paragraph(escape(_clean(a["title"], 150)), S_TITLE_BANNER)
        _, th = tp.wrapOn(c, W - 164, 40)
        tp.drawOn(c, 82, H - 78 - (40 - th) / 2 - th)

        y = H - 134
        inds = ", ".join(INDUSTRY_MAP[k][0] for k in a["industries"] if k in INDUSTRY_MAP) or "General"
        meta_p = Paragraph(
            f"<b>Source:</b> {escape(a['label'])} &nbsp;|&nbsp; <b>Published:</b> {escape(_fmt_day(a['published']))} &nbsp;|&nbsp; <b>Sectors:</b> {escape(inds)}",
            S_SMALL,
        )
        _, mh = meta_p.wrapOn(c, W - 140, 30)
        meta_p.drawOn(c, 70, y - mh)
        y -= mh + 8

        sum_text = _clean(a["summary"], 1400) or "No summary provided by the source feed."
        sp = Paragraph(f"<b>Summary:</b> {escape(sum_text)}", S_BODY)
        _, sh = sp.wrapOn(c, W - 140, 175)
        sp.drawOn(c, 70, y - sh)
        y -= sh + 8

        impact_text, rec_text = _impact_and_recommendation(a, cve_map, inds)
        if a.get("ai_impact"):
            impact_text = a["ai_impact"]
        if a.get("ai_recommendation"):
            rec_text = a["ai_recommendation"]
        ip = Paragraph(f"<b>Impact:</b> {escape(impact_text)}", S_SMALL)
        _, ih = ip.wrapOn(c, W - 140, 120)
        if y - ih >= 52:
            ip.drawOn(c, 70, y - ih)
            y -= ih + 6

        recp = Paragraph(f"<b>Recommendation:</b> {escape(rec_text)}", S_SMALL)
        _, rech = recp.wrapOn(c, W - 140, 120)
        if y - rech >= 52:
            recp.drawOn(c, 70, y - rech)
            y -= rech + 8

        if a["cves"] and y > 130:
            cve_lines = []
            for cid in a["cves"][:6]:
                v = cve_map.get(cid)
                if v:
                    kev_tag = " [CISA KEV]" if v.get("kev") else ""
                    cve_lines.append(f"• <b>{escape(cid)}</b> ({v['priority']}, CVSS {v.get('cvss') or '—'}){kev_tag}: {escape(_clean(v.get('kev_action') or v.get('description'), 140))}")
                else:
                    cve_lines.append(f"• <b>{escape(cid)}</b>")
            cp = Paragraph("<b>Linked CVEs &amp; Exploits:</b><br/>" + "<br/>".join(cve_lines), S_SMALL)
            _, ch = cp.wrapOn(c, W - 140, max(40, y - 75))
            if y - ch >= 62:
                cp.drawOn(c, 70, y - ch)
                y -= ch + 10

        if a.get("url"):
            u = escape(a["url"])
            rp = Paragraph(f'<b>Reference:</b> <a href="{u}" color="#2E659E"><u>{u}</u></a>', S_SMALL)
            _, rh = rp.wrapOn(c, W - 140, 30)
            rp.drawOn(c, 70, max(42, y - rh))

        c.showPage()
        page_num += 1

    # Related Exploits & Vulnerabilities
    if include_exploits and exploit_rows:
        per_page = 11
        for idx in range(0, len(exploit_rows), per_page):
            chunk = exploit_rows[idx: idx + per_page]
            rows_data = []
            for v in chunk:
                prod = _clean(" ".join(x for x in (v.get("vendor"), v.get("product")) if x), 42) or "—"
                score = f"CVSS {v['cvss'] or '—'} / EPSS {round(v['epss'] * 100, 1)}%" if v.get("epss") is not None else f"CVSS {v.get('cvss') or '—'}"
                kev = "KEV (Ransomware)" if v.get("kev_ransomware") else ("CISA KEV (Must Patch)" if v.get("kev") else "Critical (CVSS 9+)")
                act = _clean(v.get("kev_action") or v.get("description"), 95) or "Apply vendor security update."
                rows_data.append([_p(v["cve_id"], S_CELL), _p(v["priority"], S_CELL), _p(prod, S_CELL), _p(score, S_CELL), _p(kev, S_CELL), _p(act, S_CELL)])
            _draw_table_slide(
                c, "Related Exploits & Vulnerabilities", page_num,
                [105, 50, 145, 115, 95, W - 606],
                ["CVE", "Pri", "Product", "CVSS / EPSS", "Status", "Required Action / Summary"],
                rows_data,
            )
            c.showPage()
            page_num += 1

    # Indicators of Compromise
    if ioc_rows:
        per_page = 14
        type_names = {"ip": "IP Address", "domain": "Domain", "url": "URL", "hash": "File Hash"}
        for idx in range(0, len(ioc_rows), per_page):
            chunk = ioc_rows[idx: idx + per_page]
            rows_data = [
                [_p(_defang_ioc(r["value"], r["type"]), S_CELL), _p(type_names.get(r["type"], r["type"]), S_CELL),
                 _p(_clean(r["context"], 55), S_CELL), _p(_clean(r["sources"], 40), S_CELL)]
                for r in chunk
            ]
            _draw_table_slide(
                c, "Indicators of Compromise", page_num,
                [310, 85, 295, W - 786],
                ["IOC", "Type", "Context / Linked CVE", "Source"],
                rows_data,
            )
            c.showPage()
            page_num += 1

    # Closing slide
    _draw_thank_you(c, page_num, iso()[:16].replace("T", " "))
    c.showPage()
    c.save()
    return len(adv_rows) + len(exploit_rows) + len(ioc_rows)
