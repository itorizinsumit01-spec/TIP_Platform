"""AI-assisted industry detection and advisory/vulnerability curation for PDF reports."""
import json
import re

import requests

from .normalize import clean_text, extract_cves
from .query import INDUSTRY_MAP, advisory_where, classify_industries, list_cves
from .util import iso


def _extract_json_obj(text):
    s = (text or "").strip()
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", s, re.DOTALL)
    if m:
        s = m.group(1)
    else:
        start, end = s.find("{"), s.rfind("}")
        if start != -1 and end > start:
            s = s[start: end + 1]
    data = json.loads(s)
    return data if isinstance(data, dict) else {}


def _call_ai(ctx, system_prompt, user_prompt, timeout=35):
    """Call whichever AI key is configured (Gemini, OpenAI, or xAI Grok). Returns (provider, text) or (None, '')."""
    if ctx is None or ctx.config.offline:
        return None, ""

    # 1. Google Gemini
    gemini_key = ctx.api_key("GEMINI_API_KEY")
    if gemini_key:
        try:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={gemini_key}"
            payload = {
                "system_instruction": {"parts": [{"text": system_prompt}]},
                "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                "generationConfig": {"temperature": 0.15, "responseMimeType": "application/json"},
            }
            r = requests.post(url, json=payload, timeout=timeout)
            if r.status_code < 400:
                parts = (((r.json().get("candidates") or [{}])[0]).get("content") or {}).get("parts") or []
                txt = "\n".join(p.get("text", "") for p in parts if isinstance(p, dict))
                if txt.strip():
                    return "gemini", txt
        except Exception:
            pass

    # 2. OpenAI
    openai_key = ctx.api_key("OPENAI_API_KEY")
    if openai_key:
        try:
            r = requests.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {openai_key}", "Content-Type": "application/json"},
                json={
                    "model": "gpt-4o-mini",
                    "messages": [{"role": "system", "content": system_prompt}, {"role": "user", "content": user_prompt}],
                    "temperature": 0.15,
                    "response_format": {"type": "json_object"},
                },
                timeout=timeout,
            )
            if r.status_code < 400:
                txt = (((r.json().get("choices") or [{}])[0]).get("message") or {}).get("content", "")
                if txt.strip():
                    return "openai", txt
        except Exception:
            pass

    # 3. xAI Grok
    xai_key = ctx.api_key("XAI_API_KEY")
    if xai_key:
        try:
            r = requests.post(
                "https://api.x.ai/v1/responses",
                headers={"Authorization": f"Bearer {xai_key}", "Content-Type": "application/json"},
                json={
                    "model": "grok-4.7",
                    "input": [{"role": "system", "content": system_prompt}, {"role": "user", "content": user_prompt}],
                    "tools": [{"type": "web_search"}],
                    "temperature": 0.15,
                },
                timeout=timeout,
            )
            if r.status_code < 400:
                body = r.json()
                parts = []
                for item in body.get("output") or []:
                    if isinstance(item, dict):
                        for block in item.get("content") or []:
                            if isinstance(block, dict) and block.get("text"):
                                parts.append(block["text"])
                txt = "\n".join(parts) or body.get("output_text", "")
                if txt.strip():
                    return "grok", txt
        except Exception:
            pass

    return None, ""


def detect_industries_local(prompt_text):
    """Fallback keyword-based industry detection when no AI key is available."""
    if not prompt_text:
        return []
    return classify_industries(prompt_text)


def analyze_for_report(ctx, db, ai_prompt="", selected_inds=None, lo=None, hi=None):
    """Use AI model (with local fallback) to detect industry type(s) and curate related advisories & CVEs."""
    selected_inds = list(selected_inds or [])
    ai_prompt = clean_text(ai_prompt, 500)

    # Local fallback detection first
    detected = list(dict.fromkeys(selected_inds + detect_industries_local(ai_prompt)))

    # Gather candidate advisories & KEV/Critical CVEs from DB for AI context
    ind_param = ",".join(detected)
    clause, params, _, _ = advisory_where({"since": lo, "until": hi, "industry": ind_param})
    cand_adv = db.query(
        f"SELECT id, source, title, summary, cve_ids FROM advisories WHERE {clause} ORDER BY published DESC LIMIT 25",
        params,
    )
    _, cand_cves = list_cves(db, view="both", industry=ind_param, sort="priority", limit=30)

    ind_catalog = "\n".join(f"- {k}: {v[0]}" for k, v in INDUSTRY_MAP.items())
    adv_brief = "\n".join(f"[{r['id']}] {clean_text(r['title'], 120)} (CVEs: {r['cve_ids'] or 'none'})" for r in cand_adv[:20])
    cve_brief = "\n".join(
        f"{v['cve_id']} (CVSS {v.get('cvss') or '?'}, KEV={bool(v.get('kev'))}, {v.get('vendor') or ''} {v.get('product') or ''})"
        for v in cand_cves[:25]
    )

    system_prompt = (
        "You are a Principal SOC Threat Intelligence Analyst. "
        "Given an organization/threat focus and current threat data, identify the matching industry IDs and curate "
        "the most relevant advisories and CVEs. Return ONLY valid JSON."
    )
    user_prompt = (
        f"User focus / organization description: {ai_prompt or 'General enterprise threat briefing'}\n"
        f"Pre-selected industries: {', '.join(selected_inds) or 'None (auto-detect)'}\n\n"
        f"Valid industry IDs:\n{ind_catalog}\n\n"
        f"Recent Advisories in DB:\n{adv_brief or 'None'}\n\n"
        f"Top KEV/Critical CVEs in DB:\n{cve_brief or 'None'}\n\n"
        f"Return a JSON object with:\n"
        f'- "industries": array of 1-3 matching industry IDs from the valid list above\n'
        f'- "executive_note": 2-3 sentence tailored threat summary for this industry/focus\n'
        f'- "priority_advisory_ids": array of up to 10 matching advisory integer IDs from the DB list above\n'
        f'- "priority_cves": array of up to 15 relevant CVE IDs (e.g. "CVE-2026-1234")\n'
        f'- "custom_advisories": array of up to 3 additional critical advisories if needed, each with '
        f'"title", "summary" (3-4 sentences), "impact" (2-3 sentences), "recommendation" (2-3 sentences), "cves" (array)'
    )

    provider, raw_text = _call_ai(ctx, system_prompt, user_prompt)
    if not provider:
        return {
            "provider": None,
            "industries": detected,
            "executive_note": "",
            "priority_advisory_ids": [],
            "priority_cves": [],
            "custom_advisories": [],
        }

    try:
        data = _extract_json_obj(raw_text)
    except Exception:
        return {
            "provider": provider,
            "industries": detected,
            "executive_note": "",
            "priority_advisory_ids": [],
            "priority_cves": [],
            "custom_advisories": [],
        }

    ai_inds = [k for k in (data.get("industries") or []) if k in INDUSTRY_MAP]
    merged_inds = list(dict.fromkeys(selected_inds + ai_inds)) or detected

    adv_ids = []
    for aid in data.get("priority_advisory_ids") or []:
        try:
            adv_ids.append(int(aid))
        except (TypeError, ValueError):
            pass

    cves = list(dict.fromkeys(
        c.upper() for c in (data.get("priority_cves") or [])
        if re.fullmatch(r"CVE-\d{4}-\d{4,7}", str(c).strip(), re.I)
    ))

    custom = []
    now_iso = iso()
    for item in (data.get("custom_advisories") or [])[:3]:
        if not isinstance(item, dict):
            continue
        title = clean_text(item.get("title"), 250)
        if not title:
            continue
        summary = clean_text(item.get("summary"), 1400)
        impact = clean_text(item.get("impact"), 800)
        rec = clean_text(item.get("recommendation"), 800)
        item_cves = list(dict.fromkeys(
            [c.upper() for c in (item.get("cves") or []) if re.fullmatch(r"CVE-\d{4}-\d{4,7}", str(c).strip(), re.I)]
            + extract_cves(title, summary)
        ))
        custom.append({
            "id": f"ai-{len(custom)+1}",
            "source": provider,
            "label": f"AI Analyst ({provider.upper()})",
            "title": title,
            "url": None,
            "summary": summary,
            "ai_impact": impact,
            "ai_recommendation": rec,
            "published": now_iso,
            "cves": item_cves,
            "cve_ids": ",".join(item_cves),
            "industries": merged_inds or classify_industries(title, summary),
        })

    return {
        "provider": provider,
        "industries": merged_inds,
        "executive_note": clean_text(data.get("executive_note"), 600),
        "priority_advisory_ids": adv_ids,
        "priority_cves": cves,
        "custom_advisories": custom,
    }
