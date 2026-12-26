"""xAI Grok: high-priority curated threat advisories and exploits by industry."""
import hashlib
import json
import re

from ..http import FetchError
from ..normalize import clean_text, extract_cves
from ..util import iso
from .base import Result, parse_time
from .rss import FeedCollector


def _extract_json_array(text):
    s = (text or "").strip()
    m = re.search(r"```(?:json)?\s*(\[.*?\])\s*```", s, re.DOTALL)
    if m:
        s = m.group(1)
    else:
        start, end = s.find("["), s.rfind("]")
        if start != -1 and end > start:
            s = s[start: end + 1]
    data = json.loads(s)
    return data if isinstance(data, list) else []


def _extract_response_text(body):
    parts = []
    for item in body.get("output") or []:
        if not isinstance(item, dict):
            continue
        for block in item.get("content") or []:
            if isinstance(block, dict) and block.get("text"):
                parts.append(block["text"])
    if parts:
        return "\n".join(parts)
    if body.get("output_text"):
        return body["output_text"]
    return (((body.get("choices") or [{}])[0]).get("message") or {}).get("content", "")


class Grok(FeedCollector):
    name = "grok"
    label = "xAI Grok"
    category = "Advisory"
    interval = 720
    weight = 95
    requires_key = "XAI_API_KEY"
    default_url = "https://api.x.ai/v1/responses"

    def fetch_industry(self, industry="", count=12):
        from ..query import INDUSTRY_MAP, _industries_list
        key = self.key()
        if not key or self.ctx.config.offline:
            return []
        selected = _industries_list(industry)
        ind_labels = [INDUSTRY_MAP[k][0] for k in selected]
        ind_label = ", ".join(ind_labels) if ind_labels else "all major enterprise industries (Finance, Healthcare, Energy/ICS, Government, Tech/Cloud, Telecom, Retail)"
        prompt = (
            f"Search the web for the top {count} most critical cybersecurity threat advisories, active ransomware campaigns, "
            f"and actively exploited vulnerabilities (CVEs) from the last 7 days affecting {ind_label}. "
            f"Return ONLY a JSON array (no extra text) where each object has: "
            f'"title" (string), "summary" (4-5 detailed sentences covering the threat, technical mechanism, impact, and mitigation), '
            f'"cves" (array of CVE IDs like "CVE-2026-12345"), "url" (source URL), and "published" (YYYY-MM-DD).'
        )
        headers = {
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        payload = {
            "model": "grok-4.7",
            "input": [
                {"role": "system", "content": "You are a SOC threat intelligence analyst. Output valid JSON arrays only."},
                {"role": "user", "content": prompt},
            ],
            "tools": [{"type": "web_search"}],
            "temperature": 0.1,
        }
        raw = self.http.get(self.url, headers=headers, method="POST", data=json.dumps(payload))
        body = json.loads(raw.decode("utf-8", errors="replace"))
        content = _extract_response_text(body)
        citations = body.get("citations") or []
        raw_items = _extract_json_array(content)
        now_iso = iso()
        entries = []
        for idx, item in enumerate(raw_items[:15]):
            if not isinstance(item, dict):
                continue
            title = clean_text(item.get("title"), 300)
            if not title:
                continue
            summary = clean_text(item.get("summary"), 1500)
            if len(ind_labels) == 1 and ind_labels[0].lower() not in f"{title} {summary}".lower():
                summary = f"[{ind_labels[0]}] {summary}" if summary else ind_labels[0]
            url = item.get("url") or (citations[idx] if idx < len(citations) else "")
            if url and not str(url).startswith(("http://", "https://")):
                url = ""
            cves = list(dict.fromkeys(
                [c.upper() for c in (item.get("cves") or []) if re.fullmatch(r"CVE-\d{4}-\d{4,7}", str(c).strip(), re.I)]
                + extract_cves(title, summary)
            ))
            pub = parse_time(item.get("published")) or now_iso
            guid = "grok:" + hashlib.sha256((url or title).lower().encode("utf-8")).hexdigest()[:24]
            entries.append({
                "guid": guid,
                "title": title,
                "url": url or None,
                "summary": summary,
                "published": pub,
                "cves": cves,
            })
        return entries

    def run(self, state):
        if self.ctx.config.offline:
            return Result()
        entries = self.fetch_industry("", count=15)
        if not entries:
            raise ValueError("Grok returned no advisories")
        return self.store_entries(entries)
