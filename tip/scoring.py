"""Confidence and severity scoring.

score = strongest source weight (scaled by that source's false-positive record)
        + 12 per additional independent source
        + 10 if linked to a CISA KEV vulnerability
        - age penalty
Analyst false positives force the score to 0.
"""
from .util import ago, chunks


def severity(score):
    if score >= 90:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 50:
        return "medium"
    return "low"


def source_reliability(db):
    """Feedback loop: sources that produce false positives lose weight (max -40%)."""
    rows = db.query(
        "SELECT s.source, COUNT(*) AS total, "
        "SUM(CASE WHEN i.is_fp=1 AND COALESCE(i.fp_reason, '')<>'allowlisted' THEN 1 ELSE 0 END) AS fp FROM ioc_sources s "
        "JOIN iocs i ON i.id=s.ioc_id GROUP BY s.source")
    return {r["source"]: 1 - min(0.4, 4 * (r["fp"] or 0) / max(r["total"], 50)) for r in rows}


def compute(sources, last_seen, kev_linked, is_fp, reliability, ioc_type):
    if is_fp or not sources:
        return 0
    weights = [w * reliability.get(name, 1.0) for name, w in sources]
    score = max(weights) + 12 * (len(weights) - 1) + (10 if kev_linked else 0)
    if ioc_type != "hash":          # a malicious file stays malicious; infrastructure moves
        if last_seen < ago(days=30):
            score -= 25
        elif last_seen < ago(days=7):
            score -= 10
    return max(0, min(100, int(round(score))))


def rescore(db, ids, reliability=None):
    if reliability is None:
        reliability = source_reliability(db)
    for batch in chunks(list(ids), 800):
        marks = ",".join("?" * len(batch))
        sources = {}
        for r in db.query(f"SELECT ioc_id, source, weight FROM ioc_sources WHERE ioc_id IN ({marks})", batch):
            sources.setdefault(r["ioc_id"], []).append((r["source"], r["weight"]))
        kev = {r["ioc_id"] for r in db.query(
            f"SELECT DISTINCT x.ioc_id FROM ioc_cves x JOIN cves c ON c.cve_id=x.cve_id "
            f"WHERE c.kev=1 AND x.ioc_id IN ({marks})", batch)}
        updates = []
        for r in db.query(f"SELECT id, type, last_seen, is_fp FROM iocs WHERE id IN ({marks})", batch):
            own = sources.get(r["id"], [])
            score = compute(own, r["last_seen"], r["id"] in kev, r["is_fp"], reliability, r["type"])
            updates.append((score, severity(score), len(own), r["id"]))
        db.executemany("UPDATE iocs SET confidence=?, severity=?, source_count=? WHERE id=?", updates)


def rescore_all(db):
    reliability = source_reliability(db)
    last = 0
    while True:
        ids = [r["id"] for r in db.query(
            "SELECT id FROM iocs WHERE id>? AND archived=0 ORDER BY id LIMIT 5000", (last,))]
        if not ids:
            return
        with db.tx():
            rescore(db, ids, reliability)
        last = ids[-1]
