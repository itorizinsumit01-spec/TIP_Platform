"""False-positive management: allowlist patterns and analyst FP marks."""
import fnmatch
import ipaddress

from . import scoring
from .util import iso


def _match(pattern, ioc_type, value, host):
    pattern = pattern.strip().lower()
    if "/" in pattern and ioc_type == "ip":
        try:
            return ipaddress.ip_address(value) in ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            return False
    candidates = [value.lower()] + ([host.lower()] if host else [])
    if pattern.startswith("*."):
        return any(c == pattern[2:] or c.endswith(pattern[1:]) for c in candidates)
    return any(fnmatch.fnmatchcase(c, pattern) for c in candidates)


def validate_pattern(pattern):
    pattern = pattern.strip().lower()
    if not pattern or len(pattern) > 255 or any(c.isspace() for c in pattern):
        raise ValueError("pattern must be a single value, domain (*.example.com) or CIDR")
    if pattern in ("*", "*.*", "0.0.0.0/0", "::/0"):
        raise ValueError("pattern is too broad")
    if "/" in pattern:
        net = ipaddress.ip_network(pattern, strict=False)
        if net.prefixlen < (8 if net.version == 4 else 32):
            raise ValueError("network is too broad (minimum /8 for IPv4)")
    return pattern


def apply_allowlist(ctx, since=None):
    """Flag matching indicators as false positives. `since` limits work to recent rows."""
    patterns = [r["pattern"] for r in ctx.db.query("SELECT pattern FROM allowlist")]
    if not patterns:
        return 0
    sql, params = "SELECT id, type, value, host FROM iocs WHERE is_fp=0", []
    if since:
        sql, params = sql + " AND created>=?", [since]
    hits = [r["id"] for r in ctx.db.query(sql, params)
            if any(_match(p, r["type"], r["value"], r["host"]) for p in patterns)]
    if hits:
        mark_fp(ctx, hits, True, "allowlisted")
    return len(hits)


def mark_fp(ctx, ids, fp, reason=""):
    with ctx.db.tx():
        for start in range(0, len(ids), 800):
            batch = ids[start:start + 800]
            marks = ",".join("?" * len(batch))
            ctx.db.execute(
                f"UPDATE iocs SET is_fp=?, fp_reason=?, blocklisted=CASE WHEN ?=1 THEN 0 ELSE blocklisted END "
                f"WHERE id IN ({marks})", [int(fp), reason[:200] if fp else None, int(fp), *batch])
            scoring.rescore(ctx.db, batch)
    return len(ids)
