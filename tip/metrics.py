"""Prometheus exposition for collector and platform health."""
from .collectors import REGISTRY
from .runner import health
from .util import iso

HEALTH_VALUE = {"green": 2, "yellow": 1, "red": 0, "grey": -1}


def esc(v):
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def render(ctx):
    db, out = ctx.db, []

    def metric(name, kind, help_text, samples):
        out.append(f"# HELP {name} {help_text}\n# TYPE {name} {kind}")
        out.extend(f"{name}{labels} {value}" for labels, value in samples)

    states = {r["name"]: r for r in db.query("SELECT * FROM source_state")}
    from datetime import datetime
    now_ts = datetime.fromisoformat(iso().replace("Z", "+00:00")).timestamp()

    def ts(text):
        return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp() if text else 0

    stats = {r["source"]: r for r in db.query(
        "SELECT source, COUNT(*) AS runs, SUM(ok) AS ok, AVG(duration_ms) AS ms FROM collector_runs GROUP BY source")}
    metric("tip_collector_health", "gauge", "2=green 1=yellow 0=red -1=disabled",
           [(f'{{source="{n}"}}', HEALTH_VALUE[health(s, REGISTRY[n], ctx)[0]]) for n, s in states.items() if n in REGISTRY])
    metric("tip_collector_last_success_age_seconds", "gauge", "Seconds since the last successful run (data freshness)",
           [(f'{{source="{n}"}}', int(now_ts - ts(s["last_success"])) if s["last_success"] else -1) for n, s in states.items()])
    metric("tip_collector_consecutive_failures", "gauge", "Failures since the last success",
           [(f'{{source="{n}"}}', s["consecutive_failures"]) for n, s in states.items()])
    metric("tip_collector_success_ratio", "gauge", "Successful runs / runs in the last 30 days",
           [(f'{{source="{n}"}}', round((r["ok"] or 0) / r["runs"], 4)) for n, r in stats.items()])
    metric("tip_collector_run_duration_ms_avg", "gauge", "Mean run latency",
           [(f'{{source="{n}"}}', int(r["ms"] or 0)) for n, r in stats.items()])
    metric("tip_iocs_total", "gauge", "Indicators held by type",
           [(f'{{type="{esc(r["type"])}"}}', r["n"]) for r in db.query(
               "SELECT type, COUNT(*) AS n FROM iocs WHERE archived=0 GROUP BY type")])
    metric("tip_iocs_created_24h", "gauge", "Indicators first ingested in the last 24h",
           [("", db.scalar("SELECT COUNT(*) FROM iocs WHERE created>=?", (iso_ago(24),)))])
    metric("tip_kev_total", "gauge", "CISA KEV entries", [("", db.scalar("SELECT COUNT(*) FROM cves WHERE kev=1"))])
    metric("tip_critical_cves_total", "gauge", "CVEs with CVSS >= 9.0",
           [("", db.scalar("SELECT COUNT(*) FROM cves WHERE cvss>=9.0"))])
    metric("tip_database_size_bytes", "gauge", "Database size", [("", db.size_bytes())])
    free = _disk_free(ctx)
    metric("tip_data_disk_free_bytes", "gauge", "Free space on the data volume", [("", free[0])])
    metric("tip_data_disk_used_bytes", "gauge", "Used space on the data volume", [("", free[1])])
    return "\n".join(out) + "\n"


def iso_ago(hours):
    from .util import ago
    return ago(hours=hours)


def _disk_free(ctx):
    import shutil
    usage = shutil.disk_usage(ctx.config.data_dir)
    return usage.free, usage.used
