"""Periodic housekeeping: alerts, integrations, scheduled reports, retention, backups."""
import gzip
import json
import logging
import os
import shutil
import sqlite3
import subprocess
from datetime import timedelta
from urllib.parse import unquote, urlsplit, urlunsplit

from . import alerts, exports, integrations, scoring
from .util import ago, iso, now

log = logging.getLogger("tip.maintenance")


def next_run(frequency, hour, after=None):
    after = after or now()
    nxt = after.replace(hour=hour, minute=0, second=0, microsecond=0)
    step = {"hourly": timedelta(hours=1), "daily": timedelta(days=1), "weekly": timedelta(days=7)}[frequency]
    if frequency == "hourly":
        nxt = after.replace(minute=0, second=0, microsecond=0) + step
    while nxt <= after:
        nxt += step
    return iso(nxt)


def run_schedules(ctx):
    for sched in ctx.db.query("SELECT * FROM schedules WHERE enabled=1 AND next_run<=?", (iso(),)):
        try:
            filters = json.loads(sched["filters"])
            path, _, count = exports.build(ctx, sched["kind"], sched["format"], filters,
                                           layout=filters.get("layout", "columns"), user=f"schedule:{sched['name']}")
            ctx.db.execute("INSERT INTO export_files(filename, format, kind, items, created, created_by, stored) "
                           "VALUES(?,?,?,?,?,?,1)", (path.name, sched["format"], sched["kind"], count, iso(),
                                                     f"schedule:{sched['name']}"))
            ctx.audit(f"schedule:{sched['name']}", "export_scheduled", path.name, f"{count} items")
            if sched["channel_id"]:
                channel = ctx.db.one("SELECT * FROM channels WHERE id=?", (sched["channel_id"],))
                if channel:
                    alerts.send(channel, ctx.box.open(channel["config"]), f"[TIP] Scheduled report: {sched['name']}",
                                [f"{count} items exported: {path.name}", f"Download: {ctx.config.base_url}/#/exports"],
                                {"event": "report", "file": path.name, "items": count})
        except Exception as exc:
            log.exception("scheduled export failed")
            ctx.db.execute("INSERT INTO delivery_log(at, target, event, items, ok, error) VALUES(?,?,?,?,?,?)",
                           (iso(), f"schedule:{sched['name']}", "report", 0, 0, str(exc)[:300]))
        ctx.db.execute("UPDATE schedules SET last_run=?, next_run=? WHERE id=?",
                       (iso(), next_run(sched["frequency"], sched["hour"]), sched["id"]))


def retention(ctx):
    """Archive indicators not seen for `retention_days`; purge old archives to a compressed file."""
    db = ctx.db
    keep_days, purge_days = ctx.setting("retention_days"), ctx.setting("purge_days")
    archived = db.execute(
        "UPDATE iocs SET archived=1 WHERE archived=0 AND blocklisted=0 AND last_seen<?", (ago(days=keep_days),))
    purged = 0
    old = db.query("SELECT id FROM iocs WHERE archived=1 AND last_seen<? LIMIT 20000", (ago(days=purge_days),))
    if old:
        ids = [r["id"] for r in old]
        folder = ctx.config.data_dir / "archive"
        with gzip.open(folder / f"iocs-{now().strftime('%Y%m%d')}.jsonl.gz", "at", encoding="utf-8") as fh:
            for start in range(0, len(ids), 800):
                batch = ids[start:start + 800]
                marks = ",".join("?" * len(batch))
                rows = db.query(f"SELECT * FROM iocs WHERE id IN ({marks})", batch)
                from .query import attach_details
                for row in attach_details(db, rows):
                    fh.write(json.dumps(row, default=str) + "\n")
        with db.tx():
            for start in range(0, len(ids), 800):
                batch = ids[start:start + 800]
                marks = ",".join("?" * len(batch))
                for table, col in (("ioc_sources", "ioc_id"), ("ioc_cves", "ioc_id"), ("iocs", "id")):
                    db.execute(f"DELETE FROM {table} WHERE {col} IN ({marks})", batch)
        purged = len(ids)
    db.execute("UPDATE raw_fetches SET body=NULL WHERE body IS NOT NULL AND fetched_at<?",
               (ago(days=ctx.setting("raw_retention_days")),))
    db.execute("DELETE FROM collector_runs WHERE started<?", (ago(days=30),))
    db.execute("DELETE FROM delivery_log WHERE at<?", (ago(days=30),))
    db.execute("DELETE FROM advisories WHERE published<?", (ago(days=max(keep_days, 180)),))
    for f in (ctx.config.data_dir / "exports").glob("*"):
        if f.stat().st_mtime < (now() - timedelta(days=14)).timestamp():
            f.unlink(missing_ok=True)
            db.execute("DELETE FROM export_files WHERE filename=?", (f.name,))
    return {"archived": archived, "purged": purged}


def backup(ctx):
    """Daily snapshot. SQLite uses the online backup API; PostgreSQL uses pg_dump."""
    folder = ctx.config.data_dir / "backups"
    stamp = now().strftime("%Y%m%d-%H%M%S")
    if ctx.db.is_pg:
        target = folder / f"tip-{stamp}.sql.gz"
        # keep the password out of the process list: pass it through the environment instead
        parts = urlsplit(ctx.config.database_url)
        env = dict(os.environ, **({"PGPASSWORD": unquote(parts.password)} if parts.password else {}))
        bare = urlunsplit((parts.scheme, parts.hostname + (f":{parts.port}" if parts.port else ""), parts.path, parts.query, ""))
        if parts.username:
            bare = bare.replace("://", f"://{parts.username}@", 1)
        dump = subprocess.run(["pg_dump", "--no-owner", bare], capture_output=True, timeout=3600, env=env)
        if dump.returncode:
            raise RuntimeError("pg_dump failed: " + dump.stderr.decode()[:300])
        with gzip.open(target, "wb") as fh:
            fh.write(dump.stdout)
    else:
        target = folder / f"tip-{stamp}.db.gz"
        tmp = folder / f"tip-{stamp}.tmp"
        src = sqlite3.connect(ctx.config.database_url[len("sqlite:///"):])
        dst = sqlite3.connect(tmp)
        with dst:
            src.backup(dst)
        src.close()
        dst.close()
        with open(tmp, "rb") as fi, gzip.open(target, "wb") as fo:
            shutil.copyfileobj(fi, fo)
        tmp.unlink()
    target.chmod(0o600)
    keep = ctx.setting("backup_keep")
    for old in sorted(folder.glob("tip-*"))[:-keep]:
        old.unlink()
    ctx.audit("system", "backup", target.name)
    return target


def _due(ctx, key, hours):
    last = ctx.setting(key)
    if last and last > ago(hours=hours):
        return False
    ctx.set_setting(key, iso())
    return True


def maintenance_tick(ctx):
    for name, fn in (("alerts", alerts.dispatch), ("integrations", integrations.run_all),
                     ("schedules", run_schedules)):
        try:
            fn(ctx)
        except Exception:
            log.exception("maintenance step failed: %s", name)
    for key, hours, fn in (("_last_retention", 24, retention), ("_last_backup", 24, backup),
                           ("_last_rescore", 6, lambda c: scoring.rescore_all(c.db))):
        try:
            if _due(ctx, key, hours):
                fn(ctx)
        except Exception:
            log.exception("maintenance step failed: %s", key)
