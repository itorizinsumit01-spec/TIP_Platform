"""Scheduling, execution and health of collectors."""
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from . import scoring
from .collectors import REGISTRY
from .http import Fetcher
from .util import ago, iso, now

log = logging.getLogger("tip.runner")
STALE_LOCK_MINUTES = 45


def seed_sources(ctx):
    for cls in REGISTRY.values():
        enabled = int(getattr(cls, "enabled_by_default", True))
        ctx.db.execute(
            "INSERT INTO source_state(name, enabled, interval_minutes, next_run) VALUES(?,?,?,?) "
            "ON CONFLICT(name) DO NOTHING", (cls.name, enabled, cls.interval, iso()))


def health(row, cls, ctx):
    """green / yellow / red / grey plus a short human reason."""
    if not row["enabled"]:
        return "grey", "disabled"
    if cls.requires_key and not ctx.api_key(cls.requires_key):
        return "yellow", f"needs {cls.requires_key} (free key); not collecting"
    interval = row["interval_minutes"]
    if row["consecutive_failures"] >= 3:
        return "red", f"{row['consecutive_failures']} consecutive failures: {row['last_error']}"
    if not row["last_success"]:
        if row["last_run"]:
            return "yellow", f"never succeeded: {row['last_error']}"
        return "yellow", "waiting for first run"
    age_min = (now() - _dt(row["last_success"])).total_seconds() / 60
    if age_min > max(interval * 6, 120):
        return "red", f"no successful run for {int(age_min)} min"
    if row["consecutive_failures"] or age_min > interval * 3:
        return "yellow", f"degraded: {row['last_error'] or 'late'}"
    if cls.stale_after_days and row["data_updated_at"] and row["data_updated_at"] < ago(days=cls.stale_after_days):
        return "yellow", f"source data not updated since {row['data_updated_at'][:10]} (upstream may be frozen)"
    return "green", "ok"


def _dt(text):
    from datetime import datetime
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def relink_kev(ctx):
    """IOCs tied to a KEV vulnerability gain confidence."""
    ids = [r["ioc_id"] for r in ctx.db.query(
        "SELECT DISTINCT x.ioc_id FROM ioc_cves x JOIN cves c ON c.cve_id=x.cve_id WHERE c.kev=1")]
    if ids:
        with ctx.db.tx():
            scoring.rescore(ctx.db, ids)


def run_source(ctx, name, fetcher_factory=None):
    cls = REGISTRY[name]
    db = ctx.db
    claimed = db.execute(
        "UPDATE source_state SET running_since=? WHERE name=? AND (running_since IS NULL OR running_since<?)",
        (iso(), name, ago(minutes=STALE_LOCK_MINUTES)))
    if not claimed:
        return None
    started, t0 = iso(), time.monotonic()
    row = db.one("SELECT * FROM source_state WHERE name=?", (name,))
    state = {"cursor": row["cursor"]}
    ok, error, result = True, None, None
    try:
        if cls.requires_key and not ctx.api_key(cls.requires_key):
            raise _NeedsKey(cls.requires_key)
        fetcher = fetcher_factory(ctx, name) if fetcher_factory else Fetcher(
            ctx, name, min_interval=cls.min_interval)
        result = cls(ctx, fetcher).run(state)
        from .allowlist import apply_allowlist
        apply_allowlist(ctx, since=started)
        if name in ("cisa_kev", "nvd"):
            relink_kev(ctx)
    except _NeedsKey as exc:
        ok, error = None, f"needs {exc} (free key)"
    except Exception as exc:
        ok, error = False, f"{type(exc).__name__}: {exc}"[:900]
        log.warning("collector failed", extra={"ctx": {"source": name, "error": error}})
    ms = int((time.monotonic() - t0) * 1000)
    finished = iso()
    interval = row["interval_minutes"]
    # back off after failures, never beyond 6 hours
    failures = row["consecutive_failures"] + (1 if ok is False else 0)
    delay = interval if ok is not False else min(max(interval, 5) * (2 ** min(failures, 4)), 360)
    with db.tx():
        if ok:
            db.execute(
                "UPDATE source_state SET running_since=NULL, last_run=?, last_success=?, last_error=NULL, "
                "consecutive_failures=0, last_count=?, last_new=?, next_run=?, cursor=?, "
                "data_updated_at=COALESCE(?, data_updated_at) WHERE name=?",
                (finished, finished, result.fetched, result.created, iso(now() + timedelta(minutes=delay)),
                 state.get("cursor"), result.data_updated_at, name))
        else:
            db.execute(
                "UPDATE source_state SET running_since=NULL, last_run=?, last_error=?, "
                "consecutive_failures=?, next_run=? WHERE name=?",
                (finished, error, failures if ok is False else 0,
                 iso(now() + timedelta(minutes=delay)), name))
        if ok is not None:
            db.execute(
                "INSERT INTO collector_runs(source, started, ok, fetched, created, duration_ms, error) "
                "VALUES(?,?,?,?,?,?,?)",
                (name, started, int(bool(ok)), getattr(result, "fetched", 0), getattr(result, "created", 0),
                 ms, error))
    return {"source": name, "ok": ok, "error": error, "result": result, "ms": ms}


class _NeedsKey(Exception):
    pass


def due_sources(ctx):
    return [r["name"] for r in ctx.db.query(
        "SELECT name FROM source_state WHERE enabled=1 AND next_run<=? "
        "AND (running_since IS NULL OR running_since<?)", (iso(), ago(minutes=STALE_LOCK_MINUTES)))]


class Scheduler:
    def __init__(self, ctx, workers=4, tick=15):
        self.ctx, self.tick = ctx, tick
        self.pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="collector")
        self.stop = threading.Event()
        self.thread = None
        self.inflight = set()
        self.last_maintenance = 0.0

    def _job(self, name):
        try:
            run_source(self.ctx, name)
        finally:
            self.inflight.discard(name)

    def loop(self):
        from .maintenance import maintenance_tick
        while not self.stop.is_set():
            try:
                for name in due_sources(self.ctx):
                    if name not in self.inflight:
                        self.inflight.add(name)
                        self.pool.submit(self._job, name)
                if time.monotonic() - self.last_maintenance > 60:
                    self.last_maintenance = time.monotonic()
                    maintenance_tick(self.ctx)
            except Exception:
                log.exception("scheduler tick failed")
            self.stop.wait(self.tick)

    def start(self):
        seed_sources(self.ctx)
        # a crash can leave locks behind
        self.ctx.db.execute("UPDATE source_state SET running_since=NULL WHERE running_since<?",
                            (ago(minutes=STALE_LOCK_MINUTES),))
        self.thread = threading.Thread(target=self.loop, name="scheduler", daemon=True)
        self.thread.start()

    def shutdown(self):
        self.stop.set()
        self.pool.shutdown(wait=False, cancel_futures=True)
