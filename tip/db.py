"""Thin database layer: PostgreSQL in production, SQLite for single-node/dev.

SQL is written once with `?` placeholders and portable syntax.
"""
import sqlite3
import threading
from contextlib import contextmanager

SCHEMA = [
    """CREATE TABLE IF NOT EXISTS iocs (
        id {pk}, type TEXT NOT NULL, value TEXT NOT NULL, host TEXT,
        created TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
        confidence INTEGER NOT NULL DEFAULT 0, severity TEXT NOT NULL DEFAULT 'low',
        tags TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
        country TEXT, asn TEXT, as_org TEXT,
        source_count INTEGER NOT NULL DEFAULT 0,
        is_fp INTEGER NOT NULL DEFAULT 0, fp_reason TEXT,
        blocklisted INTEGER NOT NULL DEFAULT 0, archived INTEGER NOT NULL DEFAULT 0,
        alerted INTEGER NOT NULL DEFAULT 0,
        UNIQUE(type, value))""",
    "CREATE INDEX IF NOT EXISTS ix_iocs_created ON iocs(created)",
    "CREATE INDEX IF NOT EXISTS ix_iocs_last_seen ON iocs(last_seen)",
    "CREATE INDEX IF NOT EXISTS ix_iocs_conf ON iocs(confidence)",
    "CREATE INDEX IF NOT EXISTS ix_iocs_host ON iocs(host)",
    "CREATE INDEX IF NOT EXISTS ix_iocs_alerted ON iocs(alerted)",
    """CREATE TABLE IF NOT EXISTS ioc_sources (
        ioc_id INTEGER NOT NULL, source TEXT NOT NULL,
        first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
        times_seen INTEGER NOT NULL DEFAULT 1, weight INTEGER NOT NULL DEFAULT 50,
        reference TEXT, context TEXT, group_key TEXT, raw_id INTEGER,
        PRIMARY KEY (ioc_id, source))""",
    "CREATE INDEX IF NOT EXISTS ix_ioc_sources_source ON ioc_sources(source)",
    "CREATE INDEX IF NOT EXISTS ix_ioc_sources_group ON ioc_sources(group_key)",
    """CREATE TABLE IF NOT EXISTS ioc_cves (
        ioc_id INTEGER NOT NULL, cve_id TEXT NOT NULL, source TEXT NOT NULL,
        PRIMARY KEY (ioc_id, cve_id, source))""",
    "CREATE INDEX IF NOT EXISTS ix_ioc_cves_cve ON ioc_cves(cve_id)",
    """CREATE TABLE IF NOT EXISTS raw_fetches (
        id {pk}, source TEXT NOT NULL, fetched_at TEXT NOT NULL, url TEXT NOT NULL,
        sha256 TEXT NOT NULL, size INTEGER NOT NULL, body TEXT)""",
    "CREATE INDEX IF NOT EXISTS ix_raw_source ON raw_fetches(source, fetched_at)",
    """CREATE TABLE IF NOT EXISTS cves (
        cve_id TEXT PRIMARY KEY, published TEXT, modified TEXT, first_seen TEXT NOT NULL,
        cvss DOUBLE PRECISION, cvss_version TEXT, severity TEXT, description TEXT,
        vendor TEXT, product TEXT, refs TEXT,
        kev INTEGER NOT NULL DEFAULT 0, kev_added TEXT, kev_due TEXT, kev_action TEXT,
        kev_ransomware INTEGER NOT NULL DEFAULT 0,
        epss DOUBLE PRECISION, epss_percentile DOUBLE PRECISION, epss_date TEXT,
        alerted INTEGER NOT NULL DEFAULT 0)""",
    "CREATE INDEX IF NOT EXISTS ix_cves_kev ON cves(kev, kev_added)",
    "CREATE INDEX IF NOT EXISTS ix_cves_cvss ON cves(cvss, published)",
    "CREATE INDEX IF NOT EXISTS ix_cves_epss ON cves(epss)",
    """CREATE TABLE IF NOT EXISTS advisories (
        id {pk}, source TEXT NOT NULL, guid TEXT NOT NULL, title TEXT NOT NULL,
        url TEXT, summary TEXT, published TEXT NOT NULL, fetched TEXT NOT NULL,
        cve_ids TEXT NOT NULL DEFAULT '', UNIQUE(source, guid))""",
    "CREATE INDEX IF NOT EXISTS ix_adv_pub ON advisories(published)",
    """CREATE TABLE IF NOT EXISTS source_state (
        name TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1,
        interval_minutes INTEGER NOT NULL, next_run TEXT, running_since TEXT,
        last_run TEXT, last_success TEXT, last_error TEXT,
        consecutive_failures INTEGER NOT NULL DEFAULT 0,
        last_count INTEGER NOT NULL DEFAULT 0, last_new INTEGER NOT NULL DEFAULT 0,
        data_updated_at TEXT, cursor TEXT)""",
    """CREATE TABLE IF NOT EXISTS collector_runs (
        id {pk}, source TEXT NOT NULL, started TEXT NOT NULL, ok INTEGER NOT NULL,
        fetched INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL DEFAULT 0,
        duration_ms INTEGER NOT NULL DEFAULT 0, error TEXT)""",
    "CREATE INDEX IF NOT EXISTS ix_runs_source ON collector_runs(source, started)",
    """CREATE TABLE IF NOT EXISTS users (
        id {pk}, username TEXT NOT NULL UNIQUE, password_hash TEXT, role TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1, created TEXT NOT NULL,
        token_version INTEGER NOT NULL DEFAULT 0, sso_subject TEXT)""",
    """CREATE TABLE IF NOT EXISTS api_tokens (
        id {pk}, name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, role TEXT NOT NULL,
        created TEXT NOT NULL, created_by TEXT, last_used TEXT)""",
    "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT, secret INTEGER NOT NULL DEFAULT 0)",
    """CREATE TABLE IF NOT EXISTS audit_log (
        id {pk}, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
        target TEXT, detail TEXT, ip TEXT)""",
    "CREATE INDEX IF NOT EXISTS ix_audit_at ON audit_log(at)",
    """CREATE TABLE IF NOT EXISTS saved_views (
        id {pk}, owner TEXT NOT NULL, name TEXT NOT NULL, page TEXT NOT NULL,
        filters TEXT NOT NULL, shared INTEGER NOT NULL DEFAULT 0)""",
    """CREATE TABLE IF NOT EXISTS allowlist (
        id {pk}, pattern TEXT NOT NULL UNIQUE, note TEXT, created_by TEXT, created TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS channels (
        id {pk}, name TEXT NOT NULL, kind TEXT NOT NULL, config TEXT NOT NULL,
        events TEXT NOT NULL, min_confidence INTEGER NOT NULL DEFAULT 80,
        enabled INTEGER NOT NULL DEFAULT 1)""",
    """CREATE TABLE IF NOT EXISTS integrations (
        id {pk}, name TEXT NOT NULL, kind TEXT NOT NULL, config TEXT NOT NULL,
        min_confidence INTEGER NOT NULL DEFAULT 70, enabled INTEGER NOT NULL DEFAULT 1,
        last_cursor TEXT, last_run TEXT, last_status TEXT)""",
    """CREATE TABLE IF NOT EXISTS delivery_log (
        id {pk}, at TEXT NOT NULL, target TEXT NOT NULL, event TEXT NOT NULL,
        items INTEGER NOT NULL DEFAULT 0, ok INTEGER NOT NULL, error TEXT)""",
    """CREATE TABLE IF NOT EXISTS schedules (
        id {pk}, name TEXT NOT NULL, kind TEXT NOT NULL, format TEXT NOT NULL,
        filters TEXT NOT NULL, frequency TEXT NOT NULL, hour INTEGER NOT NULL DEFAULT 6,
        channel_id INTEGER, next_run TEXT NOT NULL, last_run TEXT, created_by TEXT,
        enabled INTEGER NOT NULL DEFAULT 1)""",
    """CREATE TABLE IF NOT EXISTS export_files (
        id {pk}, filename TEXT NOT NULL, format TEXT NOT NULL, kind TEXT NOT NULL,
        items INTEGER NOT NULL, created TEXT NOT NULL, created_by TEXT,
        duration_ms INTEGER NOT NULL DEFAULT 0, stored INTEGER NOT NULL DEFAULT 0)""",
]


class Database:
    def __init__(self, url):
        self.url = url
        self.is_pg = url.startswith(("postgres://", "postgresql://"))
        if not self.is_pg and not url.startswith("sqlite:///"):
            raise ValueError("TIP_DATABASE_URL must be sqlite:/// or postgresql://")
        self._local = threading.local()
        self._write_lock = threading.RLock()

    def _connect(self):
        if self.is_pg:
            import psycopg
            return psycopg.connect(self.url, autocommit=True)
        conn = sqlite3.connect(self.url[len("sqlite:///"):], timeout=30, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    @property
    def conn(self):
        conn = getattr(self._local, "conn", None)
        if conn is not None and self.is_pg and conn.closed:
            conn = None
        if conn is None:
            conn = self._local.conn = self._connect()
            self._local.depth = 0
        return conn

    def _cursor(self, sql, params, many=False):
        if self.is_pg:
            sql = sql.replace("?", "%s")
        cur = self.conn.cursor()
        if many:
            cur.executemany(sql, params)
        else:
            cur.execute(sql, tuple(params))
        return cur

    def query(self, sql, params=()):
        cur = self._cursor(sql, params)
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def one(self, sql, params=()):
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def scalar(self, sql, params=()):
        row = self._cursor(sql, params).fetchone()
        return row[0] if row else None

    def execute(self, sql, params=()):
        """Run a write statement and return the affected row count."""
        return self._cursor(sql, params).rowcount

    def executemany(self, sql, rows):
        if rows:
            self._cursor(sql, [tuple(r) for r in rows], many=True)

    def insert(self, sql, params=()):
        return self._cursor(sql + " RETURNING id", params).fetchone()[0]

    @contextmanager
    def tx(self):
        conn = self.conn
        if self._local.depth:
            yield self
            return
        lock = self._write_lock
        lock.acquire()
        try:
            conn.cursor().execute("BEGIN" if self.is_pg else "BEGIN IMMEDIATE")
            self._local.depth = 1
            try:
                yield self
            except BaseException:
                conn.cursor().execute("ROLLBACK")
                raise
            conn.cursor().execute("COMMIT")
        finally:
            self._local.depth = 0
            lock.release()

    def init_schema(self):
        pk = "BIGSERIAL PRIMARY KEY" if self.is_pg else "INTEGER PRIMARY KEY AUTOINCREMENT"
        with self.tx():
            if self.is_pg:
                self.query("SELECT pg_advisory_xact_lock(727274)")
            for statement in SCHEMA:
                self.execute(statement.replace("{pk}", pk))

    def size_bytes(self):
        if self.is_pg:
            return int(self.scalar("SELECT pg_database_size(current_database())"))
        from pathlib import Path
        path = Path(self.url[len("sqlite:///"):])
        return sum(p.stat().st_size for p in (path, Path(f"{path}-wal")) if p.exists())
