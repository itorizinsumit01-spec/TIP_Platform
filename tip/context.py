"""Application context shared by the API, worker and CLI."""
import os

from .cache import Cache
from .config import Config
from .db import Database
from .enrich import Enricher
from .secrets_box import SecretBox
from .util import iso

DEFAULTS = {
    "active_days": 7,              # "active" indicators: seen within this many days
    "active_max": 250,             # ...and capped to the top-scoring N (0 = no cap)
    "retention_days": 90,          # hot window; older indicators are archived
    "purge_days": 365,             # archived indicators are written to disk and removed
    "raw_retention_days": 14,
    "blocklist_min_confidence": 70,
    "blocklist_max_age_days": 30,
    "backup_keep": 14,
}
KEY_SETTINGS = ("OTX_API_KEY", "ABUSECH_AUTH_KEY", "NVD_API_KEY", "XAI_API_KEY", "GEMINI_API_KEY", "OPENAI_API_KEY")


class Context:
    def __init__(self, config=None):
        self.config = config or Config()
        self.db = Database(self.config.database_url)
        self.db.init_schema()
        self.cache = Cache(self.config.redis_url)
        self.box = SecretBox(self.config.secret_key)
        self.enricher = Enricher(self)

    def setting(self, key, default=None):
        row = self.db.one("SELECT value, secret FROM settings WHERE key=?", (key,))
        if row is None or row["value"] is None:
            return DEFAULTS.get(key, default)
        if row["secret"]:
            return self.box.open(row["value"])
        current = DEFAULTS.get(key, default)
        return int(row["value"]) if isinstance(current, int) else row["value"]

    def set_setting(self, key, value, secret=False):
        if value in (None, ""):
            self.db.execute("DELETE FROM settings WHERE key=?", (key,))
            return
        stored = self.box.seal(value) if secret else str(value)
        self.db.execute(
            "INSERT INTO settings(key, value, secret) VALUES(?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value, secret=excluded.secret",
            (key, stored, int(secret)))

    def api_key(self, name):
        return self.setting(name) or os.getenv(name) or None

    def audit(self, actor, action, target="", detail="", ip=""):
        self.db.execute(
            "INSERT INTO audit_log(at, actor, action, target, detail, ip) VALUES(?,?,?,?,?,?)",
            (iso(), actor, action, str(target)[:500], str(detail)[:2000], ip))
