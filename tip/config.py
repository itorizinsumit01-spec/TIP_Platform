"""Environment-driven configuration. Runtime-editable settings live in the database."""
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path


def _bool(name, default=False):
    return os.getenv(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Config:
    data_dir: Path = field(default_factory=lambda: Path(os.getenv("TIP_DATA_DIR", "./data")).resolve())
    database_url: str = field(default_factory=lambda: os.getenv("TIP_DATABASE_URL", ""))
    redis_url: str = field(default_factory=lambda: os.getenv("TIP_REDIS_URL", ""))
    secret_key: str = field(default_factory=lambda: os.getenv("TIP_SECRET_KEY", ""))
    offline: bool = field(default_factory=lambda: _bool("TIP_OFFLINE"))
    secure_cookies: bool = field(default_factory=lambda: _bool("TIP_SECURE_COOKIES"))
    metrics_token: str = field(default_factory=lambda: os.getenv("TIP_METRICS_TOKEN", ""))
    base_url: str = field(default_factory=lambda: os.getenv("TIP_BASE_URL", "http://10.236.146.19:8004"))

    def __post_init__(self):
        self.data_dir = Path(self.data_dir)
        for sub in ("", "exports", "import", "backups", "archive", "geoip"):
            (self.data_dir / sub).mkdir(parents=True, exist_ok=True)
        if not self.database_url:
            self.database_url = f"sqlite:///{self.data_dir / 'tip.db'}"
        if not self.secret_key:
            self.secret_key = self._load_or_create_secret()

    def _load_or_create_secret(self):
        path = self.data_dir / "secret.key"
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return path.read_text().strip()
        value = secrets.token_urlsafe(48)
        with os.fdopen(fd, "w") as fh:
            fh.write(value)
        return value
