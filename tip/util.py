import json
import logging
import sys
from datetime import datetime, timedelta, timezone

FMT = "%Y-%m-%dT%H:%M:%SZ"


def now():
    return datetime.now(timezone.utc)


def iso(dt=None):
    return (dt or now()).astimezone(timezone.utc).strftime(FMT)


def ago(**kw):
    return iso(now() - timedelta(**kw))


def parse_time(value):
    """Best-effort conversion of feed timestamps to our ISO form; None if unknown."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return iso(datetime.fromtimestamp(value, timezone.utc))
    text = str(value).strip()
    if text.endswith(" UTC"):
        text = text[:-4]
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        from email.utils import parsedate_to_datetime
        try:
            dt = parsedate_to_datetime(text)
        except (TypeError, ValueError):
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    # a feed clock in the future must not make an item look newer than now
    return iso(min(dt, now()))


class JsonFormatter(logging.Formatter):
    def format(self, record):
        out = {"time": iso(), "level": record.levelname, "logger": record.name,
               "message": record.getMessage()}
        out.update(getattr(record, "ctx", {}))
        if record.exc_info:
            out["exception"] = self.formatException(record.exc_info)
        return json.dumps(out)


def setup_logging(level="INFO"):
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    logging.basicConfig(level=level, handlers=[handler], force=True)


def chunks(seq, n):
    for i in range(0, len(seq), n):
        yield seq[i:i + n]
