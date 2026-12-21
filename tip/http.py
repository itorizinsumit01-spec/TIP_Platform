"""Outbound fetching: retry with backoff, rate-limit respect, size caps, offline mode."""
import gzip
import time

import requests

from . import __version__

MAX_BYTES = 400 * 1024 * 1024
USER_AGENT = f"TIP-SOC/{__version__} (threat-intel collector)"


class FetchError(Exception):
    pass


class RateLimited(FetchError):
    pass


class Fetcher:
    def __init__(self, ctx, source, min_interval=1.0, session=None, sleep=time.sleep):
        self.ctx = ctx
        self.source = source
        self.min_interval = min_interval
        self.session = session or requests.Session()
        self.sleep = sleep
        self._last = 0.0

    def _offline(self, name):
        folder = self.ctx.config.data_dir / "import" / self.source
        files = sorted(folder.glob(name or "*")) if folder.is_dir() else []
        files = [f for f in files if f.is_file()]
        if not files:
            raise FetchError(f"offline mode: no file in {folder} matching {name or '*'}")
        return max(files, key=lambda f: f.stat().st_mtime).read_bytes()

    def get(self, url, headers=None, params=None, method="GET", data=None, offline_name=None, retries=3):
        """Return the response body as bytes. Secrets in `url` are never put in errors."""
        if self.ctx.config.offline:
            return self._offline(offline_name)
        if self.ctx.cache.get(f"cooldown:{self.source}"):
            raise RateLimited("cooling down after the source rate-limited us")
        last_error = "no attempt made"
        for attempt in range(retries):
            wait = self.min_interval - (time.monotonic() - self._last)
            if wait > 0:
                self.sleep(wait)
            self._last = time.monotonic()
            try:
                response = self.session.request(
                    method, url, params=params, data=data, timeout=(10, 120), stream=True,
                    headers={"User-Agent": USER_AGENT, **(headers or {})})
                if response.status_code == 429:
                    retry_after = response.headers.get("Retry-After", "")
                    seconds = int(retry_after) if retry_after.isdigit() else 900
                    self.ctx.cache.set(f"cooldown:{self.source}", 1, min(seconds, 86400))
                    raise RateLimited(f"HTTP 429, backing off {seconds}s")
                if response.status_code >= 500:
                    last_error = f"HTTP {response.status_code}"
                elif response.status_code >= 400:
                    raise FetchError(f"HTTP {response.status_code}")
                else:
                    body = bytearray()
                    for chunk in response.iter_content(65536):
                        body += chunk
                        if len(body) > MAX_BYTES:
                            raise FetchError("response larger than the safety limit")
                    return bytes(body)
            except requests.RequestException as exc:
                last_error = type(exc).__name__
            if attempt < retries - 1:
                self.sleep(2 ** attempt * 2)
        raise FetchError(f"failed after {retries} attempts: {last_error}")


def maybe_gunzip(body):
    if body[:2] != b"\x1f\x8b":
        return body
    import io
    with gzip.GzipFile(fileobj=io.BytesIO(body)) as fh:
        data = fh.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise FetchError("decompressed response larger than the safety limit")
    return data
