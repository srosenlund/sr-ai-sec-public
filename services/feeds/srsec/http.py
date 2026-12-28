"""Small stdlib HTTP helper with an on-disk cache."""

from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

USER_AGENT = "sr-ai-sec-public/1.0 (+https://github.com/srosenlund/sr-ai-sec-public)"
DEFAULT_CACHE = Path(os.environ.get("SRSEC_CACHE", ".cache"))


class FetchError(RuntimeError):
    def __init__(self, url: str, status: int | None, message: str):
        super().__init__(f"{url}: {message}")
        self.url = url
        self.status = status


def _cache_path(url: str, cache_dir: Path) -> Path:
    return cache_dir / (hashlib.sha256(url.encode()).hexdigest()[:24] + ".bin")


def fetch_bytes(
    url: str,
    *,
    timeout: float = 60,
    cache_dir: Path | None = None,
    max_age: float = 3600,
    retries: int = 2,
    headers: dict[str, str] | None = None,
) -> tuple[int, bytes, dict[str, str]]:
    """GET url. Returns (status, body, headers). 404 is returned, not raised.

    Cached responses younger than max_age are reused. On 429 the Retry-After
    header is honoured once (capped at 30 s).
    """
    cache_dir = cache_dir or DEFAULT_CACHE
    cp = _cache_path(url, cache_dir)
    meta = cp.with_suffix(".meta")
    if max_age > 0 and cp.exists() and meta.exists():
        try:
            m = json.loads(meta.read_text())
            if time.time() - m["ts"] < max_age:
                return m["status"], cp.read_bytes(), m.get("headers", {})
        except (OSError, ValueError, KeyError):
            pass

    attempt = 0
    while True:
        req_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(url, headers=req_headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status, body = resp.status, resp.read()
                headers = {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as e:
            status, body = e.code, e.read()
            headers = {k.lower(): v for k, v in (e.headers or {}).items()}
            if status == 429 and attempt < retries:
                wait = min(float(headers.get("retry-after", "5") or 5), 30)
                time.sleep(wait)
                attempt += 1
                continue
            if status == 404:
                return status, body, headers
            if status >= 500 and attempt < retries:
                attempt += 1
                time.sleep(2)
                continue
            raise FetchError(url, status, f"HTTP {status}")
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            if attempt < retries:
                attempt += 1
                time.sleep(2)
                continue
            raise FetchError(url, None, str(e))
        if max_age > 0:
            cache_dir.mkdir(parents=True, exist_ok=True)
            cp.write_bytes(body)
            meta.write_text(json.dumps({"ts": time.time(), "status": status, "headers": headers, "url": url}))
        return status, body, headers


def fetch_json(url: str, **kw):
    status, body, _ = fetch_bytes(url, **kw)
    if status != 200:
        raise FetchError(url, status, f"HTTP {status}")
    try:
        return json.loads(body)
    except ValueError as e:
        raise FetchError(url, status, f"invalid JSON ({e})")
