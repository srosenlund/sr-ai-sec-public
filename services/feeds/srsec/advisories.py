"""Danish, Nordic, and European security advisories via public RSS feeds (no API key).

Sources (verified live 2026-12-28):
- SAMSIK (Styrelsen for Samfundssikkerhed): https://samsik.dk/rss
- DKCERT news: https://www.cert.dk/news/rss
- CERT-EU Security Advisories: https://cert.europa.eu/publications/security-advisories-rss
- NSM Norway vulnerability advisories: https://nsm.no/rss/sarbarhetsvarsler-fra-nsm
- CERT-SE RSS: https://www.cert.se/feed/rss.xml
- NCSC-FI English RSS: https://www.kyberturvallisuuskeskus.fi/feed/rss/en
"""

from __future__ import annotations

import email.utils
import html
import json
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

if __package__ in (None, ""):
    _here = str(Path(__file__).resolve().parent)
    sys.path = [p for p in sys.path if p != _here]
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from srsec.http import FetchError, fetch_bytes  # noqa: E402
from srsec.matching import match_tech  # noqa: E402
from srsec.watchlist import Watchlist, load_watchlist  # noqa: E402

DEFAULT_FEEDS: tuple[dict[str, str], ...] = (
    {"id": "samsik", "name": "SAMSIK", "url": "https://samsik.dk/rss"},
    {"id": "dkcert", "name": "DKCERT", "url": "https://www.cert.dk/news/rss"},
    {
        "id": "cert-eu",
        "name": "CERT-EU",
        "url": "https://cert.europa.eu/publications/security-advisories-rss",
    },
    {"id": "nsm-no", "name": "NSM Norway", "url": "https://nsm.no/rss/sarbarhetsvarsler-fra-nsm"},
    {"id": "cert-se", "name": "CERT-SE", "url": "https://www.cert.se/feed/rss.xml"},
    {
        "id": "ncsc-fi",
        "name": "NCSC-FI",
        "url": "https://www.kyberturvallisuuskeskus.fi/feed/rss/en",
    },
)

_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_CRITICAL_RE = re.compile(
    r"(?<![a-z0-9])(critical|kritisk|alvorlig|allvarlig|aktivt|active exploitation|zero-day|0-day)(?![a-z0-9])",
    re.IGNORECASE,
)


def _strip_html(text: str) -> str:
    if not text:
        return ""
    unescaped = html.unescape(text)
    stripped = _TAG_RE.sub(" ", unescaped)
    return _WS_RE.sub(" ", html.unescape(stripped)).strip()


def _parse_pubdate(raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    # Replace European zone abbreviations that Python's parsedate_to_datetime may leave naive.
    normalized = re.sub(r"\bCET\b", "+0100", s)
    normalized = re.sub(r"\bCEST\b", "+0200", normalized)
    try:
        dt = email.utils.parsedate_to_datetime(normalized)
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%d")
    except (TypeError, ValueError, IndexError):
        pass
    m = re.search(r"(\d{4}-\d{2}-\d{2})", s)
    return m.group(1) if m else ""


def _extract_cves(text: str, limit: int = 5) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for m in _CVE_RE.findall(text or ""):
        cve = m.upper()
        if cve not in seen:
            seen.add(cve)
            out.append(cve)
            if len(out) >= limit:
                break
    return out


def parse_rss(xml_bytes: bytes, source_name: str, tech_stack: list[str] | None = None) -> list[dict]:
    """Parse an RSS 2.0 feed into normalized advisory dicts."""
    root = ET.fromstring(xml_bytes)
    items: list[dict] = []
    stack = list(tech_stack or [])
    for el in root.findall(".//item"):
        title = _strip_html(el.findtext("title") or "")
        link = (el.findtext("link") or "").strip()
        summary = _strip_html(el.findtext("description") or "")
        published = _parse_pubdate(el.findtext("pubDate") or "")
        if not title and not link:
            continue
        matched_stack = [t for t in stack if match_tech(t, title, summary)]
        cves = _extract_cves(f"{title} {summary}")
        critical = bool(_CRITICAL_RE.search(f"{title} {summary}"))
        items.append(
            {
                "source": source_name,
                "title": title[:160],
                "published": published,
                "link": link,
                "stack": matched_stack,
                "cves": cves,
                "critical": critical,
            }
        )
    return items


def _default_fetcher(url: str) -> bytes:
    try:
        status, body, _ = fetch_bytes(url, timeout=30, max_age=3600)
    except FetchError as exc:
        if exc.status is not None or "CERTIFICATE_VERIFY_FAILED" not in str(exc):
            raise
        # Standalone Python builds on macOS can miss an intermediate CA present in certifi.
        import ssl
        import urllib.error
        import urllib.request

        try:
            import certifi
        except ImportError:
            raise exc
        from srsec.http import USER_AGENT

        ctx = ssl.create_default_context(cafile=certifi.where())
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
                if resp.status != 200:
                    raise FetchError(url, resp.status, f"HTTP {resp.status}")
                return resp.read()
        except urllib.error.HTTPError as http_exc:
            raise FetchError(url, http_exc.code, f"HTTP {http_exc.code}") from http_exc
    if status != 200:
        raise FetchError(url, status, f"HTTP {status}")
    return body


def collect(
    wl: Watchlist,
    *,
    days: int = 30,
    feeds: tuple[dict[str, str], ...] | list[dict[str, str]] = DEFAULT_FEEDS,
    fetcher: Callable[[str], bytes] | None = None,
    now: datetime | None = None,
) -> dict:
    """Fetch DK/EU advisory RSS feeds and match items against the watchlist tech stack."""
    fetch_fn = fetcher or _default_fetcher
    ref = now or datetime.now(timezone.utc)
    cutoff = (ref - timedelta(days=days)).strftime("%Y-%m-%d")

    sources_out: list[dict] = []
    all_items: list[dict] = []
    ok_count = 0

    for feed in feeds:
        fid = feed["id"]
        name = feed["name"]
        url = feed["url"]
        try:
            body = fetch_fn(url)
            parsed = parse_rss(body, name, wl.tech_stack)
            recent_items = [i for i in parsed if i["published"] and i["published"] >= cutoff]
            stack_items = [i for i in parsed if i["stack"]]
            all_items.extend(parsed)
            ok_count += 1
            sources_out.append(
                {
                    "id": fid,
                    "name": name,
                    "status": "ok",
                    "items": len(parsed),
                    "recent": len(recent_items),
                    "stack_matches": len(stack_items),
                }
            )
        except (FetchError, ET.ParseError, OSError, ValueError) as exc:
            sources_out.append(
                {
                    "id": fid,
                    "name": name,
                    "status": f"error: {type(exc).__name__}",
                    "items": 0,
                    "recent": 0,
                    "stack_matches": 0,
                }
            )

    if ok_count == len(feeds) and feeds:
        overall = "ok"
    elif ok_count > 0:
        overall = "partial"
    else:
        overall = "error"

    def _sort_key(item: dict) -> tuple[str, int, str]:
        return (item["published"], 1 if item["critical"] else 0, item["title"])

    def _dedupe_by_cve(items: list[dict]) -> list[dict]:
        """Deduplicate advisories sharing the same CVE set across agencies.

        Preserves the newest/highest-priority item and attaches `also_reported_by`
        with any other agency names covering the same CVE.
        """
        ordered = sorted(items, key=_sort_key, reverse=True)
        out: list[dict] = []
        cve_index: dict[str, dict] = {}
        for raw in ordered:
            item = dict(raw)
            item["also_reported_by"] = list(raw.get("also_reported_by") or [])
            cves = [str(c).upper() for c in (item.get("cves") or []) if c]
            existing = None
            for c in cves:
                if c in cve_index:
                    existing = cve_index[c]
                    break
            if existing is not None:
                src = item.get("source") or ""
                if src and src != existing.get("source") and src not in existing["also_reported_by"]:
                    existing["also_reported_by"].append(src)
                if item.get("critical") and not existing.get("critical"):
                    existing["critical"] = True
                for st in item.get("stack") or []:
                    if st not in existing["stack"]:
                        existing["stack"].append(st)
                continue
            out.append(item)
            for c in cves:
                cve_index.setdefault(c, item)
        return out

    stack_matches = _dedupe_by_cve([i for i in all_items if i["stack"]])
    recent = _dedupe_by_cve([i for i in all_items if i["published"] and i["published"] >= cutoff])

    return {
        "status": overall,
        "window_days": int(days),
        "sources": sources_out,
        "counts": {
            "total": len(all_items),
            "recent": len(recent),
            "stack_matches": len(stack_matches),
        },
        "stack_matches": stack_matches[:20],
        "recent": recent[:15],
    }


def main(argv: list[str] | None = None) -> int:
    root = Path(__file__).resolve().parents[3]
    wl_path = root / "config" / "watchlist.yaml"
    if not wl_path.exists():
        wl_path = root / "config" / "watchlist.example.yaml"
    wl = load_watchlist(wl_path)
    out = collect(wl)
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0 if out["status"] in ("ok", "partial") else 1


if __name__ == "__main__":
    raise SystemExit(main())
