"""Ransomware leak-site victim collector.

Sources (verified live 2026-12-25, no auth):
- https://data.ransomware.live/2026-victims.json  full current-year victim list
  (ransomware.live open data; updated every few minutes)
- https://raw.githubusercontent.com/Jam0k/Ransomware-Intel/main/data/victims.json
  ThreatCluster 7-day snapshot, 24 h delayed

Note: the documented API v2 (https://api.ransomware.live/v2/recentvictims)
returned HTTP 404 on 2026-12-25, so it is only probed and reported.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timedelta, timezone

from .http import FetchError, fetch_bytes, fetch_json
from .matching import host_matches_domain, text_mentions_domain, text_mentions_keyword, website_host
from .watchlist import Watchlist

RANSOMWARE_LIVE_YEAR = "https://data.ransomware.live/{year}-victims.json"
RANSOMWARE_LIVE_V2_RECENT = "https://api.ransomware.live/v2/recentvictims"
RANSOMWARE_INTEL = "https://raw.githubusercontent.com/Jam0k/Ransomware-Intel/main/data/victims.json"


def _day(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def normalize_live(rows: list[dict]) -> list[dict]:
    return [{
        "victim": r.get("post_title", ""),
        "group": r.get("group_name", ""),
        "website": r.get("website", "") or "",
        "country": r.get("country", "") or "",
        "sector": r.get("activity", "") or "",
        "discovered": r.get("discovered", ""),
        "source": "ransomware.live",
    } for r in rows]


def normalize_intel(doc: dict) -> list[dict]:
    return [{
        "victim": r.get("victim", ""),
        "group": r.get("group", ""),
        "website": r.get("website", "") or "",
        "country": r.get("country", "") or "",
        "sector": r.get("sector", "") or "",
        "discovered": r.get("discovered", ""),
        "source": "Ransomware-Intel",
    } for r in doc.get("victims", [])]


def find_hits(victims: list[dict], wl: Watchlist) -> list[dict]:
    hits = []
    for v in victims:
        reasons = []
        host = website_host(v.get("website", ""))
        for d in wl.domains:
            if host_matches_domain(host, d) or text_mentions_domain(v.get("victim", ""), d):
                reasons.append(f"domain:{d}")
        for k in wl.keywords:
            if text_mentions_keyword(v.get("victim", ""), k):
                reasons.append(f"keyword:{k}")
        if reasons:
            hits.append({**v, "matched": reasons})
    return hits


def build_report(live: list[dict], intel: list[dict], wl: Watchlist, days: int = 7,
                 now: datetime | None = None, v2_status: int | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    recent = [v for v in live if (d := _day(v["discovered"])) and d >= since]
    recent.sort(key=lambda v: v["discovered"], reverse=True)
    groups = Counter(v["group"] for v in recent)
    countries = Counter(v["country"] for v in recent if v["country"])
    sectors = Counter(v["sector"] for v in recent if v["sector"])

    hits = find_hits(recent, wl) + find_hits(intel, wl)
    seen = set()
    uniq_hits = []
    for h in hits:
        key = (h["victim"].lower(), h["group"].lower())
        if key not in seen:
            seen.add(key)
            uniq_hits.append(h)

    return {
        "window_days": days,
        "since": since.date().isoformat(),
        "sources": {
            "ransomware.live_v2_recentvictims_status": v2_status,
            "ransomware_intel_rows": len(intel),
        },
        "counts": {
            "victims_in_window": len(recent),
            "groups_in_window": len(groups),
            "hits": len(uniq_hits),
        },
        "top_groups": groups.most_common(5),
        "top_countries": countries.most_common(5),
        "top_sectors": sectors.most_common(5),
        "latest": recent[:10],
        "hits": uniq_hits,
    }


def collect(wl: Watchlist, days: int = 7, max_age: float = 3600) -> dict:
    now = datetime.now(timezone.utc)
    years = {now.year, (now - timedelta(days=days)).year}
    live: list[dict] = []
    for y in sorted(years):
        live += normalize_live(fetch_json(RANSOMWARE_LIVE_YEAR.format(year=y), max_age=max_age, timeout=120))
    try:
        status, body, _ = fetch_bytes(RANSOMWARE_LIVE_V2_RECENT, max_age=0, retries=0)
        v2_status = status
    except FetchError as e:
        v2_status = e.status
    try:
        status, body, _ = fetch_bytes(RANSOMWARE_INTEL, max_age=max_age)
        intel = normalize_intel(json.loads(body)) if status == 200 else []
    except (FetchError, ValueError):
        intel = []
    return build_report(live, intel, wl, days=days, now=now, v2_status=v2_status)
