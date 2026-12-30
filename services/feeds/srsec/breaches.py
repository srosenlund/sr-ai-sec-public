"""XposedOrNot breach exposure collector.

Verified live 2026-12-25, no API key:
- GET https://api.xposedornot.com/v1/domain-breach-summary?d=<domain>
  -> {"sendDomains":{"breaches_details":[{"domain","breach_count","breach_emails",
      "breach_pastes","breach_total","breach_last_seen","truncated"}]},"SearchStatus":"Success"}
- GET https://api.xposedornot.com/v1/check-email/<email>
  -> {"breaches":[[...]],"email":...,"status":"success"} or, when not found,
     HTTP 200 with {"Error":"Not found","email":null}

Free limits per IP: check-email 2/s, 25/h, 100/day. 429 carries Retry-After.
Domain-level breach listings (/v1/domain-breaches) need an API key and a
verified domain, so they are not used here.
"""

from __future__ import annotations

import json
import time
import urllib.parse

from . import surface_monitor
from .http import FetchError, fetch_bytes
from .watchlist import Watchlist

XON_DOMAIN_SUMMARY = "https://api.xposedornot.com/v1/domain-breach-summary?d={domain}"
XON_CHECK_EMAIL = "https://api.xposedornot.com/v1/check-email/{email}"
XON_BREACH_ANALYTICS = "https://api.xposedornot.com/v1/breach-analytics?email={email}"
CACHE_MAX_AGE = 6 * 3600


def parse_domain_summary(status: int, body: bytes, domain: str) -> dict:
    if status == 429:
        return {"domain": domain, "status": "rate_limited"}
    if status != 200:
        return {"domain": domain, "status": f"http_{status}"}
    try:
        doc = json.loads(body)
    except ValueError:
        return {"domain": domain, "status": "invalid_json"}
    rows = ((doc.get("sendDomains") or {}).get("breaches_details")) or []
    if not rows:
        return {"domain": domain, "status": "no_data"}
    r = rows[0]
    return {
        "domain": domain,
        "status": "ok",
        "breach_count": r.get("breach_count", 0),
        "breach_emails": r.get("breach_emails", 0),
        "breach_pastes": r.get("breach_pastes", 0),
        "breach_total": r.get("breach_total", 0),
        "last_seen": r.get("breach_last_seen"),
        "truncated": r.get("truncated", False),
    }


def parse_email_check(status: int, body: bytes, email: str) -> dict:
    if status == 429:
        return {"email": email, "status": "rate_limited"}
    if status == 404:
        return {"email": email, "status": "clean", "breaches": []}
    if status != 200:
        return {"email": email, "status": f"http_{status}"}
    try:
        doc = json.loads(body)
    except ValueError:
        return {"email": email, "status": "invalid_json"}
    if doc.get("Error") or doc.get("status") == "failed":
        return {"email": email, "status": "clean", "breaches": []}
    names: list[str] = []
    for group in doc.get("breaches") or []:
        names += [str(n) for n in (group if isinstance(group, list) else [group])]
    return {"email": email, "status": "exposed" if names else "clean", "breaches": names}


def collect(wl: Watchlist, pause: float = 0.8, max_age: int = CACHE_MAX_AGE) -> dict:
    domains = []
    for d in wl.domains:
        url = XON_DOMAIN_SUMMARY.format(domain=urllib.parse.quote(d))
        try:
            status, body, _ = fetch_bytes(url, max_age=max_age)
            domains.append(parse_domain_summary(status, body, d))
        except FetchError as e:
            domains.append({"domain": d, "status": f"error_{e.status or 'network'}"})
        if pause:
            time.sleep(pause)
    emails = []
    for e in wl.emails:
        url = XON_CHECK_EMAIL.format(email=urllib.parse.quote(e))
        try:
            status, body, _ = fetch_bytes(url, max_age=max_age)
            row = parse_email_check(status, body, e)
        except FetchError as err:
            row = {"email": e, "status": f"error_{err.status or 'network'}", "breaches": []}
        if pause:
            time.sleep(pause)

        # Fetch full breach-analytics (risk score, pastes, exposed data classes) for EVERY watchlist email.
        a_url = XON_BREACH_ANALYTICS.format(email=urllib.parse.quote(e))
        try:
            a_status, a_body, _ = fetch_bytes(a_url, max_age=max_age)
            analytics = surface_monitor.parse_breach_analytics(a_status, a_body)
        except FetchError as err:
            analytics = {"status": f"error_{err.status or 'network'}", "breaches": []}
        if pause:
            time.sleep(pause)

        row["risk_score"] = analytics.get("risk_score")
        row["risk_label"] = analytics.get("risk_label")
        row["paste_count"] = int(analytics.get("paste_count") or 0)
        row["breaches_detail"] = list(analytics.get("breaches") or [])
        if row["status"] not in ("exposed", "clean") and analytics.get("status") in ("exposed", "clean"):
            row["status"] = analytics["status"]
        if not row.get("breaches") and row["breaches_detail"]:
            row["breaches"] = [str(b.get("name") or "") for b in row["breaches_detail"] if b.get("name")]
        emails.append(row)
    return {"domains": domains, "emails": emails}
