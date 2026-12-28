"""Have I Been Pwned (HIBP) integration.

Public (no key): GET /api/v3/latestbreach and /api/v3/breaches (catalogue count + newest).
Keyed (HIBP_API_KEY, from environment): breachedaccount, pasteaccount and
stealerlogsbyemail for each watchlist e-mail, stealerlogsbywebsite for each domain.
Without a key the keyed part reports status "awaiting_api_key".

404 = not found (clean), 401 = key missing/invalid, 403 = bad User-Agent or tier, 429 = rate limited.
The key is only read from the environment and never written to output.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = "https://haveibeenpwned.com/api/v3"
UA = "sr-ai-sec-public"


def _get(path: str, key: str | None = None, timeout: float = 20) -> tuple[int | None, object, str]:
    headers = {"User-Agent": UA, "Accept": "application/json"}
    if key:
        headers["hibp-api-key"] = key
    req = urllib.request.Request(BASE + path, headers=headers)
    for attempt in range(2):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read()
                return resp.status, (json.loads(body) if body else None), ""
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt == 0:
                try:
                    wait = min(float(e.headers.get("retry-after", "2") or 2), 6)
                except ValueError:
                    wait = 2
                time.sleep(wait)
                continue
            return e.code, None, f"HTTP {e.code}"
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            return None, None, str(e)[:120]
    return 429, None, "HTTP 429"


def _breach_row(b: dict) -> dict:
    return {
        "name": str(b.get("Name") or ""),
        "title": str(b.get("Title") or ""),
        "domain": str(b.get("Domain") or ""),
        "breach_date": str(b.get("BreachDate") or ""),
        "added": str(b.get("AddedDate") or "")[:10],
        "pwn_count": int(b.get("PwnCount") or 0),
        "data_classes": [str(x) for x in (b.get("DataClasses") or [])][:12],
        "verified": bool(b.get("IsVerified")),
        "stealer_log": bool(b.get("IsStealerLog")),
    }


def interpret(status: int | None) -> str:
    return {
        200: "found",
        404: "clean",
        401: "unauthorized (key missing or invalid)",
        403: "forbidden (User-Agent or subscription tier)",
        429: "rate limited",
    }.get(status or 0, f"error ({status})" if status else "network error")


def _names(doc: object) -> list[str]:
    out = []
    if isinstance(doc, list):
        for x in doc:
            if isinstance(x, dict):
                out.append(str(x.get("Name") or x.get("Title") or ""))
            else:
                out.append(str(x))
    return [x for x in out if x]


def keyed_checks(key: str, emails: list[str], domains: list[str]) -> dict:
    email_rows = []
    for email in emails:
        q = urllib.parse.quote(email)
        row: dict = {"email": email}
        st, doc, _ = _get(f"/breachedaccount/{q}?truncateResponse=false", key)
        row["breaches_status"] = interpret(st)
        row["breaches"] = [_breach_row(b) for b in doc if isinstance(b, dict)] if st == 200 and isinstance(doc, list) else []
        st, doc, _ = _get(f"/pasteaccount/{q}", key)
        row["pastes_status"] = interpret(st)
        row["paste_count"] = len(doc) if st == 200 and isinstance(doc, list) else 0
        st, doc, _ = _get(f"/stealerlogsbyemail/{q}", key)
        row["stealer_status"] = interpret(st)
        row["stealer_domains"] = [str(x) for x in doc][:50] if st == 200 and isinstance(doc, list) else []
        email_rows.append(row)
    domain_rows = []
    for d in domains:
        st, doc, _ = _get(f"/stealerlogsbywebsite/{urllib.parse.quote(d)}", key)
        domain_rows.append({
            "domain": d,
            "status": interpret(st),
            "stealer_email_count": len(doc) if st == 200 and isinstance(doc, list) else 0,
        })
    return {"emails": email_rows, "domains": domain_rows}


def collect(emails: list[str], domains: list[str], key: str | None = None) -> dict:
    key = key if key is not None else os.environ.get("HIBP_API_KEY", "")
    out: dict = {"source": "Have I Been Pwned API v3", "api_key_present": bool(key)}
    st, doc, err = _get("/latestbreach")
    out["latest_breach"] = _breach_row(doc) if st == 200 and isinstance(doc, dict) else {}
    out["latest_breach_status"] = "ok" if out["latest_breach"] else (err or f"HTTP {st}")
    st, doc, err = _get("/breaches")
    if st == 200 and isinstance(doc, list):
        newest = sorted(doc, key=lambda b: str(b.get("AddedDate") or ""), reverse=True)
        out["catalog_count"] = len(doc)
        out["recent_breaches"] = [_breach_row(b) for b in newest[:5]]
        watched = {d.lower() for d in domains}
        out["catalog_domain_hits"] = [_breach_row(b) for b in doc if str(b.get("Domain") or "").lower() in watched]
    else:
        out["catalog_count"] = 0
        out["recent_breaches"] = []
        out["catalog_domain_hits"] = []
    if key:
        out["account_checks"] = keyed_checks(key, emails, domains)
        out["status"] = "ok"
    else:
        out["account_checks"] = {"emails": [], "domains": []}
        out["status"] = "awaiting_api_key"
    return out
