"""XposedOrNot verified-domain breach details (free, needs API key + verified domains).

Verified against the docs (xposedornot.com/api_doc, openapi.json) and probed 2026-12-27:
- POST https://api.xposedornot.com/v1/domain-breaches/
  headers: x-api-key: <domain API key>, Content-Length: 0, no body.
  The key is tied to the account; the response covers ALL domains verified for that key.
  Missing header -> HTTP 422, invalid key -> HTTP 401 {"detail": "Invalid or missing API key"}.
  Rate limit: 2/s, 25/hour, 50/day per IP.
- Response: {"status": "success", "metrics": {"Domain_Summary": {domain: n},
  "Breaches_Details": [{"email", "domain", "breach"}], "Breach_Summary": {...},
  "Detailed_Breach_Info": {breach: {...}}, "Top10_Breaches": {...}, "Yearly_Metrics": {...}}}

The key is read only from the environment variable XPOSEDORNOT_API_KEY and never written
to output. Without a key the module returns status "awaiting_api_key" and makes no call.
Output keeps counts, breach names and MASKED addresses only (local part reduced to its
first character), so full addresses are not copied into the Page snapshot.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

URL = "https://api.xposedornot.com/v1/domain-breaches/"
UA = "sr-ai-sec-public/1.0 (+https://github.com/srosenlund/sr-ai-sec-public)"


def mask_email(email: str) -> str:
    email = str(email or "").strip().lower()
    if "@" not in email:
        return ""
    local, _, domain = email.partition("@")
    return f"{local[:1]}***@{domain}" if local else f"***@{domain}"


def _post(key: str, timeout: float = 30) -> tuple[int | None, object, str]:
    req = urllib.request.Request(
        URL,
        data=b"",
        method="POST",
        headers={"x-api-key": key, "Content-Length": "0", "User-Agent": UA, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read()
            return resp.status, (json.loads(body) if body else None), ""
    except urllib.error.HTTPError as e:
        return e.code, None, f"HTTP {e.code}"
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
        return None, None, type(e).__name__


def summarize(doc: object, domains: list[str]) -> dict:
    metrics = (doc or {}).get("metrics") if isinstance(doc, dict) else None
    metrics = metrics if isinstance(metrics, dict) else {}
    details = [d for d in (metrics.get("Breaches_Details") or []) if isinstance(d, dict)]
    dom_summary = metrics.get("Domain_Summary") if isinstance(metrics.get("Domain_Summary"), dict) else {}
    info = metrics.get("Detailed_Breach_Info") if isinstance(metrics.get("Detailed_Breach_Info"), dict) else {}

    per_domain: dict[str, dict] = {}
    for d in list(domains) + [str(k).lower() for k in dom_summary.keys()]:
        d = str(d).lower()
        per_domain.setdefault(d, {"domain": d, "exposed_records": 0, "exposed_addresses": 0, "breaches": []})
    addr_sets: dict[str, set] = {d: set() for d in per_domain}
    breach_sets: dict[str, set] = {d: set() for d in per_domain}
    masked: dict[str, set] = {d: set() for d in per_domain}
    for row in details:
        d = str(row.get("domain") or "").lower()
        if not d and "@" in str(row.get("email") or ""):
            d = str(row.get("email")).split("@", 1)[1].lower()
        if d not in per_domain:
            per_domain[d] = {"domain": d, "exposed_records": 0, "exposed_addresses": 0, "breaches": []}
            addr_sets[d], breach_sets[d], masked[d] = set(), set(), set()
        email = str(row.get("email") or "").lower()
        if email:
            addr_sets[d].add(email)
            masked[d].add(mask_email(email))
        if row.get("breach"):
            breach_sets[d].add(str(row.get("breach")))
    for d, row in per_domain.items():
        try:
            row["exposed_records"] = int(dom_summary.get(d, len(addr_sets[d])) or 0)
        except (TypeError, ValueError):
            row["exposed_records"] = len(addr_sets[d])
        row["exposed_addresses"] = len(addr_sets[d])
        row["breaches"] = sorted(breach_sets[d])[:20]
        row["masked_addresses"] = sorted(a for a in masked[d] if a)[:20]

    breach_rows = []
    for name in sorted({b for s in breach_sets.values() for b in s})[:30]:
        meta = info.get(name) if isinstance(info.get(name), dict) else {}
        breach_rows.append({
            "breach": name,
            "breached_date": str(meta.get("breached_date") or "")[:25],
            "xposed_data": str(meta.get("xposed_data") or "")[:120],
            "password_risk": str(meta.get("password_risk") or ""),
        })
    return {
        "domains": sorted(per_domain.values(), key=lambda r: r["domain"]),
        "breaches": breach_rows,
        "total_exposed_addresses": len({str(r.get("email") or "").lower() for r in details if r.get("email")}),
    }


def collect(domains: list[str], key: str | None = None) -> dict:
    key = key if key is not None else os.environ.get("XPOSEDORNOT_API_KEY", "")
    out: dict = {"source": "XposedOrNot domain-breaches (verified domains)", "api_key_present": bool(key)}
    if not key:
        out.update({"status": "awaiting_api_key", "domains": [], "breaches": [], "total_exposed_addresses": 0})
        return out
    status, doc, err = _post(key)
    if status == 200 and isinstance(doc, dict):
        out["status"] = "ok"
        out.update(summarize(doc, domains))
        return out
    out["status"] = {
        401: "unauthorized (key invalid or no verified domains)",
        422: "missing_api_key_header",
        429: "rate_limited",
    }.get(status or 0, err or f"http_{status}")
    out.update({"domains": [], "breaches": [], "total_exposed_addresses": 0})
    return out
