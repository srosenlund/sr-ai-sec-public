"""Hudson Rock Cavalier free infostealer lookup (no API key).

Verified live 2026-12-27:
- GET https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain=<domain>
  -> {"total", "employees", "users", "third_parties", "totalUrls", "totalStealers", ...}
  "total" is the number of stealer-infected computers associated with the domain
  (employees + users + third_parties). 0 means no exposure found.
- GET https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email=<email>
  -> {"message", "stealers": [...], "total_corporate_services", "total_user_services"}
  An empty "stealers" list means the address is not associated with an infected computer.
- GET https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-ip?ip=<ip>
  -> {"message", "stealers": [...], "total_corporate_services", "total_user_services"}
  Checks whether a public office/home/VPN IP is associated with stealer-infected computers.

Only counts, malware family/OS labels, and compromise dates are kept. Credentials, logins,
passwords, IPs, computer names and malware paths returned by the API are deliberately dropped
and never stored (see AGENTS.md: do not store stolen credentials or stealer logs).
Requests are sequential with a short pause to stay polite to the free endpoint.
"""

from __future__ import annotations

import ipaddress
import json
import time
import urllib.parse

from .http import FetchError, fetch_bytes

BASE = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"
PAUSE_SECONDS = 1.5


def _int(v) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def _fetch(url: str) -> tuple[int | None, object, str]:
    try:
        status, body, _ = fetch_bytes(url, timeout=30, max_age=6 * 3600)
    except FetchError as e:
        return e.status, None, f"HTTP {e.status}" if e.status else "network error"
    except Exception as e:  # noqa: BLE001
        return None, None, f"{type(e).__name__}"
    try:
        return status, json.loads(body), ""
    except ValueError:
        return status, None, "invalid_json"


def check_domain(domain: str) -> dict:
    url = f"{BASE}/search-by-domain?domain={urllib.parse.quote(domain)}"
    status, doc, err = _fetch(url)
    row = {"domain": domain, "status": "ok", "total": 0, "employees": 0, "users": 0, "third_parties": 0, "total_urls": 0}
    if status != 200 or not isinstance(doc, dict):
        row["status"] = err or f"http_{status}"
        return row
    row.update({
        "total": _int(doc.get("total")),
        "employees": _int(doc.get("employees")),
        "users": _int(doc.get("users")),
        "third_parties": _int(doc.get("third_parties")),
        "total_urls": _int(doc.get("totalUrls")),
    })
    row["exposed"] = row["total"] > 0
    return row


def check_email(email: str) -> dict:
    url = f"{BASE}/search-by-email?email={urllib.parse.quote(email)}"
    status, doc, err = _fetch(url)
    row = {"email": email, "status": "ok", "stealer_count": 0, "corporate_services": 0, "user_services": 0,
           "last_compromised": ""}
    if status != 200 or not isinstance(doc, dict):
        row["status"] = err or f"http_{status}"
        return row
    stealers = [s for s in (doc.get("stealers") or []) if isinstance(s, dict)]
    dates = sorted(str(s.get("date_compromised") or "")[:10] for s in stealers if s.get("date_compromised"))
    row.update({
        "stealer_count": len(stealers),
        "corporate_services": _int(doc.get("total_corporate_services")),
        "user_services": _int(doc.get("total_user_services")),
        "last_compromised": dates[-1] if dates else "",
    })
    row["exposed"] = len(stealers) > 0
    return row


def _is_public_ipv4(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip or "").strip())
        return isinstance(addr, ipaddress.IPv4Address) and addr.is_global
    except ValueError:
        return False


def _extract_stealer_meta(stealers: list[dict]) -> tuple[list[str], list[str], str]:
    """Return (families[:5], os_list[:5], last_compromised_date) — strictly drops creds/paths/names."""
    families: set[str] = set()
    os_set: set[str] = set()
    dates: list[str] = []
    for s in stealers:
        fam = str(s.get("stealer_family") or s.get("malware_family") or s.get("stealer") or "").strip()
        if fam and "/" not in fam and "\\" not in fam:
            families.add(fam[:40])
        os_val = str(s.get("operating_system") or s.get("os") or "").strip()
        if os_val and "/" not in os_val and "\\" not in os_val:
            os_set.add(os_val[:50])
        dc = str(s.get("date_compromised") or "")[:10]
        if len(dc) == 10 and dc[4] == "-":
            dates.append(dc)
    dates.sort()
    return sorted(families)[:5], sorted(os_set)[:5], (dates[-1] if dates else "")


def check_ip(ip: str) -> dict:
    ip_clean = str(ip or "").strip()
    row = {
        "ip": ip_clean,
        "status": "ok",
        "exposed": False,
        "stealer_count": 0,
        "stealer_families": [],
        "os_list": [],
        "corporate_services": 0,
        "user_services": 0,
        "last_compromised": "",
    }
    if not _is_public_ipv4(ip_clean):
        row["status"] = "skipped_non_public"
        return row
    url = f"{BASE}/search-by-ip?ip={urllib.parse.quote(ip_clean)}"
    status, doc, err = _fetch(url)
    if status != 200 or not isinstance(doc, dict):
        row["status"] = err or f"http_{status}"
        return row
    stealers = [s for s in (doc.get("stealers") or []) if isinstance(s, dict)]
    families, os_list, last_date = _extract_stealer_meta(stealers)
    row.update({
        "stealer_count": len(stealers),
        "stealer_families": families,
        "os_list": os_list,
        "corporate_services": _int(doc.get("total_corporate_services")),
        "user_services": _int(doc.get("total_user_services")),
        "last_compromised": last_date,
        "exposed": len(stealers) > 0,
    })
    return row


def collect(domains: list[str], emails: list[str], ips: list[str] | None = None) -> dict:
    dom_rows, mail_rows, ip_rows = [], [], []
    first = True
    for d in domains:
        if not first:
            time.sleep(PAUSE_SECONDS)
        first = False
        r = check_domain(d)
        r.setdefault("exposed", False)
        dom_rows.append(r)
    for e in emails:
        if not first:
            time.sleep(PAUSE_SECONDS)
        first = False
        r = check_email(e)
        r.setdefault("exposed", False)
        mail_rows.append(r)
    seen_ips: set[str] = set()
    for ip in ips or []:
        ip_clean = str(ip or "").strip()
        if not ip_clean or ip_clean in seen_ips:
            continue
        seen_ips.add(ip_clean)
        if not first:
            time.sleep(PAUSE_SECONDS)
        first = False
        ip_rows.append(check_ip(ip_clean))
    all_rows = dom_rows + mail_rows + ip_rows
    errors = [r for r in all_rows if r["status"] not in ("ok", "skipped_non_public")]
    hits = (
        sum(1 for r in dom_rows if r["exposed"])
        + sum(1 for r in mail_rows if r["exposed"])
        + sum(1 for r in ip_rows if r["exposed"])
    )
    return {
        "source": "Hudson Rock Cavalier (free OSINT, no key)",
        "status": "ok" if not errors else ("partial" if len(errors) < len(all_rows) else "error"),
        "domains": dom_rows,
        "emails": mail_rows,
        "ips": ip_rows,
        "hits": hits,
    }
