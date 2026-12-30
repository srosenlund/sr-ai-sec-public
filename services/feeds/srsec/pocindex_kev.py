"""PoC / KEV / EPSS collector.

Sources (all verified live 2026-12-25, no API key):
- https://pocindex.io/CVE_list.json        every CVE with a linked public PoC
- https://pocindex.io/trending_poc.json   "landed": newest public PoCs
- https://pocindex.io/epss.json           EPSS probability + percentile per CVE
- https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
"""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

from .http import fetch_json
from .matching import STRICT_PRODUCT_TECHS, match_tech
from .watchlist import Watchlist

POCINDEX_CVE_LIST = "https://pocindex.io/CVE_list.json"
POCINDEX_TRENDING = "https://pocindex.io/trending_poc.json"
POCINDEX_EPSS = "https://pocindex.io/epss.json"
CISA_KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _parse_day(value: str | None) -> date | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).date()
    except ValueError:
        try:
            return date.fromisoformat(value[:10])
        except ValueError:
            return None


def _as_text(value) -> str:
    if isinstance(value, list):
        return " ".join(str(v) for v in value)
    return str(value or "")


def stack_matches(entry: dict, tech_stack: list[str]) -> tuple[list[str], str | None]:
    """Return (matched stack items, where).

    Only structured product/vendor/title fields are matched (word-bounded via match_tech).
    For generic core runtimes/servers (STRICT_PRODUCT_TECHS), when product/vendor is populated,
    the title is skipped so mentions such as "authentik ... via Nginx Forward-Auth" do not
    produce false-positive nginx matches.
    """
    prod_vendor = " ".join(x for x in (_as_text(entry.get("product")), _as_text(entry.get("vendor"))) if x.strip())
    title_txt = _as_text(entry.get("title"))
    combined = " ".join(x for x in (prod_vendor, title_txt) if x.strip())
    hits: list[str] = []
    for s in tech_stack:
        hay = prod_vendor if (prod_vendor and s.lower() in STRICT_PRODUCT_TECHS) else combined
        if match_tech(s, hay):
            hits.append(s)
    return (hits, "product") if hits else ([], None)


def kev_stack_matches(v: dict, tech_stack: list[str]) -> list[str]:
    text = " ".join([v.get("vendorProject", ""), v.get("product", ""), v.get("vulnerabilityName", "")])
    # Structured vendor/product/name only; shortDescription prose is not used.
    return [s for s in tech_stack if match_tech(s, text)]


def priority(item: dict) -> tuple:
    return (
        0 if item.get("stack") else 1,
        0 if item.get("stack_match_in") == "product" else 1,
        0 if item.get("kev") else 1,
        -(item.get("epss") or 0),
    )


def build_report(
    cve_list: list[dict],
    trending: dict,
    epss: dict,
    kev_catalog: dict,
    watchlist: Watchlist,
    days: int = 7,
    today: date | None = None,
    top: int = 15,
) -> dict:
    today = today or datetime.now(timezone.utc).date()
    since = today - timedelta(days=days)
    by_cve = {e["cve"]: e for e in cve_list}
    kev = {v["cveID"]: v for v in kev_catalog.get("vulnerabilities", [])}

    def epss_of(cve: str) -> float | None:
        val = epss.get(cve)
        try:
            return float(val[0]) if val else None
        except (TypeError, ValueError, IndexError):
            return None

    # Newest public PoCs (pocindex "landed" list).
    landed: list[dict] = []
    seen_landed: set[str] = set()
    # landed is newest first; one row per CVE (several PoC repos can land for one CVE).
    for x in sorted(trending.get("landed", []), key=lambda x: x.get("released") or "", reverse=True):
        if x["cve"] in seen_landed:
            continue
        seen_landed.add(x["cve"])
        d = _parse_day(x.get("released"))
        if d is None or d < since:
            continue
        entry = by_cve.get(x["cve"], {})
        stack, where = stack_matches({**entry, "title": entry.get("title") or x.get("title")}, watchlist.tech_stack)
        landed.append({
            "cve": x["cve"],
            "released": x.get("released"),
            "title": x.get("title") or (entry.get("title") or ""),
            "cvss": x.get("cvss"),
            "kev": x["cve"] in kev,
            "epss": epss_of(x["cve"]),
            "stack": stack,
            "stack_match_in": where,
            "poc_url": x.get("url"),
            "page": "https://pocindex.io" + x["page"] if x.get("page") else None,
        })

    # CISA KEV entries added in the window.
    kev_recent: list[dict] = []
    for cve, v in kev.items():
        d = _parse_day(v.get("dateAdded"))
        if d is None or d < since:
            continue
        entry = by_cve.get(cve)
        kev_recent.append({
            "cve": cve,
            "date_added": v.get("dateAdded"),
            "vendor": v.get("vendorProject"),
            "product": v.get("product"),
            "name": v.get("vulnerabilityName"),
            "ransomware_use": v.get("knownRansomwareCampaignUse"),
            "due_date": v.get("dueDate"),
            "has_public_poc": bool(entry and entry.get("poc")),
            "epss": epss_of(cve),
            "stack": kev_stack_matches(v, watchlist.tech_stack),
        })
    kev_recent.sort(key=lambda i: (0 if i["stack"] else 1, i["date_added"] or ""), reverse=False)

    # CVEs published in the window that already have a public PoC.
    published: list[dict] = []
    for e in cve_list:
        d = _parse_day(e.get("published")) or _parse_day(e.get("poc_observed"))
        if d is None or d < since or not e.get("poc"):
            continue
        stack, where = stack_matches(e, watchlist.tech_stack)
        published.append({
            "cve": e["cve"],
            "published": d.isoformat(),
            "title": e.get("title") or "",
            "product": e.get("product") or [],
            "kev": e["cve"] in kev,
            "epss": epss_of(e["cve"]),
            "poc_count": len(e.get("poc") or []),
            "stack": stack,
            "stack_match_in": where,
        })

    stack_recent = [p for p in published if p["stack"]]
    stack_recent.sort(key=priority)
    landed.sort(key=priority)
    published_top = sorted(published, key=priority)[:top]

    return {
        "source": {
            "pocindex_generated": trending.get("generated"),
            "cisa_catalog_version": kev_catalog.get("catalogVersion"),
            "cisa_kev_total": len(kev),
            "pocindex_cves_with_poc": len(cve_list),
        },
        "window_days": days,
        "since": since.isoformat(),
        "counts": {
            "landed_pocs": len(landed),
            "landed_pocs_kev": sum(1 for i in landed if i["kev"]),
            "landed_pocs_stack": sum(1 for i in landed if i["stack"]),
            "kev_added": len(kev_recent),
            "kev_added_with_poc": sum(1 for i in kev_recent if i["has_public_poc"]),
            "kev_added_stack": sum(1 for i in kev_recent if i["stack"]),
            "published_with_poc": len(published),
            "published_with_poc_stack": len(stack_recent),
        },
        "stack_matches": stack_recent[:top],
        "landed": landed[:top],
        "kev_recent": kev_recent,
        "published_top": published_top,
    }


def collect(watchlist: Watchlist, days: int = 7, max_age: float = 3600) -> dict:
    cve_list = fetch_json(POCINDEX_CVE_LIST, max_age=max_age, timeout=120)
    trending = fetch_json(POCINDEX_TRENDING, max_age=max_age)
    epss = fetch_json(POCINDEX_EPSS, max_age=max_age)
    kev = fetch_json(CISA_KEV, max_age=max_age)
    return build_report(cve_list, trending, epss, kev, watchlist, days=days)
