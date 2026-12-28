"""Danish & Nordic zero-key public intelligence sources (pure stdlib).

Verified live zero-key sources (2026-12-28):
- BLOO Danish CVR API (third-party mirror of Erhvervsstyrelsen CVR, up to 1 day lag)
  https://bloo.dk/api/v1/virksomhed/{cvr} and /api/v1/soeg?q={query}&limit=3
- dhd.dk .dk DNS & Mail History API (third-party weekly/daily .dk zone scan)
  https://www.dhd.dk/api/v1/domain/{domain} and /history
- FM CyberSecurity Scandinavia Incidents CSV (CC BY 4.0)
  https://fmcybersecurity.com/data/attacks/scandinavia-en.csv
- Curated static links to official Danish SMB / NIS 2 / DORA / GDPR resources.

Strictly read-only and zero API keys required. Always preserves attribution
for CC BY 4.0 and third-party sources.
"""

from __future__ import annotations

import csv
import io
import json
import re
import sys
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

if __package__ in (None, ""):
    _here = str(Path(__file__).resolve().parent)
    sys.path = [p for p in sys.path if p != _here]
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from srsec.http import FetchError, fetch_bytes  # noqa: E402
from srsec.watchlist import Watchlist, load_watchlist  # noqa: E402

BLOO_BASE = "https://bloo.dk/api/v1"
BLOO_ATTRIBUTION = "BLOO / CVR (Erhvervsstyrelsen)"
DHD_BASE = "https://www.dhd.dk/api/v1/domain"
DHD_SOURCE = "dhd.dk (third-party .dk zone scan)"
FM_CSV_URL = "https://fmcybersecurity.com/data/attacks/scandinavia-en.csv"
FM_ATTRIBUTION = "FM CyberSecurity (CC BY 4.0)"

CACHE_TTL_SEC = 12 * 3600

DANISH_SMB_RESOURCES: tuple[dict[str, str], ...] = (
    {
        "id": "sikkerdigital-9-raad",
        "title_da": "Sikkerdigital — 9 råd om digital sikkerhed",
        "title_en": "Sikkerdigital — 9 digital security recommendations",
        "url": "https://www.sikkerdigital.dk/virksomhed/raad-om-digital-sikkerhed",
        "org": "Erhvervsstyrelsen / SAMSIK",
    },
    {
        "id": "sikkerdigital-varsling",
        "title_da": "Sikkerdigital — Varslingstjeneste for virksomheder",
        "title_en": "Sikkerdigital — Alert service for Danish businesses",
        "url": "https://www.sikkerdigital.dk/virksomhed/test-og-vaerktoejer/varslingstjeneste-for-virksomheder",
        "org": "Erhvervsstyrelsen / SAMSIK",
    },
    {
        "id": "sikkerdigital-nis2tjek",
        "title_da": "Sikkerdigital — NIS 2-tjek",
        "title_en": "Sikkerdigital — NIS 2 self-check",
        "url": "https://nis2tjek.sikkerdigital.dk/",
        "org": "Erhvervsstyrelsen",
    },
    {
        "id": "dmaerket-nis2",
        "title_da": "D-mærket — NIS 2 vejledning",
        "title_en": "D-mærket — NIS 2 guidance",
        "url": "https://www.d-maerket.dk/da/nis2",
        "org": "D-mærket",
    },
    {
        "id": "datatilsynet-brud",
        "title_da": "Datatilsynet — Anmeld sikkerhedsbrud (GDPR 72t)",
        "title_en": "Datatilsynet — Report personal data breach (GDPR 72h)",
        "url": "https://www.datatilsynet.dk/sikkerhedsbrud/anmeld-sikkerhedsbrud",
        "org": "Datatilsynet",
    },
    {
        "id": "finanstilsynet-dora",
        "title_da": "Finanstilsynet — DORA IKT-hændelsesrapportering",
        "title_en": "Finanstilsynet — DORA ICT incident reporting",
        "url": "https://www.finanstilsynet.dk/finansielle-temaer/tilsyn-med-ikt-og-datasikkerhed/indberetning-af-ikt-relaterede-haendelser-i-henhold-til-dora",
        "org": "Finanstilsynet",
    },
)

_DMARC_RANK: dict[str, int] = {"missing": 0, "none": 1, "quarantine": 2, "reject": 3}
_CVR_RE = re.compile(r"^\d{8}$")


def _default_fetcher(url: str) -> bytes:
    status, body, _ = fetch_bytes(url, timeout=25, max_age=CACHE_TTL_SEC)
    if status == 404:
        return b""
    if status != 200:
        raise FetchError(url, status, f"HTTP {status}")
    return body


def _parse_dmarc_policy(raw_txt: str) -> str:
    txt = str(raw_txt or "").lower()
    if not txt:
        return "missing"
    m = re.search(r"\bp\s*=\s*(none|quarantine|reject)\b", txt)
    return m.group(1) if m else "missing"


def _extract_dmarc_from_dhd(data: dict) -> str:
    dm = data.get("dmarc")
    if isinstance(dm, list) and dm:
        first = dm[0]
        if isinstance(first, dict):
            return _parse_dmarc_policy(first.get("txt") or "")
        return _parse_dmarc_policy(str(first))
    if isinstance(dm, dict):
        return _parse_dmarc_policy(dm.get("txt") or dm.get("policy") or "")
    if isinstance(dm, str):
        return _parse_dmarc_policy(dm)
    return "missing"


def _extract_spf_from_dhd(data: dict) -> str:
    txts = data.get("txt")
    if isinstance(txts, list):
        for entry in txts:
            val = entry.get("txt") if isinstance(entry, dict) else str(entry)
            if str(val or "").strip().lower().startswith("v=spf1"):
                return str(val).strip()
    if isinstance(data.get("spf"), str):
        return str(data["spf"]).strip()
    return ""


def _extract_mtasts_from_dhd(data: dict) -> str:
    ms = data.get("mtasts") or data.get("mta_sts")
    if isinstance(ms, dict):
        mode = str(ms.get("mode") or "").strip().lower()
        status = str(ms.get("status") or "").strip().lower()
        if mode in ("enforce", "testing"):
            return mode
        if ms.get("txt_found") or ms.get("policy_found"):
            return status or "present"
        return status or "missing"
    if isinstance(ms, bool):
        return "enforce" if ms else "missing"
    if isinstance(ms, str) and ms.strip():
        return ms.strip().lower()
    return "missing"


def _extract_dnssec_from_dhd(data: dict) -> str:
    ds = data.get("dnssec")
    if isinstance(ds, dict):
        return str(ds.get("status") or ("secure" if ds.get("ds_found") else "insecure")).strip().lower()
    if isinstance(ds, bool):
        return "secure" if ds else "insecure"
    if isinstance(ds, str) and ds.strip():
        return ds.strip().lower()
    return "unknown"


def _extract_list_hosts(raw, key: str) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    for item in raw:
        if isinstance(item, dict):
            val = str(item.get(key) or "").strip().lower().rstrip(".")
        else:
            val = str(item or "").strip().lower().rstrip(".")
        if val and val not in out:
            out.append(val)
    return out


def fetch_cvr_enrichment(
    wl: Watchlist,
    fetcher: Callable[[str], bytes] | None = None,
) -> dict:
    """Enrich up to 5 company entities via BLOO Danish CVR API (no key)."""
    fetch_fn = fetcher or _default_fetcher
    companies = [e for e in (wl.entities or []) if str(e.get("type") or "").lower() == "company"][:5]
    if not companies:
        return {
            "status": "skipped",
            "attribution": BLOO_ATTRIBUTION,
            "note": "No company entities in watchlist",
            "lookups": [],
        }

    lookups: list[dict] = []
    ok = 0
    for ent in companies:
        label = str(ent.get("label") or ent.get("name") or "").strip()
        raw_cvr = re.sub(r"\s+", "", str(ent.get("cvr") or ""))
        ent_id = str(ent.get("id") or "")
        if _CVR_RE.match(raw_cvr):
            url = f"{BLOO_BASE}/virksomhed/{raw_cvr}"
            try:
                body = fetch_fn(url)
                if not body:
                    lookups.append({
                        "entity_id": ent_id,
                        "label": label,
                        "match_confidence": "exact_cvr",
                        "status": "not_found",
                        "cvr": raw_cvr,
                        "attribution": BLOO_ATTRIBUTION,
                    })
                    continue
                payload = json.loads(body)
                rec = payload.get("data") if isinstance(payload, dict) else None
                if not isinstance(rec, dict) or not rec.get("cvrNummer"):
                    lookups.append({
                        "entity_id": ent_id,
                        "label": label,
                        "match_confidence": "exact_cvr",
                        "status": "not_found",
                        "cvr": raw_cvr,
                        "attribution": BLOO_ATTRIBUTION,
                    })
                    continue
                ok += 1
                branche_raw = rec.get("branche")
                branche = branche_raw.get("tekst", "") if isinstance(branche_raw, dict) else str(branche_raw or "")
                lookups.append({
                    "entity_id": ent_id,
                    "label": label,
                    "match_confidence": "exact_cvr",
                    "status": "ok",
                    "cvr": str(rec.get("cvrNummer") or raw_cvr),
                    "official_name": str(rec.get("navn") or ""),
                    "company_status": str(rec.get("status") or ""),
                    "legal_form": str(rec.get("virksomhedsform") or ""),
                    "founded": str(rec.get("stiftelsesdato") or ""),
                    "industry": branche,
                    "employees": rec.get("ansatte"),
                    "website": str(rec.get("hjemmeside") or ""),
                    "updated_at": str(rec.get("sidstOpdateret") or rec.get("sidstIndlaest") or ""),
                    "attribution": BLOO_ATTRIBUTION,
                })
            except (FetchError, ValueError, OSError) as exc:
                lookups.append({
                    "entity_id": ent_id,
                    "label": label,
                    "match_confidence": "exact_cvr",
                    "status": f"error: {type(exc).__name__}",
                    "cvr": raw_cvr,
                    "attribution": BLOO_ATTRIBUTION,
                })
        elif label:
            q = urllib.parse.quote(label, safe="")
            url = f"{BLOO_BASE}/soeg?q={q}&limit=3"
            try:
                body = fetch_fn(url)
                if not body:
                    lookups.append({
                        "entity_id": ent_id,
                        "label": label,
                        "match_confidence": "name_match",
                        "status": "not_found",
                        "candidates": [],
                        "attribution": BLOO_ATTRIBUTION,
                    })
                    continue
                payload = json.loads(body)
                rows = payload.get("data") if isinstance(payload, dict) else None
                cands = []
                for r in (rows or [])[:3]:
                    if not isinstance(r, dict):
                        continue
                    cands.append({
                        "cvr": str(r.get("cvrNummer") or ""),
                        "official_name": str(r.get("navn") or ""),
                        "company_status": str(r.get("status") or ""),
                        "legal_form": str(r.get("virksomhedsform") or ""),
                        "city": str(r.get("postby") or ""),
                        "industry": str(r.get("branche") or ""),
                        "founded": str(r.get("stiftet") or ""),
                    })
                ok += 1
                lookups.append({
                    "entity_id": ent_id,
                    "label": label,
                    "match_confidence": "name_match",
                    "status": "ok" if cands else "not_found",
                    "note": "Name search candidate only — does not prove domain ownership",
                    "candidates": cands,
                    "attribution": BLOO_ATTRIBUTION,
                })
            except (FetchError, ValueError, OSError) as exc:
                lookups.append({
                    "entity_id": ent_id,
                    "label": label,
                    "match_confidence": "name_match",
                    "status": f"error: {type(exc).__name__}",
                    "candidates": [],
                    "attribution": BLOO_ATTRIBUTION,
                })

    overall = "ok" if ok == len(companies) else ("partial" if ok > 0 else "error")
    return {
        "status": overall,
        "attribution": BLOO_ATTRIBUTION,
        "note": "Third-party CVR mirror (up to 1 day lag); public registry fields only.",
        "lookups": lookups,
    }


def detect_dhd_regressions(current: dict, previous: dict) -> list[str]:
    """Compare current dhd.dk snapshot against a previous history entry."""
    regs: list[str] = []
    if not isinstance(previous, dict) or not previous:
        return regs

    cur_dnssec = str(current.get("dnssec") or "").lower()
    prev_dnssec = str(previous.get("dnssec") or "").lower()
    if prev_dnssec == "secure" and cur_dnssec and cur_dnssec != "secure":
        regs.append("dnssec_dropped")

    if "dmarc" in previous:
        cur_dm = _parse_dmarc_policy(current.get("dmarc") or "") if "=" in str(current.get("dmarc") or "") else str(current.get("dmarc") or "missing").lower()
        prev_dm = _parse_dmarc_policy(previous.get("dmarc") or "") if "=" in str(previous.get("dmarc") or "") else str(previous.get("dmarc") or "missing").lower()
        if _DMARC_RANK.get(cur_dm, 0) < _DMARC_RANK.get(prev_dm, 0):
            regs.append("dmarc_weakened")

    if "mta_sts" in previous or "mtasts" in previous:
        prev_ms = str(previous.get("mta_sts") or previous.get("mtasts") or "missing").lower()
        cur_ms = str(current.get("mta_sts") or "missing").lower()
        if prev_ms in ("enforce", "testing", "present", "ok") and cur_ms in ("missing", "none", ""):
            regs.append("mta_sts_dropped")

    if "mx" in previous and isinstance(previous.get("mx"), list):
        prev_mx = sorted(str(x).lower().rstrip(".") for x in previous["mx"] if x)
        cur_mx = sorted(str(x).lower().rstrip(".") for x in (current.get("mx") or []) if x)
        if prev_mx and cur_mx != prev_mx:
            regs.append("mx_changed")
    elif previous.get("mx_cnt") is not None and current.get("mx") is not None:
        if int(previous["mx_cnt"]) != len(current.get("mx") or []):
            regs.append("mx_changed")

    if "ns" in previous and isinstance(previous.get("ns"), list):
        prev_ns = sorted(str(x).lower().rstrip(".") for x in previous["ns"] if x)
        cur_ns = sorted(str(x).lower().rstrip(".") for x in (current.get("ns") or []) if x)
        if prev_ns and cur_ns != prev_ns:
            regs.append("ns_changed")
    elif previous.get("ns_cnt") is not None and current.get("ns") is not None:
        if int(previous["ns_cnt"]) != len(current.get("ns") or []):
            regs.append("ns_changed")

    return regs


def fetch_dhd_dk(
    wl: Watchlist,
    fetcher: Callable[[str], bytes] | None = None,
) -> dict:
    """Fetch third-party .dk DNS/mail history from dhd.dk for up to 10 .dk domains."""
    fetch_fn = fetcher or _default_fetcher
    dk_domains = [d for d in (wl.domains or []) if d.lower().rstrip(".").endswith(".dk")][:10]
    if not dk_domains:
        return {
            "status": "skipped",
            "source": DHD_SOURCE,
            "note": "No .dk domains in watchlist",
            "domains": [],
            "regressions_count": 0,
        }

    out_domains: list[dict] = []
    ok = 0
    total_regs = 0
    for dom in dk_domains:
        dom_clean = dom.lower().rstrip(".")
        try:
            raw_cur = fetch_fn(f"{DHD_BASE}/{dom_clean}")
            if not raw_cur:
                out_domains.append({"domain": dom_clean, "status": "not_found", "source": DHD_SOURCE, "regressions": []})
                continue
            cur_payload = json.loads(raw_cur)
            data = cur_payload.get("data") if isinstance(cur_payload, dict) else None
            if not isinstance(data, dict):
                out_domains.append({"domain": dom_clean, "status": "not_found", "source": DHD_SOURCE, "regressions": []})
                continue

            hist_rows: list[dict] = []
            try:
                raw_hist = fetch_fn(f"{DHD_BASE}/{dom_clean}/history")
                if raw_hist:
                    hp = json.loads(raw_hist)
                    if isinstance(hp, dict) and isinstance(hp.get("data"), list):
                        hist_rows = [r for r in hp["data"] if isinstance(r, dict)]
            except (FetchError, ValueError, OSError):
                hist_rows = []

            scan = data.get("scan") if isinstance(data.get("scan"), dict) else {}
            ns_hosts = _extract_list_hosts(data.get("ns"), "nameserver")
            mx_hosts = _extract_list_hosts(data.get("mx"), "host")
            caa_vals = _extract_list_hosts(data.get("caa"), "value")
            cur_summary = {
                "domain": dom_clean,
                "status": "ok",
                "source": DHD_SOURCE,
                "scanned_at": str(scan.get("scanned_at") or ""),
                "history_scans_count": len(hist_rows),
                "ns": ns_hosts,
                "mx": mx_hosts,
                "dnssec": _extract_dnssec_from_dhd(data),
                "dmarc": _extract_dmarc_from_dhd(data),
                "spf": _extract_spf_from_dhd(data),
                "mta_sts": _extract_mtasts_from_dhd(data),
                "caa": caa_vals,
                "sovereignty_score": (data.get("sovereignty") or {}).get("score") if isinstance(data.get("sovereignty"), dict) else None,
            }

            prev_row: dict = {}
            if len(hist_rows) >= 2:
                prev_row = hist_rows[1]
            elif len(hist_rows) == 1 and str(hist_rows[0].get("id") or "") != str(scan.get("id") or ""):
                prev_row = hist_rows[0]

            regressions = detect_dhd_regressions(cur_summary, prev_row)
            cur_summary["regressions"] = regressions
            cur_summary["previous_scanned_at"] = str(prev_row.get("scanned_at") or "") if prev_row else ""
            total_regs += len(regressions)
            ok += 1
            out_domains.append(cur_summary)
        except (FetchError, ValueError, OSError) as exc:
            out_domains.append({
                "domain": dom_clean,
                "status": f"error: {type(exc).__name__}",
                "source": DHD_SOURCE,
                "regressions": [],
            })

    overall = "ok" if ok == len(dk_domains) else ("partial" if ok > 0 else "error")
    return {
        "status": overall,
        "source": DHD_SOURCE,
        "domains": out_domains,
        "regressions_count": total_regs,
    }


def _build_watchlist_patterns(wl: Watchlist) -> list[tuple[str, re.Pattern[str]]]:
    terms: list[str] = []
    for ent in wl.entities or []:
        if str(ent.get("type") or "").lower() == "company":
            lbl = str(ent.get("label") or ent.get("name") or "").strip()
            if len(lbl) >= 4:
                terms.append(lbl)
            for al in ent.get("aliases") or []:
                als = str(al or "").strip()
                if len(als) >= 4:
                    terms.append(als)
    for dom in wl.domains or []:
        d = dom.strip().lower().rstrip(".")
        if len(d) >= 4:
            terms.append(d)
    seen: set[str] = set()
    patterns: list[tuple[str, re.Pattern[str]]] = []
    for t in terms:
        tl = t.lower()
        if tl in seen:
            continue
        seen.add(tl)
        pat = re.compile(rf"(?<![a-z0-9]){re.escape(t)}(?![a-z0-9])", re.IGNORECASE)
        patterns.append((t, pat))
    return patterns


def fetch_fm_incidents(
    wl: Watchlist,
    *,
    days: int = 30,
    fetcher: Callable[[str], bytes] | None = None,
    now: datetime | None = None,
) -> dict:
    """Fetch FM CyberSecurity Scandinavia incidents CSV (CC BY 4.0)."""
    fetch_fn = fetcher or _default_fetcher
    ref = now or datetime.now(timezone.utc)
    cutoff = (ref - timedelta(days=days)).strftime("%Y-%m-%d")

    try:
        raw = fetch_fn(FM_CSV_URL)
        text = raw.decode("utf-8-sig")
    except (FetchError, UnicodeDecodeError, OSError) as exc:
        return {
            "status": f"error: {type(exc).__name__}",
            "attribution": FM_ATTRIBUTION,
            "url": FM_CSV_URL,
            "window_days": int(days),
            "counts_by_country": {"DK": 0, "NO": 0, "SE": 0},
            "recent": [],
            "watchlist_hits": [],
        }

    reader = csv.DictReader(io.StringIO(text))
    patterns = _build_watchlist_patterns(wl)
    counts = {"DK": 0, "NO": 0, "SE": 0}
    in_window: list[dict] = []
    watchlist_hits: list[dict] = []
    total_rows = 0

    for row in reader:
        if not isinstance(row, dict):
            continue
        total_rows += 1
        dt = str(row.get("date") or "").strip()[:10]
        title = str(row.get("title") or "").strip()
        summary = str(row.get("summary") or "").strip()
        details = str(row.get("details") or "").strip()
        countries_raw = str(row.get("countries") or "").upper()
        c_list = [c.strip() for c in re.split(r"[,;\s]+", countries_raw) if c.strip()]
        src_urls = [u.strip() for u in re.split(r"[;\s]+", str(row.get("source_urls") or "")) if u.strip().startswith("http")]

        blob = f"{title} {summary} {details}"
        matched_terms = [label for label, pat in patterns if pat.search(blob)]
        if matched_terms:
            watchlist_hits.append({
                "id": str(row.get("id") or ""),
                "date": dt,
                "title": title[:140],
                "countries": c_list,
                "tags": str(row.get("tags") or ""),
                "summary": summary[:220],
                "matched": matched_terms[:5],
                "source_url": src_urls[0] if src_urls else "",
                "attribution": FM_ATTRIBUTION,
            })

        if dt and dt >= cutoff:
            for code in ("DK", "NO", "SE"):
                if code in c_list:
                    counts[code] += 1
            in_window.append({
                "id": str(row.get("id") or ""),
                "date": dt,
                "title": title[:140],
                "countries": c_list,
                "tags": str(row.get("tags") or ""),
                "summary": summary[:200],
                "source_url": src_urls[0] if src_urls else "",
            })

    in_window.sort(key=lambda r: (1 if "DK" in r["countries"] else 0, r["date"], r["title"]), reverse=True)
    watchlist_hits.sort(key=lambda r: (r["date"], r["title"]), reverse=True)

    return {
        "status": "ok",
        "attribution": FM_ATTRIBUTION,
        "url": FM_CSV_URL,
        "window_days": int(days),
        "total_rows": total_rows,
        "window_total": len(in_window),
        "counts_by_country": counts,
        "recent": in_window[:10],
        "watchlist_hits": watchlist_hits[:10],
    }


def collect(
    wl: Watchlist,
    *,
    days: int = 30,
    fetcher: Callable[[str], bytes] | None = None,
    now: datetime | None = None,
) -> dict:
    """Collect Danish & Nordic zero-key public intelligence sources."""
    cvr = fetch_cvr_enrichment(wl, fetcher=fetcher)
    dhd = fetch_dhd_dk(wl, fetcher=fetcher)
    fm = fetch_fm_incidents(wl, days=days, fetcher=fetcher, now=now)

    statuses = [cvr.get("status"), dhd.get("status"), fm.get("status")]
    ok_n = sum(1 for s in statuses if s == "ok")
    if ok_n == len(statuses):
        overall = "ok"
    elif any(s in ("ok", "partial") for s in statuses):
        overall = "partial"
    elif all(s == "skipped" for s in statuses):
        overall = "skipped"
    else:
        overall = "error"

    return {
        "status": overall,
        "cvr": cvr,
        "dhd_dk": dhd,
        "fm_incidents": fm,
        "resources": list(DANISH_SMB_RESOURCES),
    }


def main(argv: list[str] | None = None) -> int:
    root = Path(__file__).resolve().parents[3]
    wl_path = root / "config" / "watchlist.yaml"
    if not wl_path.exists():
        wl_path = root / "config" / "watchlist.example.yaml"
    wl = load_watchlist(wl_path)
    out = collect(wl)
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0 if out["status"] in ("ok", "partial", "skipped") else 1


if __name__ == "__main__":
    raise SystemExit(main())
