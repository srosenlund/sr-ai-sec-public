"""Shadowserver free daily network reports integration (#5).

Reads credentials and report directory from environment only:
- SHADOWSERVER_API_KEY
- SHADOWSERVER_API_SECRET
- SHADOWSERVER_REPORTS_DIR (optional local directory of downloaded .json/.csv reports)

Without local reports or API credentials, returns status="awaiting_api_key".
Never prints or outputs credential values.
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import json
import os
import sys
from collections import Counter
from pathlib import Path

if __package__ in (None, ""):
    _here = str(Path(__file__).resolve().parent)
    sys.path = [p for p in sys.path if p != _here]
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import urllib.error  # noqa: E402
import urllib.request  # noqa: E402

API_LIST_URL = "https://transform.shadowserver.org/api2/reports/list"
API_DOWNLOAD_URL = "https://transform.shadowserver.org/api2/reports/download"
PRIORITY_REPORT_PREFIXES = (
    "botnet_drone",
    "sinkhole_http_drone",
    "compromised_website",
    "device_id",
    "scan_",
)
USER_AGENT = "sr-ai-sec-public/1.0 (+https://github.com/srosenlund/sr-ai-sec-public)"


def _host_matches(candidate: str, domains: set[str]) -> bool:
    c = str(candidate or "").strip().lower().rstrip(".")
    if not c:
        return False
    return any(c == d or c.endswith("." + d) for d in domains)


def _normalize_row(report_type: str, row: dict) -> dict:
    host = str(row.get("hostname") or row.get("domain") or row.get("tag") or "").strip().lower()
    ip = str(row.get("ip") or row.get("src_ip") or "").strip()
    port_raw = row.get("port") or row.get("src_port") or 0
    try:
        port = int(port_raw or 0)
    except (TypeError, ValueError):
        port = 0
    ts = str(row.get("timestamp") or row.get("date") or "")[:19]
    sev_raw = str(row.get("severity") or "").strip().lower()
    if sev_raw not in ("critical", "high", "medium", "low"):
        sev_raw = "high" if any(k in report_type.lower() for k in ("vulnerable", "compromised", "malware", "botnet")) else "medium"
    detail = str(row.get("service") or row.get("infection") or row.get("description") or row.get("status") or report_type)[:120]
    return {
        "report_type": report_type,
        "timestamp": ts,
        "host": host,
        "ip": ip,
        "port": port,
        "severity": sev_raw,
        "detail": detail,
    }


def parse_reports_dir(reports_dir: Path, domains: list[str], ips: set[str] | None = None) -> tuple[int, list[dict]]:
    """Parse local Shadowserver .json and .csv files filtered to watched domains/IPs."""
    dom_set = {str(d).strip().lower().rstrip(".") for d in domains if str(d).strip()}
    ip_set = {str(x).strip() for x in (ips or set()) if str(x).strip()}
    findings: list[dict] = []
    files_parsed = 0

    if not reports_dir.exists() or not reports_dir.is_dir():
        return 0, []

    for path in sorted(reports_dir.iterdir()):
        if not path.is_file():
            continue
        suffix = path.suffix.lower()
        if suffix not in (".json", ".csv"):
            continue
        report_type = path.stem[:50]
        rows: list[dict] = []
        try:
            if suffix == ".json":
                doc = json.loads(path.read_text(encoding="utf-8", errors="replace"))
                if isinstance(doc, list):
                    rows = [r for r in doc if isinstance(r, dict)]
                elif isinstance(doc, dict):
                    rows = [doc]
            else:
                with path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
                    rows = [dict(r) for r in csv.DictReader(fh)]
        except (OSError, ValueError, csv.Error):
            continue
        files_parsed += 1
        for r in rows:
            host_hit = any(_host_matches(r.get(k, ""), dom_set) for k in ("hostname", "domain", "tag"))
            ip_val = str(r.get("ip") or r.get("src_ip") or "").strip()
            ip_hit = bool(ip_val and ip_val in ip_set)
            if dom_set and not (host_hit or ip_hit):
                continue
            findings.append(_normalize_row(report_type, r))

    findings.sort(key=lambda f: f.get("timestamp") or "", reverse=True)
    return files_parsed, findings


def _signed_post(url: str, body: dict, api_secret: str, timeout: float = 20) -> tuple[int, bytes, str]:
    """Perform an HMAC-SHA256 signed POST to Shadowserver API v2."""
    payload = json.dumps(body).encode("utf-8")
    sig = hmac.new(api_secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    req = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "HMAC2": sig,
            "User-Agent": USER_AGENT,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status or 200), resp.read(), ""
    except urllib.error.HTTPError as exc:
        return int(exc.code), b"", f"http_{exc.code}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return 0, b"", f"error_{type(exc).__name__}"


def _parse_report_bytes(report_type: str, data: bytes, dom_set: set[str], ip_set: set[str]) -> list[dict]:
    """Parse JSON or CSV Shadowserver report payload filtered to watched domains/IPs."""
    text = data.decode("utf-8", errors="replace").strip()
    if not text:
        return []
    rows: list[dict] = []
    if text[0] in "[{":
        try:
            doc = json.loads(text)
            if isinstance(doc, list):
                rows = [r for r in doc if isinstance(r, dict)]
            elif isinstance(doc, dict):
                rows = [doc]
        except ValueError:
            rows = []
    else:
        try:
            rows = [dict(r) for r in csv.DictReader(text.splitlines())]
        except csv.Error:
            rows = []
    out: list[dict] = []
    for r in rows:
        host_hit = any(_host_matches(r.get(k, ""), dom_set) for k in ("hostname", "domain", "tag"))
        ip_val = str(r.get("ip") or r.get("src_ip") or "").strip()
        ip_hit = bool(ip_val and ip_val in ip_set)
        if dom_set and not (host_hit or ip_hit):
            continue
        out.append(_normalize_row(report_type, r))
    return out


def _fetch_api_reports(
    api_key: str,
    api_secret: str,
    domains: list[str],
    ips: set[str] | None = None,
    *,
    max_reports: int = 10,
    timeout: float = 20,
    post_fn=None,
) -> tuple[str, int, list[dict]]:
    """List and download recent Shadowserver reports via HMAC2-signed API v2."""
    post = post_fn or _signed_post
    st, raw, err = post(API_LIST_URL, {"apikey": api_key}, api_secret, timeout=timeout)
    if err or st != 200:
        return (err or f"http_{st}"), 0, []
    try:
        listing = json.loads(raw.decode("utf-8", errors="replace") or "[]")
    except ValueError:
        return "invalid_json", 0, []
    if not isinstance(listing, list):
        return "ok", 0, []

    def _priority(item: dict) -> tuple[int, str]:
        rtype = str(item.get("type") or item.get("file") or "").lower()
        prio = 0 if any(rtype.startswith(p) for p in PRIORITY_REPORT_PREFIXES) else 1
        ts = str(item.get("timestamp") or "")
        return (prio, ts)

    candidates = [x for x in listing if isinstance(x, dict) and x.get("id")]
    candidates.sort(key=lambda x: (_priority(x)[0], x.get("timestamp") or ""), reverse=False)
    # Prefer priority prefixes, newest first within each group
    pri_items = [x for x in candidates if _priority(x)[0] == 0]
    other_items = [x for x in candidates if _priority(x)[0] == 1]
    pri_items.sort(key=lambda x: str(x.get("timestamp") or ""), reverse=True)
    other_items.sort(key=lambda x: str(x.get("timestamp") or ""), reverse=True)
    selected = (pri_items + other_items)[:max_reports]

    dom_set = {str(d).strip().lower().rstrip(".") for d in domains if str(d).strip()}
    ip_set = {str(x).strip() for x in (ips or set()) if str(x).strip()}
    findings: list[dict] = []
    downloaded = 0
    for item in selected:
        rid = str(item.get("id"))
        rtype = str(item.get("type") or Path(str(item.get("file") or "report")).stem)[:50]
        dst, draw, derr = post(API_DOWNLOAD_URL, {"apikey": api_key, "id": rid}, api_secret, timeout=timeout)
        if derr or dst != 200 or not draw:
            continue
        downloaded += 1
        findings.extend(_parse_report_bytes(rtype, draw, dom_set, ip_set))

    findings.sort(key=lambda f: f.get("timestamp") or "", reverse=True)
    return "ok", downloaded or len(candidates), findings


def _probe_api_list(api_key: str, api_secret: str, timeout: float = 15) -> tuple[str, int]:
    """Signed Shadowserver API v2 reports/list check (HMAC-SHA256)."""
    st, raw, err = _signed_post(API_LIST_URL, {"apikey": api_key}, api_secret, timeout=timeout)
    if err or st != 200:
        return err or f"http_{st}", 0
    try:
        doc = json.loads(raw.decode("utf-8", errors="replace") or "[]")
        return "ok", (len(doc) if isinstance(doc, list) else 0)
    except ValueError:
        return "invalid_json", 0


def collect(
    domains: list[str],
    *,
    ips: set[str] | None = None,
    reports_dir: str | Path | None = None,
    api_key: str | None = None,
    api_secret: str | None = None,
    post_fn=None,
) -> dict:
    """Collect Shadowserver findings from local report files and/or API v2 downloads."""
    key = api_key if api_key is not None else os.environ.get("SHADOWSERVER_API_KEY", "").strip()
    secret = api_secret if api_secret is not None else os.environ.get("SHADOWSERVER_API_SECRET", "").strip()
    rdir_str = str(reports_dir) if reports_dir is not None else os.environ.get("SHADOWSERVER_REPORTS_DIR", "").strip()

    if rdir_str:
        parsed_count, findings = parse_reports_dir(Path(rdir_str), domains, ips=ips)
        counts = dict(Counter(f["report_type"] for f in findings))
        return {
            "status": "ok",
            "api_key_present": bool(key and secret),
            "reports_parsed": parsed_count,
            "findings_count": len(findings),
            "counts_by_type": counts,
            "recent_findings": findings[:20],
        }

    if key and secret:
        st, count, findings = _fetch_api_reports(key, secret, domains, ips=ips, post_fn=post_fn)
        counts = dict(Counter(f["report_type"] for f in findings))
        return {
            "status": st,
            "api_key_present": True,
            "reports_parsed": count,
            "findings_count": len(findings),
            "counts_by_type": counts,
            "recent_findings": findings[:20],
        }

    return {
        "status": "awaiting_api_key",
        "api_key_present": False,
        "reports_parsed": 0,
        "findings_count": 0,
        "counts_by_type": {},
        "recent_findings": [],
    }
