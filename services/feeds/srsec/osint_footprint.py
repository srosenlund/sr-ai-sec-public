"""Username footprint with soxoj/maigret (top sites, no login, no recursion).

Runs maigret as a subprocess for the watchlist username (default "alexmorgan") against
the top N sites, without recursion or page extraction, and keeps only the sites where
the username is claimed. Results are cached for 12 hours because the scan takes ~10 s.
"Claimed" means a profile URL exists for that username; it does not prove the watchlist owner controls it.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

CACHE = Path(".cache") / "maigret"
MAX_AGE = 12 * 3600


def _binary() -> str | None:
    cand = Path(sys.executable).parent / "maigret"
    if cand.exists():
        return str(cand)
    return shutil.which("maigret")


def parse_report(doc: dict) -> list[dict]:
    rows = []
    for site, v in (doc or {}).items():
        if not isinstance(v, dict):
            continue
        st = v.get("status")
        status = st.get("status") if isinstance(st, dict) else st
        if str(status).lower() != "claimed":
            continue
        tags = st.get("tags", []) if isinstance(st, dict) else []
        rows.append({
            "site": site,
            "url": str(v.get("url_user") or ""),
            "tags": [t for t in tags if t not in ("us",)][:4],
        })
    return sorted(rows, key=lambda r: r["site"].lower())


def scan(username: str = "alexmorgan", top: int = 150, timeout_s: int = 45) -> dict:
    CACHE.mkdir(parents=True, exist_ok=True)
    cp = CACHE / f"{username}_top{top}.json"
    if cp.exists() and time.time() - cp.stat().st_mtime < MAX_AGE:
        try:
            cached = json.loads(cp.read_text())
            cached["cached"] = True
            return cached
        except ValueError:
            pass
    exe = _binary()
    if not exe:
        return {"status": "error", "error": "maigret not installed", "username": username, "claimed": []}
    with tempfile.TemporaryDirectory() as tmp:
        cmd = [exe, username, "--top-sites", str(top), "--no-recursion", "--no-extracting",
               "--timeout", "8", "--retries", "0", "-J", "simple", "--folderoutput", tmp,
               "--no-progressbar", "--no-autoupdate", "--dns-resolver", "threaded"]
        try:
            subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
        except subprocess.TimeoutExpired:
            pass
        except OSError as e:
            return {"status": "error", "error": str(e), "username": username, "claimed": []}
        rp = Path(tmp) / f"report_{username}_simple.json"
        if not rp.exists():
            return {"status": "error", "error": "maigret produced no report", "username": username, "claimed": []}
        try:
            doc = json.loads(rp.read_text())
        except ValueError as e:
            return {"status": "error", "error": f"invalid report: {e}", "username": username, "claimed": []}
    claimed = parse_report(doc)
    result = {
        "status": "ok",
        "username": username,
        "sites_checked": len(doc) if isinstance(doc, dict) else 0,
        "top_sites": top,
        "claimed": claimed,
        "claimed_count": len(claimed),
        "cached": False,
    }
    cp.write_text(json.dumps(result))
    return result


def handles_from_watchlist(wl, limit: int = 4) -> list[str]:
    """Extract deduplicated alphanumeric person & brand handles from a watchlist."""
    out: list[str] = []
    for ent in getattr(wl, "entities", None) or []:
        if not isinstance(ent, dict):
            continue
        if ent.get("type") not in ("person", "company"):
            continue
        for raw in ent.get("aliases") or []:
            h = str(raw or "").strip().lower()
            if len(h) < 3 or " " in h or not all(ch.isalnum() or ch in "-_." for ch in h):
                continue
            if h not in out:
                out.append(h)
            if len(out) >= limit:
                return out
    return out or ["alexmorgan"]


def scan_many(
    handles: list[str],
    top: int = 150,
    timeout_s: int = 45,
    *,
    scanner=None,
) -> dict:
    """Scan multiple person/brand handles (cached 12h each) while keeping top-level compatibility."""
    clean: list[str] = []
    for h in handles or []:
        s = str(h or "").strip().lower()
        if s and s not in clean:
            clean.append(s)
    if not clean:
        clean = ["alexmorgan"]
    run_scan = scanner or scan
    results: list[dict] = []
    for h in clean:
        res = run_scan(h, top=top, timeout_s=timeout_s)
        results.append({
            "username": h,
            "status": str(res.get("status") or "error"),
            "top_sites": int(res.get("top_sites") or top),
            "claimed_count": int(res.get("claimed_count") or len(res.get("claimed") or [])),
            "cached": bool(res.get("cached")),
            "claimed": list(res.get("claimed") or []),
        })
    primary = results[0]
    total_claimed = sum(r["claimed_count"] for r in results)
    return {
        "status": primary["status"],
        "username": primary["username"],
        "sites_checked": primary["claimed_count"],
        "top_sites": primary["top_sites"],
        "claimed": primary["claimed"],
        "claimed_count": primary["claimed_count"],
        "cached": all(r["cached"] for r in results),
        "handles": results,
        "total_claimed_across_handles": total_claimed,
    }
