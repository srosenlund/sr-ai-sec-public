#!/usr/bin/env python3
"""Diff-alert helper for the scheduled sr-ai-sec-public routine.

Runs the full live snapshot (scripts/page_snapshot.py), saves it to
out/page_snapshot.json and prints ONE compact JSON object to stdout:

  snapshot_path, has_alert, new_high_critical, resolved_count, summary_line

has_alert is true ONLY if a finding is new/changed with severity critical/high,
or there is a ransomware watchlist hit, or a flagged IP / phishing hit.
Otherwise the routine stays quiet. Progress/errors go to stderr only.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SNAPSHOT = ROOT / "out" / "page_snapshot.json"


def _s(v) -> str:
    return "" if v is None else str(v)


def _fix_for(finding: dict, remediations: list[dict]) -> str:
    eid = _s(finding.get("entity_id"))
    kind = _s(finding.get("kind"))
    kinds = {kind}
    if kind in ("missing_spf", "missing_dmarc"):
        kinds = {"missing_spf", "missing_dmarc"}
    for r in remediations:
        if _s(r.get("entity_id")) == eid and _s(r.get("finding_kind")) in kinds:
            return _s(r.get("copy_paste_fix"))
    # Fall back to a remediation on a related entity (e.g. company <-> domain).
    related = set(_s(x) for x in (finding.get("related_entity_ids") or []))
    for r in remediations:
        if _s(r.get("entity_id")) in related and _s(r.get("finding_kind")) in kinds:
            return _s(r.get("copy_paste_fix"))
    return ""


def evaluate(snapshot: dict) -> dict:
    graph = snapshot.get("graph") or {}
    findings = [f for f in (graph.get("findings") or []) if isinstance(f, dict)]
    remediations = [r for r in (graph.get("remediations") or []) if isinstance(r, dict)]
    labels = {_s(e.get("id")): _s(e.get("label")) for e in (graph.get("entities") or []) if isinstance(e, dict)}

    hot = [
        f for f in findings
        if _s(f.get("status")) in ("new", "changed") and _s(f.get("severity")) in ("critical", "high")
    ]
    rw_hits = int(((snapshot.get("ransomware") or {}).get("counts") or {}).get("hits") or 0)
    rw_hits = max(rw_hits, len((snapshot.get("surface") or {}).get("watch_hits") or []))
    rep = (snapshot.get("extensions") or {}).get("reputation") or {}
    flagged_ips = int(rep.get("flagged_ip_count") or 0)
    phish = len(rep.get("phishing_domain_hits") or []) + len(rep.get("phishing_lookalike_hits") or [])
    resolved = int((graph.get("counts") or {}).get("resolved") or 0)

    items = [
        {
            "entity_label": labels.get(_s(f.get("entity_id"))) or _s(f.get("entity_id")),
            "severity": _s(f.get("severity")),
            "title": _s(f.get("title")),
            "copy_paste_fix": _fix_for(f, remediations),
        }
        for f in hot[:10]
    ]

    has_alert = bool(hot) or rw_hits > 0 or flagged_ips > 0 or phish > 0
    if has_alert:
        parts = []
        if hot:
            parts.append(f"{len(hot)} nye/ændrede kritiske eller høje fund")
        if rw_hits:
            parts.append(f"{rw_hits} ransomware-hit på watchlist")
        if flagged_ips:
            parts.append(f"{flagged_ips} flaggede IP'er")
        if phish:
            parts.append(f"{phish} phishing-hits")
        summary = "Alarm: " + ", ".join(parts) + f" · {resolved} løste fund."
    else:
        active = int((graph.get("counts") or {}).get("active") or 0)
        summary = f"Ingen nye kritiske eller høje fund · {active} åbne fund · {resolved} løste siden sidst."

    return {
        "snapshot_path": str(SNAPSHOT),
        "has_alert": has_alert,
        "new_high_critical": items,
        "resolved_count": resolved,
        "summary_line": summary,
    }


def main() -> int:
    SNAPSHOT.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["uv", "run", "python", "scripts/page_snapshot.py"],
        cwd=ROOT, capture_output=True, text=True,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        sys.stderr.write(proc.stderr[-2000:])
        print(json.dumps({
            "snapshot_path": str(SNAPSHOT),
            "has_alert": True,
            "new_high_critical": [],
            "resolved_count": 0,
            "summary_line": f"Fejl: page_snapshot.py fejlede (exit {proc.returncode}).",
        }, ensure_ascii=False))
        return 1
    snapshot = json.loads(proc.stdout)
    SNAPSHOT.write_text(json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(json.dumps(evaluate(snapshot), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
