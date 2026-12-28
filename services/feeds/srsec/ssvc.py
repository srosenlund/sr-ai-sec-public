"""CISA SSVC-based prioritisation from jvcr/kev-ssvc-decisions.

The repo publishes a daily CSV of every CISA KEV entry with a remediation decision
(act = Fix now, attend = Fix this sprint, track_star = Next patch cycle, track = Routine),
the SSVC inputs (exploitation, automatable, technical impact) and EPSS. We join it onto
the pocindex / KEV rows in the digest.
"""

from __future__ import annotations

import csv
import io

from .http import FetchError, fetch_bytes

KEV_SSVC_CSV = "https://raw.githubusercontent.com/jvcr/kev-ssvc-decisions/main/data/kev.csv"
LABELS_DA = {
    "act": "Act · fix nu",
    "attend": "Attend · denne sprint",
    "track_star": "Track* · næste patch",
    "track": "Track · rutine",
}
ORDER = {"act": 0, "attend": 1, "track_star": 2, "track": 3}


def parse_csv(text: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for row in csv.DictReader(io.StringIO(text)):
        cve = (row.get("cve_id") or "").strip().upper()
        if not cve:
            continue
        dec = (row.get("decision") or "").strip().lower()
        out[cve] = {
            "decision": dec,
            "label": row.get("decision_label") or "",
            "sla_days": int(row["sla_days"]) if (row.get("sla_days") or "").isdigit() else 0,
            "automatable": row.get("automatable") or "",
            "technical_impact": row.get("technical_impact") or "",
            "due_date": row.get("kev_due_date") or "",
        }
    return out


def annotate(rows: list[dict], table: dict[str, dict]) -> None:
    for r in rows:
        info = table.get(str(r.get("cve", "")).upper())
        r["ssvc"] = info["decision"] if info else ""
        r["ssvc_label"] = LABELS_DA.get(info["decision"], info["decision"]) if info else ("ikke på KEV" if not r.get("kev") else "ikke i SSVC-feed")
        r["ssvc_sla_days"] = info["sla_days"] if info else 0


def collect() -> dict:
    try:
        status, body, _ = fetch_bytes(KEV_SSVC_CSV, timeout=40, max_age=6 * 3600)
        if status != 200:
            return {"status": "error", "error": f"HTTP {status}", "table": {}}
    except (FetchError, OSError) as e:
        return {"status": "error", "error": str(e), "table": {}}
    table = parse_csv(body.decode("utf-8", "replace"))
    counts: dict[str, int] = {}
    for v in table.values():
        counts[v["decision"]] = counts.get(v["decision"], 0) + 1
    return {"status": "ok", "source": KEV_SSVC_CSV, "entries": len(table), "decision_counts": counts, "table": table}
