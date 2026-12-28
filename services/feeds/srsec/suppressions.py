"""Central false-positive and baseline suppression rules for sr-ai-sec-public.

Shared across correlate.py, compact JSON snapshots (scripts/page_snapshot.py), and
the local web UI so all surfaces agree on active vs. suppressed findings.

Rules live in:
- config/suppressions.yaml              (versioned, reviewed baseline rules)
- <history-dir>/suppressions.local.yaml (local UI triage rules, gitignored)
"""

from __future__ import annotations

import hashlib
import re
from datetime import date
from pathlib import Path

import yaml

ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MX_DETAIL_RE = re.compile(r"\bMX:\s*([^·]+)", re.IGNORECASE)


def _rule_id(
    *,
    explicit_id: str = "",
    kind: str = "",
    entity_id: str = "",
    finding_id: str = "",
    match: str = "",
) -> str:
    clean = str(explicit_id or "").strip()
    if clean:
        return clean[:48]
    raw = f"{kind.strip()}|{entity_id.strip()}|{finding_id.strip()}|{match.strip().lower()}".encode("utf-8")
    return hashlib.sha1(raw).hexdigest()[:10]


def _normalize_date(raw: object) -> str:
    s = str(raw or "").strip()[:10]
    if not s:
        return ""
    if not ISO_DATE_RE.match(s):
        raise ValueError(f"Invalid review_after date (expected YYYY-MM-DD): {raw!r}")
    # Verify calendar validity
    date.fromisoformat(s)
    return s


def _normalize_rule(entry: dict, *, source: str) -> dict | None:
    if not isinstance(entry, dict):
        return None
    kind = str(entry.get("kind") or "").strip()
    entity_id = str(entry.get("entity_id") or "").strip()
    finding_id = str(entry.get("finding_id") or "").strip()
    match = str(entry.get("match") or "").strip().lower()
    if not any((kind, entity_id, finding_id, match)):
        return None
    reason = str(entry.get("reason") or "").strip()[:300]
    try:
        review_after = _normalize_date(entry.get("review_after"))
    except ValueError:
        review_after = ""
    baseline_mx = str(entry.get("baseline_mx") or "").strip()
    rid = _rule_id(
        explicit_id=str(entry.get("id") or ""),
        kind=kind,
        entity_id=entity_id,
        finding_id=finding_id,
        match=match,
    )
    return {
        "id": rid,
        "kind": kind,
        "entity_id": entity_id,
        "finding_id": finding_id,
        "match": match,
        "reason": reason,
        "review_after": review_after,
        "baseline_mx": baseline_mx,
        "source": source,
    }


def _read_yaml_rules(path: Path, *, source: str) -> list[dict]:
    if not path.exists() or not path.is_file():
        return []
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return []
    if not isinstance(data, dict):
        return []
    raw_list = data.get("suppressions") or []
    if not isinstance(raw_list, list):
        return []
    out: list[dict] = []
    for entry in raw_list:
        norm = _normalize_rule(entry, source=source)
        if norm is not None:
            out.append(norm)
    return out


def load_suppressions(
    config_path: str | Path | None = None,
    local_path: str | Path | None = None,
) -> list[dict]:
    """Load and merge versioned config rules and local UI triage rules."""
    merged: dict[str, dict] = {}
    if config_path:
        for rule in _read_yaml_rules(Path(config_path), source="config"):
            merged[rule["id"]] = rule
    if local_path:
        for rule in _read_yaml_rules(Path(local_path), source="local"):
            merged[rule["id"]] = rule
    return list(merged.values())


def is_expired(rule: dict, today: str) -> bool:
    """Return True if review_after is set and today (YYYY-MM-DD) is strictly past it."""
    ra = str(rule.get("review_after") or "").strip()[:10]
    if not ra or not ISO_DATE_RE.match(ra):
        return False
    day = str(today or "").strip()[:10]
    if not day or not ISO_DATE_RE.match(day):
        return False
    return day > ra


def extract_mx_from_detail(detail: str) -> str:
    """Extract normalized MX text from a lookalike finding detail string."""
    m = MX_DETAIL_RE.search(str(detail or ""))
    return m.group(1).strip() if m else ""


def match_suppression(finding: dict, rules: list[dict], *, today: str) -> dict | None:
    """Return the first active (non-expired) suppression rule matching finding, else None."""
    if not rules or not isinstance(finding, dict):
        return None
    fid = str(finding.get("finding_id") or "").strip()
    kind = str(finding.get("kind") or "").strip()
    eid = str(finding.get("entity_id") or "").strip()
    hay = f"{finding.get('title') or ''} {finding.get('detail') or ''}".lower()

    for rule in rules:
        if is_expired(rule, today):
            continue
        r_fid = str(rule.get("finding_id") or "").strip()
        r_kind = str(rule.get("kind") or "").strip()
        r_eid = str(rule.get("entity_id") or "").strip()
        r_match = str(rule.get("match") or "").strip().lower()
        if not any((r_fid, r_kind, r_eid, r_match)):
            continue
        if r_fid and fid != r_fid:
            continue
        if r_kind and kind != r_kind:
            continue
        if r_eid and eid != r_eid:
            continue
        if r_match and r_match not in hay:
            continue
        baseline_mx = str(rule.get("baseline_mx") or "").strip()
        if baseline_mx and kind == "lookalike_registered":
            current_mx = extract_mx_from_detail(str(finding.get("detail") or ""))
            if current_mx != baseline_mx:
                # MX changed since baseline was accepted — re-alert automatically.
                continue
        return rule
    return None


def _write_rules(path: Path, rules: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    serializable = []
    for r in rules:
        item: dict[str, str] = {"id": r["id"]}
        for k in ("kind", "entity_id", "finding_id", "match", "baseline_mx", "review_after", "reason"):
            val = str(r.get(k) or "").strip()
            if val:
                item[k] = val
        serializable.append(item)
    path.write_text(
        yaml.safe_dump({"suppressions": serializable}, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )


def add_suppression(
    path: Path,
    *,
    kind: str = "",
    entity_id: str = "",
    finding_id: str = "",
    match: str = "",
    reason: str,
    review_after: str = "",
    baseline_mx: str = "",
) -> dict:
    """Validate, deduplicate, and persist a suppression rule into path."""
    k = str(kind or "").strip()
    e = str(entity_id or "").strip()
    f = str(finding_id or "").strip()
    m = str(match or "").strip().lower()
    if not any((k, e, f, m)):
        raise ValueError("At least one matcher (finding_id, kind, entity_id, or match) is required")
    rsn = str(reason or "").strip()[:300]
    if not rsn:
        raise ValueError("A reason is required when suppressing a finding")
    ra = _normalize_date(review_after)
    bmx = str(baseline_mx or "").strip()

    rid = _rule_id(kind=k, entity_id=e, finding_id=f, match=m)
    rule = {
        "id": rid,
        "kind": k,
        "entity_id": e,
        "finding_id": f,
        "match": m,
        "reason": rsn,
        "review_after": ra,
        "baseline_mx": bmx,
        "source": "local",
    }
    existing = _read_yaml_rules(Path(path), source="local")
    updated = [r for r in existing if r["id"] != rid]
    updated.append(rule)
    _write_rules(Path(path), updated)
    return rule


def remove_suppression(path: Path, rule_id: str) -> bool:
    """Remove a local suppression rule by id. Returns True if removed."""
    rid = str(rule_id or "").strip()
    if not rid:
        return False
    p = Path(path)
    existing = _read_yaml_rules(p, source="local")
    kept = [r for r in existing if r["id"] != rid]
    if len(kept) == len(existing):
        return False
    _write_rules(p, kept)
    return True
