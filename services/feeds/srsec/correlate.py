"""Normalized Finding & cross-tool correlation engine over the unified entity graph."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .entities import EntityGraph, export_telescope_rules, load_entity_graph
from .remediation import build_remediations
from .matching import match_tech, real_mx_hosts
from .suppressions import load_suppressions, match_suppression
from . import artex_intel
from . import universe_context
from .watchlist import Watchlist

MITRE_ATTACK_MAP: dict[str, str] = {
    "client_js_secret": "T1552.001",
    "github_secret_leak": "T1552.001",
    "dangling_resource_takeover": "T1584.001",
    "dmarc_policy_none": "T1566",
    "missing_dmarc": "T1566",
    "missing_spf": "T1566",
    "spf_permerror": "T1566",
    "dmarc_subdomain_gap": "T1566",
    "weak_dkim": "T1566",
    "lookalike_registered": "T1583.001",
    "email_breach": "T1589.001",
    "domain_breach": "T1589.001",
    "xon_domain_breach": "T1589.001",
    "phone_exposure_check": "T1589.002",
    "telegram_watchlist_hit": "T1589.002",
    "hudsonrock_stealer": "T1539",
    "hudsonrock_ip_stealer": "T1539",
    "network_c2_ip_hit": "T1071",
    "endpoint_c2_connection": "T1071",
    "endpoint_suspicious_persistence": "T1543.001",
    "sbom_vulnerable_package": "T1190",
    "insecure_cookie": "T1539",
    "stack_poc_match": "T1190",
    "kev_ssvc_act": "T1190",
    "advisory_stack_match": "T1190",
    "nordic_incident_hit": "T1589",
    "exposed_dev_environment": "T1190",
    "cors_misconfig": "T1190",
    "tls_weak": "T1190",
    "github_unpinned_actions": "T1195.002",
    "github_secret_scanning_off": "T1195.002",
    "debug_or_sourcemap_exposed": "T1592",
    "verified_sourcemap": "T1592",
    "exposed_sensitive_file": "T1552.001",
    "supabase_anon_openapi": "T1530",
    "artex_channel_hit": "T1588.002",
}

THREAT_KINDS: frozenset[str] = frozenset({
    "client_js_secret", "github_secret_leak", "dangling_resource_takeover",
    "exposed_sensitive_file", "supabase_anon_openapi",
    "phishing_hit", "ip_reputation_hit", "ransomware_hit",
    "hudsonrock_stealer", "hudsonrock_ip_stealer", "stealer_log_hit", "telegram_watchlist_hit",
    "network_c2_ip_hit", "endpoint_c2_connection", "endpoint_suspicious_persistence",
    "sbom_vulnerable_package",
    "artex_channel_hit", "email_breach", "domain_breach", "xon_domain_breach",
    "phone_exposure_check", "stack_poc_match", "kev_ssvc_act",
    "advisory_stack_match", "nordic_incident_hit", "shadowserver_finding",
})


def _finding_category(kind: str, severity: str) -> str:
    """Classify findings into 'threat', 'hardening', or 'status'."""
    if severity == "info":
        return "status"
    if kind in THREAT_KINDS:
        return "threat"
    if kind == "lookalike_registered" and severity in ("critical", "high", "medium"):
        return "threat"
    return "hardening"


def _mitre_for(kind: str, severity: str) -> str:
    """Evidence-gated MITRE ATT&CK technique lookup.

    Status-only info findings, parked no-MX lookalikes, and official-only
    actions/* pinning hygiene never emit MITRE ATT&CK tags.
    """
    if severity == "info":
        return ""
    if kind in ("lookalike_registered", "github_unpinned_actions") and severity == "low":
        return ""
    if kind == "sbom_vulnerable_package" and severity not in ("critical", "high"):
        return ""
    return MITRE_ATTACK_MAP.get(kind, "")

SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 40,
    "high": 20,
    "medium": 10,
    "low": 4,
    "info": 0,
}
SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}
STATUS_RANK: dict[str, int] = {
    "new": 0,
    "changed": 1,
    "open": 2,
    "resolved": 3,
    "suppressed": 4,
}


def _s(v) -> str:
    return "" if v is None else str(v).strip()


def _as_text_local(v) -> str:
    if isinstance(v, list):
        return " ".join(_s(x) for x in v if _s(x))
    return _s(v)


def _finding_id(entity_id: str, source_repo: str, kind: str, key: str) -> str:
    raw = f"{entity_id}|{source_repo}|{kind}|{key}".encode("utf-8")
    return hashlib.sha1(raw).hexdigest()[:12]


def _risk_level(score: int) -> str:
    if score >= 75:
        return "Kritisk"
    if score >= 45:
        return "Høj"
    if score >= 20:
        return "Middel"
    return "Lav"


def _load_history(path: Path | None) -> dict[str, dict]:
    if not path or not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {k: v for k, v in data.items() if isinstance(v, dict)}
    except Exception:
        return {}
    return {}


def _save_history(path: Path | None, history: dict[str, dict]) -> None:
    if not path:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(history, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _load_trends(path: Path | None) -> list[dict]:
    if not path or not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return [r for r in data if isinstance(r, dict) and r.get("date")]
    except Exception:
        return []
    return []


def _save_trends(path: Path | None, rows: list[dict]) -> None:
    if not path:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rows, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _update_trends(
    trends_path: Path | None,
    *,
    now_iso: str,
    counts: dict,
    lookalikes_count: int,
    tg_matches_count: int,
    entity_scores: dict[str, int],
) -> tuple[dict, dict[str, int]]:
    day = now_iso[:10]
    rows = _load_trends(trends_path)
    cur_row = {
        "date": day,
        "active": int(counts.get("active") or 0),
        "critical": int(counts.get("critical") or 0),
        "high": int(counts.get("high") or 0),
        "medium": int(counts.get("medium") or 0),
        "low": int(counts.get("low") or 0),
        "lookalikes": int(lookalikes_count),
        "tg_matches": int(tg_matches_count),
        "entity_scores": dict(entity_scores),
    }
    by_day = {str(r["date"]): r for r in rows}
    by_day[day] = cur_row
    ordered = [by_day[k] for k in sorted(by_day.keys())][-90:]
    _save_trends(trends_path, ordered)

    # 7-day score delta relative to oldest point within the last 7 days before today.
    deltas: dict[str, int] = {}
    try:
        cur_dt = datetime.fromisoformat(day).replace(tzinfo=timezone.utc)
    except ValueError:
        cur_dt = datetime.now(timezone.utc)
    cutoff_7d = (cur_dt - timedelta(days=7)).strftime("%Y-%m-%d")
    baseline = next((r for r in ordered if cutoff_7d <= str(r["date"]) < day), None)
    base_scores = (baseline.get("entity_scores") or {}) if baseline else {}
    for eid, sc in entity_scores.items():
        if eid in base_scores:
            deltas[eid] = int(sc) - int(base_scores[eid])
        else:
            deltas[eid] = 0

    tail = ordered[-60:]
    compact = {
        "dates": [str(r["date"]) for r in tail],
        "active": [int(r.get("active") or 0) for r in tail],
        "high_crit": [int(r.get("critical") or 0) + int(r.get("high") or 0) for r in tail],
        "lookalikes": [int(r.get("lookalikes") or 0) for r in tail],
        "tg_matches": [int(r.get("tg_matches") or 0) for r in tail],
    }
    return compact, deltas


def _artex_channels(digest: dict) -> tuple[list[dict], int]:
    """Collect Telegram/deepdarkCTI channel rows from the digest, else the local seed file (offline)."""
    rows: list[dict] = []
    tg = digest.get("telegram")
    if isinstance(tg, dict):
        tg = tg.get("channels")
    if isinstance(tg, list):
        rows.extend(c for c in tg if isinstance(c, dict))
    for key in ("telegram_channels", "deepdark_channels"):
        v = digest.get(key)
        if isinstance(v, list):
            rows.extend(c for c in v if isinstance(c, dict))
    if not rows:
        seed = Path(__file__).resolve().parents[2] / "telegram-telescope" / "data" / "deepdarkcti_telegram_seed.json"
        try:
            data = json.loads(seed.read_text(encoding="utf-8"))
            rows.extend(c for c in (data.get("channels") or []) if isinstance(c, dict))
        except Exception:  # noqa: BLE001 - seed is optional/offline
            rows = []
    return rows, len(rows)


def correlate(
    digest: dict,
    wl: Watchlist,
    history_path: str | Path | None = None,
    now: str | None = None,
    trends_path: str | Path | None = None,
    suppressions_path: str | Path | None = None,
    suppressions: list[dict] | None = None,
) -> dict:
    """Correlate all collector outputs against the entity graph and compute entity risk + diff timeline."""
    graph: EntityGraph = load_entity_graph(wl)
    now_iso = now or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    raw_findings: dict[str, dict] = {}

    def emit(
        *,
        entity_id: str,
        kind: str,
        key: str,
        severity: str,
        confidence: float,
        source_repo: str,
        title: str,
        detail: str,
        pivot_from: str = "",
        evidence: list[str] | None = None,
        verify_cmd: str = "",
    ) -> None:
        if entity_id not in graph.entities:
            fallback = graph.find_primary_person()
            if not fallback:
                return
            entity_id = fallback
        sev = severity if severity in SEVERITY_WEIGHTS else "info"
        conf = round(max(0.0, min(1.0, float(confidence))), 2)
        fid = _finding_id(entity_id, source_repo, kind, key)
        raw_findings[fid] = {
            "finding_id": fid,
            "entity_id": entity_id,
            "related_entity_ids": graph.related_ids(entity_id),
            "kind": _s(kind),
            "category": _finding_category(_s(kind), sev),
            "mitre": _mitre_for(_s(kind), sev),
            "severity": sev,
            "confidence": conf,
            "source_repo": _s(source_repo),
            "title": _s(title)[:110],
            "detail": _s(detail)[:220],
            "pivot_from": _s(pivot_from) or graph.owner_pivot(entity_id),
            "evidence": [str(x).strip()[:200] for x in (evidence or []) if str(x).strip()][:8],
            "verify_cmd": _s(verify_cmd)[:240],
            "first_seen": now_iso,
            "last_seen": now_iso,
            "status": "new",
        }

    surface = digest.get("surface") or {}
    ext = digest.get("extensions") or {}
    poc = digest.get("pocindex") or {}
    rw = digest.get("ransomware") or {}

    # 1. Email breaches (XposedOrNot via surface_monitor) + indirect phone exposure check
    eb = surface.get("email_breaches") or {}
    primary_email = _s(surface.get("email")) or (wl.emails[0] if wl.emails else "")
    email_eid = graph.find_by_email(primary_email) or (
        graph.find_by_type("email")[0].id if graph.find_by_type("email") else ""
    )
    phone_exposed_in: list[str] = []
    if email_eid and isinstance(eb, dict):
        for b in eb.get("breaches") or []:
            bname = _s(b.get("name"))
            if not bname:
                continue
            dclasses = [_s(x) for x in (b.get("data_classes") or []) if _s(x)]
            dc_lower = " ".join(dclasses).lower()
            has_pw = any(tok in dc_lower for tok in ("password", "hash", "credential", "pass"))
            has_phone = any(tok in dc_lower for tok in ("phone", "telefon", "mobile", "sms"))
            if has_phone:
                phone_exposed_in.append(bname)
            sev = "high" if has_pw else ("medium" if int(eb.get("risk_score") or 0) >= 40 else "low")
            year = _s(b.get("year"))
            emit(
                entity_id=email_eid,
                kind="email_breach",
                key=bname.lower(),
                severity=sev,
                confidence=0.95,
                source_repo="XposedOrNot",
                title=f"E-mail fundet i breach: {bname}" + (f" ({year})" if year else ""),
                detail=f"Datatyper: {', '.join(dclasses[:6]) or 'ukendt'} · risikoscore {int(eb.get('risk_score') or 0)}",
                pivot_from=graph.owner_pivot(email_eid),
                evidence=[
                    f"Breach: {bname}" + (f" ({year})" if year else ""),
                    f"Domain: {_s(b.get('domain')) or '-'} · Industry: {_s(b.get('industry')) or '-'}",
                    f"Records: {int(b.get('records') or 0):,}" if b.get("records") else "",
                    f"Exposed data: {', '.join(dclasses) or 'unknown'}",
                    f"Risk score: {int(eb.get('risk_score') or 0)} ({_s(eb.get('risk_label')) or '-'})",
                ],
                verify_cmd=f"curl -sS https://api.xposedornot.com/v1/check-email/{primary_email}",
            )

    # 1b. Additional watchlist emails from breaches.emails (deduplicated via same fid with surface.email_breaches)
    for em_row in ((digest.get("breaches") or {}).get("emails") or []):
        if not isinstance(em_row, dict):
            continue
        em_addr = _s(em_row.get("email"))
        if not em_addr or em_row.get("status") != "exposed":
            continue
        eeid = graph.find_by_email(em_addr) or email_eid
        if not eeid:
            continue
        details = em_row.get("breaches_detail") or []
        rscore = int(em_row.get("risk_score") or 0)
        if details:
            for b in details:
                bname = _s(b.get("name"))
                if not bname:
                    continue
                dclasses = [_s(x) for x in (b.get("data_classes") or []) if _s(x)]
                dc_lower = " ".join(dclasses).lower()
                has_pw = any(tok in dc_lower for tok in ("password", "hash", "credential", "pass"))
                if any(tok in dc_lower for tok in ("phone", "telefon", "mobile", "sms")):
                    phone_exposed_in.append(bname)
                sev = "high" if has_pw else ("medium" if rscore >= 40 else "low")
                year = _s(b.get("year"))
                emit(
                    entity_id=eeid,
                    kind="email_breach",
                    key=bname.lower(),
                    severity=sev,
                    confidence=0.95,
                    source_repo="XposedOrNot",
                    title=f"E-mail fundet i breach: {bname}" + (f" ({year})" if year else ""),
                    detail=f"Datatyper: {', '.join(dclasses[:6]) or 'ukendt'} · risikoscore {rscore}",
                    pivot_from=graph.owner_pivot(eeid),
                )
        else:
            for bn in em_row.get("breaches") or []:
                bname = _s(bn)
                if not bname:
                    continue
                emit(
                    entity_id=eeid,
                    kind="email_breach",
                    key=bname.lower(),
                    severity="medium" if rscore >= 40 else "low",
                    confidence=0.9,
                    source_repo="XposedOrNot",
                    title=f"E-mail fundet i breach: {bname}",
                    detail=f"Fundet via XposedOrNot check-email · risikoscore {rscore}",
                    pivot_from=graph.owner_pivot(eeid),
                )

    # Phone entities: cross-correlate indirect breach exposure + TeleScope readiness
    for ph in graph.find_by_type("phone"):
        if phone_exposed_in:
            emit(
                entity_id=ph.id,
                kind="phone_exposure_check",
                key="breach-phone-exposed",
                severity="high",
                confidence=0.85,
                source_repo="XposedOrNot",
                title=f"Telefonnummer kan være eksponeret ({ph.display_label})",
                detail=f"Koblet e-mail-breach med telefon-datatype: {', '.join(phone_exposed_in)}",
                pivot_from=f"{email_eid} -> {ph.id}" if email_eid else graph.owner_pivot(ph.id),
            )
        else:
            emit(
                entity_id=ph.id,
                kind="phone_exposure_check",
                key="clean-indirect",
                severity="info",
                confidence=0.7,
                source_repo="sr-ai-sec/entities",
                title=f"Telefon overvåges ({ph.display_label}) — 0 indirekte breach-hits",
                detail=f"{len(ph.phone_variants)} normaliserede søgevarianter klar til TeleScope; ingen telefon-eksponering i kendte e-mail-breaches",
                pivot_from=f"{email_eid} -> {ph.id}" if email_eid else graph.owner_pivot(ph.id),
            )

    # 2. HIBP API v3
    hb = ext.get("hibp") or {}
    if isinstance(hb, dict) and hb.get("status"):
        if hb.get("status") == "awaiting_api_key" or not hb.get("api_key_present"):
            if email_eid:
                emit(
                    entity_id=email_eid,
                    kind="hibp_awaiting_key",
                    key="no-api-key",
                    severity="info",
                    confidence=1.0,
                    source_repo="Have I Been Pwned",
                    title="HIBP e-mail- & stealer-log-tjek afventer API-nøgle",
                    detail=f"Offentligt katalog aktivt ({int(hb.get('catalog_count') or 0)} breaches); sæt HIBP_API_KEY i miljøet",
                    pivot_from=graph.owner_pivot(email_eid),
                )
        for hit in hb.get("catalog_domain_hits") or []:
            dom = _s(hit.get("domain"))
            deid = graph.find_by_domain(dom)
            if deid:
                emit(
                    entity_id=deid,
                    kind="domain_breach",
                    key=_s(hit.get("name")).lower() or dom,
                    severity="high",
                    confidence=0.95,
                    source_repo="Have I Been Pwned",
                    title=f"Domæne i HIBP-katalog: {_s(hit.get('title') or hit.get('name'))}",
                    detail=f"{int(hit.get('pwn_count') or 0)} konti · breach-dato {_s(hit.get('breach_date'))}",
                    pivot_from=graph.owner_pivot(deid),
                )
        ac = hb.get("account_checks") or {}
        for em in ac.get("emails") or []:
            eeid = graph.find_by_email(_s(em.get("email"))) or email_eid
            if not eeid:
                continue
            for sd in em.get("stealer_domains") or []:
                emit(
                    entity_id=eeid,
                    kind="stealer_log_hit",
                    key=_s(sd).lower(),
                    severity="critical",
                    confidence=0.95,
                    source_repo="Have I Been Pwned",
                    title=f"HIBP stealer-log hit på {_s(sd)}",
                    detail=f"E-mail {_s(em.get('email'))} fundet i stealer-logs for {_s(sd)}",
                    pivot_from=graph.owner_pivot(eeid),
                )
        for dm in ac.get("domains") or []:
            cnt = int(dm.get("stealer_email_count") or 0)
            deid = graph.find_by_domain(_s(dm.get("domain")))
            if deid and cnt > 0:
                emit(
                    entity_id=deid,
                    kind="stealer_log_hit",
                    key=_s(dm.get("domain")).lower(),
                    severity="critical",
                    confidence=0.95,
                    source_repo="Have I Been Pwned",
                    title=f"HIBP stealer-logs rammer {cnt} adresser på {_s(dm.get('domain'))}",
                    detail="Domæne-stealer-log-opslag returnerede eksponerede konti",
                    pivot_from=graph.owner_pivot(deid),
                )

    # 3. Mail audit (domainaware/checkdmarc) + Surface monitor (DNS/CAA/HSTS/headers)
    ma_by_dom = {
        _s(d.get("domain")).lower(): d
        for d in ((ext.get("mail_audit") or {}).get("domains") or [])
        if isinstance(d, dict) and _s(d.get("domain"))
    }
    surf_by_dom = {
        _s(d.get("domain")).lower(): d
        for d in (surface.get("domains") or [])
        if isinstance(d, dict) and _s(d.get("domain"))
    }
    for dom in sorted(set(ma_by_dom) | set(surf_by_dom)):
        deid = graph.find_by_domain(dom)
        if not deid:
            continue
        pivot = graph.owner_pivot(deid)
        md = ma_by_dom.get(dom) or {}
        sd = surf_by_dom.get(dom) or {}

        dmarc_pol = _s(md.get("dmarc_policy")).lower()
        if not dmarc_pol and sd:
            raw_dmarc = _s(sd.get("dmarc")).lower()
            if not raw_dmarc:
                dmarc_pol = "missing"
            elif "p=none" in raw_dmarc:
                dmarc_pol = "none"
            elif "p=quarantine" in raw_dmarc:
                dmarc_pol = "quarantine"
            elif "p=reject" in raw_dmarc:
                dmarc_pol = "reject"

        raw_dmarc_txt = _s(sd.get("dmarc"))
        raw_spf_txt = _s(sd.get("spf"))
        mx_hosts_ev = ", ".join(_s(x) for x in (md.get("mx_hosts") or sd.get("mx") or [])[:3]) or "-"
        dmarc_ev = [
            f"DMARC TXT: {raw_dmarc_txt or '(none)'}",
            f"Policy: p={dmarc_pol}" + (f", sp={_s(md.get('dmarc_subdomain_policy'))}" if md.get("dmarc_subdomain_policy") else ""),
            f"Alignment: adkim={_s(md.get('dmarc_adkim')) or '-'}, aspf={_s(md.get('dmarc_aspf')) or '-'}",
            f"RUA: {', '.join(_s(x) for x in (md.get('dmarc_rua') or [])[:2]) or '(none)'}",
            f"MX: {mx_hosts_ev}",
        ]
        spf_ev = [
            f"SPF TXT: {raw_spf_txt or '(none)'}",
            f"Valid: {bool(md.get('spf_valid'))} · lookups: {int(md.get('spf_lookups') or 0)}/10 · all={_s(md.get('spf_all')) or '-'}",
            f"MX: {mx_hosts_ev}",
        ]
        if dmarc_pol == "missing":
            emit(
                entity_id=deid,
                kind="missing_dmarc",
                key=dom,
                severity="high",
                confidence=1.0,
                source_repo="domainaware/checkdmarc",
                title=f"DMARC mangler på {dom}",
                detail="Domænet kan spoofes i phishing-mails uden DMARC-record",
                pivot_from=pivot,
                evidence=dmarc_ev,
                verify_cmd=f"dig +short TXT _dmarc.{dom}",
            )
        elif dmarc_pol == "none":
            emit(
                entity_id=deid,
                kind="dmarc_policy_none",
                key=dom,
                severity="high",
                confidence=1.0,
                source_repo="domainaware/checkdmarc",
                title=f"DMARC er kun p=none på {dom}",
                detail="Monitorerer kun — blokerer ikke spoofing endnu; bør strammes til p=quarantine/reject",
                pivot_from=pivot,
                evidence=dmarc_ev,
                verify_cmd=f"dig +short TXT _dmarc.{dom}",
            )
        elif dmarc_pol == "quarantine":
            emit(
                entity_id=deid,
                kind="dmarc_policy_quarantine",
                key=dom,
                severity="low",
                confidence=0.9,
                source_repo="domainaware/checkdmarc",
                title=f"DMARC på {dom} er p=quarantine",
                detail="God basisbeskyttelse — kan strammes til p=reject når DMARC-rapporter er rene",
                pivot_from=pivot,
                evidence=dmarc_ev,
                verify_cmd=f"dig +short TXT _dmarc.{dom}",
            )

        if md and (bool(md.get("spf_permerror")) or int(md.get("spf_lookups") or 0) > 10):
            emit(
                entity_id=deid,
                kind="spf_permerror",
                key=dom,
                severity="high",
                confidence=1.0,
                source_repo="domainaware/checkdmarc",
                title=f"SPF permerror på {dom} ({int(md.get('spf_lookups') or 0)} DNS lookups)",
                detail="Over 10 DNS-lookups i SPF får modtagere til at returnere permerror og svækker anti-spoofing",
                pivot_from=pivot,
                evidence=spf_ev,
                verify_cmd=f"dig +short TXT {dom}",
            )
        if md and dmarc_pol in ("quarantine", "reject"):
            dmarc_sp = _s(md.get("dmarc_subdomain_policy")).lower()
            if dmarc_sp == "none":
                emit(
                    entity_id=deid,
                    kind="dmarc_subdomain_gap",
                    key=f"{dom}:sp-none",
                    severity="high",
                    confidence=0.95,
                    source_repo="domainaware/checkdmarc",
                    title=f"DMARC sp=none på {dom} tillader subdomæne-spoofing",
                    detail="Selvom apex er beskyttet, er subdomæner sat til p=none via eksplicit sp=none",
                    pivot_from=pivot,
                    evidence=dmarc_ev,
                    verify_cmd=f"dig +short TXT _dmarc.{dom}",
                )
            elif not dmarc_sp:
                emit(
                    entity_id=deid,
                    kind="dmarc_subdomain_gap",
                    key=f"{dom}:sp-missing",
                    severity="low",
                    confidence=0.85,
                    source_repo="domainaware/checkdmarc",
                    title=f"DMARC mangler eksplicit sp= på {dom}",
                    detail="Tilføj eksplicit sp=reject for at sikre konsistent subdomæne-beskyttelse",
                    pivot_from=pivot,
                    evidence=dmarc_ev,
                    verify_cmd=f"dig +short TXT _dmarc.{dom}",
                )
        if md and not bool(md.get("spf_valid")):
            emit(
                entity_id=deid,
                kind="missing_spf",
                key=dom,
                severity="high",
                confidence=1.0,
                source_repo="domainaware/checkdmarc",
                title=f"SPF mangler eller er ugyldig på {dom}",
                detail="Ingen gyldig SPF-record begrænser afsender-IP'er for domænet",
                pivot_from=pivot,
                evidence=spf_ev,
                verify_cmd=f"dig +short TXT {dom}",
            )
        if md and not bool(md.get("mta_sts")):
            emit(
                entity_id=deid,
                kind="missing_mta_sts",
                key=dom,
                severity="low",
                confidence=0.9,
                source_repo="domainaware/checkdmarc",
                title=f"MTA-STS og TLS-RPT mangler på {dom}",
                detail="Transport-kryptering på indgående mail håndhæves ikke via MTA-STS",
                pivot_from=pivot,
                evidence=[
                    f"MTA-STS: {bool(md.get('mta_sts'))} · TLS-RPT: {bool(md.get('tls_rpt'))}",
                    f"MX: {mx_hosts_ev}",
                ],
                verify_cmd=f"dig +short TXT _mta-sts.{dom} && dig +short TXT _smtp._tls.{dom}",
            )

        if sd:
            if not (sd.get("caa") or []):
                emit(
                    entity_id=deid,
                    kind="missing_caa",
                    key=dom,
                    severity="low",
                    confidence=0.95,
                    source_repo="sr-ai-sec/surface_monitor",
                    title=f"CAA-record mangler på {dom}",
                    detail="Ingen DNS CAA begrænser hvilke CA'er der må udstede TLS-certifikater",
                    pivot_from=pivot,
                    evidence=[
                        f"CAA answers: (none)",
                        f"Current TLS issuer: {_s(sd.get('tls_issuer')) or '-'}",
                    ],
                    verify_cmd=f"dig +short CAA {dom}",
                )
            hsts = _s(sd.get("hsts") or (sd.get("headers") or {}).get("hsts")).lower()
            if "max-age=0" in hsts:
                emit(
                    entity_id=deid,
                    kind="hsts_disabled",
                    key=dom,
                    severity="medium",
                    confidence=0.95,
                    source_repo="sr-ai-sec/surface_monitor",
                    title=f"HSTS er deaktiveret (max-age=0) på {dom}",
                    detail="Strict-Transport-Security sender max-age=0, hvilket slår HTTPS-håndhævelse fra",
                    pivot_from=pivot,
                    evidence=[
                        f"Header: strict-transport-security: {hsts}",
                        f"HTTP status: {sd.get('http_status') or '-'} · final: {_s(sd.get('final_url')) or '-'}",
                    ],
                    verify_cmd=f"curl -sI https://{dom}/ | grep -i strict-transport-security",
                )

    # 4. Lookalikes (elceef/dnstwist)
    dt = ext.get("dnstwist") or {}
    for lk in dt.get("registered") or []:
        if bool(lk.get("owned")):
            continue
        ldom = _s(lk.get("domain"))
        base = _s(lk.get("base"))
        if not ldom:
            continue
        deid = graph.find_by_domain(base) or (
            graph.find_by_domain(f"{_s(lk.get('brand'))}.dk") if lk.get("brand") else None
        )
        if not deid:
            continue
        # RFC 7505 null MX ("0 ." / "." / "0") is not an active MX.
        raw_mx = lk.get("mx") or []
        if isinstance(raw_mx, str):
            raw_mx = [raw_mx]
        mx_list = real_mx_hosts(_s(m) for m in raw_mx)
        has_mx = bool(mx_list) if raw_mx else bool(lk.get("has_mx"))
        emit(
            entity_id=deid,
            kind="lookalike_registered",
            key=ldom.lower(),
            severity="medium" if has_mx else "low",
            confidence=0.9,
            source_repo="elceef/dnstwist",
            title=f"Ekstern lookalike registreret: {ldom}" + (" (aktiv MX)" if has_mx else ""),
            detail=f"Fuzzer: {_s(lk.get('fuzzer') or lk.get('kind'))} · A: {', '.join(lk.get('a') or []) or '-'} · MX: {', '.join(mx_list) or '-'}",
            pivot_from=f"{graph.owner_pivot(deid)} -> dnstwist",
            evidence=[
                f"Fuzzer: {_s(lk.get('fuzzer') or lk.get('kind'))} (brand: {_s(lk.get('brand')) or base or '-'})",
                f"A: {', '.join(_s(x) for x in (lk.get('a') or [])[:4]) or '-'}",
                f"MX: {', '.join(mx_list[:4]) or '-'}",
                f"NS: {', '.join(_s(x) for x in (lk.get('ns') or [])[:4]) or '-'}",
            ],
            verify_cmd=f"dig +short A {ldom} && dig +short MX {ldom}",
        )

    # 5. IP & Phishing reputation (stamparm/ipsum + Phishing-Database)
    rp = ext.get("reputation") or {}
    for ip_row in rp.get("ips_checked") or []:
        score = int(ip_row.get("ipsum_score") or 0)
        phish_ip = bool(ip_row.get("phishing_ip"))
        if score >= 3 or phish_ip:
            owner = _s(ip_row.get("owner"))
            deid = graph.find_by_domain(owner) or (
                graph.find_by_type("domain")[0].id if graph.find_by_type("domain") else ""
            )
            if deid:
                emit(
                    entity_id=deid,
                    kind="ip_reputation_hit",
                    key=_s(ip_row.get("ip")),
                    severity="high",
                    confidence=0.9,
                    source_repo="stamparm/ipsum",
                    title=f"Flagget IP {_s(ip_row.get('ip'))} på {owner}",
                    detail=f"ipsum-score: {score} · phishing-IP: {'ja' if phish_ip else 'nej'} · rolle: {_s(ip_row.get('role'))}",
                    pivot_from=f"{graph.owner_pivot(deid)} -> DNS -> ipsum",
                )
    for hit in (rp.get("phishing_domain_hits") or []) + (rp.get("phishing_lookalike_hits") or []):
        watched = _s(hit.get("watched"))
        listed = _s(hit.get("listed"))
        deid = graph.find_by_domain(watched) or (
            graph.find_by_type("domain")[0].id if graph.find_by_type("domain") else ""
        )
        if deid and listed:
            emit(
                entity_id=deid,
                kind="phishing_hit",
                key=listed.lower(),
                severity="critical",
                confidence=0.95,
                source_repo="Phishing-Database",
                title=f"Phishing-listning matcher {watched}: {listed}",
                detail=f"Match-type: {_s(hit.get('match'))}",
                pivot_from=f"{graph.owner_pivot(deid)} -> Phishing-Database",
            )

    # 6. Ransomware watchlist hits
    for hit in rw.get("hits") or []:
        victim = _s(hit.get("victim"))
        group = _s(hit.get("group"))
        matched = [_s(m) for m in (hit.get("matched") or []) if _s(m)]
        target_eid = graph.find_primary_person() or ""
        for m in matched:
            ml = m.lower()
            for eid, ent in graph.entities.items():
                if ml in ent.label.lower() or ml in ent.value.lower() or ml in ent.aliases:
                    target_eid = eid
                    break
        if target_eid and victim:
            emit(
                entity_id=target_eid,
                kind="ransomware_hit",
                key=f"{group}:{victim}".lower(),
                severity="critical",
                confidence=0.9,
                source_repo="ransomware.live",
                title=f"Ransomware-hit: {victim} ({group})",
                detail=f"Matchede søgeord: {', '.join(matched)} · opdaget {_s(hit.get('discovered'))[:10]}",
                pivot_from=f"ransomware.live -> {target_eid}",
            )

    # 7. OSINT username footprint (soxoj/maigret)
    fp = ext.get("footprint") or {}
    person_eid = graph.find_primary_person()
    if person_eid and isinstance(fp, dict) and int(fp.get("claimed_count") or 0) > 0:
        claimed = fp.get("claimed") or []
        top_sites = ", ".join(_s(c.get("site")) for c in claimed[:8] if _s(c.get("site")))
        emit(
            entity_id=person_eid,
            kind="username_profile",
            key=_s(fp.get("username") or "owner").lower(),
            severity="info",
            confidence=0.8,
            source_repo="soxoj/maigret",
            title=f"Brugernavnet '{_s(fp.get('username'))}' fundet på {int(fp.get('claimed_count') or 0)} profiler",
            detail=f"Top-sites (blandt top {int(fp.get('top_sites') or 0)}): {top_sites}",
            pivot_from=f"{person_eid} -> alias:{_s(fp.get('username'))}",
        )

    # 8. Stack PoC matches + CISA KEV SSVC Act prioritization
    ssvc_table = (ext.get("ssvc") or {}).get("table") or {}
    for sm in (poc.get("stack_matches") or [])[:15]:
        cve = _s(sm.get("cve"))
        if not cve:
            continue
        # Description-only matches are free-text noise, not a product match.
        if _s(sm.get("stack_match_in")).lower() == "description":
            continue
        stacks = [_s(s).lower() for s in (sm.get("stack") or sm.get("stack_hits") or []) if _s(s)]
        # Attach only to entities that actually list one of the matched technologies.
        targets: list[str] = []
        for s in stacks:
            for eid in graph.find_by_tech(s):
                if eid not in targets:
                    targets.append(eid)
        if not targets:
            continue
        for teid in targets:
            in_kev = bool(sm.get("kev") or sm.get("in_kev"))
            epss = float(sm.get("epss") or 0.0)
            ssvc_dec = _s((ssvc_table.get(cve.upper()) or {}).get("decision")).lower()
            if in_kev or ssvc_dec == "act":
                sev = "critical"
            elif epss >= 0.10 or ssvc_dec == "attend":
                sev = "high"
            else:
                sev = "medium"
            emit(
                entity_id=teid,
                kind="stack_poc_match",
                key=cve.upper(),
                severity=sev,
                confidence=0.85,
                source_repo="pocindex/CISA-KEV",
                title=f"{cve} matcher stack ({', '.join(stacks) or 'ukendt'})",
                detail=f"{_s(sm.get('title'))[:130]} · EPSS {epss * 100:.1f}% · KEV: {'ja' if in_kev else 'nej'}",
                pivot_from=f"{teid} -> tech_stack:{','.join(stacks[:2])}",
            )

    # SSVC Act items among recent KEV entries.
    # Global KEV entries are only attached to an entity when vendor/product/name
    # matches that entity's own tech_stack. Unmatched global KEV SSVC=Act items stay
    # visible in the SSVC/0-days feed but do not inflate any entity's risk score.
    stack_entities = [e for e in graph.entities.values() if e.tech_stack]
    for kr in (poc.get("kev_recent") or [])[:20]:
        cve = _s(kr.get("cve"))
        info = ssvc_table.get(cve.upper()) if cve else None
        if not (info and _s(info.get("decision")).lower() == "act"):
            continue
        vendor = _as_text_local(kr.get("vendor"))
        product = _as_text_local(kr.get("product"))
        name = _s(kr.get("name") or kr.get("title"))
        structured = " ".join(x for x in (vendor, product, name) if x)
        for ent in stack_entities:
            hits = [s for s in ent.tech_stack if match_tech(s, structured)]
            if not hits:
                continue
            emit(
                entity_id=ent.id,
                kind="kev_ssvc_act",
                key=cve.upper(),
                severity="high",
                confidence=0.9,
                source_repo="jvcr/kev-ssvc-decisions",
                title=f"CISA KEV SSVC=Act: {cve} ({_s(kr.get('vendor'))} {_s(kr.get('product'))})",
                detail=(
                    f"Stack-match: {', '.join(hits)} · SLA: {int(info.get('sla_days') or 0)} dage · "
                    f"påvirkning: {_s(info.get('technical_impact'))} · frist: {_s(info.get('due_date'))}"
                ),
                pivot_from=f"CISA-KEV -> SSVC:Act -> {ent.id}",
            )

    # 8b. ARTEX / AI-agent offensive framework family (offline intel + Telegram/deepdarkCTI channel match)
    threat_kws = list(getattr(wl, "threat_keywords", None) or artex_intel.DEFAULT_THREAT_KEYWORDS)
    channels, channels_checked = _artex_channels(digest)
    artex_hits: list[dict] = []
    if person_eid:
        seen_channels: set[str] = set()
        for ch in channels:
            name = _s(ch.get("name") or ch.get("username") or ch.get("url"))
            text = " ".join(_s(ch.get(k)) for k in ("name", "username", "category", "url", "description", "title"))
            matched = artex_intel.keyword_hits(text, threat_kws)
            if not matched:
                continue
            ckey = (_s(ch.get("url")) or name).lower()
            if ckey in seen_channels:
                continue
            seen_channels.add(ckey)
            console = artex_intel.is_console_name(name)
            artex_hits.append({"name": name, "matched": matched, "console": console})
            emit(
                entity_id=person_eid,
                kind="artex_channel_hit",
                key=ckey,
                severity="high" if console else "medium",
                confidence=0.75 if console else 0.6,
                source_repo="fastfire/deepdarkCTI",
                title=f"ARTEX-familien nævnt i Telegram-kanal: {name[:60]}",
                detail=(
                    f"Matchede ARTEX-søgeord: {', '.join(matched)} · kategori: {_s(ch.get('category')) or 'ukendt'}"
                    + (" · kanalnavnet ligner en ARTEX-operatørkonsol" if console else "")
                ),
                pivot_from=f"deepdarkCTI -> ARTEX:{','.join(matched[:2])} -> {person_eid}",
            )
        emit(
            entity_id=person_eid,
            kind="artex_intel_posture",
            key="baseline",
            severity="info",
            confidence=0.9,
            source_repo="ARTEX research (2026-12-27)",
            title="ARTEX-økosystemet overvåges (47 varianter, 2.335 konsoller)",
            detail=(
                f"Baseline: {len(threat_kws)} ARTEX-søgeord matches mod {channels_checked} Telegram-kanaler · "
                f"{len(artex_hits)} hit · jag porte 8787/8788, ARTEX-UA'er og LLM-egress tool-navne"
            ),
            pivot_from=f"ARTEX research -> {person_eid}",
        )

    # 8c. DK/EU security advisories (SAMSIK, DKCERT, CERT-EU) matched against tech stack
    adv = ext.get("advisories") or {}
    if isinstance(adv, dict):
        adv_target = "company:tc" if "company:tc" in graph.entities else (person_eid or "")
        if adv_target:
            for item in (adv.get("stack_matches") or [])[:15]:
                if not isinstance(item, dict):
                    continue
                src = _s(item.get("source")) or "DK/EU"
                title = _s(item.get("title"))
                link = _s(item.get("link"))
                stacks = [_s(s) for s in (item.get("stack") or []) if _s(s)]
                cves = [_s(c) for c in (item.get("cves") or []) if _s(c)]
                also = [_s(a) for a in (item.get("also_reported_by") or []) if _s(a)]
                ev_lines = [
                    f"Source: {src}" + (f" (also: {', '.join(also)})" if also else "") + f" · Published: {_s(item.get('published')) or '-'}",
                    f"Matched stack: {', '.join(stacks) or '-'}",
                    f"CVEs: {', '.join(cves) or '-'}",
                    link,
                ]
                emit(
                    entity_id=adv_target,
                    kind="advisory_stack_match",
                    key=f"{src}:{link or title}",
                    severity="high" if item.get("critical") else "medium",
                    confidence=0.8,
                    source_repo=f"DK/EU Advisory ({src})",
                    title=f"{src}: {title[:90]}",
                    detail=(
                        f"Stack-match: {', '.join(stacks) or '-'} · "
                        f"CVE: {', '.join(cves) or '-'} · dato: {_s(item.get('published')) or '-'}"
                    ),
                    pivot_from=f"{src} -> tech_stack:{','.join(stacks[:2])} -> {adv_target}",
                    evidence=ev_lines,
                )

    # 8c2. Danish & Nordic zero-key intelligence (FM CyberSecurity CC BY 4.0 + dhd.dk DNS regressions)
    ndi = ext.get("nordic_dk_intel") or {}
    if isinstance(ndi, dict):
        fm = ndi.get("fm_incidents") or {}
        if isinstance(fm, dict):
            fm_target = (graph.find_by_type("company")[0].id if graph.find_by_type("company") else (person_eid or ""))
            for hit in (fm.get("watchlist_hits") or [])[:10]:
                if not isinstance(hit, dict):
                    continue
                htitle = _s(hit.get("title"))
                hdate = _s(hit.get("date"))
                matched = [_s(m) for m in (hit.get("matched") or []) if _s(m)]
                countries = [_s(c) for c in (hit.get("countries") or []) if _s(c)]
                eid = fm_target
                for m in matched:
                    deid = graph.find_by_domain(m)
                    if deid:
                        eid = deid
                        break
                if not eid:
                    continue
                emit(
                    entity_id=eid,
                    kind="nordic_incident_hit",
                    key=_s(hit.get("id")) or f"{hdate}:{htitle[:40]}",
                    severity="high",
                    confidence=0.78,
                    source_repo="FM CyberSecurity (CC BY 4.0)",
                    title=f"Nordisk hændelse matcher watchlist: {htitle[:75]}",
                    detail=f"Dato: {hdate or '-'} · land: {', '.join(countries) or '-'} · match: {', '.join(matched) or '-'}",
                    pivot_from=f"FM CyberSecurity -> {eid}",
                    evidence=[
                        f"Attribution: {_s(hit.get('attribution')) or 'FM CyberSecurity (CC BY 4.0)'}",
                        f"Date: {hdate or '-'} · Countries: {', '.join(countries) or '-'}",
                        f"Matched: {', '.join(matched) or '-'}",
                        _s(hit.get("summary")),
                        _s(hit.get("source_url")),
                    ],
                )
        dhd = ndi.get("dhd_dk") or {}
        if isinstance(dhd, dict):
            for dom_row in (dhd.get("domains") or [])[:10]:
                if not isinstance(dom_row, dict):
                    continue
                ddom = _s(dom_row.get("domain"))
                regs = [_s(r) for r in (dom_row.get("regressions") or []) if _s(r)]
                if not ddom or not regs:
                    continue
                deid = graph.find_by_domain(ddom) or person_eid
                if not deid:
                    continue
                for reg in regs:
                    emit(
                        entity_id=deid,
                        kind="dk_dns_regression",
                        key=f"{ddom}:{reg}",
                        severity="medium",
                        confidence=0.85,
                        source_repo="dhd.dk (.dk DNS history)",
                        title=f".dk DNS/mail-regression på {ddom}: {reg}",
                        detail=f"Tredjeparts-scan ({_s(dom_row.get('scanned_at')) or '-'} vs {_s(dom_row.get('previous_scanned_at')) or '-'})",
                        pivot_from=f"dhd.dk -> {ddom}",
                        evidence=[
                            f"Source: {_s(dom_row.get('source')) or 'dhd.dk (third-party .dk zone scan)'}",
                            f"Scanned at: {_s(dom_row.get('scanned_at')) or '-'}",
                            f"Previous scan: {_s(dom_row.get('previous_scanned_at')) or '-'}",
                            f"Regression: {reg}",
                        ],
                        verify_cmd=f"dig +short DNSKEY {ddom} && dig +short TXT _dmarc.{ddom}",
                    )

    # 8d. Login-free Telegram t.me/s/ previews (only high-signal watchlist/phone/artex hits)
    tgp = ext.get("telegram_preview") or {}
    if isinstance(tgp, dict):
        phone_entities = graph.find_by_type("phone")
        default_phone_eid = phone_entities[0].id if phone_entities else (person_eid or "")
        for m in (tgp.get("recent_matches") or [])[:20]:
            if not isinstance(m, dict):
                continue
            cat = _s(m.get("category")).lower()
            ch = _s(m.get("channel"))
            pid = _s(m.get("post_id"))
            ts = _s(m.get("timestamp"))
            excerpt = _s(m.get("excerpt"))
            if cat in ("watchlist", "phone"):
                target = default_phone_eid if cat == "phone" else (person_eid or "")
                if not target:
                    continue
                emit(
                    entity_id=target,
                    kind="telegram_watchlist_hit",
                    key=f"{ch}/{pid}:{cat}",
                    severity="critical",
                    confidence=0.75,
                    source_repo="Telegram t.me/s",
                    title=f"Telegram-hit (@{ch}) i {cat}",
                    detail=f"{ts or '-'} · {excerpt[:160]}",
                    pivot_from=f"t.me/{ch}/{pid} -> {target}",
                )
            elif cat == "artex" and person_eid:
                emit(
                    entity_id=person_eid,
                    kind="artex_channel_hit",
                    key=f"tg:{ch}/{pid}",
                    severity="high",
                    confidence=0.65,
                    source_repo="Telegram t.me/s",
                    title=f"ARTEX-omtalt i Telegram (@{ch})",
                    detail=f"{ts or '-'} · {excerpt[:160]}",
                    pivot_from=f"t.me/{ch}/{pid} -> {person_eid}",
                )

    # 8e. Deep surface findings (subdomains, dangling resources, JS secrets, dev envs, cookies)
    sd_ext = ext.get("surface_deep") or {}
    if isinstance(sd_ext, dict):
        for s in (sd_ext.get("client_secrets") or [])[:15]:
            if not isinstance(s, dict):
                continue
            host = _s(s.get("host"))
            dom = next((d for d in wl.domains if host == d or host.endswith("." + d)), "")
            eid = graph.find_by_domain(dom) if dom else person_eid
            if not eid:
                continue
            emit(
                entity_id=eid,
                kind="client_js_secret",
                key=f"{host}:{_s(s.get('rule'))}:{_s(s.get('masked_preview'))}",
                severity="critical",
                confidence=0.9,
                source_repo="sr-ai-sec/surface_deep",
                title=f"Mulig secret i client-side JS på {host} ({_s(s.get('rule'))})",
                detail=f"Maskeret: {_s(s.get('masked_preview'))} · kilde: {_s(s.get('script_url'))[:120]}",
                pivot_from=f"{host} -> {eid}",
            )
        for dc in (sd_ext.get("dangling_cnames") or [])[:15]:
            if not isinstance(dc, dict):
                continue
            host = _s(dc.get("host"))
            dom = _s(dc.get("domain"))
            eid = graph.find_by_domain(dom) or person_eid
            if not eid:
                continue
            emit(
                entity_id=eid,
                kind="dangling_resource_takeover",
                key=f"cname:{host}",
                severity="high",
                confidence=0.85,
                source_repo="sr-ai-sec/surface_deep",
                title=f"Dangling CNAME på {host}",
                detail=f"Peger på {_s(dc.get('cname'))} ({_s(dc.get('reason'))}) — mulig subdomain takeover",
                pivot_from=f"{host} -> {_s(dc.get('cname'))}",
            )
        for cl in (sd_ext.get("dangling_cloud_resources") or [])[:10]:
            if not isinstance(cl, dict):
                continue
            dom = _s(cl.get("domain"))
            eid = graph.find_by_domain(dom) or person_eid
            if not eid:
                continue
            emit(
                entity_id=eid,
                kind="dangling_resource_takeover",
                key=f"cloud:{_s(cl.get('url'))}",
                severity="high",
                confidence=0.85,
                source_repo="sr-ai-sec/surface_deep",
                title=f"Dangling cloud-ressource refereret på {dom}",
                detail=f"{_s(cl.get('url'))[:120]} ({_s(cl.get('reason'))})",
                pivot_from=f"{dom} -> cloud-bucket",
            )
        for dev in (sd_ext.get("exposed_dev_hosts") or [])[:10]:
            if not isinstance(dev, dict):
                continue
            host = _s(dev.get("host"))
            dom = _s(dev.get("domain"))
            eid = graph.find_by_domain(dom) or person_eid
            if not eid:
                continue
            emit(
                entity_id=eid,
                kind="exposed_dev_environment",
                key=host,
                severity="high",
                confidence=0.75,
                source_repo="sr-ai-sec/surface_deep",
                title=f"Eksponeret dev/admin-subdomæne svarer 200: {host}",
                detail="Subdomænenavn tyder på dev/staging/admin og svarer HTTP 200 uden login-redirect",
                pivot_from=f"{host} -> {eid}",
            )
        for ck in (sd_ext.get("insecure_cookie_hosts") or [])[:10]:
            if not isinstance(ck, dict):
                continue
            host = _s(ck.get("host"))
            dom = _s(ck.get("domain"))
            eid = graph.find_by_domain(dom) or person_eid
            if not eid:
                continue
            cnames = [_s(c) for c in (ck.get("cookies") or []) if _s(c)]
            emit(
                entity_id=eid,
                kind="insecure_cookie",
                key=host,
                severity="medium",
                confidence=0.85,
                source_repo="sr-ai-sec/surface_deep",
                title=f"Usikre auth/session-cookies på {host}",
                detail=f"Mangler Secure/HttpOnly: {', '.join(cnames[:5])}",
                pivot_from=f"{host} -> {eid}",
            )
        for sm_host in (sd_ext.get("sourcemap_hosts") or [])[:10]:
            sh = _s(sm_host)
            dom = next((d for d in wl.domains if sh == d or sh.endswith("." + d)), "")
            eid = graph.find_by_domain(dom) if dom else person_eid
            if not eid:
                continue
            emit(
                entity_id=eid,
                kind="debug_or_sourcemap_exposed",
                key=f"sm:{sh}",
                severity="medium",
                confidence=0.75,
                source_repo="sr-ai-sec/surface_deep",
                title=f"JS sourceMappingURL eksponeret på {sh}",
                detail="Kildekode kan evt. rekonstrueres fra offentlige sourcemaps",
                pivot_from=f"{sh} -> {eid}",
            )
        for hs in (sd_ext.get("host_summaries") or [])[:15]:
            if not isinstance(hs, dict):
                continue
            dbg = [_s(x) for x in (hs.get("debug_indicators") or []) if _s(x)]
            if not dbg:
                continue
            sh = _s(hs.get("host"))
            dom = _s(hs.get("domain"))
            eid = graph.find_by_domain(dom) or person_eid
            if not eid:
                continue
            emit(
                entity_id=eid,
                kind="debug_or_sourcemap_exposed",
                key=f"dbg:{sh}",
                severity="medium",
                confidence=0.8,
                source_repo="sr-ai-sec/surface_deep",
                title=f"Debug-output fundet i HTML på {sh}",
                detail=f"Indikatorer: {', '.join(dbg[:4])}",
                pivot_from=f"{sh} -> {eid}",
            )
        for wk in (sd_ext.get("weak_dkim_keys") or [])[:10]:
            if not isinstance(wk, dict):
                continue
            dom = _s(wk.get("domain"))
            sel = _s(wk.get("selector"))
            bits = int(wk.get("key_bits") or 0)
            eid = graph.find_by_domain(dom) or person_eid
            if not eid:
                continue
            emit(
                entity_id=eid,
                kind="weak_dkim",
                key=f"{dom}:{sel}",
                severity="high" if bits < 1024 else "medium",
                confidence=0.9,
                source_repo="sr-ai-sec/surface_deep",
                title=f"Svag DKIM-nøgle ({bits}-bit) på {sel}._domainkey.{dom}",
                detail="Anbefaling: rotér til 2048-bit DKIM-nøgle",
                pivot_from=f"{sel}._domainkey.{dom} -> {eid}",
                evidence=[
                    f"Selector: {sel}._domainkey.{dom}",
                    f"RSA key size: {bits}-bit (minimum recommended: 2048-bit)",
                ],
                verify_cmd=f"dig +short TXT {sel}._domainkey.{dom}",
            )
        for ti in (sd_ext.get("tls_issues") or [])[:15]:
            if not isinstance(ti, dict):
                continue
            host = _s(ti.get("host"))
            dom = _s(ti.get("domain"))
            issue = _s(ti.get("issue"))
            eid = graph.find_by_domain(dom) or person_eid
            if not eid:
                continue
            emit(
                entity_id=eid,
                kind="tls_weak",
                key=f"{host}:{issue}",
                severity="high",
                confidence=0.9,
                source_repo="sr-ai-sec/surface_deep",
                title=f"TLS-problem på {host}",
                detail=issue[:160],
                pivot_from=f"{host} -> {eid}",
                evidence=[f"Host: {host}", f"Issue: {issue}"],
                verify_cmd=f"echo | openssl s_client -connect {host}:443 -servername {host} 2>/dev/null | openssl x509 -noout -dates -issuer",
            )
        for cm in (sd_ext.get("cors_misconfigs") or [])[:10]:
            if not isinstance(cm, dict):
                continue
            host = _s(cm.get("host"))
            dom = _s(cm.get("domain"))
            eid = graph.find_by_domain(dom) or person_eid
            if not eid:
                continue
            emit(
                entity_id=eid,
                kind="cors_misconfig",
                key=host,
                severity="high",
                confidence=0.9,
                source_repo="sr-ai-sec/surface_deep",
                title=f"Farlig CORS-konfiguration på {host}",
                detail=f"ACAO={_s(cm.get('acao'))} med Access-Control-Allow-Credentials={_s(cm.get('acac'))}",
                pivot_from=f"{host} -> {eid}",
                evidence=[
                    f"Host: https://{host}/",
                    f"Access-Control-Allow-Origin: {_s(cm.get('acao'))}",
                    f"Access-Control-Allow-Credentials: {_s(cm.get('acac'))}",
                ],
                verify_cmd=f"curl -sI -H 'Origin: https://evil.example.test' https://{host}/ | grep -i access-control",
            )

    # 8e2. Autonomous deep_scan findings (skip kinds already emitted by surface_deep)
    ds_ext = ext.get("deep_scan") or {}
    if isinstance(ds_ext, dict):
        skip_dup_kinds = {
            "client_js_secret",
            "dangling_resource_takeover",
            "insecure_cookie",
            "cors_misconfig",
            "tls_weak",
        }
        for df in (ds_ext.get("findings") or [])[:40]:
            if not isinstance(df, dict):
                continue
            dkind = _s(df.get("kind"))
            if not dkind or dkind in skip_dup_kinds:
                continue
            dhost = _s(df.get("host"))
            ddom = _s(df.get("domain"))
            if not ddom and dhost:
                ddom = next((d for d in wl.domains if dhost == d or dhost.endswith("." + d)), "")
            eid = graph.find_by_domain(ddom) if ddom else person_eid
            if not eid:
                continue
            emit(
                entity_id=eid,
                kind=dkind,
                key=f"{dhost}:{_s(df.get('title'))[:60]}",
                severity=_s(df.get("severity")) or "info",
                confidence=0.85,
                source_repo="sr-ai-sec/deep_scan",
                title=_s(df.get("title")),
                detail=_s(df.get("detail")),
                pivot_from=f"{dhost or ddom} -> {eid}",
                evidence=[_s(x) for x in (df.get("evidence") or []) if _s(x)],
                verify_cmd=_s(df.get("verify_cmd")),
            )

    # 8f. GitHub public repos & supply-chain posture (#4)
    ghp = ext.get("github_posture") or {}
    if isinstance(ghp, dict) and person_eid:
        for leak in (ghp.get("secret_leaks") or [])[:15]:
            if not isinstance(leak, dict):
                continue
            repo_n = _s(leak.get("repo"))
            emit(
                entity_id=person_eid,
                kind="github_secret_leak",
                key=f"{repo_n}:{_s(leak.get('commit'))}:{_s(leak.get('rule_id'))}:{_s(leak.get('file'))}",
                severity="critical",
                confidence=0.95,
                source_repo="gitleaks/GitHub",
                title=f"Muligt secret-læk i offentligt repo: {repo_n}",
                detail=f"Regel: {_s(leak.get('rule_id'))} · fil: {_s(leak.get('file'))}:{int(leak.get('line') or 0)} ({_s(leak.get('commit'))})",
                pivot_from=f"github:{repo_n} -> {person_eid}",
                evidence=[
                    f"Repo: {repo_n}",
                    f"Rule: {_s(leak.get('rule_id'))}",
                    f"Location: {_s(leak.get('file'))}:{int(leak.get('line') or 0)} (commit {_s(leak.get('commit'))})",
                ],
                verify_cmd=f"gh api repos/{repo_n}/contents/{_s(leak.get('file'))}",
            )
        repo_can_admin = {
            _s(r.get("repo")): bool(r.get("can_admin", True))
            for r in (ghp.get("repos") or [])
            if isinstance(r, dict) and r.get("repo")
        }
        unpinned_by_repo: dict[str, dict] = {}
        for ua in (ghp.get("unpinned_actions") or []):
            if isinstance(ua, dict) and ua.get("repo"):
                rn = _s(ua["repo"])
                uses = _s(ua.get("uses"))
                wf = _s(ua.get("workflow"))
                bucket = unpinned_by_repo.setdefault(rn, {"third_party": 0, "official": 0, "lines": []})
                if uses.lower().startswith("actions/"):
                    bucket["official"] += 1
                else:
                    bucket["third_party"] += 1
                line_txt = f"{wf}: {uses}" if wf else uses
                if line_txt and line_txt not in bucket["lines"] and len(bucket["lines"]) < 6:
                    bucket["lines"].append(line_txt)
        for rn, bucket in sorted(unpinned_by_repo.items()):
            has_admin = repo_can_admin.get(rn, True)
            tp_cnt = bucket["third_party"]
            off_cnt = bucket["official"]
            total_cnt = tp_cnt + off_cnt
            if not has_admin:
                ua_sev = "info"
                ua_detail = "Ingen admin/push-adgang til repoet (kun til orientering)"
            elif tp_cnt > 0:
                ua_sev = "medium"
                ua_detail = (
                    f"{tp_cnt} tredjeparts-action(s) og {off_cnt} officielle actions/* "
                    "bør pinnes til 40-tegns commit-SHA"
                )
            else:
                ua_sev = "low"
                ua_detail = f"Kun officielle GitHub actions/* ({off_cnt}) — anbefalet at pinne til commit-SHA"
            emit(
                entity_id=person_eid,
                kind="github_unpinned_actions",
                key=rn,
                severity=ua_sev,
                confidence=0.95,
                source_repo="sr-ai-sec/github_posture",
                title=f"Upinnede GitHub Actions i {rn} ({total_cnt})",
                detail=ua_detail,
                pivot_from=f"github:{rn} -> {person_eid}",
                evidence=bucket["lines"],
                verify_cmd=f"gh api repos/{rn}/contents/.github/workflows --jq '.[].name'",
            )
        for rn in (ghp.get("secret_scanning_disabled") or [])[:10]:
            rn_s = _s(rn)
            emit(
                entity_id=person_eid,
                kind="github_secret_scanning_off",
                key=rn_s,
                severity="medium",
                confidence=1.0,
                source_repo="sr-ai-sec/github_posture",
                title=f"GitHub secret scanning deaktiveret på {rn_s}",
                detail="Slå gratis secret scanning og push protection til på offentligt repo",
                pivot_from=f"github:{rn_s} -> {person_eid}",
            )
        unprot = [
            _s(r) for r in (ghp.get("unprotected_branches") or [])
            if _s(r) and repo_can_admin.get(_s(r), True)
        ]
        if unprot:
            emit(
                entity_id=person_eid,
                kind="github_unprotected_branch",
                key="summary",
                severity="low",
                confidence=0.95,
                source_repo="sr-ai-sec/github_posture",
                title=f"Ubeskyttet default branch på {len(unprot)} offentlige repos",
                detail=f"Repos: {', '.join(unprot[:6])}",
                pivot_from=f"github -> {person_eid}",
                evidence=[f"Unprotected: {r}" for r in unprot[:8]],
                verify_cmd=f"gh api repos/{unprot[0]}/branches/main/protection",
            )

    # 8g. Shadowserver daily reports (#5)
    ss = ext.get("shadowserver") or {}
    if isinstance(ss, dict) and ss.get("status"):
        if ss.get("status") == "awaiting_api_key" and person_eid:
            emit(
                entity_id=person_eid,
                kind="shadowserver_awaiting_key",
                key="no-api-key",
                severity="info",
                confidence=1.0,
                source_repo="Shadowserver",
                title="Shadowserver daglige rapporter afventer ansøgning/nøgle",
                detail="Sæt SHADOWSERVER_API_KEY/SECRET eller SHADOWSERVER_REPORTS_DIR i miljøet",
                pivot_from=f"shadowserver -> {person_eid}",
            )
        for sf in (ss.get("recent_findings") or [])[:15]:
            if not isinstance(sf, dict):
                continue
            host = _s(sf.get("host"))
            dom = next((d for d in wl.domains if host == d or host.endswith("." + d)), "")
            eid = graph.find_by_domain(dom) if dom else person_eid
            if not eid:
                continue
            emit(
                entity_id=eid,
                kind="shadowserver_finding",
                key=f"{_s(sf.get('report_type'))}:{host or _s(sf.get('ip'))}:{int(sf.get('port') or 0)}",
                severity="high" if _s(sf.get("severity")) in ("critical", "high") else "medium",
                confidence=0.9,
                source_repo="Shadowserver",
                title=f"Shadowserver: {_s(sf.get('report_type'))} på {host or _s(sf.get('ip'))}",
                detail=f"Port {int(sf.get('port') or 0)} · {_s(sf.get('detail'))}",
                pivot_from=f"shadowserver -> {eid}",
            )

    # 8h. Passive identity intel: public GitHub external/personal commit email exposure (hardening, no MITRE tag)
    idi = ext.get("identity_intel") or {}
    if isinstance(idi, dict) and person_eid:
        gh_id = idi.get("github_identity") or {}
        for ex_em in (gh_id.get("exposed_emails") or [])[:10]:
            if not isinstance(ex_em, dict) or ex_em.get("scope") != "external_personal":
                continue
            masked = _s(ex_em.get("masked_email"))
            if not masked:
                continue
            repos = [_s(r) for r in (ex_em.get("repos") or []) if _s(r)]
            emit(
                entity_id=person_eid,
                kind="github_public_email_exposure",
                key=masked.lower(),
                severity="low",
                confidence=0.85,
                source_repo="sr-ai-sec/identity_intel",
                title=f"Ekstern/privat e-mail eksponeret i offentlige GitHub-commits: {masked}",
                detail=f"Repos: {', '.join(repos[:5]) or '-'} · overvej GitHub noreply-adresse",
                pivot_from=f"github:{_s(gh_id.get('user')) or 'user'} -> {person_eid}",
            )

    # 8h2. Infected Machines darkweb/network bridge & local endpoint posture
    inf = ext.get("infected_machines") or {}
    if isinstance(inf, dict) and person_eid:
        for ip_row in (inf.get("network_ips_checked") or [])[:12]:
            if not isinstance(ip_row, dict) or not ip_row.get("hudsonrock_exposed"):
                continue
            ip_val = _s(ip_row.get("ip"))
            fams = ", ".join(_s(x) for x in (ip_row.get("stealer_families") or []) if _s(x))
            last_dt = _s(ip_row.get("last_compromised"))
            emit(
                entity_id=person_eid,
                kind="hudsonrock_ip_stealer",
                key=ip_val,
                severity="high",
                confidence=0.9,
                source_repo="Hudson Rock Cavalier",
                title=f"Infostealer-ramt maskine set på netværks-IP {ip_val}",
                detail=f"{int(ip_row.get('stealer_count') or 0)} log(s)" + (f" · familie: {fams}" if fams else "") + (f" · senest: {last_dt}" if last_dt else ""),
                pivot_from=f"network:{ip_val} -> {person_eid}",
                evidence=[f"IP: {ip_val}", f"Stealers: {int(ip_row.get('stealer_count') or 0)}", f"Families: {fams or '-'}"],
            )
        for hit in (inf.get("c2_hits") or [])[:12]:
            if not isinstance(hit, dict):
                continue
            ip_val = _s(hit.get("ip"))
            feeds = [_s(x) for x in (hit.get("feeds") or []) if _s(x)]
            is_crit = any(fd in ("feodo_c2", "spamhaus_drop") for fd in feeds)
            lbl_h = _s(hit.get("label"))
            dom_match = lbl_h if hit.get("role") == "domain_a" else ""
            eid = (graph.find_by_domain(dom_match) if dom_match else "") or person_eid
            emit(
                entity_id=eid,
                kind="network_c2_ip_hit",
                key=f"{ip_val}:{lbl_h}",
                severity="critical" if is_crit else "high",
                confidence=0.92,
                source_repo="Feodo/DROP/ET/CINS",
                title=f"Netværks-/host-IP {ip_val} listet i botnet/C2-feed",
                detail=f"Kilder: {', '.join(feeds)} · rolle: {_s(hit.get('role')) or '-'} ({lbl_h or '-'})",
                pivot_from=f"c2:{ip_val} -> {eid}",
                evidence=[f"IP: {ip_val}", f"Feeds: {', '.join(feeds)}"],
            )
        ep = inf.get("endpoint_posture") or {}
        if isinstance(ep, dict) and ep.get("supported"):
            for conn in (ep.get("flagged_connections") or [])[:10]:
                if not isinstance(conn, dict):
                    continue
                cip = _s(conn.get("ip"))
                proc = _s(conn.get("process")) or "socket"
                feeds = [_s(x) for x in (conn.get("feeds") or []) if _s(x)]
                emit(
                    entity_id=person_eid,
                    kind="endpoint_c2_connection",
                    key=f"{cip}:{proc}",
                    severity="critical",
                    confidence=0.95,
                    source_repo="Local Endpoint / C2",
                    title=f"Aktiv udgående forbindelse til kendt C2/ondartet IP: {cip}",
                    detail=f"Proces: {proc} · feeds: {', '.join(feeds)}",
                    pivot_from=f"endpoint:{proc} -> {cip}",
                    evidence=[f"Process: {proc}", f"Remote IP: {cip}", f"Feeds: {', '.join(feeds)}"],
                    verify_cmd=f"lsof -i4 -n -P -sTCP:ESTABLISHED | grep {cip}",
                )
            for item in (ep.get("suspicious_persistence") or [])[:10]:
                if not isinstance(item, dict):
                    continue
                plabel = _s(item.get("label")) or "unknown"
                reason = _s(item.get("reason"))
                bname = _s(item.get("basename"))
                emit(
                    entity_id=person_eid,
                    kind="endpoint_suspicious_persistence",
                    key=plabel,
                    severity="high",
                    confidence=0.72,
                    source_repo="Local macOS LaunchAgents",
                    title=f"Mistænkelig LaunchAgent-persistence: {plabel}",
                    detail=f"Indikator: {reason} · binær: {bname}",
                    pivot_from=f"endpoint:LaunchAgents -> {plabel}",
                    evidence=[f"Label: {plabel}", f"Reason: {reason}", f"Executable: {bname}"],
                )
            for gap in (ep.get("hardening_gaps") or []):
                gk = _s(gap).lower()
                if not gk:
                    continue
                sev_g = "medium" if gk in ("filevault", "sip") else "low"
                emit(
                    entity_id=person_eid,
                    kind="endpoint_hardening_gap",
                    key=gk,
                    severity=sev_g,
                    confidence=0.95,
                    source_repo="Local macOS Posture",
                    title=f"Lokal endpoint-sikkerhed slået fra: {gk.upper()}",
                    detail=f"Kontrollen '{gk}' er ikke aktiv på den lokale macOS-arbejdsstation.",
                    pivot_from=f"endpoint:{gk} -> {person_eid}",
                )

    # 8h3. SBOM / dependency CVEs from OSV.dev (exact lockfile versions)
    sbom = ext.get("sbom_audit") or {}
    if isinstance(sbom, dict) and person_eid:
        vulns = [v for v in (sbom.get("vulnerabilities") or []) if isinstance(v, dict)]
        comp_eid = (graph.find_by_type("company")[0].id if graph.find_by_type("company") else person_eid)
        for v in vulns[:15]:
            vid = _s(v.get("cve") or v.get("id"))
            pkg = _s(v.get("package"))
            ver = _s(v.get("version"))
            repos = [_s(r) for r in (v.get("repos") or []) if _s(r)]
            lfiles = [_s(l) for l in (v.get("lockfiles") or []) if _s(l)]
            repo_txt = repos[0] if repos else "repo"
            fixed = _s(v.get("fixed_version"))
            sev_v = _s(v.get("severity")).lower()
            if sev_v not in ("critical", "high", "medium", "low"):
                sev_v = "medium"
            emit(
                entity_id=comp_eid,
                kind="sbom_vulnerable_package",
                key=f"{vid}:{pkg}@{ver}:{repo_txt}",
                severity=sev_v,
                confidence=0.92,
                source_repo="OSV.dev SBOM",
                title=f"{vid}: {pkg}@{ver} i {repo_txt}",
                detail=(
                    f"{_s(v.get('summary'))[:120]}"
                    + (f" · fix: {fixed}" if fixed else "")
                    + (f" · {lfiles[0]}" if lfiles else "")
                ),
                pivot_from=f"sbom:{repo_txt} -> {pkg}@{ver}",
                evidence=[
                    f"ID: {vid}",
                    f"Ecosystem: {_s(v.get('ecosystem'))}",
                    f"Package: {pkg}@{ver}",
                    f"Lockfile: {', '.join(lfiles[:3])}",
                    f"Fixed in: {fixed or 'check advisory'}",
                ],
                verify_cmd=f"grep -n '{pkg}' {lfiles[0]}" if lfiles else "",
            )

    # 8i. Attach concrete "where in your universe?" context and downgrade unverified watchlist-only stack alerts
    inventory = ext.get("universe_inventory")
    if not isinstance(inventory, dict):
        inventory = universe_context.build_universe_inventory(digest, wl)
    for cur in raw_findings.values():
        ctx, should_downgrade = universe_context.enrich_finding_context(cur, inventory, graph, wl)
        cur["universe_context"] = ctx
        if should_downgrade and cur["severity"] in ("critical", "high", "medium"):
            cur["severity"] = "low"
            cur["category"] = _finding_category(cur["kind"], "low")
            cur["mitre"] = ""

    # 9. Diff against findings_history.json (history tracks pre-suppression lifecycle so restoring works cleanly)
    hpath = Path(history_path) if history_path else None
    prev_history = _load_history(hpath)
    next_history: dict[str, dict] = {}
    final_findings: list[dict] = []

    for fid, cur in raw_findings.items():
        prev = prev_history.get(fid)
        if not prev or prev.get("status") == "resolved":
            cur["status"] = "new"
            cur["first_seen"] = now_iso
        elif prev.get("severity") != cur["severity"] or prev.get("detail") != cur["detail"]:
            cur["status"] = "changed"
            cur["first_seen"] = _s(prev.get("first_seen")) or now_iso
        else:
            cur["status"] = "open"
            cur["first_seen"] = _s(prev.get("first_seen")) or now_iso
        cur["last_seen"] = now_iso
        cur["suppression_id"] = ""
        cur["suppression_reason"] = ""
        next_history[fid] = dict(cur)
        final_findings.append(cur)

    for fid, prev in prev_history.items():
        if fid not in raw_findings:
            resolved_item = {
                "finding_id": _s(prev.get("finding_id") or fid),
                "entity_id": _s(prev.get("entity_id")),
                "related_entity_ids": [_s(x) for x in (prev.get("related_entity_ids") or []) if _s(x)],
                "kind": _s(prev.get("kind")),
                "category": _s(prev.get("category")) or _finding_category(_s(prev.get("kind")), _s(prev.get("severity") or "info")),
                "mitre": _mitre_for(_s(prev.get("kind")), _s(prev.get("severity") or "info")),
                "severity": _s(prev.get("severity") or "info"),
                "confidence": round(float(prev.get("confidence") or 0.5), 2),
                "source_repo": _s(prev.get("source_repo")),
                "title": _s(prev.get("title")),
                "detail": _s(prev.get("detail")),
                "pivot_from": _s(prev.get("pivot_from")),
                "evidence": [_s(x) for x in (prev.get("evidence") or []) if _s(x)][:8],
                "verify_cmd": _s(prev.get("verify_cmd")),
                "first_seen": _s(prev.get("first_seen")) or now_iso,
                "last_seen": _s(prev.get("last_seen")) or now_iso,
                "status": "resolved",
                "suppression_id": "",
                "suppression_reason": "",
                "universe_context": prev.get("universe_context") if isinstance(prev.get("universe_context"), dict) else universe_context.empty_universe_context(),
            }
            next_history[fid] = resolved_item
            final_findings.append(resolved_item)

    _save_history(hpath, next_history)

    # 9b. Apply central suppression / false-positive rules
    supp_rules: list[dict] = []
    if suppressions is not None:
        supp_rules.extend(suppressions)
    if suppressions_path is not None:
        supp_rules.extend(load_suppressions(suppressions_path))
    for f in final_findings:
        if f["status"] == "resolved":
            continue
        matched_rule = match_suppression(f, supp_rules, today=now_iso)
        if matched_rule is not None:
            f["status"] = "suppressed"
            f["suppression_id"] = _s(matched_rule.get("id"))
            f["suppression_reason"] = _s(matched_rule.get("reason"))

    # Sort findings: active first, suppressed next, resolved last; highest severity first
    final_findings.sort(
        key=lambda f: (
            2 if f["status"] == "resolved" else (1 if f["status"] == "suppressed" else 0),
            SEVERITY_RANK.get(f["severity"], 9),
            STATUS_RANK.get(f["status"], 9),
            f["entity_id"],
            f["finding_id"],
        )
    )

    # 10. Entity risk summary (excludes both resolved and suppressed findings)
    active_findings = [f for f in final_findings if f["status"] not in ("resolved", "suppressed")]
    suppressed_findings = [f for f in final_findings if f["status"] == "suppressed"]
    entities_summary: list[dict] = []
    type_order = {"person": 0, "company": 1, "email": 2, "phone": 3, "domain": 4}
    for ent in sorted(graph.entities.values(), key=lambda e: (type_order.get(e.type, 9), e.id)):
        direct = [f for f in active_findings if f["entity_id"] == ent.id]
        linked = [f for f in active_findings if ent.id in f["related_entity_ids"]]
        direct_raw = sum(SEVERITY_WEIGHTS.get(f["severity"], 0) * float(f["confidence"]) for f in direct)
        linked_raw = sum(0.5 * SEVERITY_WEIGHTS.get(f["severity"], 0) * float(f["confidence"]) for f in linked)
        score = min(100, int(round(direct_raw + linked_raw)))
        high_cnt = sum(1 for f in (direct + linked) if f["severity"] in ("critical", "high"))
        entities_summary.append({
            "id": ent.id,
            "type": ent.type,
            "label": ent.display_label,  # Always masked for phone entities
            "risk_score": score,
            "risk_level": _risk_level(score),
            "open_findings": len(direct),
            "linked_findings": len(linked),
            "high_findings": high_cnt,
            "pivots_count": len(ent.links),
            "links": list(ent.links),
        })

    counts = {
        "total": len(final_findings),
        "active": len(active_findings),
        "actionable": sum(1 for f in active_findings if f["severity"] in ("critical", "high", "medium", "low")),
        "suppressed": len(suppressed_findings),
        "new": sum(1 for f in active_findings if f["status"] == "new"),
        "open": sum(1 for f in active_findings if f["status"] == "open"),
        "changed": sum(1 for f in active_findings if f["status"] == "changed"),
        "resolved": sum(1 for f in final_findings if f["status"] == "resolved"),
        "critical": sum(1 for f in active_findings if f["severity"] == "critical"),
        "high": sum(1 for f in active_findings if f["severity"] == "high"),
        "medium": sum(1 for f in active_findings if f["severity"] == "medium"),
        "low": sum(1 for f in active_findings if f["severity"] == "low"),
        "info": sum(1 for f in active_findings if f["severity"] == "info"),
        "threats": sum(1 for f in active_findings if f["category"] == "threat"),
        "hardening": sum(1 for f in active_findings if f["category"] == "hardening"),
    }

    mitre_counts: dict[str, int] = {}
    for f in active_findings:
        if f["severity"] == "info":
            continue
        mt = _s(f.get("mitre"))
        if mt:
            mitre_counts[mt] = mitre_counts.get(mt, 0) + 1

    entity_score_map = {e["id"]: int(e["risk_score"]) for e in entities_summary}
    tpath = Path(trends_path) if trends_path else (hpath.parent / "daily_trends.json" if hpath else None)
    lookalikes_cnt = len((ext.get("dnstwist") or {}).get("registered") or [])
    tg_cnt = sum(int(v or 0) for v in ((ext.get("telegram_preview") or {}).get("counts_by_category") or {}).values())
    trends, deltas = _update_trends(
        tpath,
        now_iso=now_iso,
        counts=counts,
        lookalikes_count=lookalikes_cnt,
        tg_matches_count=tg_cnt,
        entity_scores=entity_score_map,
    )
    for e in entities_summary:
        e["score_delta_7d"] = int(deltas.get(e["id"], 0))

    return {
        "generated": now_iso,
        "counts": counts,
        "suppressions_active": len(supp_rules),
        "mitre_counts": dict(sorted(mitre_counts.items())),
        "trends": trends,
        "entities": entities_summary,
        "edges": list(graph.edges),
        "findings": final_findings,
        "telescope_rules_count": len(export_telescope_rules(graph)),
        **build_remediations(final_findings, entities_summary, digest),
    }
