#!/usr/bin/env python3
"""Build a compact (<50 KB) live JSON snapshot of ALL sr-ai-sec-public modules incl. the personal/domain surface monitor and extension repos. No field is ever null."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "services" / "feeds"))

from srsec.artex_intel import artex_intel  # noqa: E402  (offline curated ARTEX intel)


def run_cmd(args: list[str]) -> str:
    res = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, check=True)
    return res.stdout


def telescope_status(seed_data: dict) -> dict:
    tel_dir = ROOT / "services" / "telegram-telescope"
    env_path = tel_dir / ".env"
    session_files = list((tel_dir / "data").glob("*.session*")) if (tel_dir / "data").exists() else []
    submodule_ok = (tel_dir / "vendor" / "TeleScope" / "README.md").exists() or (tel_dir / "vendor" / "TeleScope" / "main.py").exists()
    dockerfile_ok = (tel_dir / "Dockerfile").exists()
    has_env = env_path.exists()
    api_configured = False
    if has_env:
        txt = env_path.read_text(encoding="utf-8", errors="ignore")
        api_configured = ("API_ID=" in txt and "your_api_id_here" not in txt and "API_HASH=" in txt and "your_api_hash_here" not in txt)
    totals = seed_data.get("totals", {})
    return {
        "submodule_ready": submodule_ok,
        "dockerfile_ready": dockerfile_ok,
        "env_configured": api_configured,
        "session_active": len(session_files) > 0,
        "state": "Active" if (api_configured and session_files) else ("Ready for QR login" if api_configured else "Needs my.telegram.org API_ID/API_HASH"),
        "seed_active_total": totals.get("active", 0),
        "seed_active_infostealer": seed_data.get("lists", {}).get("telegram_infostealer.md", {}).get("active", 0),
        "seed_active_threat_actors": seed_data.get("lists", {}).get("telegram_threat_actors.md", {}).get("active", 0),
        "seed_total_rows": totals.get("rows", 0),
    }


def denull(v, key: str = ""):
    """Replace None recursively so SetPageData always matches the declared schema."""
    if v is None:
        if key in _ZERO_KEYS:
            return 0
        if key in _FALSE_KEYS:
            return False
        if key in _LIST_KEYS:
            return []
        return ""
    if isinstance(v, dict):
        return {k: denull(x, k) for k, x in v.items()}
    if isinstance(v, list):
        return [denull(x, key) for x in v]
    return v


_ZERO_KEYS = {"risk_score", "records", "tls_days_left", "subdomains_count", "recent_certs_30d", "breach_count",
              "breach_emails", "http_status", "lookalikes_checked"}
_FALSE_KEYS = {"csp", "dnssec", "has_a", "has_mx", "has_ns", "owned", "kev"}
_LIST_KEYS = {"dns_a", "mx", "ns", "caa", "subdomains", "subdomains_sample", "findings", "data_classes", "matched"}


def _s(v) -> str:
    return "" if v is None else str(v)


def compact_extensions(x: dict, poc: dict) -> dict:
    x = x or {}
    dt = x.get("dnstwist") or {}
    ma = x.get("mail_audit") or {}
    rp = x.get("reputation") or {}
    sv = x.get("ssvc") or {}
    fp = x.get("footprint") or {}
    hb = x.get("hibp") or {}
    hr = x.get("hudsonrock") or {}
    xd = x.get("xon_domain") or {}
    adv = x.get("advisories") or {}
    tgp = x.get("telegram_preview") or {}
    sdeep = x.get("surface_deep") or {}
    ghp = x.get("github_posture") or {}
    ss = x.get("shadowserver") or {}
    idi = x.get("identity_intel") or {}
    gh_id = idi.get("github_identity") or {}
    table = sv.get("table") or {}

    def ssvc_of(cve: str, kev: bool) -> tuple[str, str]:
        info = table.get(str(cve).upper())
        if info:
            dec = info.get("decision", "")
            label = {"act": "Act", "attend": "Attend", "track_star": "Track*", "track": "Track"}.get(dec, dec)
            return dec, label
        return "", ("ikke i SSVC-feed" if kev else "ikke på KEV")

    ssvc_rows = []
    seen = set()
    for group, rows in (("kev", poc.get("kev_recent", [])), ("stack", poc.get("stack_matches", [])), ("landed", poc.get("landed", []))):
        for r in rows:
            cve = r.get("cve", "")
            if not cve or cve in seen:
                continue
            seen.add(cve)
            kev = bool(r.get("kev")) or group == "kev"
            dec, label = ssvc_of(cve, kev)
            info = table.get(cve.upper()) or {}
            ssvc_rows.append({
                "cve": cve, "group": group, "kev": kev,
                "vendor": "" if isinstance(r.get("vendor"), list) else _s(r.get("vendor")),
                "title": _short(r.get("title") or " ".join(_s(v) for v in (r.get("vendor"), r.get("product")) if v and not isinstance(v, list)), 80),
                "decision": dec, "label": label,
                "sla_days": int(info.get("sla_days") or 0),
                "automatable": _s(info.get("automatable")),
                "technical_impact": _s(info.get("technical_impact")),
                "due_date": _s(info.get("due_date")),
            })
    order = {"act": 0, "attend": 1, "track_star": 2, "track": 3}
    ssvc_rows.sort(key=lambda r: (order.get(r["decision"], 9), not r["kev"]))
    counts = {"act": 0, "attend": 0, "track_star": 0, "track": 0}
    for r in ssvc_rows:
        if r["decision"] in counts:
            counts[r["decision"]] += 1

    def look(l: dict) -> dict:
        return {
            "domain": _s(l.get("domain")), "brand": _s(l.get("brand")), "fuzzer": _s(l.get("fuzzer")),
            "kind": _s(l.get("kind")), "a": [_s(a) for a in (l.get("a") or [])][:2],
            "ns": [_s(a) for a in (l.get("ns") or [])][:2], "mx": [_s(a) for a in (l.get("mx") or [])][:1],
            "has_a": bool(l.get("has_a")), "has_mx": bool(l.get("has_mx")), "owned": bool(l.get("owned")),
        }

    def hb_row(b: dict) -> dict:
        return {"name": _s(b.get("name")), "title": _s(b.get("title")), "domain": _s(b.get("domain")),
                "breach_date": _s(b.get("breach_date")), "added": _s(b.get("added")),
                "pwn_count": int(b.get("pwn_count") or 0), "data_classes": list(b.get("data_classes") or [])[:8]}

    ac = hb.get("account_checks") or {}
    return {
        "dnstwist": {
            "status": _s(dt.get("status") or ("error" if "error" in dt else "skipped")),
            "engine": _s(dt.get("engine")),
            "permutations_checked": int(dt.get("permutations_checked") or 0),
            "registered": [look(l) for l in dt.get("registered", [])][:40],
            "registered_unowned": int(dt.get("registered_unowned") or 0),
            "dot_insertions": [_s(d.get("domain")) for d in dt.get("dot_insertions", [])][:12],
        },
        "mail_audit": {
            "status": _s(ma.get("status") or ("error" if "error" in ma else "skipped")),
            "engine": _s(ma.get("engine")),
            "domains": [{
                "domain": _s(d.get("domain")),
                "spf_valid": bool(d.get("spf_valid")),
                "spf_lookups": int(d.get("spf_lookups") or 0),
                "spf_all": _s(d.get("spf_all")),
                "dmarc_policy": _s(d.get("dmarc_policy") or "missing"),
                "dmarc_subdomain_policy": _s(d.get("dmarc_subdomain_policy")),
                "dmarc_aspf": _s(d.get("dmarc_aspf")),
                "dmarc_adkim": _s(d.get("dmarc_adkim")),
                "spf_permerror": bool(d.get("spf_permerror")),
                "dmarc_rua": [_s(a) for a in (d.get("dmarc_rua") or [])][:2],
                "mta_sts": bool(d.get("mta_sts")),
                "mta_sts_mode": _s(d.get("mta_sts_mode")),
                "tls_rpt": bool(d.get("tls_rpt")),
                "bimi": bool(d.get("bimi")),
                "mx_hosts": [_s(h) for h in (d.get("mx_hosts") or [])][:2],
                "findings": [_s(f) for f in (d.get("findings") or [])],
            } for d in ma.get("domains", [])],
        },
        "reputation": {
            "status": _s(rp.get("status") or ("error" if "error" in rp else "skipped")),
            "ipsum_entries": int(rp.get("ipsum_entries") or 0),
            "ipsum_updated": _s(rp.get("ipsum_updated")),
            "phishing_domains_entries": int(rp.get("phishing_domains_entries") or 0),
            "phishing_ips_entries": int(rp.get("phishing_ips_entries") or 0),
            "lookalikes_checked": int(rp.get("lookalikes_checked") or 0),
            "ips_checked": [{
                "ip": _s(r.get("ip")), "owner": _s(r.get("owner")), "role": _s(r.get("role")),
                "ipsum_score": int(r.get("ipsum_score") or 0), "phishing_ip": bool(r.get("phishing_ip")),
            } for r in rp.get("ips_checked", [])][:40],
            "flagged_ip_count": len(rp.get("flagged_ips", []) or []),
            "phishing_domain_hits": [{"listed": _s(h.get("listed")), "watched": _s(h.get("watched")), "match": _s(h.get("match"))}
                                    for h in (rp.get("phishing_domain_hits", []) or [])][:20],
            "phishing_lookalike_hits": [{"listed": _s(h.get("listed")), "watched": _s(h.get("watched")), "match": _s(h.get("match"))}
                                       for h in (rp.get("phishing_lookalike_hits", []) or [])][:20],
        },
        "ssvc": {
            "status": _s(sv.get("status") or ("error" if "error" in sv else "skipped")),
            "entries": int(sv.get("entries") or 0),
            "decision_counts": {k: int(v) for k, v in (sv.get("decision_counts") or {}).items()},
            "window_counts": counts,
            "rows": ssvc_rows[:45],
        },
        "footprint": {
            "status": _s(fp.get("status") or ("error" if "error" in fp else "skipped")),
            "username": _s(fp.get("username") or "owner"),
            "top_sites": int(fp.get("top_sites") or 0),
            "claimed_count": int(fp.get("claimed_count") or 0),
            "cached": bool(fp.get("cached")),
            "claimed": [{"site": _s(c.get("site")), "url": _s(c.get("url")), "tags": [_s(t) for t in (c.get("tags") or [])][:3]}
                        for c in fp.get("claimed", [])][:30],
            "handles_summary": [{
                "username": _s(h.get("username")),
                "claimed_count": int(h.get("claimed_count") or 0),
            } for h in (fp.get("handles") or []) if isinstance(h, dict)][:6],
        },
        "hibp": {
            "status": _s(hb.get("status") or ("error" if "error" in hb else "skipped")),
            "api_key_present": bool(hb.get("api_key_present")),
            "catalog_count": int(hb.get("catalog_count") or 0),
            "latest_breach": hb_row(hb.get("latest_breach") or {}),
            "recent_breaches": [hb_row(b) for b in hb.get("recent_breaches", [])][:5],
            "catalog_domain_hits": [hb_row(b) for b in hb.get("catalog_domain_hits", [])][:10],
            "account_emails": [{
                "email": _s(e.get("email")), "breaches_status": _s(e.get("breaches_status")),
                "breaches": [_s(b.get("name")) for b in e.get("breaches", [])][:20],
                "pastes_status": _s(e.get("pastes_status")), "paste_count": int(e.get("paste_count") or 0),
                "stealer_status": _s(e.get("stealer_status")), "stealer_domains": [_s(d) for d in e.get("stealer_domains", [])][:20],
            } for e in ac.get("emails", [])],
            "account_domains": [{
                "domain": _s(d.get("domain")), "status": _s(d.get("status")),
                "stealer_email_count": int(d.get("stealer_email_count") or 0),
            } for d in ac.get("domains", [])],
        },
        "hudsonrock": {
            "status": _s(hr.get("status") or ("error" if "error" in hr else "skipped")),
            "hits": int(hr.get("hits") or 0),
            "domains": [{
                "domain": _s(d.get("domain")), "status": _s(d.get("status")),
                "exposed": bool(d.get("exposed")), "total": int(d.get("total") or 0),
                "employees": int(d.get("employees") or 0), "users": int(d.get("users") or 0),
                "third_parties": int(d.get("third_parties") or 0),
            } for d in hr.get("domains", []) if isinstance(d, dict)],
            "emails": [{
                "email": _s(e.get("email")), "status": _s(e.get("status")),
                "exposed": bool(e.get("exposed")), "stealer_count": int(e.get("stealer_count") or 0),
                "corporate_services": int(e.get("corporate_services") or 0),
                "user_services": int(e.get("user_services") or 0),
                "last_compromised": _s(e.get("last_compromised")),
            } for e in hr.get("emails", []) if isinstance(e, dict)],
        },
        "xon_domain": {
            "status": _s(xd.get("status") or ("error" if "error" in xd else "skipped")),
            "api_key_present": bool(xd.get("api_key_present")),
            "total_exposed_addresses": int(xd.get("total_exposed_addresses") or 0),
            "domains": [{
                "domain": _s(d.get("domain")),
                "exposed_records": int(d.get("exposed_records") or 0),
                "exposed_addresses": int(d.get("exposed_addresses") or 0),
                "breaches": [_s(b) for b in (d.get("breaches") or [])][:10],
                "masked_addresses": [_s(a) for a in (d.get("masked_addresses") or [])][:10],
            } for d in xd.get("domains", []) if isinstance(d, dict)],
            "breaches": [{
                "breach": _s(b.get("breach")), "breached_date": _s(b.get("breached_date")),
                "xposed_data": _s(b.get("xposed_data")), "password_risk": _s(b.get("password_risk")),
            } for b in xd.get("breaches", []) if isinstance(b, dict)][:15],
        },
        "advisories": {
            "status": _s(adv.get("status") or ("error" if "error" in adv else "skipped")),
            "window_days": int(adv.get("window_days") or 30),
            "counts": {
                "total": int((adv.get("counts") or {}).get("total") or 0),
                "recent": int((adv.get("counts") or {}).get("recent") or 0),
                "stack_matches": int((adv.get("counts") or {}).get("stack_matches") or 0),
            },
            "sources": [{
                "id": _s(s.get("id")), "name": _s(s.get("name")), "status": _s(s.get("status")),
                "items": int(s.get("items") or 0), "recent": int(s.get("recent") or 0),
                "stack_matches": int(s.get("stack_matches") or 0),
            } for s in (adv.get("sources") or []) if isinstance(s, dict)],
            "stack_matches": [{
                "source": _s(i.get("source")), "title": _short(i.get("title"), 110),
                "published": _s(i.get("published")), "link": _short(i.get("link"), 160),
                "stack": [_s(t) for t in (i.get("stack") or [])][:5],
                "cves": [_s(c) for c in (i.get("cves") or [])][:5],
                "critical": bool(i.get("critical")),
            } for i in (adv.get("stack_matches") or []) if isinstance(i, dict)][:8],
            "recent": [{
                "source": _s(i.get("source")), "title": _short(i.get("title"), 110),
                "published": _s(i.get("published")), "link": _short(i.get("link"), 160),
                "stack": [_s(t) for t in (i.get("stack") or [])][:5],
                "cves": [_s(c) for c in (i.get("cves") or [])][:5],
                "critical": bool(i.get("critical")),
            } for i in (adv.get("recent") or []) if isinstance(i, dict)][:6],
        },
        "telegram_preview": {
            "status": _s(tgp.get("status") or ("error" if "error" in tgp else "skipped")),
            "seed_public_channels": int(tgp.get("seed_public_channels") or 0),
            "channels_scanned_run": int(tgp.get("channels_scanned_run") or 0),
            "channels_tracked": int(tgp.get("channels_tracked") or 0),
            "preview_ok": int(tgp.get("preview_ok") or 0),
            "preview_disabled": int(tgp.get("preview_disabled") or 0),
            "not_found": int(tgp.get("not_found") or 0),
            "new_matches": int(tgp.get("new_matches") or 0),
            "counts_by_category": {
                k: int((tgp.get("counts_by_category") or {}).get(k) or 0)
                for k in ("watchlist", "phone", "artex", "stealer", "creds", "cve", "iab")
            },
            "recent_matches": [{
                "channel": _s(m.get("channel")), "post_id": int(m.get("post_id") or 0),
                "timestamp": _s(m.get("timestamp")), "rule": _short(m.get("rule"), 50),
                "category": _s(m.get("category")), "severity": _s(m.get("severity")),
                "permalink": _short(m.get("permalink"), 100), "excerpt": _short(m.get("excerpt"), 140),
            } for m in (tgp.get("recent_matches") or []) if isinstance(m, dict)][:5],
        },
        "surface_deep": {
            "status": _s(sdeep.get("status") or ("error" if "error" in sdeep else "skipped")),
            "hosts_checked": int(sdeep.get("hosts_checked") or 0),
            "subdomains_resolved": int(sdeep.get("subdomains_resolved") or 0),
            "dkim_keys_checked": int(sdeep.get("dkim_keys_checked") or 0),
            "weak_dkim_keys": [{
                "domain": _s(w.get("domain")), "selector": _s(w.get("selector")), "key_bits": int(w.get("key_bits") or 0),
            } for w in (sdeep.get("weak_dkim_keys") or []) if isinstance(w, dict)][:5],
            "tls_issues": [{
                "host": _s(t.get("host")), "issue": _short(t.get("issue"), 60),
            } for t in (sdeep.get("tls_issues") or []) if isinstance(t, dict)][:5],
            "cors_misconfigs": [{
                "host": _s(c.get("host")), "acao": _short(c.get("acao"), 50), "acac": _s(c.get("acac")),
            } for c in (sdeep.get("cors_misconfigs") or []) if isinstance(c, dict)][:5],
            "dangling_cnames": [{
                "host": _s(d.get("host")), "domain": _s(d.get("domain")),
                "cname": _s(d.get("cname")), "reason": _s(d.get("reason")),
            } for d in (sdeep.get("dangling_cnames") or []) if isinstance(d, dict)][:6],
            "dangling_cloud_count": len(sdeep.get("dangling_cloud_resources") or []),
            "client_secrets": [{
                "host": _s(s.get("host")), "rule": _s(s.get("rule")),
                "masked_preview": _s(s.get("masked_preview")), "script_url": _short(s.get("script_url"), 90),
            } for s in (sdeep.get("client_secrets") or []) if isinstance(s, dict)][:6],
            "exposed_dev_hosts": [_s(h.get("host") if isinstance(h, dict) else h) for h in (sdeep.get("exposed_dev_hosts") or [])][:6],
            "insecure_cookie_hosts": [_s(h.get("host") if isinstance(h, dict) else h) for h in (sdeep.get("insecure_cookie_hosts") or [])][:6],
            "version_disclosure_count": len(sdeep.get("version_disclosure_hosts") or []),
            "sourcemap_count": len(sdeep.get("sourcemap_hosts") or []),
            "third_party_no_sri_count": len(sdeep.get("third_party_no_sri_domains") or []),
            "security_txt_missing": [_s(d) for d in (sdeep.get("security_txt_missing") or [])][:6],
        },
        "github_posture": {
            "status": _s(ghp.get("status") or ("error" if "error" in ghp else "skipped")),
            "public_repo_count": int(ghp.get("public_repo_count") or 0),
            "repos_scanned_gitleaks": int(ghp.get("repos_scanned_gitleaks") or 0),
            "repos_skipped_large": int(ghp.get("repos_skipped_large") or 0),
            "secret_leaks_count": len(ghp.get("secret_leaks") or []),
            "secret_leaks": [{
                "repo": _s(l.get("repo")), "rule_id": _s(l.get("rule_id")),
                "file": _short(l.get("file"), 60), "commit": _s(l.get("commit")), "line": int(l.get("line") or 0),
            } for l in (ghp.get("secret_leaks") or []) if isinstance(l, dict)][:5],
            "unpinned_actions_count": len(ghp.get("unpinned_actions") or []),
            "secret_scanning_disabled": [_s(r) for r in (ghp.get("secret_scanning_disabled") or [])][:8],
            "unprotected_branches_count": len(ghp.get("unprotected_branches") or []),
        },
        "shadowserver": {
            "status": _s(ss.get("status") or ("error" if "error" in ss else "skipped")),
            "api_key_present": bool(ss.get("api_key_present")),
            "reports_parsed": int(ss.get("reports_parsed") or 0),
            "findings_count": int(ss.get("findings_count") or 0),
            "recent_findings": [{
                "report_type": _s(f.get("report_type")), "host": _s(f.get("host")),
                "ip": _s(f.get("ip")), "port": int(f.get("port") or 0), "severity": _s(f.get("severity")),
            } for f in (ss.get("recent_findings") or []) if isinstance(f, dict)][:5],
        },
        "identity_intel": {
            "status": _s(idi.get("status") or ("error" if "error" in idi else "skipped")),
            "domains": [{
                "domain": _s(d.get("domain")),
                "entra_detected": bool(d.get("entra_detected")),
                "namespace_type": _s(d.get("namespace_type")),
                "brand_name": _short(d.get("brand_name"), 40),
                "tenant_region": _s(d.get("tenant_region")),
                "saas_providers": [_s(p) for p in (d.get("saas_providers") or [])][:12],
                "xon_dns_verified": bool(d.get("xon_dns_verified")),
            } for d in (idi.get("domains") or []) if isinstance(d, dict)][:10],
            "emails": [{
                "email": _s(e.get("email")),
                "gravatar_found": bool(e.get("gravatar_found")),
                "openpgp_found": bool(e.get("openpgp_found")),
            } for e in (idi.get("emails") or []) if isinstance(e, dict)][:10],
            "github_ssh_keys": int(gh_id.get("ssh_keys_count") or 0),
            "github_gpg_keys": int(gh_id.get("gpg_keys_count") or 0),
            "github_exposed_emails_count": len(gh_id.get("exposed_emails") or []),
        },
        "infected_machines": (lambda inf: {
            "status": _s(inf.get("status") or "skipped"),
            "infected_domains": int((inf.get("summary") or {}).get("infected_domains") or 0),
            "infected_emails": int((inf.get("summary") or {}).get("infected_emails") or 0),
            "infected_ips": int((inf.get("summary") or {}).get("infected_ips") or 0),
            "c2_ip_hits": int((inf.get("summary") or {}).get("c2_ip_hits") or 0),
            "outbound_flagged": int((inf.get("summary") or {}).get("flagged_outbound_connections") or 0),
            "suspicious_persistence": int((inf.get("summary") or {}).get("suspicious_persistence") or 0),
            "hardening_gaps": int((inf.get("summary") or {}).get("hardening_gaps") or 0),
        })(x.get("infected_machines") or {}),
        "sbom_audit": (lambda sb: {
            "status": _s(sb.get("status") or "skipped"),
            "repos_scanned": int(sb.get("repos_scanned") or 0),
            "packages_checked": int(sb.get("packages_checked") or 0),
            "vulnerable_count": int(sb.get("vulnerable_count") or 0),
            "critical": int((sb.get("by_severity") or {}).get("critical") or 0),
            "high": int((sb.get("by_severity") or {}).get("high") or 0),
            "medium": int((sb.get("by_severity") or {}).get("medium") or 0),
        })(x.get("sbom_audit") or {}),
        "smb_scorecard": (lambda sc: {
            "score": int(sc.get("score") or 0),
            "grade": _s(sc.get("grade") or "-"),
            "nis2_pct": int(sc.get("nis2_readiness_pct") or 0),
            "ci_ready": bool(sc.get("cyber_insurance_ready")),
            "ci_gaps": len(sc.get("cyber_insurance_gaps") or []),
            "pass": int((sc.get("counts") or {}).get("pass") or 0),
            "warn": int((sc.get("counts") or {}).get("warn") or 0),
            "fail": int((sc.get("counts") or {}).get("fail") or 0),
        })(x.get("smb_scorecard") or {}),
    }



def _compact_rem(r: dict) -> dict:
    return {
        "rem_id": _s(r.get("rem_id")),
        "entity_id": _s(r.get("entity_id")),
        "entity_label": _s(r.get("entity_label")),
        "finding_kind": _s(r.get("finding_kind")),
        "severity": _s(r.get("severity") or "info"),
        "effort": _s(r.get("effort") or "30 min"),
        "risk_drop": int(r.get("risk_drop") or 0),
        "priority_rank": int(r.get("priority_rank") or 0),
        "title": _short(r.get("title"), 110),
        "why": _short(r.get("why"), 170),
        "steps": _short(r.get("steps"), 240),
        "copy_paste_fix": _s(r.get("copy_paste_fix")),
    }


def compact_graph(corr: dict) -> dict:
    corr = corr or {}
    c = corr.get("counts") or {}
    entities = []
    for e in corr.get("entities") or []:
        entities.append({
            "id": _s(e.get("id")),
            "type": _s(e.get("type")),
            "label": _s(e.get("label")),
            "risk_score": int(e.get("risk_score") or 0),
            "score_delta_7d": int(e.get("score_delta_7d") or 0),
            "risk_level": _s(e.get("risk_level") or "Lav"),
            "open_findings": int(e.get("open_findings") or 0),
            "linked_findings": int(e.get("linked_findings") or 0),
            "high_findings": int(e.get("high_findings") or 0),
            "pivots_count": int(e.get("pivots_count") or 0),
            "links": [_s(x) for x in (e.get("links") or []) if _s(x)],
        })
    edges = [
        {"from_id": _s(ed.get("from_id")), "to_id": _s(ed.get("to_id")), "relation": _s(ed.get("relation"))}
        for ed in (corr.get("edges") or [])
    ]
    findings = []
    for f in [x for x in (corr.get("findings") or []) if x.get("status") != "suppressed"][:24]:
        findings.append({
            "finding_id": _s(f.get("finding_id")),
            "entity_id": _s(f.get("entity_id")),
            "related_entity_ids": [_s(x) for x in (f.get("related_entity_ids") or []) if _s(x)],
            "kind": _s(f.get("kind")),
            "category": _s(f.get("category") or "hardening"),
            "mitre": _s(f.get("mitre")),
            "severity": _s(f.get("severity") or "info"),
            "confidence": round(float(f.get("confidence") or 0.0), 2),
            "source_repo": _s(f.get("source_repo")),
            "title": _short(f.get("title"), 95),
            "detail": _short(f.get("detail"), 140),
            "pivot_from": _short(f.get("pivot_from"), 60),
            "first_seen": _s(f.get("first_seen")),
            "last_seen": _s(f.get("last_seen")),
            "status": _s(f.get("status") or "open"),
        })
    return {
        "counts": {
            "total": int(c.get("total") or 0),
            "active": int(c.get("active") or 0),
            "actionable": int(c.get("actionable") or 0),
            "suppressed": int(c.get("suppressed") or 0),
            "new": int(c.get("new") or 0),
            "open": int(c.get("open") or 0),
            "changed": int(c.get("changed") or 0),
            "resolved": int(c.get("resolved") or 0),
            "critical": int(c.get("critical") or 0),
            "high": int(c.get("high") or 0),
            "medium": int(c.get("medium") or 0),
            "low": int(c.get("low") or 0),
            "info": int(c.get("info") or 0),
            "threats": int(c.get("threats") or 0),
            "hardening": int(c.get("hardening") or 0),
        },
        "mitre_counts": {str(k): int(v) for k, v in (corr.get("mitre_counts") or {}).items()},
        "entities": entities,
        "edges": edges,
        "findings": findings,
        "remediations": [_compact_rem(r) for r in (corr.get("remediations") or [])[:15]],
        "remediation_counts": {
            k: int((corr.get("remediation_counts") or {}).get(k) or 0)
            for k in ("open", "shown", "quick_wins", "total_risk_drop", "resolved")
        },
    }


def compact_artex(corr: dict, seed: dict | None = None) -> dict:
    """Offline ARTEX intel plus live monitoring counts from the correlation findings."""
    a = artex_intel()
    findings = [f for f in (corr or {}).get("findings") or [] if f.get("status") != "resolved"]
    hits = [f for f in findings if f.get("kind") in ("artex_channel_hit", "ai_agent_threat_hit")]
    checked = len((seed or {}).get("channels") or [])
    a["monitoring"] = {
        "keywords": [_s(k) for k in a["monitoring"]["keywords"]],
        "channels_checked": int(checked),
        "channel_hits": len(hits),
        "hit_names": [_short(_s(f.get("title")).split(": ", 1)[-1], 50) for f in hits[:5]],
    }
    return a


def main() -> None:
    watchlist = ROOT / "config" / "watchlist.yaml"
    if not watchlist.exists():
        watchlist = ROOT / "config" / "watchlist.example.yaml"

    raw_feeds = run_cmd([
        "uv", "run", "python", "services/feeds/run_all.py",
        "--watchlist", str(watchlist),
        "--format", "json",
        "--days", "7",
    ])
    feeds = json.loads(raw_feeds)

    # Sync deepdarkCTI seed
    run_cmd(["uv", "run", "python", "services/telegram-telescope/sync_deepdarkcti.py"])
    seed_path = ROOT / "services" / "telegram-telescope" / "data" / "deepdarkcti_telegram_seed.json"
    seed = json.loads(seed_path.read_text(encoding="utf-8"))

    # Pick top active channels (infostealer + threat actors) cleanly bounded for <48 KB
    channels_raw = seed.get("channels", [])
    active_info = [c for c in channels_raw if c.get("active") and c.get("category") == "infostealer"]
    active_ta = [c for c in channels_raw if c.get("active") and c.get("category") != "infostealer"]

    def slim_ch(c: dict, cat: str) -> dict:
        return {
            "name": (c.get("name") or c.get("username") or c.get("url") or "")[:60],
            "url": (c.get("url") or "")[:100],
            "category": cat,
            "status": c.get("status") or "",
            "kind": c.get("link_kind") or ("invite" if "/+" in (c.get("url") or "") else "public"),
        }

    channels_slim = [slim_ch(c, "Infostealer") for c in active_info[:60]] + [slim_ch(c, "Threat Actor") for c in active_ta[:60]]

    poc = feeds.get("pocindex", {})
    rw = feeds.get("ransomware", {})
    br = feeds.get("breaches", {})
    wl = feeds.get("watchlist", {})

    snapshot = {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "window_days": feeds.get("days", 7),
        "watchlist": {
            "domains": wl.get("domains", []),
            "keywords": wl.get("keywords", []),
            "emails": wl.get("emails", []),
            "tech_stack": wl.get("tech_stack", []),
        },
        "pocindex": {
            "counts": poc.get("counts", {}),
            "cisa_kev_total": poc.get("source", {}).get("cisa_kev_total", 0),
            "pocindex_total": poc.get("source", {}).get("pocindex_cves_with_poc", 0),
            "stack_matches": [
                {
                    "cve": r.get("cve", ""),
                    "published": (r.get("published") or "")[:10],
                    "stack": ", ".join(r.get("stack_hits", [])) if isinstance(r.get("stack_hits"), list) else str(r.get("stack_hits", "")),
                    "match_in": r.get("match_in", ""),
                    "kev": bool(r.get("in_kev")),
                    "epss": round(float(r.get("epss") or 0) * 100, 1),
                    "title": (r.get("title") or "")[:110],
                }
                for r in poc.get("stack_matches", [])[:25]
            ],
            "kev_recent": [
                {
                    "cve": r.get("cve", ""),
                    "added": (r.get("date_added") or "")[:10],
                    "vendor": r.get("vendor", ""),
                    "product": r.get("product", ""),
                    "has_poc": bool(r.get("has_poc")),
                    "epss": round(float(r.get("epss") or 0) * 100, 1) if r.get("epss") is not None else -1,
                    "ransomware": r.get("ransomware_use", "Unknown"),
                }
                for r in poc.get("kev_recent", [])[:20]
            ],
            "landed": [
                {
                    "cve": r.get("cve", ""),
                    "released": (r.get("released") or "")[:10],
                    "kev": bool(r.get("in_kev")),
                    "epss": round(float(r.get("epss") or 0) * 100, 1),
                    "cvss": str(r.get("cvss") or "-"),
                    "stack": ", ".join(r.get("stack_hits", [])) if isinstance(r.get("stack_hits"), list) else "",
                    "title": (r.get("title") or "")[:100],
                }
                for r in poc.get("landed", [])[:20]
            ],
        },
        "ransomware": {
            "counts": rw.get("counts", {}),
            "top_groups": [{"label": g[0], "value": g[1]} for g in rw.get("top_groups", [])[:8]],
            "top_countries": [{"label": c[0], "value": c[1]} for c in rw.get("top_countries", [])[:8]],
            "top_sectors": [{"label": s[0], "value": s[1]} for s in rw.get("top_sectors", [])[:8]],
            "latest": [
                {
                    "victim": (v.get("victim") or "")[:60],
                    "group": v.get("group") or "",
                    "country": v.get("country") or "",
                    "sector": v.get("sector") or "",
                    "discovered": (v.get("discovered") or "")[:10],
                    "source": v.get("source") or "",
                }
                for v in rw.get("latest", [])[:20]
            ],
            "hits": rw.get("hits", [])[:10],
            "intel_rows": rw.get("sources", {}).get("ransomware_intel_rows", 0),
        },
        "breaches": {
            "domains": [
                {
                    "domain": d.get("domain", ""),
                    "status": d.get("status", ""),
                    "breach_count": int(d.get("breach_count") or 0),
                    "breach_emails": int(d.get("breach_emails") or 0),
                    "breach_pastes": int(d.get("breach_pastes") or 0),
                    "last_seen": str(d.get("last_seen") or "-"),
                }
                for d in br.get("domains", [])
            ],
            "emails": br.get("emails", [])[:15],
        },
        "telegram": {
            "telescope": telescope_status(seed),
            "channels": channels_slim,
        },
        "surface": compact_surface(feeds.get("surface") or {}, wl, rw),
        "extensions": compact_extensions(feeds.get("extensions") or {}, poc),
        "graph": compact_graph(feeds.get("correlation") or {}),
        "trends": (lambda tr: {
            "dates": [_s(x) for x in (tr.get("dates") or [])][-60:],
            "active": [int(x or 0) for x in (tr.get("active") or [])][-60:],
            "high_crit": [int(x or 0) for x in (tr.get("high_crit") or [])][-60:],
            "lookalikes": [int(x or 0) for x in (tr.get("lookalikes") or [])][-60:],
            "tg_matches": [int(x or 0) for x in (tr.get("tg_matches") or [])][-60:],
        })((feeds.get("correlation") or {}).get("trends") or {}),
        "artex": compact_artex(feeds.get("correlation") or {}, seed),
    }
    snapshot = denull(snapshot)

    out = _dump(snapshot)
    # Hard budget: SetPageData accepts at most 65,536 bytes; keep <= 49 KB for ~16 KB headroom.
    budget = 49 * 1024
    if len(out.encode("utf-8")) > budget:
        snapshot["telegram"]["channels"] = channels_slim[:50]
        out = _dump(snapshot)
    if len(out.encode("utf-8")) > budget:
        for d in snapshot["surface"].get("domains", []):
            d["subdomains"] = d.get("subdomains", [])[:10]
        out = _dump(snapshot)
    if len(out.encode("utf-8")) > budget:
        snapshot["telegram"]["channels"] = channels_slim[:24]
        snapshot["extensions"]["ssvc"]["rows"] = snapshot["extensions"]["ssvc"]["rows"][:20]
        out = _dump(snapshot)
    if len(out.encode("utf-8")) > budget:
        snapshot["pocindex"]["landed"] = snapshot["pocindex"]["landed"][:12]
        snapshot["pocindex"]["kev_recent"] = snapshot["pocindex"]["kev_recent"][:12]
        snapshot["ransomware"]["latest"] = snapshot["ransomware"]["latest"][:12]
        out = _dump(snapshot)
    if len(out.encode("utf-8")) > budget:
        # Minute precision is enough for the timeline (the Page shows YYYY-MM-DD HH:MM).
        for f in snapshot["graph"].get("findings", []):
            for k in ("first_seen", "last_seen"):
                if isinstance(f.get(k), str) and len(f[k]) > 16:
                    f[k] = f[k][:16]
        fp = snapshot["extensions"].get("footprint") or {}
        if isinstance(fp.get("claimed"), list):
            fp["claimed"] = fp["claimed"][:8]
        hb = snapshot["extensions"].get("hibp") or {}
        if isinstance(hb.get("recent_breaches"), list):
            hb["recent_breaches"] = hb["recent_breaches"][:3]
        # subdomains_sample duplicates the head of subdomains and is not rendered.
        for dm in snapshot["surface"].get("domains", []):
            if isinstance(dm.get("subdomains_sample"), list):
                dm["subdomains_sample"] = []
        dt = snapshot["extensions"].get("dnstwist") or {}
        for r in dt.get("registered", []) if isinstance(dt.get("registered"), list) else []:
            if isinstance(r.get("ns"), list):
                r["ns"] = r["ns"][:1]
        snapshot["telegram"]["channels"] = snapshot["telegram"]["channels"][:12]
        out = _dump(snapshot)
    if len(out.encode("utf-8")) > budget:
        sv = snapshot["extensions"].get("ssvc") or {}
        if isinstance(sv.get("rows"), list):
            sv["rows"] = sv["rows"][:12]
        snapshot["pocindex"]["landed"] = snapshot["pocindex"]["landed"][:10]
        snapshot["telegram"]["channels"] = snapshot["telegram"]["channels"][:10]
        out = _dump(snapshot)
    if len(out.encode("utf-8")) > budget:
        snapshot["pocindex"]["landed"] = snapshot["pocindex"]["landed"][:8]
        adv_ext = snapshot["extensions"].get("advisories") or {}
        if isinstance(adv_ext.get("recent"), list):
            adv_ext["recent"] = adv_ext["recent"][:3]
        sd_e = snapshot["extensions"].get("surface_deep") or {}
        if isinstance(sd_e.get("dangling_cnames"), list):
            sd_e["dangling_cnames"] = sd_e["dangling_cnames"][:4]
        out = _dump(snapshot)
    if len(out.encode("utf-8")) > budget:
        snapshot["telegram"]["channels"] = snapshot["telegram"]["channels"][:6]
        sv = snapshot["extensions"].get("ssvc") or {}
        if isinstance(sv.get("rows"), list):
            sv["rows"] = sv["rows"][:10]
        out = _dump(snapshot)
    if len(out.encode("utf-8")) > budget:
        # Progressive deep trim to stay <= 49 KB while keeping SetPageData uniformity.
        for r in snapshot["graph"].get("remediations", []):
            r["why"] = _short(r.get("why"), 90)
            r["steps"] = _short(r.get("steps"), 120)
        snapshot["graph"]["remediations"] = snapshot["graph"].get("remediations", [])[:10]
        for f in snapshot["graph"].get("findings", []):
            f["detail"] = _short(f.get("detail"), 85)
        dt = snapshot["extensions"].get("dnstwist") or {}
        if isinstance(dt.get("registered"), list):
            dt["registered"] = dt["registered"][:15]
        rp = snapshot["extensions"].get("reputation") or {}
        if isinstance(rp.get("ips_checked"), list):
            rp["ips_checked"] = rp["ips_checked"][:12]
        sv = snapshot["extensions"].get("ssvc") or {}
        if isinstance(sv.get("rows"), list):
            sv["rows"] = sv["rows"][:8]
        for dm in snapshot["surface"].get("domains", []):
            if isinstance(dm.get("subdomains"), list):
                dm["subdomains"] = dm["subdomains"][:6]
        snapshot["ransomware"]["latest"] = snapshot["ransomware"]["latest"][:8]
        snapshot["pocindex"]["landed"] = snapshot["pocindex"]["landed"][:6]
        snapshot["pocindex"]["kev_recent"] = snapshot["pocindex"]["kev_recent"][:8]
        fp = snapshot["extensions"].get("footprint") or {}
        if isinstance(fp.get("claimed"), list):
            fp["claimed"] = fp["claimed"][:6]
        out = _dump(snapshot)
    if len(out.encode("utf-8")) > budget:
        # Last resort: shorten timeline & remediation lists, keeping ARTEX findings visible.
        snapshot["graph"]["remediations"] = snapshot["graph"].get("remediations", [])[:6]
        fs = snapshot["graph"].get("findings", [])
        keep = [f for f in fs if str(f.get("kind", "")).startswith(("artex_", "ai_agent_"))]
        rest = [f for f in fs if f not in keep][: max(0, 12 - len(keep))]
        snapshot["graph"]["findings"] = [f for f in fs if f in keep or f in rest]
        snapshot["extensions"]["reputation"]["ips_checked"] = snapshot["extensions"]["reputation"].get("ips_checked", [])[:6]
        snapshot["extensions"]["dnstwist"]["registered"] = snapshot["extensions"]["dnstwist"].get("registered", [])[:8]
        snapshot["extensions"]["telegram_preview"]["recent_matches"] = snapshot["extensions"]["telegram_preview"].get("recent_matches", [])[:3]
        snapshot["extensions"]["advisories"]["recent"] = snapshot["extensions"]["advisories"].get("recent", [])[:2]
        snapshot["pocindex"]["kev_recent"] = snapshot["pocindex"]["kev_recent"][:5]
        snapshot["ransomware"]["latest"] = snapshot["ransomware"]["latest"][:5]
        out = _dump(snapshot)
    if len(out.encode("utf-8")) > budget:
        snapshot["graph"]["remediations"] = snapshot["graph"].get("remediations", [])[:4]
        for r in snapshot["graph"]["remediations"]:
            r["why"] = _short(r.get("why"), 50)
            r["steps"] = _short(r.get("steps"), 60)
        snapshot["surface"]["lookalikes"] = snapshot["surface"].get("lookalikes", [])[:6]
        snapshot["surface"]["email_breaches"]["breaches"] = snapshot["surface"]["email_breaches"].get("breaches", [])[:10]
        snapshot["pocindex"]["landed"] = snapshot["pocindex"]["landed"][:4]
        snapshot["pocindex"]["kev_recent"] = snapshot["pocindex"]["kev_recent"][:3]
        snapshot["ransomware"]["latest"] = snapshot["ransomware"]["latest"][:3]
        snapshot["extensions"]["ssvc"]["rows"] = snapshot["extensions"]["ssvc"].get("rows", [])[:5]
        snapshot["extensions"]["hibp"]["recent_breaches"] = snapshot["extensions"]["hibp"].get("recent_breaches", [])[:2]
        snapshot["telegram"]["channels"] = snapshot["telegram"]["channels"][:4]
        out = _dump(snapshot)
    print(out)


def _dump(obj: dict) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def _short(v, n: int) -> str:
    s = "" if v is None else str(v)
    return s if len(s) <= n else s[: n - 1] + "…"


def compact_surface(s: dict, wl: dict, rw: dict) -> dict:
    if not s or "error" in s:
        return {"error": (s or {}).get("error", "skipped"), "person": wl.get("person") or "Owner",
                "email": (wl.get("emails") or ["-"])[0], "email_breaches": {"status": "skipped", "breaches": []},
                "domains": [], "lookalikes": [], "watch_hits": [],
                "summary": {"domains_checked": 0, "findings_total": 0, "email_breach_count": 0,
                            "subdomains_total": 0, "active_lookalikes": 0}}
    eb = s.get("email_breaches") or {}
    doms = []
    for d in s.get("domains", []):
        xon = d.get("xon") or {}
        doms.append({
            "domain": d.get("domain", ""),
            "dns_a": d.get("dns_a", [])[:3],
            "mx": d.get("mx", [])[:3],
            "ns": d.get("ns", [])[:3],
            "spf": _short(d.get("spf"), 120) or None,
            "spf_status": d.get("spf_status", "unknown"),
            "dmarc": _short(d.get("dmarc"), 140) or None,
            "dmarc_policy": d.get("dmarc_policy", "unknown"),
            "caa": [_short(c, 60) for c in d.get("caa", [])[:4]],
            "dnssec": bool(d.get("dnssec")),
            "tls_days_left": d.get("tls_days_left"),
            "tls_expiry": d.get("tls_expiry"),
            "tls_issuer": d.get("tls_issuer"),
            "tls_cn": d.get("tls_cn"),
            "http_status": d.get("http_status"),
            "final_url": _short(d.get("final_url"), 90),
            "external_redirect": _short(d.get("external_redirect"), 90) or None,
            "hsts": _short(d.get("hsts"), 60) or None,
            "csp": bool(d.get("csp")),
            "xfo": _short(d.get("xfo"), 30) or None,
            "xcto": _short(d.get("xcto"), 20) or None,
            "server": _short(d.get("server"), 40) or None,
            "rdap_status": d.get("rdap_status"),
            "registration_expires": d.get("registration_expires"),
            "crtsh_status": d.get("crtsh_status"),
            "subdomains_count": d.get("subdomains_count"),
            "subdomains_sample": (d.get("subdomains") or [])[:8],
            "subdomains": (d.get("subdomains") or [])[:40],
            "recent_certs_30d": d.get("recent_certs_30d"),
            "breach_count": int(xon.get("breach_count") or 0),
            "breach_emails": int(xon.get("breach_emails") or 0),
            "breach_last_seen": xon.get("last_seen"),
            "findings": d.get("findings", []),
        })
    hits = []
    for h in rw.get("hits", [])[:10]:
        hits.append({"victim": _short(h.get("victim"), 60), "group": h.get("group") or "",
                     "discovered": (h.get("discovered") or "")[:10], "matched": h.get("matched", [])})
    return {
        "person": s.get("person") or "Owner",
        "email": s.get("email") or "owner@example.com",
        "keywords": wl.get("keywords", []),
        "email_breaches": {
            "status": eb.get("status", "unknown"),
            "risk_score": eb.get("risk_score"),
            "risk_label": eb.get("risk_label"),
            "breach_count": int(eb.get("breach_count") or 0),
            "paste_count": int(eb.get("paste_count") or 0),
            "breaches": [
                {"name": b.get("name", ""), "year": b.get("year", ""), "domain": b.get("domain", ""),
                 "industry": b.get("industry", ""), "data_classes": b.get("data_classes", []),
                 "risk": b.get("risk", ""), "records": b.get("records")}
                for b in eb.get("breaches", [])[:40]
            ],
        },
        "domains": doms,
        "lookalikes": [
            {"domain": l.get("domain"), "brand": l.get("brand"), "has_a": bool(l.get("has_a")),
             "has_mx": bool(l.get("has_mx")), "has_ns": bool(l.get("has_ns")),
             # Always a list: the Page slot shape requires one JSON kind per key across
             # array items, and denull() turns a missing mx into [].
             "mx": ([_s(m) for m in l["mx"] if m] if isinstance(l.get("mx"), list)
                    else ([_s(l["mx"])] if l.get("mx") else [])),
             "owned": bool(l.get("owned")), "note": l.get("note")}
            for l in s.get("lookalikes", [])
        ],
        "lookalikes_checked": s.get("lookalikes_checked", 0),
        "watch_hits": hits,
        "summary": s.get("summary", {}),
    }



if __name__ == "__main__":
    main()
