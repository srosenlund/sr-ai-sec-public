"""SMB Security Scorecard mapped to CIS Controls IG1, NIS2 Art. 21 & Cyber Insurance.

Evaluates 12 deterministic controls across 7 SMB pillars using already-collected
digest telemetry — zero extra network calls, zero extra API keys.
"""

from __future__ import annotations

import html
from datetime import datetime, timezone

from .watchlist import Watchlist

_SCORE_VALUE = {"pass": 100, "warn": 55, "fail": 0}


def _active_findings(digest: dict) -> list[dict]:
    fs = ((digest.get("correlation") or {}).get("findings") or [])
    return [f for f in fs if isinstance(f, dict) and f.get("status") not in ("resolved", "suppressed")]


def _ctl(
    cid: str,
    pillar: str,
    title_en: str,
    title_da: str,
    cis_id: str,
    nis2_ref: str,
    cyber_insurance: bool,
    weight: int,
    status: str,
    summary_en: str,
    summary_da: str,
    action_en: str,
    action_da: str,
) -> dict:
    return {
        "id": cid,
        "pillar": pillar,
        "title_en": title_en,
        "title_da": title_da,
        "cis_id": cis_id,
        "nis2_ref": nis2_ref,
        "cyber_insurance": bool(cyber_insurance),
        "weight": int(weight),
        "status": status,
        "score_pct": _SCORE_VALUE.get(status, 0) if status != "na" else -1,
        "summary_en": summary_en,
        "summary_da": summary_da,
        "action_en": action_en,
        "action_da": action_da,
    }


def _grade(score: int) -> str:
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def build_scorecard(digest: dict, wl: Watchlist) -> dict:
    """Compute the 12-control SMB CIS IG1 / NIS2 / Cyber Insurance scorecard."""
    ext = digest.get("extensions") or {}
    surface = digest.get("surface") or {}
    ma = ext.get("mail_audit") or {}
    sd = ext.get("surface_deep") or {}
    ds = ext.get("deep_scan") or {}
    inf = ext.get("infected_machines") or {}
    hr = ext.get("hudsonrock") or {}
    idi = ext.get("identity_intel") or {}
    ghp = ext.get("github_posture") or {}
    sbom = ext.get("sbom_audit") or {}
    dt = ext.get("dnstwist") or {}
    active = _active_findings(digest)
    active_by_kind: dict[str, list[dict]] = {}
    for f in active:
        active_by_kind.setdefault(str(f.get("kind") or ""), []).append(f)

    # 1. Email authentication (DMARC + SPF)
    ma_doms = [d for d in (ma.get("domains") or []) if isinstance(d, dict)]
    if ma_doms:
        weak_dmarc = [d["domain"] for d in ma_doms if str(d.get("dmarc_policy") or "missing").lower() in ("missing", "none")]
        quar_dmarc = [d["domain"] for d in ma_doms if str(d.get("dmarc_policy") or "").lower() == "quarantine"]
        bad_spf = [d["domain"] for d in ma_doms if not d.get("spf_valid") or d.get("spf_permerror")]
        if weak_dmarc or bad_spf:
            st1 = "fail"
            s1_en = f"DMARC none/missing on {len(weak_dmarc)}, invalid SPF on {len(bad_spf)} of {len(ma_doms)} domains"
            s1_da = f"DMARC none/mangler på {len(weak_dmarc)}, ugyldig SPF på {len(bad_spf)} af {len(ma_doms)} domæner"
            a1_en = f"Enforce DMARC p=quarantine/reject on {', '.join((weak_dmarc + bad_spf)[:3])}"
            a1_da = f"Stram DMARC til p=quarantine/reject på {', '.join((weak_dmarc + bad_spf)[:3])}"
        elif quar_dmarc:
            st1 = "warn"
            s1_en = f"All domains protected; {len(quar_dmarc)} at p=quarantine (upgrade to reject)"
            s1_da = f"Alle domæner beskyttet; {len(quar_dmarc)} på p=quarantine (løft til reject)"
            a1_en = f"Upgrade {', '.join(quar_dmarc[:3])} to DMARC p=reject"
            a1_da = f"Opgradér {', '.join(quar_dmarc[:3])} til DMARC p=reject"
        else:
            st1 = "pass"
            s1_en = f"All {len(ma_doms)} domains enforce DMARC p=reject with valid SPF"
            s1_da = f"Alle {len(ma_doms)} domæner håndhæver DMARC p=reject med gyldig SPF"
            a1_en = "Keep monitoring DMARC rua aggregate reports"
            a1_da = "Fortsæt overvågning af DMARC rua-rapporter"
    else:
        st1, s1_en, s1_da, a1_en, a1_da = "na", "No mail audit data", "Ingen mail-audit data", "Run mail_audit", "Kør mail_audit"

    # 2. Email transport (MTA-STS, TLS-RPT, DKIM 2048-bit)
    if ma_doms:
        no_sts = sum(1 for d in ma_doms if not d.get("mta_sts"))
        weak_dkim = len(active_by_kind.get("weak_dkim") or [])
        if weak_dkim:
            st2 = "fail"
            s2_en = f"{weak_dkim} weak DKIM key(s) detected; {no_sts}/{len(ma_doms)} missing MTA-STS"
            s2_da = f"{weak_dkim} svag(e) DKIM-nøgle(r); {no_sts}/{len(ma_doms)} mangler MTA-STS"
            a2_en = "Rotate DKIM keys to 2048-bit and enable MTA-STS + TLS-RPT"
            a2_da = "Rotér DKIM-nøgler til 2048-bit og slå MTA-STS + TLS-RPT til"
        elif no_sts > 0:
            st2 = "warn"
            s2_en = f"No weak DKIM keys; {no_sts}/{len(ma_doms)} domains missing MTA-STS"
            s2_da = f"Ingen svage DKIM-nøgler; {no_sts}/{len(ma_doms)} domæner mangler MTA-STS"
            a2_en = "Publish MTA-STS policy & TLS-RPT DNS records"
            a2_da = "Udgiv MTA-STS-politik & TLS-RPT DNS-records"
        else:
            st2 = "pass"
            s2_en = "MTA-STS and strong DKIM verified across watched domains"
            s2_da = "MTA-STS og stærk DKIM verificeret på tværs af domæner"
            a2_en = "Maintain annual DKIM key rotation"
            a2_da = "Fortsæt årlig rotation af DKIM-nøgler"
    else:
        st2, s2_en, s2_da, a2_en, a2_da = "na", "No mail audit data", "Ingen mail-audit data", "Run mail_audit", "Kør mail_audit"

    # 3. Web TLS & security headers
    tls_weak = len(active_by_kind.get("tls_weak") or [])
    missing_hsts = len(active_by_kind.get("missing_hsts") or []) + len(active_by_kind.get("hsts_disabled") or [])
    sd_hosts = len(sd.get("hosts") or [])
    if sd_hosts or surface.get("domains"):
        if tls_weak > 0:
            st3 = "fail"
            s3_en = f"{tls_weak} weak TLS finding(s), {missing_hsts} HSTS gap(s)"
            s3_da = f"{tls_weak} svag(e) TLS-fund, {missing_hsts} HSTS-mangler"
            a3_en = "Disable TLS <1.2 / weak ciphers and enforce HSTS"
            a3_da = "Deaktivér TLS <1.2 / svage ciphers og håndhæv HSTS"
        elif missing_hsts > 0:
            st3 = "warn"
            s3_en = f"Strong TLS active; {missing_hsts} host(s) missing HSTS"
            s3_da = f"Stærk TLS aktiv; {missing_hsts} host(s) mangler HSTS"
            a3_en = "Add Strict-Transport-Security header to all public hosts"
            a3_da = "Tilføj Strict-Transport-Security header på alle offentlige hosts"
        else:
            st3 = "pass"
            s3_en = f"All {sd_hosts or len(surface.get('domains') or [])} probed hosts pass TLS & HSTS checks"
            s3_da = f"Alle {sd_hosts or len(surface.get('domains') or [])} tjekkede hosts består TLS & HSTS"
            a3_en = "Tighten CSP and remove unsafe-inline where feasible"
            a3_da = "Stram CSP og fjern unsafe-inline hvor muligt"
    else:
        st3, s3_en, s3_da, a3_en, a3_da = "na", "No web surface probed", "Ingen web-overflade scannet", "Run surface_deep", "Kør surface_deep"

    # 4. Zero exposed secrets & sensitive files
    js_sec = len(active_by_kind.get("client_js_secret") or [])
    gh_sec = len(active_by_kind.get("github_secret_leak") or [])
    exp_files = len(active_by_kind.get("exposed_sensitive_file") or [])
    supa_oa = len(active_by_kind.get("supabase_anon_openapi") or [])
    sec_tot = js_sec + gh_sec + exp_files + supa_oa
    if sec_tot > 0:
        st4 = "fail"
        s4_en = f"{sec_tot} exposure(s): {gh_sec} GitHub, {js_sec} JS, {exp_files} files, {supa_oa} OpenAPI"
        s4_da = f"{sec_tot} eksponering(er): {gh_sec} GitHub, {js_sec} JS, {exp_files} filer, {supa_oa} OpenAPI"
        a4_en = "Rotate exposed credentials immediately and lock down public files/endpoints"
        a4_da = "Rotér eksponerede nøgler straks og luk offentlige filer/endpoints"
    else:
        st4 = "pass"
        s4_en = "0 leaked secrets, 0 exposed sensitive files, 0 open Supabase schemas"
        s4_da = "0 lækkede secrets, 0 eksponerede følsomme filer, 0 åbne Supabase-skemaer"
        a4_en = "Keep gitleaks and JS bundle checks enabled on every scan"
        a4_da = "Fortsæt gitleaks og JS-bundle tjek ved hver kørsel"

    # 5. Attack surface hygiene (takeover, CORS, dev env, sourcemaps)
    takeovers = len(active_by_kind.get("dangling_resource_takeover") or [])
    cors = len(active_by_kind.get("cors_misconfig") or [])
    dev_exp = len(active_by_kind.get("exposed_dev_environment") or [])
    smaps = len(active_by_kind.get("verified_sourcemap") or [])
    if takeovers or cors:
        st5 = "fail"
        s5_en = f"{takeovers} takeover risk(s), {cors} CORS misconfig(s)"
        s5_da = f"{takeovers} takeover-risici, {cors} CORS-fejl"
        a5_en = "Remove dangling DNS records and disable wildcard CORS with credentials"
        a5_da = "Fjern dangling DNS-records og slå wildcard CORS med credentials fra"
    elif dev_exp or smaps:
        st5 = "warn"
        s5_en = f"{dev_exp} dev/staging host(s), {smaps} verified public sourcemap(s)"
        s5_da = f"{dev_exp} dev/staging host(s), {smaps} offentlige sourcemaps"
        a5_en = "Gate dev environments behind auth and disable public .js.map files"
        a5_da = "Læg dev-miljøer bag auth og fjern offentlige .js.map-filer"
    else:
        st5 = "pass"
        s5_en = f"Clean surface ({int(ds.get('hosts_crawled') or 0)} hosts deep-crawled)"
        s5_da = f"Ren overflade ({int(ds.get('hosts_crawled') or 0)} hosts dybde-crawlet)"
        a5_en = "Continue autonomous deep surface scans"
        a5_da = "Fortsæt autonom dybdescanning"

    # 6. Infostealer & Botnet/C2 Bridge
    inf_sum = inf.get("summary") or {}
    stealer_hits = int(inf_sum.get("infected_domains") or 0) + int(inf_sum.get("infected_emails") or 0) + int(inf_sum.get("infected_ips") or 0)
    c2_hits = int(inf_sum.get("c2_ip_hits") or 0) + int(inf_sum.get("flagged_outbound_connections") or 0)
    if stealer_hits > 0 or c2_hits > 0:
        st6 = "fail"
        s6_en = f"{stealer_hits} infostealer hit(s), {c2_hits} C2/botnet IP hit(s)"
        s6_da = f"{stealer_hits} infostealer-træf, {c2_hits} C2/botnet IP-træf"
        a6_en = "Isolate affected host(s), reset passwords/sessions & enforce MFA"
        a6_da = "Isolér ramt(e) maskine(r), nulstil kodeord/sessions & håndhæv MFA"
    elif inf.get("status") in ("ok", "partial") or hr.get("status") == "ok":
        st6 = "pass"
        s6_en = "0 infostealer infections (Hudson Rock) and 0 C2/botnet IP hits"
        s6_da = "0 infostealer-infektioner (Hudson Rock) og 0 C2/botnet IP-træf"
        a6_en = "Add office/VPN exit IPs to network_ips for broader coverage"
        a6_da = "Tilføj kontor-/VPN-IP'er i network_ips for bredere dækning"
    else:
        st6 = "na"
        s6_en = "Infostealer/C2 bridge not executed"
        s6_da = "Infostealer/C2-bro ikke kørt"
        a6_en = "Run infected_machines collector"
        a6_da = "Kør infected_machines-modulet"

    # 7. Identity, Entra ID & breach hygiene
    br_cnt = len(active_by_kind.get("email_breach") or []) + len(active_by_kind.get("domain_breach") or []) + len(active_by_kind.get("xon_domain_breach") or [])
    gh_em = len(active_by_kind.get("github_public_email_exposure") or [])
    entra_cnt = sum(1 for d in (idi.get("domains") or []) if isinstance(d, dict) and d.get("entra_detected"))
    if br_cnt > 0:
        st7 = "warn"
        s7_en = f"{br_cnt} historical breach hit(s), {gh_em} public commit email(s), {entra_cnt} Entra tenant(s)"
        s7_da = f"{br_cnt} historisk(e) datalæk-træf, {gh_em} commit-email(s), {entra_cnt} Entra-tenant(s)"
        a7_en = "Verify unique password + phishing-resistant MFA on all breached accounts"
        a7_da = "Bekræft unikt kodeord + phishing-resistent MFA på alle ramte konti"
    else:
        st7 = "pass"
        s7_en = f"0 active breach exposures · {entra_cnt} Entra tenant(s) mapped"
        s7_da = f"0 aktive datalæk-eksponeringer · {entra_cnt} Entra-tenant(s) kortlagt"
        a7_en = "Optionally connect read-only M365 Graph to audit MFA/OAuth"
        a7_da = "Kobl evt. read-only M365 Graph på for MFA/OAuth-audit"

    # 8. Software patching (SBOM CVEs + live-host KEV)
    sb_sev = sbom.get("by_severity") or {}
    sb_crit_high = int(sb_sev.get("critical") or 0) + int(sb_sev.get("high") or 0)
    sb_med = int(sb_sev.get("medium") or 0)
    live_kev = sum(
        1 for f in active
        if f.get("kind") in ("stack_poc_match", "kev_ssvc_act", "advisory_stack_match")
        and f.get("severity") in ("critical", "high")
    )
    if sbom.get("status") in ("ok", "partial") or live_kev > 0:
        if sb_crit_high > 0 or live_kev > 0:
            st8 = "fail"
            s8_en = f"{sb_crit_high} critical/high SBOM CVE(s), {live_kev} high/critical live-host advisory"
            s8_da = f"{sb_crit_high} kritiske/høje SBOM-CVE'er, {live_kev} live-host advisory"
            a8_en = "Upgrade affected dependencies to fixed versions in lockfiles"
            a8_da = "Opgradér ramte afhængigheder til fixed versioner i lockfiles"
        elif sb_med > 0:
            st8 = "warn"
            s8_en = f"0 critical/high; {sb_med} medium SBOM CVE(s) across {int(sbom.get('repos_scanned') or 0)} repos"
            s8_da = f"0 kritiske/høje; {sb_med} mellem SBOM-CVE'er i {int(sbom.get('repos_scanned') or 0)} repos"
            a8_en = "Batch medium dependency upgrades in next sprint"
            a8_da = "Bundt mellem-prioritets opdateringer i næste sprint"
        else:
            st8 = "pass"
            s8_en = f"0 vulnerable packages across {int(sbom.get('packages_checked') or 0)} checked dependencies"
            s8_da = f"0 sårbare pakker ud af {int(sbom.get('packages_checked') or 0)} tjekkede afhængigheder"
            a8_en = "Keep OSV.dev lockfile scans running autonomously"
            a8_da = "Fortsæt autonome OSV.dev lockfile-scans"
    else:
        st8 = "na"
        s8_en = "No local lockfiles scanned"
        s8_da = "Ingen lokale lockfiles scannet"
        a8_en = "Run sbom_audit against local project repositories"
        a8_da = "Kør sbom_audit mod lokale projekt-repos"

    # 9. Code governance (GitHub secret scanning & CI pinning)
    gh_ss_off = len(active_by_kind.get("github_secret_scanning_off") or [])
    gh_unpin = len([f for f in (active_by_kind.get("github_unpinned_actions") or []) if f.get("severity") in ("high", "medium")])
    if ghp.get("status") == "ok":
        if gh_ss_off > 0:
            st9 = "warn"
            s9_en = f"{gh_ss_off} repo(s) without secret scanning, {gh_unpin} unpinned third-party action(s)"
            s9_da = f"{gh_ss_off} repo(s) uden secret scanning, {gh_unpin} upinnede tredjeparts-actions"
            a9_en = "Enable GitHub Secret Scanning & push protection on public repos"
            a9_da = "Slå GitHub Secret Scanning & push protection til på offentlige repos"
        elif gh_unpin > 0:
            st9 = "warn"
            s9_en = f"Secret scanning enabled; {gh_unpin} unpinned third-party CI action(s)"
            s9_da = f"Secret scanning aktiv; {gh_unpin} upinnede tredjeparts CI-actions"
            a9_en = "Pin third-party GitHub Actions to full commit SHAs"
            a9_da = "Pin tredjeparts GitHub Actions til fulde commit-SHA'er"
        else:
            st9 = "pass"
            s9_en = "Secret scanning and CI action hygiene look clean"
            s9_da = "Secret scanning og CI-action hygiejne ser ren ud"
            a9_en = "Require branch protection and gitleaks on all active repos"
            a9_da = "Kræv branch protection og gitleaks på alle aktive repos"
    else:
        st9 = "na"
        s9_en = "GitHub posture not configured"
        s9_da = "GitHub-posture ikke konfigureret"
        a9_en = "Set SRSEC_GH_OWNERS and authenticate gh CLI"
        a9_da = "Sæt SRSEC_GH_OWNERS og log ind med gh CLI"

    # 10. Brand lookalikes & phishing protection
    look_mx = sum(1 for l in (dt.get("registered") or []) if isinstance(l, dict) and not l.get("owned") and l.get("mx"))
    phish_hits = len(active_by_kind.get("phishing_hit") or [])
    if phish_hits > 0:
        st10 = "fail"
        s10_en = f"{phish_hits} active phishing hit(s) detected"
        s10_da = f"{phish_hits} aktiv(e) phishing-træf fundet"
        a10_en = "Initiate registrar/hosting takedown immediately"
        a10_da = "Start takedown hos registrar/hosting med det samme"
    elif look_mx > 0:
        st10 = "warn"
        s10_en = f"0 active phishing hits; {look_mx} unowned lookalike(s) with MX records"
        s10_da = f"0 aktive phishing-træf; {look_mx} uejede lookalike(s) med MX-records"
        a10_en = "Monitor MX-active lookalikes and enforce strict DMARC"
        a10_da = "Overvåg lookalikes med MX og håndhæv streng DMARC"
    else:
        st10 = "pass"
        s10_en = "0 phishing hits and 0 MX-active unowned lookalikes"
        s10_da = "0 phishing-træf og 0 uejede lookalikes med MX"
        a10_en = "Keep dnstwist lookalike scans active"
        a10_da = "Hold dnstwist lookalike-scans aktive"

    # 11. Endpoint hardening & persistence
    ep = inf.get("endpoint_posture") or {}
    if ep.get("supported"):
        susp_p = len(ep.get("suspicious_persistence") or [])
        ep_gaps = list(ep.get("hardening_gaps") or [])
        if susp_p > 0:
            st11 = "fail"
            s11_en = f"{susp_p} suspicious LaunchAgent(s), {len(ep_gaps)} hardening gap(s)"
            s11_da = f"{susp_p} mistænkelige LaunchAgent(s), {len(ep_gaps)} hærdningsmangler"
            a11_en = "Inspect flagged LaunchAgent plists immediately"
            a11_da = "Undersøg markerede LaunchAgent-plists øjeblikkeligt"
        elif ep_gaps:
            st11 = "warn"
            s11_en = f"{int(ep.get('controls_passed') or 0)}/{int(ep.get('controls_total') or 4)} macOS controls enabled (off: {', '.join(ep_gaps)})"
            s11_da = f"{int(ep.get('controls_passed') or 0)}/{int(ep.get('controls_total') or 4)} macOS-kontroller slået til (fra: {', '.join(ep_gaps)})"
            a11_en = f"Enable {', '.join(ep_gaps)} in System Settings"
            a11_da = f"Slå {', '.join(ep_gaps)} til i Systemindstillinger"
        else:
            st11 = "pass"
            s11_en = f"All {int(ep.get('controls_total') or 4)} macOS controls on; 0 suspicious LaunchAgents"
            s11_da = f"Alle {int(ep.get('controls_total') or 4)} macOS-kontroller slået til; 0 mistænkelige LaunchAgents"
            a11_en = "Pair with Falcon Go / Defender for Business for real-time NGAV"
            a11_da = "Kombinér med Falcon Go / Defender for Business for real-time NGAV"
    else:
        st11 = "na"
        s11_en = f"Endpoint posture skipped ({ep.get('platform') or 'non-macOS'})"
        s11_da = f"Endpoint-posture sprunget over ({ep.get('platform') or 'ikke-macOS'})"
        a11_en = "Run console locally on macOS workstation for endpoint checks"
        a11_da = "Kør konsollen lokalt på macOS-arbejdsstation for endpoint-tjek"

    # 12. Continuous monitoring
    trends = (digest.get("correlation") or {}).get("trends") or {}
    trend_pts = len(trends.get("dates") or [])
    if digest.get("generated"):
        st12 = "pass" if trend_pts >= 1 else "warn"
        s12_en = f"Autonomous correlation active ({trend_pts} daily trend point(s) recorded)"
        s12_da = f"Autonom korrelation aktiv ({trend_pts} daglige trendpunkt(er) gemt)"
        a12_en = "Keep local console running on 6h schedule or add Sliplane worker"
        a12_da = "Hold lokal konsol kørende på 6t-plan eller tilføj worker"
    else:
        st12, s12_en, s12_da, a12_en, a12_da = "fail", "No digest generated", "Ingen digest genereret", "Run full scan", "Kør fuld scanning"

    controls = [
        _ctl("email_auth", "Email & Brand", "DMARC Enforcement & Strict SPF", "DMARC-håndhævelse & streng SPF", "CIS 9.5", "Art. 21(2)(h)", True, 12, st1, s1_en, s1_da, a1_en, a1_da),
        _ctl("email_transport", "Email & Brand", "MTA-STS, TLS-RPT & DKIM Strength", "MTA-STS, TLS-RPT & DKIM-styrke", "CIS 9.5", "Art. 21(2)(h)", False, 6, st2, s2_en, s2_da, a2_en, a2_da),
        _ctl("web_tls_headers", "Attack Surface", "HTTPS, HSTS & Strong TLS", "HTTPS, HSTS & stærk TLS", "CIS 4.1", "Art. 21(2)(h)", False, 9, st3, s3_en, s3_da, a3_en, a3_da),
        _ctl("secrets_exposure", "Secrets & Data", "Zero Exposed Secrets & Sensitive Files", "Nul eksponerede secrets & følsomme filer", "CIS 3.11", "Art. 21(2)(e)", True, 14, st4, s4_en, s4_da, a4_en, a4_da),
        _ctl("attack_surface", "Attack Surface", "Takeover, CORS & Dev Exposure", "Takeover, CORS & dev-eksponering", "CIS 1.1", "Art. 21(2)(a)", False, 8, st5, s5_en, s5_da, a5_en, a5_da),
        _ctl("infostealer_c2", "Darkweb & C2", "Zero Infostealer & Botnet/C2 Hits", "Nul infostealer & botnet/C2-træf", "CIS 10.1", "Art. 21(2)(b)", True, 14, st6, s6_en, s6_da, a6_en, a6_da),
        _ctl("identity_breaches", "Identity", "Identity, Entra ID & Breach Hygiene", "Identitet, Entra ID & datalæk-hygiejne", "CIS 5.1", "Art. 21(2)(j)", True, 10, st7, s7_en, s7_da, a7_en, a7_da),
        _ctl("software_patching", "Supply Chain", "SBOM Dependency CVEs & Live KEV", "SBOM-afhængigheds-CVE'er & live KEV", "CIS 7.4", "Art. 21(2)(e)", True, 10, st8, s8_en, s8_da, a8_en, a8_da),
        _ctl("code_governance", "Supply Chain", "GitHub Secret Scanning & CI Pinning", "GitHub secret scanning & CI-pinning", "CIS 16.1", "Art. 21(2)(d)", False, 5, st9, s9_en, s9_da, a9_en, a9_da),
        _ctl("brand_lookalikes", "Email & Brand", "Lookalike & Phishing Protection", "Lookalike- & phishing-beskyttelse", "CIS 9.2", "Art. 21(2)(b)", False, 4, st10, s10_en, s10_da, a10_en, a10_da),
        _ctl("endpoint_hardening", "Endpoint", "Local Endpoint Hardening & Persistence", "Lokal endpoint-hærdning & persistence", "CIS 4.5", "Art. 21(2)(e)", True, 5, st11, s11_en, s11_da, a11_en, a11_da),
        _ctl("continuous_monitoring", "Governance", "Autonomous Monitoring & Trends", "Autonom overvågning & trends", "CIS 8.2", "Art. 21(2)(f)", False, 3, st12, s12_en, s12_da, a12_en, a12_da),
    ]

    applicable = [c for c in controls if c["status"] != "na"]
    tot_w = sum(c["weight"] for c in applicable) or 1
    weighted_sum = sum(c["weight"] * c["score_pct"] for c in applicable)
    overall_score = int(round(weighted_sum / tot_w))

    nis2_applicable = [c for c in applicable if c["nis2_ref"]]
    nis2_w = sum(c["weight"] for c in nis2_applicable) or 1
    nis2_pct = int(round(sum(c["weight"] * c["score_pct"] for c in nis2_applicable) / nis2_w))

    ci_controls = [c for c in applicable if c["cyber_insurance"]]
    ci_gaps = [c["id"] for c in ci_controls if c["status"] == "fail"]
    ci_ready = len(ci_gaps) == 0

    counts = {
        "pass": sum(1 for c in controls if c["status"] == "pass"),
        "warn": sum(1 for c in controls if c["status"] == "warn"),
        "fail": sum(1 for c in controls if c["status"] == "fail"),
        "na": sum(1 for c in controls if c["status"] == "na"),
    }
    top_actions = sorted(
        [c for c in controls if c["status"] in ("fail", "warn")],
        key=lambda c: (0 if c["status"] == "fail" else 1, -c["weight"]),
    )[:5]

    return {
        "generated": str(digest.get("generated") or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")),
        "owner": wl.person or "Organization",
        "domains_count": len(wl.domains),
        "score": overall_score,
        "grade": _grade(overall_score),
        "nis2_readiness_pct": nis2_pct,
        "cyber_insurance_ready": ci_ready,
        "cyber_insurance_gaps": ci_gaps,
        "counts": counts,
        "controls": controls,
        "top_actions": [
            {
                "id": c["id"],
                "status": c["status"],
                "cis_id": c["cis_id"],
                "title_en": c["title_en"],
                "title_da": c["title_da"],
                "action_en": c["action_en"],
                "action_da": c["action_da"],
            }
            for c in top_actions
        ],
    }


def render_scorecard_html(digest: dict, *, lang: str = "da") -> str:
    """Render a self-contained, print-ready 1-page Executive SMB Scorecard HTML report."""
    sc = (digest.get("extensions") or {}).get("smb_scorecard") or {}
    is_da = str(lang or "da").lower().startswith("da")
    e = html.escape
    title = "SMB Sikkerheds-scorecard" if is_da else "SMB Security Scorecard"
    sub = "CIS Controls IG1 · NIS2 Art. 21 · Cyberforsikring" if is_da else "CIS Controls IG1 · NIS2 Art. 21 · Cyber Insurance"
    print_lbl = "Udskriv / Gem som PDF" if is_da else "Print / Save as PDF"
    st_lbl = {
        "pass": "Bestået" if is_da else "Pass",
        "warn": "Advarsel" if is_da else "Warn",
        "fail": "Fejl" if is_da else "Fail",
        "na": "Ikke målt" if is_da else "N/A",
    }
    rows_html = []
    for c in sc.get("controls") or []:
        if not isinstance(c, dict):
            continue
        st = str(c.get("status") or "na")
        t = c.get("title_da") if is_da else c.get("title_en")
        sm = c.get("summary_da") if is_da else c.get("summary_en")
        act = c.get("action_da") if is_da else c.get("action_en")
        ci_badge = " · CI" if c.get("cyber_insurance") else ""
        rows_html.append(
            f"<tr class='st-{e(st)}'>"
            f"<td><strong>{e(str(t or ''))}</strong><div class='muted'>{e(str(c.get('cis_id') or ''))} · NIS2 {e(str(c.get('nis2_ref') or ''))}{ci_badge}</div></td>"
            f"<td><span class='pill pill-{e(st)}'>{e(st_lbl.get(st, st))}</span></td>"
            f"<td>{e(str(sm or ''))}</td>"
            f"<td>{e(str(act or ''))}</td>"
            f"</tr>"
        )
    ci_text = (
        ("Klar" if is_da else "Ready")
        if sc.get("cyber_insurance_ready")
        else (f"{len(sc.get('cyber_insurance_gaps') or [])} " + ("mangler" if is_da else "gaps"))
    )
    cnts = sc.get("counts") or {}
    return f"""<!doctype html>
<html lang="{'da' if is_da else 'en'}">
<head>
<meta charset="utf-8">
<title>{e(title)} — {e(str(sc.get('owner') or ''))}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 28px auto; max-width: 1020px; color: #111827; background: #fff; line-height: 1.4; }}
  .head {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 3px solid #E01E37; padding-bottom: 14px; margin-bottom: 18px; }}
  h1 {{ margin: 0; font-size: 22px; }}
  .muted {{ color: #6b7280; font-size: 12px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 20px; }}
  .kpi {{ border: 1px solid #e5e7eb; border-radius: 6px; padding: 12px 14px; }}
  .kpi-val {{ font-size: 26px; font-weight: 700; margin-top: 2px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
  th, td {{ border-bottom: 1px solid #e5e7eb; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #f9fafb; font-weight: 600; font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: #374151; }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; }}
  .pill-pass {{ background: #dcfce7; color: #166534; }}
  .pill-warn {{ background: #fef3c7; color: #92400e; }}
  .pill-fail {{ background: #fee2e2; color: #991b1b; }}
  .pill-na {{ background: #f3f4f6; color: #4b5563; }}
  .btn {{ background: #111827; color: #fff; border: 0; border-radius: 5px; padding: 7px 14px; cursor: pointer; font-size: 12px; }}
  @media print {{ .no-print {{ display: none; }} body {{ margin: 10mm; }} }}
</style>
</head>
<body>
  <div class="head">
    <div>
      <h1>{e(title)} — {e(str(sc.get('owner') or ''))}</h1>
      <div class="muted">{e(sub)} · {e(str(sc.get('generated') or ''))} · {int(sc.get('domains_count') or 0)} {'domæner' if is_da else 'domains'}</div>
    </div>
    <button class="btn no-print" onclick="window.print()">{e(print_lbl)}</button>
  </div>
  <div class="kpis">
    <div class="kpi"><div class="muted">{'Samlet score' if is_da else 'Overall score'}</div><div class="kpi-val">{int(sc.get('score') or 0)}/100 ({e(str(sc.get('grade') or '-'))})</div></div>
    <div class="kpi"><div class="muted">{'Kontroller bestået' if is_da else 'Controls passed'}</div><div class="kpi-val">{int(cnts.get('pass') or 0)}/{int(cnts.get('pass') or 0) + int(cnts.get('warn') or 0) + int(cnts.get('fail') or 0)}</div></div>
    <div class="kpi"><div class="muted">{'NIS2 Art. 21 klarhed' if is_da else 'NIS2 Art. 21 readiness'}</div><div class="kpi-val">{int(sc.get('nis2_readiness_pct') or 0)}%</div></div>
    <div class="kpi"><div class="muted">{'Cyberforsikring' if is_da else 'Cyber insurance'}</div><div class="kpi-val">{e(ci_text)}</div></div>
  </div>
  <table>
    <thead><tr>
      <th>{'Kontrol' if is_da else 'Control'}</th>
      <th>Status</th>
      <th>{'Aktuel evidens' if is_da else 'Current evidence'}</th>
      <th>{'Næste handling' if is_da else 'Next action'}</th>
    </tr></thead>
    <tbody>{''.join(rows_html)}</tbody>
  </table>
</body>
</html>
"""
