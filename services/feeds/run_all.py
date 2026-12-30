#!/usr/bin/env python3
"""Run all zero-auth CTI feeds plus the personal/domain attack-surface monitor and print one digest.

Also runs the extension repos: elceef/dnstwist (lookalikes), domainaware/checkdmarc (mail audit),
stamparm/ipsum + Phishing-Database/Phishing.Database (reputation), jvcr/kev-ssvc-decisions (SSVC)
soxoj/maigret (username footprint) and Have I Been Pwned (public breach catalogue; account checks when HIBP_API_KEY is set).

Defaults to config/watchlist.yaml when present, else config/watchlist.example.yaml.

Usage:
  uv run python services/feeds/run_all.py --watchlist config/watchlist.yaml --format markdown --days 7
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from concurrent.futures import ThreadPoolExecutor, as_completed  # noqa: E402

from srsec import (  # noqa: E402
    advisories, breaches, correlate as correlate_mod, deep_scan, dnstwist_lookalikes, env_loader, github_posture, hibp, hudsonrock,
    identity_intel, infected_machines, mail_audit, nordic_dk_intel, osint_footprint, pocindex_kev, ransomware, reputation, sbom_audit,
    shadowserver, smb_scorecard, ssvc, suppressions as suppressions_mod, surface_deep, surface_monitor,
    telegram_preview, universe_context, xon_domain,
)
from srsec.watchlist import load_watchlist  # noqa: E402


def _pct(x: float | None) -> str:
    return "-" if x is None else f"{x * 100:.1f}%"


def _esc(s) -> str:
    return str(s if s is not None else "").replace("|", "\\|").replace("\n", " ").strip()


def render_markdown(digest: dict) -> str:
    wl = digest["watchlist"]
    out = ["# sr-ai-sec-public CTI digest", "",
           f"Generated {digest['generated']} · window {digest['days']} days · "
           f"domains: {', '.join(wl['domains']) or '-'} · stack: {', '.join(wl['tech_stack']) or '-'}", ""]

    p = digest.get("pocindex")
    out.append("## 1. Public PoCs, CISA KEV and EPSS")
    if not p or "error" in (p or {}):
        out += ["", f"Feed error: {(p or {}).get('error', 'skipped')}", ""]
    else:
        c = p["counts"]
        out += ["",
                f"Since {p['since']}: **{c['landed_pocs']}** newly landed public PoCs "
                f"({c['landed_pocs_kev']} on KEV), **{c['kev_added']}** CVEs added to CISA KEV "
                f"({c['kev_added_with_poc']} with a public PoC), **{c['published_with_poc']}** CVEs published "
                f"with a public PoC, of which **{c['published_with_poc_stack']}** match your stack.", ""]
        out += ["### Stack matches (published in window, public PoC)", ""]
        if p["stack_matches"]:
            out += ["| CVE | Published | Stack | Match in | KEV | EPSS | Title |", "|---|---|---|---|---|---|---|"]
            for i in p["stack_matches"]:
                out.append(f"| {i['cve']} | {i['published']} | {', '.join(i['stack'])} | {i['stack_match_in']} | "
                           f"{'yes' if i['kev'] else ''} | {_pct(i['epss'])} | {_esc(i['title'])[:90]} |")
        else:
            out.append("No stack matches in the window.")
        out += ["", "### CISA KEV added in window", ""]
        if p["kev_recent"]:
            out += ["| CVE | Added | Vendor / product | Public PoC | EPSS | Ransomware use | Stack |", "|---|---|---|---|---|---|---|"]
            for i in p["kev_recent"]:
                out.append(f"| {i['cve']} | {i['date_added']} | {_esc(i['vendor'])} / {_esc(i['product'])} | "
                           f"{'yes' if i['has_public_poc'] else 'no'} | {_pct(i['epss'])} | {_esc(i['ransomware_use'])} | {', '.join(i['stack'])} |")
        else:
            out.append("No KEV additions in the window.")
        out += ["", "### Newest public PoCs (pocindex landed)", ""]
        if p["landed"]:
            out += ["| CVE | Released | KEV | EPSS | CVSS | Stack | Title |", "|---|---|---|---|---|---|---|"]
            for i in p["landed"]:
                link = f"[{i['cve']}]({i['page']})" if i.get("page") else i["cve"]
                out.append(f"| {link} | {(i['released'] or '')[:10]} | {'yes' if i['kev'] else ''} | "
                           f"{_pct(i['epss'])} | {i['cvss'] if i['cvss'] is not None else '-'} | {', '.join(i['stack'])} | {_esc(i['title'])[:90]} |")
        out.append("")

    r = digest.get("ransomware")
    out.append("## 2. Ransomware leak sites")
    if not r or "error" in (r or {}):
        out += ["", f"Feed error: {(r or {}).get('error', 'skipped')}", ""]
    else:
        c = r["counts"]
        v2 = r["sources"]["ransomware.live_v2_recentvictims_status"]
        out += ["", f"Since {r['since']}: **{c['victims_in_window']}** claimed victims across "
                f"**{c['groups_in_window']}** groups (ransomware.live open data). "
                f"Watchlist hits: **{c['hits']}**.", "",
                f"Top groups: {', '.join(f'{g} ({n})' for g, n in r['top_groups']) or '-'}  ",
                f"Top countries: {', '.join(f'{g} ({n})' for g, n in r['top_countries']) or '-'}  ",
                f"Top sectors: {', '.join(f'{g} ({n})' for g, n in r['top_sectors']) or '-'}  ",
                f"API v2 probe (/v2/recentvictims): HTTP {v2}", ""]
        if r["hits"]:
            out += ["| Victim | Group | Discovered | Matched | Source |", "|---|---|---|---|---|"]
            for h in r["hits"]:
                out.append(f"| {_esc(h['victim'])} | {_esc(h['group'])} | {h['discovered'][:10]} | {', '.join(h['matched'])} | {h['source']} |")
            out.append("")

    b = digest.get("breaches")
    out.append("## 3. Breach exposure (XposedOrNot)")
    if not b or "error" in (b or {}):
        out += ["", f"Feed error: {(b or {}).get('error', 'skipped')}", ""]
    else:
        out += ["", "| Domain | Status | Breaches | Exposed emails | Pastes | Last seen |", "|---|---|---|---|---|---|"]
        for d in b["domains"]:
            out.append(f"| {d['domain']} | {d['status']} | {d.get('breach_count', '-')} | {d.get('breach_emails', '-')} | "
                       f"{d.get('breach_pastes', '-')} | {d.get('last_seen') or '-'} |")
        if b["emails"]:
            out += ["", "| Email | Status | Breaches |", "|---|---|---|"]
            for e in b["emails"]:
                out.append(f"| {e['email']} | {e['status']} | {', '.join(e.get('breaches', [])) or '-'} |")
        out.append("")

    if "surface" in digest:
        s = digest.get("surface")
        if not s or "error" in s:
            out += ["## 4. Personlig og domæne-angrebsflade", "", f"Feed error: {(s or {}).get('error', 'skipped')}", ""]
        else:
            out += surface_monitor.render_markdown(s)
    x = digest.get("extensions")
    if x is not None:
        out.append("## 5. Udvidelser (dnstwist, checkdmarc, ipsum, Phishing.Database, kev-ssvc-decisions, maigret)")
        out.append("")
        dt = x.get("dnstwist") or {}
        out += [f"### Lookalikes (dnstwist) · {dt.get('permutations_checked', 0)} permutationer tjekket · {len(dt.get('registered', []))} registrerede", ""]
        if dt.get("registered"):
            out += ["| Domæne | Brand | Fuzzer | A | MX | Ejet |", "|---|---|---|---|---|---|"]
            for l in dt["registered"]:
                out.append(f"| {l['domain']} | {l['brand']} | {l['fuzzer']} | {', '.join(l['a']) or '-'} | {', '.join(l['mx']) or '-'} | {'ja' if l['owned'] else 'nej'} |")
        if dt.get("dot_insertions"):
            out += ["", "Punktum-indsættelser på andre domæner: " + ", ".join(d["domain"] for d in dt["dot_insertions"])]
        out.append("")
        ma = x.get("mail_audit") or {}
        out += ["### Mail-audit (checkdmarc)", ""]
        if ma.get("domains"):
            out += ["| Domæne | SPF gyldig | SPF lookups | DMARC | MTA-STS | TLS-RPT | BIMI | Fund |", "|---|---|---|---|---|---|---|---|"]
            for d in ma["domains"]:
                yn = lambda v: "ja" if v else "nej"
                out.append(f"| {d.get('domain')} | {yn(d.get('spf_valid'))} | {d.get('spf_lookups', 0)} | {d.get('dmarc_policy', '-')} | "
                           f"{yn(d.get('mta_sts'))} | {yn(d.get('tls_rpt'))} | {yn(d.get('bimi'))} | {'; '.join(d.get('findings', []))} |")
        out.append("")
        rp = x.get("reputation") or {}
        out += ["### Reputation (stamparm/ipsum + Phishing-Database)", "",
                f"ipsum: {rp.get('ipsum_entries', 0)} IP'er ({rp.get('ipsum_updated') or '-'}) · phishing-domæner: {rp.get('phishing_domains_entries', 0)} · "
                f"phishing-IP'er: {rp.get('phishing_ips_entries', 0)} · flaggede IP'er: {len(rp.get('flagged_ips', []))} · "
                f"phishing-hits på egne domæner: {len(rp.get('phishing_domain_hits', []))} · på lookalikes: {len(rp.get('phishing_lookalike_hits', []))}", ""]
        if rp.get("ips_checked"):
            out += ["| IP | Tilhører | Rolle | ipsum-score | Phishing-IP |", "|---|---|---|---|---|"]
            for r in rp["ips_checked"]:
                out.append(f"| {r['ip']} | {r['owner']} | {r['role']} | {r['ipsum_score']} | {'ja' if r['phishing_ip'] else 'nej'} |")
            out.append("")
        sv = x.get("ssvc") or {}
        out += ["### SSVC-prioritering (jvcr/kev-ssvc-decisions)", "",
                f"{sv.get('entries', 0)} KEV-poster · " + ", ".join(f"{k}: {v}" for k, v in (sv.get("decision_counts") or {}).items()), ""]
        fp = x.get("footprint") or {}
        out += ["### Brugernavns-footprint (maigret)", "",
                f"{fp.get('username', '')}: {fp.get('claimed_count', 0)} profiler fundet blandt top {fp.get('top_sites', 0)} sites", ""]
        if fp.get("claimed"):
            out += ["| Site | URL |", "|---|---|"]
            for c in fp["claimed"]:
                out.append(f"| {_esc(c['site'])} | {c['url']} |")
            out.append("")
    hb = x.get("hibp") if x is not None else None
    if hb is not None:
        lb = hb.get("latest_breach") or {}
        out += ["### Have I Been Pwned", "",
                f"Status: {hb.get('status', '-')} · katalog: {hb.get('catalog_count', 0)} breaches · seneste: "
                f"{lb.get('title', '-') or '-'} ({lb.get('domain', '') or '-'}, tilføjet {lb.get('added', '') or '-'}, {lb.get('pwn_count', 0)} konti)", ""]
        if hb.get("recent_breaches"):
            out += ["| Breach | Domæne | Breach-dato | Tilføjet | Konti |", "|---|---|---|---|---|"]
            for b in hb["recent_breaches"]:
                out.append(f"| {_esc(b['title'])} | {b['domain'] or '-'} | {b['breach_date']} | {b['added']} | {b['pwn_count']} |")
            out.append("")
        ac = hb.get("account_checks") or {}
        for e in ac.get("emails", []):
            out.append(f"- {e['email']}: breaches {e['breaches_status']} ({', '.join(b['name'] for b in e['breaches']) or '-'}) · "
                       f"pastes {e['pastes_status']} ({e['paste_count']}) · stealer logs {e['stealer_status']} ({len(e['stealer_domains'])})")
        for d in ac.get("domains", []):
            out.append(f"- {d['domain']}: stealer logs by website {d['status']} ({d['stealer_email_count']})")
        if ac.get("emails") or ac.get("domains"):
            out.append("")

    adv = x.get("advisories") if x is not None else None
    if adv is not None:
        c = adv.get("counts") or {}
        out += [
            "### DK/Nordic/EU-advisories (SAMSIK, DKCERT, CERT-EU, NSM Norway, CERT-SE, NCSC-FI)",
            "",
            f"Status: {adv.get('status', '-')} · {c.get('total', 0)} poster · "
            f"{c.get('recent', 0)} seneste {adv.get('window_days', 30)} dage · "
            f"{c.get('stack_matches', 0)} stack-matches",
            "",
        ]
        if adv.get("stack_matches"):
            out += ["| Kilde | Dato | Stack | CVE | Titel |", "|---|---|---|---|---|"]
            for i in adv["stack_matches"][:10]:
                also = i.get("also_reported_by") or []
                src_label = f"{i.get('source')} (+{', '.join(also)})" if also else str(i.get("source") or "")
                out.append(
                    f"| {_esc(src_label)} | {_esc(i.get('published'))} | "
                    f"{', '.join(i.get('stack') or [])} | {', '.join(i.get('cves') or []) or '-'} | "
                    f"[{_esc(i.get('title'))[:80]}]({i.get('link')}) |"
                )
            out.append("")

    ndi = x.get("nordic_dk_intel") if x is not None else None
    if ndi is not None:
        fm = ndi.get("fm_incidents") or {}
        fmc = fm.get("counts_by_country") or {}
        dhd = ndi.get("dhd_dk") or {}
        cvr = ndi.get("cvr") or {}
        out += [
            "### Nordisk & dansk OSINT (BLOO/CVR, dhd.dk, FM CyberSecurity CC BY 4.0)",
            "",
            f"Status: {ndi.get('status', '-')} · "
            f"FM Incidents ({fm.get('window_days', 30)}d): DK {fmc.get('DK', 0)}, NO {fmc.get('NO', 0)}, SE {fmc.get('SE', 0)} "
            f"(watchlist-hits: {len(fm.get('watchlist_hits') or [])}) · "
            f"dhd.dk domæner: {len(dhd.get('domains') or [])} (regressioner: {dhd.get('regressions_count', 0)}) · "
            f"CVR-opslag: {len(cvr.get('lookups') or [])}",
            "",
        ]
        if fm.get("recent"):
            out += ["| Dato | Land | Hændelse |", "|---|---|---|"]
            for row in fm["recent"][:6]:
                title_txt = _esc(row.get("title"))[:80]
                src_u = row.get("source_url") or ""
                link_cell = f"[{title_txt}]({src_u})" if src_u else title_txt
                out.append(f"| {_esc(row.get('date'))} | {', '.join(row.get('countries') or []) or '-'} | {link_cell} |")
            out += ["", f"_Kilde: {_esc(fm.get('attribution') or 'FM CyberSecurity (CC BY 4.0)')}_", ""]

    tgp = x.get("telegram_preview") if x is not None else None
    if tgp is not None:
        cb = tgp.get("counts_by_category") or {}
        out += [
            "### Telegram offentlige previews (t.me/s/, uden login)",
            "",
            f"Status: {tgp.get('status', '-')} · seed: {tgp.get('seed_public_channels', 0)} offentlige · "
            f"scannet denne kørsel: {tgp.get('channels_scanned_run', 0)} · "
            f"sporet: {tgp.get('channels_tracked', 0)} (OK: {tgp.get('preview_ok', 0)}, "
            f"slået fra: {tgp.get('preview_disabled', 0)}, ikke fundet: {tgp.get('not_found', 0)}) · "
            f"nye matches: {tgp.get('new_matches', 0)} · "
            + ", ".join(f"{k}: {v}" for k, v in cb.items()),
            "",
        ]
        if tgp.get("recent_matches"):
            out += ["| Kanal | Kategori | Alvor | Tid | Uddrag (maskeret) |", "|---|---|---|---|---|"]
            for m in tgp["recent_matches"][:5]:
                out.append(
                    f"| @{_esc(m.get('channel'))} | {_esc(m.get('category'))} | {_esc(m.get('severity'))} | "
                    f"{_esc(m.get('timestamp'))} | {_esc(m.get('excerpt'))[:90]} |"
                )
            out.append("")

    hr = x.get("hudsonrock") if x is not None else None
    if hr is not None:
        out += [
            "### Hudson Rock Cavalier (infostealers, gratis)",
            "",
            f"Status: {hr.get('status', '-')} · hits: {hr.get('hits', 0)}",
            "",
        ]
        if hr.get("domains"):
            out += ["| Domæne | Status | Eksponeret | Total | Ansatte | Brugere | Tredjeparter |", "|---|---|---|---|---|---|---|"]
            for d in hr["domains"]:
                out.append(
                    f"| {d.get('domain')} | {d.get('status')} | {'ja' if d.get('exposed') else 'nej'} | "
                    f"{d.get('total', 0)} | {d.get('employees', 0)} | {d.get('users', 0)} | {d.get('third_parties', 0)} |"
                )
            out.append("")

    xd = x.get("xon_domain") if x is not None else None
    if xd is not None:
        out += [
            "### XposedOrNot verificerede domæner",
            "",
            f"Status: {xd.get('status', '-')} · nøgle: {'ja' if xd.get('api_key_present') else 'nej'} · "
            f"eksponerede adresser: {xd.get('total_exposed_addresses', 0)}",
            "",
        ]
        if xd.get("domains"):
            out += ["| Domæne | Records | Adresser | Breaches | Maskerede |", "|---|---|---|---|---|"]
            for d in xd["domains"]:
                out.append(
                    f"| {d.get('domain')} | {d.get('exposed_records', 0)} | {d.get('exposed_addresses', 0)} | "
                    f"{', '.join(d.get('breaches') or []) or '-'} | {', '.join(d.get('masked_addresses') or []) or '-'} |"
                )
            out.append("")

    sd_ext = x.get("surface_deep") if x is not None else None
    if sd_ext is not None:
        out += [
            "### Dybde-overfladescanning (subdomæner, JS, cookies, takeover, DKIM/TLS/CORS)",
            "",
            f"Status: {sd_ext.get('status', '-')} · live hosts: {sd_ext.get('hosts_checked', 0)} · "
            f"subdomæner opløst: {sd_ext.get('subdomains_resolved', 0)} · "
            f"DKIM tjekket: {sd_ext.get('dkim_keys_checked', 0)} (svage: {len(sd_ext.get('weak_dkim_keys') or [])}) · "
            f"TLS-fejl: {len(sd_ext.get('tls_issues') or [])} · "
            f"CORS-fejl: {len(sd_ext.get('cors_misconfigs') or [])} · "
            f"dangling CNAMEs: {len(sd_ext.get('dangling_cnames') or [])} · "
            f"dangling cloud: {len(sd_ext.get('dangling_cloud_resources') or [])} · "
            f"JS secrets: {len(sd_ext.get('client_secrets') or [])} · "
            f"eksponerede dev-hosts: {len(sd_ext.get('exposed_dev_hosts') or [])} · "
            f"usikre cookies: {len(sd_ext.get('insecure_cookie_hosts') or [])} · "
            f"3P scripts uden SRI: {len(sd_ext.get('third_party_no_sri_domains') or [])}",
            "",
        ]
        if sd_ext.get("client_secrets"):
            out += ["| Host | Regel | Maskeret | Kilde |", "|---|---|---|---|"]
            for s in sd_ext["client_secrets"][:10]:
                out.append(f"| {s.get('host')} | {s.get('rule')} | `{s.get('masked_preview')}` | {s.get('script_url')} |")
            out.append("")
        if sd_ext.get("dangling_cnames"):
            out += ["| Host | CNAME | Årsag |", "|---|---|---|"]
            for dc in sd_ext["dangling_cnames"][:10]:
                out.append(f"| {dc.get('host')} | {dc.get('cname')} | {dc.get('reason')} |")
            out.append("")

    ghp = x.get("github_posture") if x is not None else None
    if ghp is not None:
        out += [
            "### GitHub offentlige repos & supply-chain (#4)",
            "",
            f"Status: {ghp.get('status', '-')} · offentlige repos: {ghp.get('public_repo_count', 0)} · "
            f"gitleaks scannet: {ghp.get('repos_scanned_gitleaks', 0)} (sprunget over >grænse: {ghp.get('repos_skipped_large', 0)}) · "
            f"secret leaks: {len(ghp.get('secret_leaks') or [])} · "
            f"unpinned Actions: {len(ghp.get('unpinned_actions') or [])} · "
            f"uden secret scanning: {len(ghp.get('secret_scanning_disabled') or [])} · "
            f"uden branch protection: {len(ghp.get('unprotected_branches') or [])}",
            "",
        ]
        if ghp.get("repos"):
            out += ["| Repo | KB | Secret scan | Branch prot. | Unpinned | Gitleaks |", "|---|---|---|---|---|---|"]
            for r in ghp["repos"]:
                out.append(
                    f"| {r.get('repo')} | {r.get('disk_kb', 0)} | {r.get('secret_scanning')} | "
                    f"{'ja' if r.get('branch_protected') else 'nej'} | {r.get('unpinned_actions_count', 0)} | "
                    f"{r.get('gitleaks_status')} |"
                )
            out.append("")

    ss = x.get("shadowserver") if x is not None else None
    if ss is not None:
        out += [
            "### Shadowserver daglige rapporter (#5)",
            "",
            f"Status: {ss.get('status', '-')} · nøgler: {'ja' if ss.get('api_key_present') else 'nej'} · "
            f"rapporter parset: {ss.get('reports_parsed', 0)} · fund: {ss.get('findings_count', 0)}",
            "",
        ]

    idi = x.get("identity_intel") if x is not None else None
    if idi is not None:
        gh_id = idi.get("github_identity") or {}
        out += [
            "### Identitet & SaaS-eksponering (Entra ID, DNS TXT SaaS, Gravatar/OpenPGP, GitHub)",
            "",
            f"Status: {idi.get('status', '-')} · GitHub SSH: {gh_id.get('ssh_keys_count', 0)} · "
            f"GPG: {gh_id.get('gpg_keys_count', 0)} · eksponerede commit-emails (maskeret): {len(gh_id.get('exposed_emails') or [])}",
            "",
        ]
        if idi.get("domains"):
            out += ["| Domæne | Entra ID | Namespace | Region | SaaS-udbydere | XON DNS |", "|---|---|---|---|---|---|"]
            for d in idi["domains"]:
                out.append(
                    f"| {d.get('domain')} | {'ja' if d.get('entra_detected') else 'nej'} | "
                    f"{d.get('namespace_type') or '-'} | {d.get('tenant_region') or '-'} | "
                    f"{', '.join(d.get('saas_providers') or []) or '-'} | {'ja' if d.get('xon_dns_verified') else 'nej'} |"
                )
            out.append("")

    inf_m = x.get("infected_machines") if x is not None else None
    if inf_m is not None:
        ism = inf_m.get("summary") or {}
        ep = inf_m.get("endpoint_posture") or {}
        out += [
            "### Infected Machines & Darkweb Bridge (Hudson Rock IP, Feodo, DROP, ET, CINS, macOS)",
            "",
            f"Status: {inf_m.get('status', '-')} · inficerede domæner/mails/IP'er: "
            f"{ism.get('infected_domains', 0)}/{ism.get('infected_emails', 0)}/{ism.get('infected_ips', 0)} · "
            f"C2 IP-træf: {ism.get('c2_ip_hits', 0)} · "
            f"udgående C2-sockets: {ism.get('flagged_outbound_connections', 0)} · "
            f"LaunchAgents tjekket: {ep.get('launch_agents_checked', 0)} (mistænkelige: {ism.get('suspicious_persistence', 0)})",
            "",
        ]

    sb = x.get("sbom_audit") if x is not None else None
    if sb is not None:
        sbs = sb.get("by_severity") or {}
        out += [
            "### SBOM / Dependency CVEs (OSV.dev)",
            "",
            f"Status: {sb.get('status', '-')} · repos: {sb.get('repos_scanned', 0)} · "
            f"pakker tjekket: {sb.get('packages_checked', 0)} · sårbare: {sb.get('vulnerable_count', 0)} "
            f"(kritisk: {sbs.get('critical', 0)}, høj: {sbs.get('high', 0)}, middel: {sbs.get('medium', 0)}, lav: {sbs.get('low', 0)})",
            "",
        ]

    sc = x.get("smb_scorecard") if x is not None else None
    if sc is not None:
        out += [
            "### SMB Sikkerheds-scorecard (CIS IG1 / NIS2 / Cyberforsikring)",
            "",
            f"Score: **{sc.get('score', 0)}/100 ({sc.get('grade', '-')})** · "
            f"NIS2 Art. 21: {sc.get('nis2_readiness_pct', 0)}% · "
            f"Cyberforsikring: {'klar' if sc.get('cyber_insurance_ready') else str(len(sc.get('cyber_insurance_gaps') or [])) + ' mangler'}",
            "",
        ]

    corr = digest.get("correlation")
    if corr is not None:
        cc = corr.get("counts") or {}
        out += [
            "## 6. Entitetsgraf & korrelerede fund",
            "",
            f"Aktive fund: **{cc.get('active', 0)}** (ny: {cc.get('new', 0)}, ændret: {cc.get('changed', 0)}, "
            f"åben: {cc.get('open', 0)}, løst: {cc.get('resolved', 0)}) · "
            f"Kritisk: {cc.get('critical', 0)}, Høj: {cc.get('high', 0)}, Middel: {cc.get('medium', 0)}, Lav: {cc.get('low', 0)}, Info: {cc.get('info', 0)}.",
            "",
            "| Entitet | Type | Risikoscore | Niveau | Direkte fund | Koblede fund | Links |",
            "|---|---|---|---|---|---|---|",
        ]
        for e in corr.get("entities") or []:
            out.append(
                f"| {_esc(e['label'])} | {e['type']} | {e['risk_score']} | {e['risk_level']} | "
                f"{e['open_findings']} | {e['linked_findings']} | {e['pivots_count']} |"
            )
        out.append("")
        if corr.get("findings"):
            out += ["| Status | Alvor | Entitet | Kilde | Fund |", "|---|---|---|---|---|"]
            for f in (corr.get("findings") or [])[:25]:
                out.append(
                    f"| {f['status']} | {f['severity']} | {f['entity_id']} | {_esc(f['source_repo'])} | {_esc(f['title'])} |"
                )
            out.append("")
    return "\n".join(out)





def _progress(msg: str, quiet: bool = False) -> None:
    """Write live scan progress to stderr so stdout digests stay machine-readable."""
    if not quiet:
        print(f"[sr-ai-sec] {msg}", file=sys.stderr, flush=True)


def prune_ssvc_table(digest: dict) -> None:
    """Keep only SSVC lookup rows referenced by current pocindex CVEs (saves ~290 KB)."""
    ext = digest.get("extensions") or {}
    sv = ext.get("ssvc")
    if not isinstance(sv, dict) or not isinstance(sv.get("table"), dict):
        return
    poc = digest.get("pocindex") or {}
    keep: set[str] = set()
    for group in ("kev_recent", "stack_matches", "landed"):
        for row in poc.get(group) or []:
            if isinstance(row, dict) and row.get("cve"):
                keep.add(str(row["cve"]).upper())
    sv["table"] = {k: v for k, v in sv["table"].items() if str(k).upper() in keep}


def main(argv: list[str] | None = None) -> int:
    env_loader.load_dotenv(Path(__file__).resolve().parents[2] / ".env")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--watchlist", default="config/watchlist.yaml")
    ap.add_argument("--format", choices=["markdown", "json"], default="markdown")
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--skip", action="append", default=[], choices=["pocindex", "ransomware", "breaches", "surface", "extensions", "dnstwist", "mail_audit", "ssvc", "footprint", "hibp", "hudsonrock", "xon_domain", "advisories", "nordic_dk_intel", "telegram_preview", "surface_deep", "deep_scan", "github_posture", "shadowserver", "identity_intel", "infected_machines", "sbom_audit", "smb_scorecard"])
    ap.add_argument("--history-dir", default=str(Path(__file__).resolve().parents[2] / "out"), help="directory for findings_history.json, daily_trends.json and telegram_preview_state.json")
    ap.add_argument("--suppressions", default=str(Path(__file__).resolve().parents[2] / "config" / "suppressions.yaml"), help="YAML file with versioned false-positive / baseline suppression rules")
    ap.add_argument("--out", help="write digest to this file instead of stdout")
    ap.add_argument("--quiet", action="store_true", help="suppress progress lines on stderr")
    args = ap.parse_args(argv)

    t_start = time.monotonic()
    hist_dir = Path(args.history_dir)
    wl_path = Path(args.watchlist)
    if not wl_path.exists():
        wl_path = Path("config/watchlist.example.yaml")
    wl = load_watchlist(wl_path)
    _progress(f"Starting scan for {len(wl.domains)} domain(s) (first full run typically takes 1-3 min)...", args.quiet)

    digest: dict = {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "days": args.days,
        "watchlist_path": str(wl_path),
        "watchlist": {"person": wl.person, "domains": wl.domains, "emails": wl.emails, "keywords": wl.keywords, "tech_stack": wl.tech_stack},
    }
    errors = 0
    jobs = {
        "pocindex": lambda: pocindex_kev.collect(wl, days=args.days),
        "ransomware": lambda: ransomware.collect(wl, days=args.days),
        "breaches": lambda: breaches.collect(wl),
        "surface": lambda: surface_monitor.collect(wl),
        "dnstwist": lambda: dnstwist_lookalikes.scan(wl.domains, owned=surface_monitor.KNOWN_OWNED_LOOKALIKES),
        "mail_audit": lambda: mail_audit.audit(wl.domains),
        "ssvc": ssvc.collect,
        "footprint": lambda: osint_footprint.scan_many(osint_footprint.handles_from_watchlist(wl)),
        "hibp": lambda: hibp.collect(wl.emails, wl.domains),
        "hudsonrock": lambda: hudsonrock.collect(wl.domains, wl.emails),
        "xon_domain": lambda: xon_domain.collect(wl.domains),
        "advisories": lambda: advisories.collect(wl),
        "nordic_dk_intel": lambda: nordic_dk_intel.collect(wl, days=30),
        "telegram_preview": lambda: telegram_preview.collect(wl, state_path=hist_dir / "telegram_preview_state.json"),
        "github_posture": github_posture.collect,
        "identity_intel": lambda: identity_intel.collect(wl),
    }
    results: dict = {}
    selected_jobs = {name: fn for name, fn in jobs.items() if name not in args.skip}
    total_jobs = len(selected_jobs)
    with ThreadPoolExecutor(max(1, total_jobs)) as ex:
        futs = {ex.submit(fn): (name, time.monotonic()) for name, fn in selected_jobs.items()}
        done_count = 0
        for fut in as_completed(futs):
            name, started = futs[fut]
            done_count += 1
            try:
                results[name] = fut.result()
                status_label = "ok"
            except Exception as e:  # keep the other feeds running
                results[name] = {"error": f"{type(e).__name__}: {e}"}
                errors += 1
                status_label = "error"
            _progress(f"Feed done ({done_count}/{total_jobs}): {name} ({status_label}, {time.monotonic() - started:.1f}s)", args.quiet)
    for name in ("pocindex", "ransomware", "breaches", "surface"):
        if name in results:
            digest[name] = results[name]

    ext_names = ("dnstwist", "mail_audit", "ssvc", "footprint", "hibp", "hudsonrock", "xon_domain", "advisories", "nordic_dk_intel", "telegram_preview", "github_posture", "identity_intel")
    if "extensions" not in args.skip and (any(n in results for n in ext_names) or "surface_deep" not in args.skip or "shadowserver" not in args.skip):
        _progress("Running reputation, deep surface & web crawl...", args.quiet)
        ext = {n: results[n] for n in ext_names if n in results}
        surface = results.get("surface") or {}
        ok_surface = "error" not in surface
        domain_ips = {d.get("domain", ""): list(d.get("dns_a") or []) for d in surface.get("domains", [])} if ok_surface else {d: [] for d in wl.domains}
        subs = {d.get("domain", ""): list(d.get("subdomains") or []) for d in surface.get("domains", [])} if ok_surface else {}
        looks = list((results.get("dnstwist") or {}).get("registered", []))
        known = {l["domain"] for l in looks}
        for l in (surface.get("lookalikes", []) if ok_surface else []):
            if l.get("domain") not in known:
                looks.append({"domain": l.get("domain"), "a": []})
        try:
            ext["reputation"] = reputation.collect(domain_ips, looks, subs)
        except Exception as e:  # noqa: BLE001
            ext["reputation"] = {"error": f"{type(e).__name__}: {e}"}
            errors += 1
        if "surface_deep" not in args.skip:
            try:
                ext["surface_deep"] = surface_deep.collect(wl.domains, subs, extra_hosts=wl.extra_hosts)
            except Exception as e:  # noqa: BLE001
                ext["surface_deep"] = {"error": f"{type(e).__name__}: {e}"}
                errors += 1
        if "shadowserver" not in args.skip:
            all_ips = {ip for vals in domain_ips.values() for ip in vals if ip}
            try:
                ext["shadowserver"] = shadowserver.collect(wl.domains, ips=all_ips)
            except Exception as e:  # noqa: BLE001
                ext["shadowserver"] = {"error": f"{type(e).__name__}: {e}"}
                errors += 1
        if "deep_scan" not in args.skip and wl.domains:
            deep_dir = hist_dir / "deep_scans"
            deep_dir.mkdir(parents=True, exist_ok=True)
            dom_summaries: list[dict] = []
            agg_findings: list[dict] = []
            seen_df: set[tuple[str, str, str]] = set()
            ds_errors = 0

            def _run_one_deep(dom: str) -> dict:
                return deep_scan.scan_domain(
                    dom,
                    crtsh_subdomains=subs.get(dom, []),
                    max_crawl_hosts=4,
                    max_pages=15,
                    max_js=18,
                    time_budget=35.0,
                )

            with ThreadPoolExecutor(max_workers=min(4, len(wl.domains))) as ds_ex:
                ds_futs = {dom: ds_ex.submit(_run_one_deep, dom) for dom in wl.domains}
                for dom, fut in ds_futs.items():
                    try:
                        rep = fut.result()
                    except Exception:  # noqa: BLE001
                        ds_errors += 1
                        continue
                    try:
                        out_p = deep_dir / f"{dom.lower().rstrip('.')}.json"
                        tmp_p = out_p.with_suffix(".json.tmp")
                        tmp_p.write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                        tmp_p.replace(out_p)
                    except OSError:
                        pass
                    sm = rep.get("summary") or {}
                    dom_summaries.append({
                        "domain": dom,
                        "subdomains_live": int(sm.get("subdomains_live") or 0),
                        "subdomains_total": int(sm.get("subdomains_total") or 0),
                        "hosts_crawled": int(sm.get("hosts_crawled") or 0),
                        "pages_crawled": int(sm.get("pages_crawled") or 0),
                        "js_bundles_scanned": int(sm.get("js_bundles_scanned") or 0),
                        "api_routes_found": int(sm.get("api_routes_found") or 0),
                        "exposed_files_count": int(sm.get("exposed_files_count") or 0),
                        "findings_count": int(sm.get("findings_total") or 0),
                    })
                    for f in rep.get("findings") or []:
                        if not isinstance(f, dict):
                            continue
                        fk = (str(f.get("kind") or ""), str(f.get("host") or ""), str(f.get("title") or ""))
                        if fk in seen_df or len(agg_findings) >= 60:
                            continue
                        seen_df.add(fk)
                        agg_findings.append({
                            "severity": str(f.get("severity") or "info"),
                            "category": str(f.get("category") or "hardening"),
                            "kind": str(f.get("kind") or ""),
                            "host": str(f.get("host") or ""),
                            "domain": dom,
                            "title": str(f.get("title") or ""),
                            "detail": str(f.get("detail") or ""),
                            "evidence": list(f.get("evidence") or []),
                            "remediation": str(f.get("remediation") or ""),
                            "verify_cmd": str(f.get("verify_cmd") or ""),
                        })
            ext["deep_scan"] = {
                "status": "ok" if dom_summaries else ("error" if ds_errors else "skipped"),
                "domains_scanned": len(dom_summaries),
                "subdomains_live": sum(d["subdomains_live"] for d in dom_summaries),
                "subdomains_total": sum(d["subdomains_total"] for d in dom_summaries),
                "hosts_crawled": sum(d["hosts_crawled"] for d in dom_summaries),
                "pages_crawled": sum(d["pages_crawled"] for d in dom_summaries),
                "js_bundles_scanned": sum(d["js_bundles_scanned"] for d in dom_summaries),
                "api_routes_found": sum(d["api_routes_found"] for d in dom_summaries),
                "exposed_files_count": sum(d["exposed_files_count"] for d in dom_summaries),
                "domains": dom_summaries,
                "findings": agg_findings,
            }
        digest["extensions"] = ext

    root_dir = Path(__file__).resolve().parents[2]
    fleet_env = os.environ.get("FLEET_CATALOG_PATH", "").strip()
    fleet_path: Path | None = None
    if fleet_env:
        fleet_path = Path(fleet_env)
    else:
        for cand in (root_dir.parent / "fleet" / "catalog.json", Path.home() / "Projects" / "fleet" / "catalog.json"):
            if cand.is_file():
                fleet_path = cand
                break
    projects_root = root_dir.parent if root_dir.parent.is_dir() else None
    ext_dict = digest.setdefault("extensions", {})
    _progress("Running SBOM, infected machines & correlation...", args.quiet)
    if "sbom_audit" not in args.skip:
        try:
            ext_dict["sbom_audit"] = sbom_audit.collect(projects_root)
        except Exception as e:  # noqa: BLE001
            ext_dict["sbom_audit"] = {"status": "error", "error": f"{type(e).__name__}: {e}", "vulnerabilities": []}
            errors += 1
    if "infected_machines" not in args.skip:
        surf = digest.get("surface") or {}
        d_ips = {d.get("domain", ""): list(d.get("dns_a") or []) for d in surf.get("domains", [])} if "error" not in surf else {}
        ip_scores = {
            str(r.get("ip")): int(r.get("ipsum_score") or 0)
            for r in ((ext_dict.get("reputation") or {}).get("ips_checked") or [])
            if isinstance(r, dict) and r.get("ip")
        }
        try:
            ext_dict["infected_machines"] = infected_machines.collect(
                wl,
                domain_ips=d_ips,
                hudsonrock_data=ext_dict.get("hudsonrock"),
                shadowserver_data=ext_dict.get("shadowserver"),
                telegram_data=ext_dict.get("telegram_preview"),
                hibp_data=ext_dict.get("hibp"),
                ipsum_scores=ip_scores,
            )
        except Exception as e:  # noqa: BLE001
            ext_dict["infected_machines"] = {"status": "error", "error": f"{type(e).__name__}: {e}", "summary": {}}
            errors += 1

    ext_dict["universe_inventory"] = universe_context.build_universe_inventory(
        digest,
        wl,
        deep_scans_dir=hist_dir / "deep_scans",
        fleet_catalog_path=fleet_path,
        projects_root=projects_root,
    )

    hist_path = hist_dir / "findings_history.json"
    trends_path = hist_dir / "daily_trends.json"
    local_supp = hist_dir / "suppressions.local.yaml"
    supp_rules = suppressions_mod.load_suppressions(args.suppressions, local_supp)
    digest["correlation"] = correlate_mod.correlate(
        digest, wl, history_path=hist_path, trends_path=trends_path, suppressions=supp_rules,
    )
    if "smb_scorecard" not in args.skip:
        try:
            ext_dict["smb_scorecard"] = smb_scorecard.build_scorecard(digest, wl)
        except Exception as e:  # noqa: BLE001
            ext_dict["smb_scorecard"] = {"error": f"{type(e).__name__}: {e}"}
            errors += 1
    # Slim ~295 KB full SSVC KEV table down to window CVEs while keeping entries & decision_counts.
    prune_ssvc_table(digest)

    try:
        hist_dir.mkdir(parents=True, exist_ok=True)
        (hist_dir / "latest_digest.json").write_text(
            json.dumps(digest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    except OSError:
        pass

    _progress(f"Scan complete in {time.monotonic() - t_start:.1f}s -> {hist_dir / 'latest_digest.json'}", args.quiet)
    text = json.dumps(digest, indent=2, ensure_ascii=False) if args.format == "json" else render_markdown(digest)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
