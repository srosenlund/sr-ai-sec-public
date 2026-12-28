"""Deterministic remediation playbooks for normalized Findings.

Turns correlated findings (srsec.correlate) into a deduplicated, priority-sorted
Remediation Queue ("Remediation-kø"). Every value is a non-null string or int so
the Page slot schema (SetPageData) always sees one JSON kind per key.
"""

from __future__ import annotations

import hashlib
import re

from .matching import real_mx_hosts

EFFORT_MINUTES: dict[str, int] = {"2 min": 2, "10 min": 10, "30 min": 30, "1 time": 60}
SEVERITIES = ("critical", "high", "medium", "low", "info")
TOP_N = 15

REM_FIELDS = (
    "rem_id", "entity_id", "entity_label", "finding_kind", "severity", "effort",
    "risk_drop", "priority_rank", "title", "why", "steps", "copy_paste_fix",
)


def _s(v) -> str:
    return "" if v is None else str(v).strip()


def _short(v, n: int) -> str:
    s = _s(v)
    return s if len(s) <= n else s[: n - 1] + "…"


def _rem_id(kind: str, entity_id: str, key: str) -> str:
    return "rem-" + hashlib.sha1(f"{kind}|{entity_id}|{key}".encode("utf-8")).hexdigest()[:10]


def _domain_of(entity_id: str, label: str) -> str:
    if entity_id.startswith("domain:"):
        return entity_id.split(":", 1)[1]
    return label


def _rua_from(record: str) -> str:
    m = re.search(r"rua\s*=\s*([^;\s]+)", record or "", re.I)
    return m.group(1) if m else ""


def _caa_issuer(issuer: str) -> str:
    il = (issuer or "").lower()
    if "google" in il or "gts" in il:
        return "pki.goog"
    if "let's encrypt" in il or "lets encrypt" in il or "letsencrypt" in il:
        return "letsencrypt.org"
    if "digicert" in il:
        return "digicert.com"
    if "sectigo" in il or "comodo" in il:
        return "comodoca.com"
    if "cloudflare" in il:
        return "pki.goog"
    if "zerossl" in il:
        return "sectigo.com"
    return ""


def _subdomains_may_use_letsencrypt(dc: dict) -> bool:
    """True when the domain has subdomains beyond www (they may renew via Let's Encrypt)."""
    dom_subs = [s.lower().rstrip(".") for s in (dc.get("subdomains") or [])]
    return any(s and not s.startswith("www.") for s in dom_subs)


def _cve_of(text: str) -> str:
    m = re.search(r"CVE-\d{4}-\d{4,7}", text or "", re.I)
    return m.group(0).upper() if m else ""


def _lookalike_of(title: str) -> str:
    m = re.search(r"lookalike registreret:\s*(\S+)", title or "", re.I)
    return m.group(1).strip().rstrip(".") if m else ""


def domain_context(digest: dict | None) -> dict[str, dict]:
    """Collect per-domain posture (MX, DMARC rua, TLS issuer, host) from the digest."""
    digest = digest or {}
    ctx: dict[str, dict] = {}
    for d in ((digest.get("surface") or {}).get("domains") or []):
        if not isinstance(d, dict) or not d.get("domain"):
            continue
        dom = _s(d.get("domain")).lower()
        ctx[dom] = {
            "mx": real_mx_hosts(_s(m) for m in (d.get("mx") or [])),
            "dmarc": _s(d.get("dmarc")),
            "tls_issuer": _s(d.get("tls_issuer")),
            "subdomains": [_s(n) for n in (d.get("subdomains") or []) if _s(n)],
            "server": _s(d.get("server")),
            "ns": [_s(n) for n in (d.get("ns") or []) if _s(n)],
        }
    for d in (((digest.get("extensions") or {}).get("mail_audit") or {}).get("domains") or []):
        if isinstance(d, dict) and d.get("domain"):
            dom = _s(d.get("domain")).lower()
            c = ctx.setdefault(dom, {"mx": [], "dmarc": "", "tls_issuer": "", "server": "", "ns": [], "subdomains": []})
            if not c["mx"]:
                c["mx"] = real_mx_hosts(_s(m) for m in (d.get("mx_hosts") or []))
    return ctx


def _item(*, kind: str, entity_id: str, entity_label: str, key: str, severity: str, effort: str,
          risk_drop: int, title: str, why: str, steps: str, fix: str) -> dict:
    return {
        "rem_id": _rem_id(kind, entity_id, key),
        "entity_id": _s(entity_id),
        "entity_label": _s(entity_label) or _s(entity_id),
        "finding_kind": _s(kind),
        "severity": severity if severity in SEVERITIES else "info",
        "effort": effort if effort in EFFORT_MINUTES else "30 min",
        "risk_drop": int(risk_drop),
        "priority_rank": 0,
        "title": _short(title, 110),
        "why": _short(why, 200),
        "steps": _short(steps, 320),
        "copy_paste_fix": _s(fix),
    }


def build_remediations(findings: list[dict], entities: list[dict], digest: dict | None = None,
                       top_n: int = TOP_N) -> dict:
    """Build the deduplicated, priority-sorted remediation queue."""
    labels = {_s(e.get("id")): _s(e.get("label")) for e in (entities or []) if isinstance(e, dict)}
    dctx = domain_context(digest)
    active = [f for f in (findings or []) if isinstance(f, dict) and f.get("status") not in ("resolved", "suppressed")]
    resolved_count = sum(1 for f in (findings or []) if isinstance(f, dict) and f.get("status") == "resolved")

    by_entity_kind: dict[tuple[str, str], list[dict]] = {}
    for f in active:
        by_entity_kind.setdefault((_s(f.get("entity_id")), _s(f.get("kind"))), []).append(f)

    items: list[dict] = []
    handled: set[tuple[str, str]] = set()

    def lbl(eid: str) -> str:
        return labels.get(eid) or (eid.split(":", 1)[1] if ":" in eid else eid)

    for (eid, kind), group in sorted(by_entity_kind.items()):
        if (eid, kind) in handled:
            continue
        label = lbl(eid)
        dom = _domain_of(eid, label)
        dc = dctx.get(dom.lower(), {})
        has_mx = bool(dc.get("mx"))
        mx_known = dom.lower() in dctx

        # --- Spoofing: SPF + DMARC on the same domain -> one combined fix
        if kind in ("missing_spf", "missing_dmarc"):
            spf_missing = (eid, "missing_spf") in by_entity_kind
            dmarc_missing = (eid, "missing_dmarc") in by_entity_kind
            handled.add((eid, "missing_spf"))
            handled.add((eid, "missing_dmarc"))
            lines = []
            if spf_missing:
                lines.append('TXT @ "v=spf1 -all"' if (mx_known and not has_mx)
                             else 'TXT @ "v=spf1 include:<din mailudbyder> -all"')
            if dmarc_missing:
                # No MX: a rua mailbox on the domain would bounce, so omit rua entirely.
                lines.append('TXT _dmarc "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s"'
                             if (mx_known and not has_mx)
                             else f'TXT _dmarc "v=DMARC1; p=quarantine; pct=25; rua=mailto:dmarc@{dom}; adkim=r; aspf=r;"')
            no_mail = mx_known and not has_mx
            items.append(_item(
                kind="missing_spf" if spf_missing else "missing_dmarc",
                entity_id=eid, entity_label=label, key=dom, severity="high",
                effort="2 min" if no_mail else "10 min",
                risk_drop=(16 if spf_missing else 0) + (16 if dmarc_missing else 0),
                title=(f"Luk spoofing på {dom} (SPF + DMARC reject)" if spf_missing and dmarc_missing
                       else f"Tilføj {'SPF' if spf_missing else 'DMARC'} på {dom}"),
                why=(f"{dom} har ingen MX og sender ikke mail, men uden SPF og DMARC kan hvem som helst sende mails i domænets navn."
                     if no_mail else f"{dom} mangler {'SPF' if spf_missing else ''}{' og ' if spf_missing and dmarc_missing else ''}{'DMARC' if dmarc_missing else ''}, så modtagere kan ikke afvise forfalskede afsendere."),
                steps=(("1. Log ind hos DNS-udbyderen" + (f" ({', '.join(dc.get('ns') or [])})" if dc.get("ns") else "") + ". "
                        "2. Opret TXT-records som vist. 3. Da domænet ikke modtager mail, kan DMARC sættes direkte til p=reject. "
                        "4. Verificér med: dig +short TXT " + dom + " ; dig +short TXT _dmarc." + dom)
                       if no_mail else
                       "1. Opret records hos DNS-udbyderen. 2. Start DMARC i p=quarantine pct=25 og læs rua-rapporter i 14 dage. 3. Stram til p=reject."),
                fix="\n".join(lines),
            ))
            continue

        if kind == "dmarc_policy_none":
            rua = _rua_from(dc.get("dmarc", "")) or f"mailto:dmarc@{dom}"
            items.append(_item(
                kind=kind, entity_id=eid, entity_label=label, key=dom, severity="high", effort="2 min", risk_drop=18,
                title=f"Stram DMARC på {dom} fra p=none til p=quarantine",
                why=f"p=none på {dom} logger kun og blokerer ikke spoofede mails.",
                steps="1. Erstat _dmarc TXT-recorden med trin 1. 2. Læs rua-rapporter i 14 dage og ret legitime afsendere der fejler SPF/DKIM. 3. Trin 2: sæt p=reject når rapporterne er rene.",
                fix=(f'Trin 1: TXT _dmarc "v=DMARC1; p=quarantine; pct=25; rua={rua}; adkim=r; aspf=r;"\n'
                     f'Trin 2 (efter 14 dage med rene rapporter): TXT _dmarc "v=DMARC1; p=reject; sp=reject; rua={rua}; adkim=r; aspf=r;"'),
            ))
            continue

        if kind == "dmarc_policy_quarantine":
            rua = _rua_from(dc.get("dmarc", "")) or f"mailto:dmarc@{dom}"
            items.append(_item(
                kind=kind, entity_id=eid, entity_label=label, key=dom, severity="low", effort="2 min", risk_drop=4,
                title=f"Stram DMARC på {dom} fra p=quarantine til p=reject",
                why=f"p=quarantine sender spoofede mails i spam; p=reject afviser dem helt.",
                steps="1. Bekræft i DMARC-rapporterne at alle legitime afsendere består SPF eller DKIM aligned. 2. Skift p=quarantine til p=reject.",
                fix=f'TXT _dmarc "v=DMARC1; p=reject; sp=reject; rua={rua}; adkim=r; aspf=r;"',
            ))
            continue

        if kind == "hsts_disabled":
            host = dc.get("server", "")
            items.append(_item(
                kind=kind, entity_id=eid, entity_label=label, key=dom, severity="medium", effort="10 min", risk_drop=8,
                title=f"Slå HSTS til igen på {dom}",
                why=f"{dom} sender max-age=0, så browsere ikke tvinges til HTTPS og kan nedgraderes.",
                steps=("1. Find hvor headeren sættes" + (f" (server: {host})" if host else "") + ". "
                       "2. Fjern max-age=0 og sæt headeren som vist. 3. Verificér: curl -sI https://" + dom + " | grep -i strict"),
                fix="Strict-Transport-Security: max-age=31536000; includeSubDomains",
            ))
            continue

        if kind == "missing_caa":
            ca = _caa_issuer(dc.get("tls_issuer", ""))
            cas = [ca] if ca else []
            if ca == "pki.goog" and _subdomains_may_use_letsencrypt(dc):
                # Apex served via Cloudflare/Google, but subdomains (e.g. Caddy, Sliplane,
                # Vercel, wildcards) renew via Let's Encrypt: allow both or renewals break.
                cas.append("letsencrypt.org")
            if cas:
                fix = "\n".join(f'CAA @ 0 {tag} "{c}"' for tag in ("issue", "issuewild") for c in cas)
                why_extra = f" Nuværende certifikat er udstedt af {dc.get('tls_issuer')}."
                if len(cas) > 1:
                    why_extra += " Subdomæner bruger Let's Encrypt, så begge CA'er skal tillades."
            else:
                fix = 'CAA @ 0 issue "letsencrypt.org"'
                why_extra = ""
            items.append(_item(
                kind=kind, entity_id=eid, entity_label=label, key=dom, severity="low", effort="2 min", risk_drop=4,
                title=f"Tilføj CAA-record på {dom}" + (f" ({' + '.join(cas)})" if cas else ""),
                why=f"Uden CAA kan enhver certifikatudsteder udstede TLS-certifikater for {dom}.{why_extra}",
                steps="1. Opret CAA-records hos DNS-udbyderen for den CA der faktisk bruges. 2. Tilføj flere issue-linjer hvis andre CA'er bruges til subdomæner. 3. Verificér: dig +short CAA " + dom,
                fix=fix,
            ))
            continue

        if kind == "missing_mta_sts":
            if mx_known and not has_mx:
                # No inbound mail: MTA-STS protects nothing, so it is not an actionable fix.
                continue
            mx_lines = "\n".join(f"mx: {m.rstrip('.')}" for m in (dc.get("mx") or [])) or "mx: <din MX-host>"
            items.append(_item(
                kind=kind, entity_id=eid, entity_label=label, key=dom, severity="low", effort="30 min", risk_drop=3,
                title=f"Opsæt MTA-STS (testing) og TLS-RPT på {dom}",
                why=f"Uden MTA-STS kan indgående mail til {dom} nedgraderes til ukrypteret transport.",
                steps=f"1. Opret de to TXT-records. 2. Udgiv policy-filen på https://mta-sts.{dom}/.well-known/mta-sts.txt (kræver gyldigt certifikat). 3. Skift mode: testing til mode: enforce efter rene TLS-RPT-rapporter.",
                fix=(f'TXT _mta-sts "v=STSv1; id=2026122501"\n'
                     f'TXT _smtp._tls "v=TLSRPTv1; rua=mailto:tlsrpt@{dom}"\n'
                     f"# https://mta-sts.{dom}/.well-known/mta-sts.txt\n"
                     f"version: STSv1\nmode: testing\n{mx_lines}\nmax_age: 604800"),
            ))
            continue

        if kind == "lookalike_registered":
            looks = []
            for f in group:
                ld = _lookalike_of(_s(f.get("title")))
                if ld:
                    looks.append((ld, "aktiv MX" in _s(f.get("title")) or "(aktiv MX)" in _s(f.get("title"))))
            looks.sort()
            mx_n = sum(1 for _, m in looks if m)
            sev = "medium" if mx_n else "low"
            listing = "\n".join(f"- {ld}{'  [aktiv MX]' if m else '  [ingen MX]'}" for ld, m in looks)
            items.append(_item(
                kind=kind, entity_id=eid, entity_label=label, key="lookalikes", severity=sev, effort="30 min",
                risk_drop=min(15, 3 * len(looks) + 2 * mx_n),
                title=f"Triage {len(looks)} registrerede lookalikes af {dom}",
                why=f"{mx_n} af {len(looks)} lookalikes har aktiv MX og kan bruges til phishing eller CEO-fraud mod {dom}.",
                steps="1. Tjek ejerskab i registrar-kontoen. 2. Se webindhold (brandkopi, login, parkeret) og MX. 3. Blokér fremmede i mailfilter/Cloudflare, sæt registrar-watch. 4. Ved misbrug: abuse/takedown hos registrar.",
                fix=(f"# Lookalikes af {dom}\n{listing}\n"
                     "[ ] Ejet af os? -> markér owned\n"
                     "[ ] Webindhold: brandkopi / login / parkeret?\n"
                     "[ ] Blokér i mailgateway/Cloudflare\n"
                     "[ ] Registrar-watch / abuse ved misbrug"),
            ))
            continue

        if kind == "email_breach":
            for f in group:
                title = _s(f.get("title"))
                detail = _s(f.get("detail"))
                m = re.search(r"breach:\s*([^(]+)", title)
                bname = m.group(1).strip() if m else "ukendt breach"
                pw = f.get("severity") == "high" or bool(re.search(r"password|adgangskode|credential", detail, re.I))
                acct = label
                if pw:
                    items.append(_item(
                        kind=kind, entity_id=eid, entity_label=label, key=bname.lower(), severity="high", effort="10 min", risk_drop=20,
                        title=f"Rotér adgangskode og slå MFA til efter {bname}",
                        why=f"{bname} eksponerede adgangskoder for {acct}.",
                        steps="1. Skift adgangskoden på den berørte tjeneste og alle steder den er genbrugt. 2. Slå MFA til (helst passkey/authenticator). 3. Gennemgå login-historik for ukendte sessioner.",
                        fix=(f"# {acct} — {bname} (adgangskoder eksponeret)\n"
                             "[ ] Ny unik adgangskode i Bitwarden\n[ ] Skift genbrugte adgangskoder\n[ ] MFA/passkey aktiveret\n[ ] Ukendte sessioner logget ud"),
                    ))
                else:
                    items.append(_item(
                        kind=kind, entity_id=eid, entity_label=label, key=bname.lower(), severity=_s(f.get("severity")) or "low",
                        effort="10 min", risk_drop=3,
                        title=f"Tjek genbrug af login efter {bname}-lækket ({acct})",
                        why=f"{bname} lækkede e-mail, navn, brugernavn og profiler, men ingen adgangskoder, så risikoen er målrettet phishing.",
                        steps="1. Bekræft i Bitwarden at adgangskoden til kontoen ikke er genbrugt. 2. Bekræft at MFA er slået til. 3. Vær ekstra skeptisk over for mails der bruger dit navn/brugernavn.",
                        fix=(f"# {acct} — {bname} (ingen adgangskoder eksponeret)\n"
                             "[ ] Ingen genbrug af adgangskode (Bitwarden > Password health)\n"
                             "[ ] MFA aktiveret på mailkontoen\n"
                             "[ ] Vær opmærksom på phishing der bruger navn/brugernavn\n"
                             "[ ] Rotation kun nødvendig hvis adgangskoden er genbrugt"),
                    ))
            continue

        if kind == "hibp_awaiting_key":
            items.append(_item(
                kind=kind, entity_id=eid, entity_label=label, key="hibp", severity="info", effort="10 min", risk_drop=1,
                title="Aktivér HIBP e-mail-, paste- og stealer-log-tjek",
                why="Uden HIBP-nøgle tjekkes kun det offentlige breach-katalog, ikke konto-, paste- og stealer-log-opslag.",
                steps="1. Opret en HIBP API-nøgle (Pwned 1 eller højere). 2. Gem den i Bitwarden i folderen grok som HIBP_API_KEY. 3. Næste kørsel aktiverer opslagene automatisk.",
                fix="Gem HIBP_API_KEY i Bitwarden (folder: grok) -> aktiverer automatisk e-mail-, paste- og stealer-log-tjek",
            ))
            continue

        if kind == "kev_ssvc_act":
            for f in group:
                cve = _cve_of(_s(f.get("title")))
                prod = ""
                m = re.search(r"\(([^)]+)\)\s*$", _s(f.get("title")))
                if m:
                    prod = m.group(1).strip()
                due = ""
                m2 = re.search(r"frist:\s*(\S+)", _s(f.get("detail")))
                if m2:
                    due = m2.group(1)
                items.append(_item(
                    kind=kind, entity_id=eid, entity_label=label, key=cve or _s(f.get("finding_id")), severity="high",
                    effort="10 min", risk_drop=6,
                    title=f"Afklar om {prod or cve} bruges ({cve}, SSVC Act)",
                    why=f"{cve} er aktivt udnyttet ifølge CISA KEV og vurderet SSVC Act" + (f" med frist {due}" if due else "") + "; relevant kun hvis produktet findes i miljøet.",
                    steps="1. Tjek aktivlisten/tech-stack for produktet. 2. Bruges det ikke: markér som ikke relevant. 3. Bruges det: patch eller mitigér inden for SSVC-fristen og verificér versionen.",
                    fix=(f"{cve} — {prod}\n"
                         f"NVD: https://nvd.nist.gov/vuln/detail/{cve}\n"
                         "[ ] Bruges ikke -> ikke relevant   [ ] Bruges -> patch/mitigér og verificér version"),
                ))
            continue

        if kind == "stack_poc_match":
            cves = sorted({_cve_of(_s(f.get("title"))) for f in group} - {""})
            stacks = sorted({m.group(1) for f in group for m in [re.search(r"stack \(([^)]+)\)", _s(f.get("title")))] if m})
            worst = min((SEVERITIES.index(f.get("severity")) if f.get("severity") in SEVERITIES else 4) for f in group)
            items.append(_item(
                kind=kind, entity_id=eid, entity_label=label, key="stack", severity=SEVERITIES[worst], effort="30 min",
                risk_drop=5 if worst > 1 else 12,
                title=f"Gennemgå {len(cves)} stack-PoC-matches ({', '.join(stacks) or 'stack'})",
                why="Keyword-match på tech-stack giver falske positiver; kun CVE'er på produkter og versioner I faktisk kører skal patches.",
                steps="1. Sammenhold hver CVE med det faktiske produkt og version. 2. Frasortér urelaterede produkter. 3. Patch reelle matches og opdatér tech_stack-aliases så støj forsvinder.",
                fix=("CVE'er: " + ", ".join(cves) + "\nOpslag: https://nvd.nist.gov/vuln/detail/<CVE>"
                     + "\n[ ] Urelaterede produkter -> ikke relevant  [ ] Reelle matches -> patch"),
            ))
            continue

        if kind == "username_profile":
            items.append(_item(
                kind=kind, entity_id=eid, entity_label=label, key="profiles", severity="info", effort="30 min", risk_drop=1,
                title=f"Gennemgå offentlige profiler for brugernavnet ({label})",
                why="Offentlige profiler med samme brugernavn kan bruges til social engineering og afslører konti.",
                steps="1. Gennemgå listen over fundne profiler. 2. Luk eller anonymisér profiler du ikke bruger. 3. Sørg for unik adgangskode og MFA på de aktive.",
                fix="# " + _short(group[0].get("detail"), 200) + "\n[ ] Ubrugte profiler lukket\n[ ] MFA på aktive profiler",
            ))
            continue

        if kind == "phone_exposure_check":
            for f in group:
                if f.get("severity") in ("critical", "high", "medium"):
                    items.append(_item(
                        kind=kind, entity_id=eid, entity_label=label, key="phone", severity=_s(f.get("severity")),
                        effort="10 min", risk_drop=8,
                        title=f"Skærp beskyttelse af telefonnummeret {label}",
                        why="Et koblet breach indeholdt telefonnumre, så nummeret kan blive brugt til smishing og SIM-swap.",
                        steps="1. Kontakt mobiludbyderen om SIM-swap-lås. 2. Brug ikke SMS som MFA hvor en authenticator/passkey er mulig. 3. Vær skeptisk over for SMS med links.",
                        fix="[ ] SIM-swap-lås hos udbyder\n[ ] MFA via authenticator/passkey i stedet for SMS\n[ ] TeleScope-regler for nummervarianter aktive",
                    ))
            continue

        # Critical incident-style kinds
        if kind in ("ransomware_hit", "stealer_log_hit", "phishing_hit", "ip_reputation_hit", "domain_breach"):
            sev_default = {"ransomware_hit": "critical", "stealer_log_hit": "critical", "phishing_hit": "critical",
                           "ip_reputation_hit": "high", "domain_breach": "high"}[kind]
            play = {
                "ransomware_hit": ("Verificér ransomware-hit og aktivér hændelsesberedskab", "Et watchlist-navn optræder på en ransomware-lækageside.",
                                   "1. Verificér at offeret faktisk er jer/en leverandør. 2. Aktivér beredskab: isolér, bevar logs, kontakt rådgiver. 3. Rotér credentials og gennemgå adgang.",
                                   "[ ] Hit verificeret\n[ ] Beredskab aktiveret\n[ ] Credentials roteret\n[ ] Leverandører/partnere informeret"),
                "stealer_log_hit": ("Rotér credentials fundet i stealer-logs", "Infostealer-logs indeholder typisk gemte adgangskoder og session-cookies.",
                                    "1. Rotér adgangskoder for berørte konti. 2. Tilbagekald aktive sessioner/tokens. 3. Scan enheden for malware. 4. Slå MFA til.",
                                    "[ ] Adgangskoder roteret\n[ ] Sessioner og tokens tilbagekaldt\n[ ] Enhed scannet for infostealer\n[ ] MFA aktiveret"),
                "phishing_hit": ("Håndtér phishing-listning", "Et domæne eller lookalike er listet som phishing.",
                                 "1. Verificér listningen. 2. Hvis det er jeres domæne: find og fjern phishing-indhold. 3. Hvis det er en lookalike: anmeld til registrar/hosting og blokér.",
                                 "[ ] Listning verificeret\n[ ] Indhold fjernet eller abuse anmeldt\n[ ] Domæne blokeret i mailfilter"),
                "ip_reputation_hit": ("Undersøg flagget IP", "En IP bag domænet er flagget i ipsum eller phishing-lister.",
                                      "1. Tjek om IP'en er delt hosting/CDN (ofte falsk positiv). 2. Hvis egen server: gennemgå logs og malware. 3. Anmod om delisting hvis ren.",
                                      "[ ] IP-ejer identificeret (CDN/delt/egen)\n[ ] Logs gennemgået\n[ ] Delisting anmodet hvis relevant"),
                "domain_breach": ("Gennemgå domæne-breach og nulstil berørte konti", "Domænet optræder i HIBP-kataloget.",
                                  "1. Identificér berørte konti. 2. Tving nulstilling af adgangskoder. 3. Slå MFA til.",
                                  "[ ] Berørte konti identificeret\n[ ] Adgangskoder nulstillet\n[ ] MFA aktiveret"),
            }[kind]
            for f in group:
                items.append(_item(
                    kind=kind, entity_id=eid, entity_label=label, key=_s(f.get("finding_id")),
                    severity=_s(f.get("severity")) or sev_default, effort="1 time" if kind in ("ransomware_hit", "stealer_log_hit") else "30 min",
                    risk_drop=30 if kind in ("ransomware_hit", "stealer_log_hit") else 15,
                    title=f"{play[0]}: {_short(f.get('title'), 70)}", why=play[1], steps=play[2],
                    fix=f"# {_s(f.get('title'))}\n{play[3]}",
                ))
            continue

        # ARTEX / AI-agent offensive frameworks
        if kind in ("artex_channel_hit", "ai_agent_threat_hit"):
            names = "; ".join(_short(f.get("title"), 70) for f in group[:5])
            sev = "high" if any(_s(f.get("severity")) == "high" for f in group) else "medium"
            items.append(_item(
                kind=kind, entity_id=eid, entity_label=label, key="artex-hits", severity=sev,
                effort="30 min", risk_drop=6 if sev == "high" else 4,
                title=f"Triage ARTEX-hit i Telegram-kanal ({len(group)} kanal{'er' if len(group) != 1 else ''})",
                why="En overvåget Telegram-kanal nævner ARTEX eller en variant. Det kan være omtale, salg af adgang eller en operatørkonsol.",
                steps="1. Bekræft hvad kanalen faktisk poster (omtale, værktøjssalg eller logs med jeres navne/domæner). 2. Blokér egress til ukendte LLM-API'er hvis det er uventet. 3. Jagt porte 8787/8788, ARTEX-UA'er og tool-navne i LLM-egress.",
                fix=(
                    "# ARTEX-triage\n" + names + "\n"
                    "[ ] Kanal bekræftet: omtale / salg / logs med vores navne eller domæner\n"
                    "[ ] Egress til ukendte LLM-API'er gennemgået og blokeret hvis uventet\n"
                    "[ ] Logs tjekket for porte 8787/8788\n"
                    "[ ] Logs tjekket for UA: artex-pentest/1.0, ARTEX-worker/1.0, scopeweaver\n"
                    "[ ] LLM-egress tjekket for tool-navne list_findings, record_fact, insert_assets, shell_send\n"
                    "[ ] Ved hit på vores navne: rotér credentials og gennemgå MFA"
                ),
            ))
            continue

        if kind == "artex_intel_posture":
            items.append(_item(
                kind=kind, entity_id=eid, entity_label=label, key="baseline", severity="info",
                effort="30 min", risk_drop=3,
                title="Fast ARTEX-tjekliste: detektion af AI-agent-angreb",
                why="ARTEX og varianter (ScopeWeaver, AntiFox, Sliver-forks, KESTREL) automatiserer angreb med billige modeller. Signaturer kan strippes, så adfærd og LLM-egress skal også overvåges.",
                steps="1. Aktivér Proofpoint Suricata ET-regler for ARTEX. 2. Indlæs ThreatDefence Sigma/KQL-pakken. 3. Gør MFA modstandsdygtig over for overtagelse via delt browser. 4. Overvåg LLM-egress for shell_send/list_findings.",
                fix=(
                    "# ARTEX stående tjekliste\n"
                    "[ ] Proofpoint Suricata Emerging Threats-regler for ARTEX aktiveret\n"
                    "[ ] ThreatDefence Sigma/KQL-pakke (agentic-attack-detections) indlæst\n"
                    "[ ] MFA phishing-resistent (passkeys/FIDO2) på admin- og mailkonti\n"
                    "[ ] LLM-egress overvåget for tool-navne shell_send, list_findings, record_fact, insert_assets\n"
                    "[ ] Eksponerede tjenester tjekket for porte 8787/8788 og favicon mmh3 -576220750\n"
                    "[ ] Burst-recon efterfulgt af dyb eskalering mod ét endpoint undersøges"
                ),
            ))
            continue

        if kind in ("hudsonrock_ip_stealer", "network_c2_ip_hit", "endpoint_c2_connection", "endpoint_suspicious_persistence"):
            for f in group:
                sev = _s(f.get("severity")) or "high"
                items.append(_item(
                    kind=kind, entity_id=eid, entity_label=label, key=_s(f.get("finding_id")), severity=sev,
                    effort="30 min", risk_drop=25 if sev == "critical" else 18,
                    title=f"Isolér og undersøg: {_short(f.get('title'), 80)}",
                    why=_short(f.get("detail"), 180) or "Mulig kompromitteret maskine eller aktiv C2-forbindelse.",
                    steps="1. Afbryd evt. mistænkelig proces/netværksforbindelse. 2. Tjek hvilke maskiner der deler IP'en eller LaunchAgenten. 3. Rotér kodeord/sessions og aktivér MFA fra en ren enhed.",
                    fix=f"# {kind}\n# {_s(f.get('title'))}\n[ ] Netværk/proces isoleret\n[ ] Malware-scan kørt\n[ ] Sessions/kodeord roteret",
                ))
            continue

        if kind == "sbom_vulnerable_package":
            for f in group[:6]:
                sev = _s(f.get("severity")) or "medium"
                items.append(_item(
                    kind=kind, entity_id=eid, entity_label=label, key=_s(f.get("finding_id")), severity=sev,
                    effort="10 min", risk_drop={"critical": 18, "high": 12, "medium": 6, "low": 2}.get(sev, 4),
                    title=f"Opgradér sårbar afhængighed: {_short(f.get('title'), 78)}",
                    why=_short(f.get("detail"), 180) or "OSV.dev fandt en kendt sårbarhed i en låst pakkeversion.",
                    steps="1. Opgradér pakken til fixed version i package.json / pyproject.toml. 2. Gendan lockfil og kør test-suite. 3. Deploy og verificér.",
                    fix=_s(f.get("verify_cmd")) or f"# {_s(f.get('title'))}",
                ))
            continue

        # Generic fallback for any future kind
        for f in group:
            sev = _s(f.get("severity")) or "info"
            items.append(_item(
                kind=kind, entity_id=eid, entity_label=label, key=_s(f.get("finding_id")), severity=sev,
                effort="30 min", risk_drop={"critical": 20, "high": 10, "medium": 5, "low": 2}.get(sev, 1),
                title=f"Gennemgå fund: {_short(f.get('title'), 80)}",
                why=_short(f.get("detail"), 180) or "Fundet bør vurderes manuelt.",
                steps="1. Vurdér fundet. 2. Udfør relevant rettelse. 3. Bekræft ved næste scan at fundet er løst.",
                fix=f"# {_s(f.get('title'))}\n{_s(f.get('detail'))}",
            ))

    # Deduplicate by rem_id, then sort by risk_drop / effort (desc), then risk_drop, then id.
    uniq: dict[str, dict] = {}
    for it in items:
        uniq.setdefault(it["rem_id"], it)
    ranked = sorted(
        uniq.values(),
        key=lambda r: (-(r["risk_drop"] / EFFORT_MINUTES[r["effort"]]), -r["risk_drop"],
                       SEVERITIES.index(r["severity"]), r["entity_id"], r["rem_id"]),
    )
    all_count = len(ranked)
    quick = sum(1 for r in ranked if EFFORT_MINUTES[r["effort"]] <= 10)
    total_drop = sum(r["risk_drop"] for r in ranked)
    top = ranked[: max(0, int(top_n))]
    for i, r in enumerate(top, start=1):
        r["priority_rank"] = i
    return {
        "remediations": top,
        "remediation_counts": {
            "open": all_count,
            "shown": len(top),
            "quick_wins": quick,
            "total_risk_drop": total_drop,
            "resolved": resolved_count,
        },
    }
