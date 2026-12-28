"""Universe context & asset attribution engine (pure stdlib, offline-safe).

Maps every finding to concrete locations inside your real universe:
- Observed live hosts from surface_deep & deep_scans JSON reports
- Live/gated services from service catalog JSON (when explicitly supplied)
- Local sibling repo manifests (package.json, pyproject.toml, Dockerfile,
  docker-compose*.yml) when explicitly supplied
- Watchlist declarations (config/watchlist.yaml)

For stack/advisory/KEV findings, distinguishes clearly between:
- confirmed_live: tech observed on at least one live host or live fleet service
- local_repo_only: 0 live hosts/fleet services, found only in local repos
- unverified_watchlist_only: 0 live hosts and 0 scanned repos (watchlist declaration only)

Never emits secrets or raw file contents.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .matching import TECH_ALIASES

_CANON_MAP: dict[str, str] = {
    "next.js": "nextjs",
    "next": "nextjs",
    "nextjs": "nextjs",
    "postgres": "postgresql",
    "postgresql": "postgresql",
    "payload cms": "payload",
    "payload": "payload",
    "tailwind css": "tailwindcss",
    "tailwindcss": "tailwindcss",
    "tailwind": "tailwindcss",
    "google tag manager / ga4": "gtm",
    "node.js": "node",
    "nodejs": "node",
    "vercel ai sdk": "vercel-ai-sdk",
    "vercel edge": "vercel",
    "simply.com": "simply",
    "github pages": "github-pages",
}

PKG_JSON_TECH = {
    "next": "nextjs",
    "react": "react",
    "@supabase/supabase-js": "supabase",
    "drizzle-orm": "drizzle",
    "tailwindcss": "tailwindcss",
    "ai": "vercel-ai-sdk",
    "playwright": "playwright",
    "@playwright/test": "playwright",
    "payload": "payload",
    "express": "node",
}
PYPROJECT_TECH = {
    "fastapi": "fastapi",
    "httpx": "httpx",
    "sqlalchemy": "sqlalchemy",
    "django": "django",
}
DOCKER_TECH = {
    "nginx": "nginx",
    "postgres": "postgresql",
    "node": "node",
    "python": "python",
    "deno": "deno",
    "caddy": "caddy",
    "redis": "redis",
}
COMPOSE_TECH = ("nginx", "postgres", "redis", "caddy")

STACK_KINDS = frozenset({"advisory_stack_match", "stack_poc_match", "kev_ssvc_act"})
DIRECT_HOST_KINDS = frozenset({
    "dmarc_policy_none", "dmarc_policy_quarantine", "missing_dmarc", "missing_spf",
    "spf_permerror", "dmarc_subdomain_gap", "missing_caa", "missing_mta_sts",
    "hsts_disabled", "weak_dkim", "csp_weak_or_missing", "private_ip_dns_leak",
    "exposed_sensitive_file", "verified_sourcemap", "supabase_anon_openapi",
    "mixed_content", "tls_weak", "cors_misconfig", "insecure_cookie",
    "exposed_dev_environment", "dangling_resource_takeover", "client_js_secret",
    "debug_or_sourcemap_exposed", "dk_dns_regression",
})
BRAND_KINDS = frozenset({"lookalike_registered", "phishing_hit", "ransomware_hit", "nordic_incident_hit"})
GITHUB_KINDS = frozenset({
    "github_secret_leak", "github_unpinned_actions",
    "github_secret_scanning_off", "github_branch_protection_off",
})
IDENTITY_KINDS = frozenset({
    "email_breach", "domain_breach", "xon_domain_breach", "hudsonrock_stealer",
    "hudsonrock_ip_stealer", "stealer_log_hit", "github_exposed_commit_email",
    "github_public_email_exposure", "username_profile", "telegram_watchlist_hit",
    "artex_channel_hit", "phone_exposure_check",
})
ENDPOINT_NETWORK_KINDS = frozenset({
    "network_c2_ip_hit", "endpoint_c2_connection",
    "endpoint_suspicious_persistence", "endpoint_hardening_gap",
})
SBOM_KINDS = frozenset({"sbom_vulnerable_package"})

DOMAIN_RE = re.compile(r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b", re.I)
REPO_RE = re.compile(r"\b([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)\b")


def canonical_tech(raw: str) -> str:
    low = str(raw or "").strip().lower()
    if not low:
        return ""
    if low in _CANON_MAP:
        return _CANON_MAP[low]
    for key, aliases in TECH_ALIASES.items():
        if key == "postgres":
            continue
        if low == key or low in aliases:
            return "postgresql" if key == "postgres" else key
    return low


def _add_tech_host(mapping: dict[str, set[str]], tech_raw: str, host: str) -> None:
    tk = canonical_tech(tech_raw)
    if tk and host:
        mapping.setdefault(tk, set()).add(host.lower().rstrip("."))


def _scan_fleet_catalog(path: Path) -> tuple[dict[str, list[dict]], bool]:
    if not path.is_file():
        return {}, False
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}, False
    out: dict[str, list[dict]] = {}
    seen: dict[str, set[str]] = {}
    for repo in doc.get("repos") or []:
        if not isinstance(repo, dict):
            continue
        status = str(repo.get("status") or "").lower()
        if status not in ("live", "gated"):
            continue
        rname = str(repo.get("name") or repo.get("repo") or "").strip()
        live_url = str(repo.get("live") or "").strip()
        cat = str(repo.get("category") or "").lower().strip()
        blob = f"{cat} {repo.get('deploy') or ''} {repo.get('notes') or ''} {repo.get('stack') or ''}".lower()
        matched: set[str] = set()
        if cat in ("vercel", "sliplane", "cloudflare"):
            matched.add(cat)
        for kw in ("nginx", "nextjs", "next.js", "python", "node", "deno", "supabase", "vercel", "sliplane", "coolify", "tailscale", "coder", "postgres", "postgresql"):
            if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", blob):
                matched.add(canonical_tech(kw))
        for tk in matched:
            if not tk or rname in seen.get(tk, set()):
                continue
            seen.setdefault(tk, set()).add(rname)
            out.setdefault(tk, []).append({
                "repo": rname,
                "live_url": live_url[:120],
                "status": status,
                "category": cat,
            })
    return out, True


def _scan_local_repos(projects_root: Path) -> tuple[dict[str, list[str]], bool]:
    if not projects_root.is_dir():
        return {}, False
    out: dict[str, list[str]] = {}
    seen: dict[str, set[str]] = {}

    def _rec(tech: str, label: str) -> None:
        tk = canonical_tech(tech)
        if not tk:
            return
        if label in seen.get(tk, set()):
            return
        seen.setdefault(tk, set()).add(label)
        out.setdefault(tk, []).append(label)

    for rdir in sorted(projects_root.iterdir()):
        if not rdir.is_dir() or rdir.name.startswith("."):
            continue
        rname = rdir.name
        pkg = rdir / "package.json"
        if pkg.is_file():
            try:
                pdoc = json.loads(pkg.read_text(encoding="utf-8", errors="replace"))
                deps: dict[str, Any] = {}
                for sec in ("dependencies", "devDependencies"):
                    if isinstance(pdoc.get(sec), dict):
                        deps.update(pdoc[sec])
                for dep, tk in PKG_JSON_TECH.items():
                    if dep in deps:
                        _rec(tk, f"{rname} (package.json)")
            except (OSError, ValueError):
                pass
        pyp = rdir / "pyproject.toml"
        if pyp.is_file():
            try:
                ptxt = pyp.read_text(encoding="utf-8", errors="replace").lower()
                _rec("python", f"{rname} (pyproject.toml)")
                for dep, tk in PYPROJECT_TECH.items():
                    if re.search(rf"(?<![a-z0-9_-]){re.escape(dep)}(?![a-z0-9_-])", ptxt):
                        _rec(tk, f"{rname} (pyproject.toml)")
            except OSError:
                pass
        df = rdir / "Dockerfile"
        if df.is_file():
            try:
                dtxt = df.read_text(encoding="utf-8", errors="replace").lower()
                for line in dtxt.splitlines():
                    ls = line.strip()
                    if ls.startswith("from ") and len(ls.split()) >= 2:
                        img = ls.split()[1]
                        for tok, tk in DOCKER_TECH.items():
                            if re.search(rf"(?:^|/){re.escape(tok)}(?:[:\-]|$)", img):
                                _rec(tk, f"{rname} (Dockerfile)")
            except OSError:
                pass
        for pattern in ("docker-compose*.yml", "docker-compose*.yaml"):
            for cp in sorted(rdir.glob(pattern)):
                try:
                    ctxt = cp.read_text(encoding="utf-8", errors="replace").lower()
                    for tok in COMPOSE_TECH:
                        if re.search(rf"(?:image:\s*\S*|^\s*){re.escape(tok)}(?:[:/\s-]|$)", ctxt, re.M):
                            _rec(tok, f"{rname} ({cp.name})")
                except OSError:
                    pass
    return out, True


def build_universe_inventory(
    digest: dict | None,
    wl: Any,
    *,
    deep_scans_dir: Path | None = None,
    fleet_catalog_path: Path | None = None,
    projects_root: Path | None = None,
) -> dict:
    """Build deterministic tech-to-asset inventory for context attribution."""
    digest = digest or {}
    ext = digest.get("extensions") or {}
    sdeep = ext.get("surface_deep") or {}
    surf_doms = (digest.get("surface") or {}).get("domains") or []

    tech_hosts: dict[str, set[str]] = {}
    host_meta: dict[str, dict] = {}

    def _upsert_host(host_raw: str, *, domain: str = "", hosting: str = "", server: str = "", powered_by: str = "", http_status: int = 0, final_url: str = "", tech_stack: list[str] | None = None) -> None:
        h = str(host_raw or "").strip().lower().rstrip(".")
        if not h:
            return
        cur = host_meta.setdefault(h, {
            "domain": domain.lower().rstrip("."),
            "hosting": "",
            "server": "",
            "powered_by": "",
            "http_status": 0,
            "final_url": "",
            "tech_stack": [],
        })
        if domain and not cur["domain"]:
            cur["domain"] = domain.lower().rstrip(".")
        if hosting and not cur["hosting"]:
            cur["hosting"] = hosting
        if server and not cur["server"]:
            cur["server"] = server
        if powered_by and not cur["powered_by"]:
            cur["powered_by"] = powered_by
        if http_status and not cur["http_status"]:
            cur["http_status"] = int(http_status)
        if final_url and not cur["final_url"]:
            cur["final_url"] = final_url
        existing_ts = set(cur["tech_stack"])
        for t in tech_stack or []:
            ts = str(t).strip()
            if ts and ts not in existing_ts:
                existing_ts.add(ts)
                cur["tech_stack"].append(ts)
                _add_tech_host(tech_hosts, ts, h)
        if cur["hosting"]:
            _add_tech_host(tech_hosts, cur["hosting"], h)
        if cur["server"]:
            for tok in ("nginx", "apache", "cloudflare", "vercel", "framer", "sliplane", "caddy"):
                if tok in cur["server"].lower():
                    _add_tech_host(tech_hosts, tok, h)
        if cur["powered_by"]:
            for part in re.split(r"[,;/]+", cur["powered_by"]):
                _add_tech_host(tech_hosts, part, h)

    hs_list = sdeep.get("host_summaries") or []
    for hs in hs_list:
        if not isinstance(hs, dict):
            continue
        _upsert_host(
            hs.get("host") or "",
            domain=str(hs.get("domain") or ""),
            hosting=str(hs.get("hosting") or ""),
            server=str(hs.get("server") or ""),
            powered_by=str(hs.get("powered_by") or ""),
            http_status=int(hs.get("http_status") or 0),
            final_url=str(hs.get("final_url") or ""),
        )

    for dm in surf_doms:
        if not isinstance(dm, dict):
            continue
        _upsert_host(
            dm.get("domain") or "",
            domain=str(dm.get("domain") or ""),
            server=str(dm.get("server") or ""),
            http_status=int(dm.get("http_status") or 0),
            final_url=str(dm.get("final_url") or ""),
        )

    if deep_scans_dir and Path(deep_scans_dir).is_dir():
        for jp in sorted(Path(deep_scans_dir).glob("*.json")):
            try:
                rep = json.loads(jp.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(rep, dict):
                continue
            for hr in rep.get("hosts") or []:
                if not isinstance(hr, dict):
                    continue
                _upsert_host(
                    hr.get("host") or "",
                    domain=str(hr.get("domain") or rep.get("domain") or ""),
                    hosting=str(hr.get("hosting") or ""),
                    server=str(hr.get("server") or ""),
                    powered_by=str(hr.get("powered_by") or ""),
                    http_status=int(hr.get("http_status") or 0),
                    final_url=str(hr.get("final_url") or ""),
                    tech_stack=[str(x) for x in (hr.get("tech_stack") or [])],
                )

    fleet_by_tech: dict[str, list[dict]] = {}
    fleet_checked = False
    if fleet_catalog_path is not None:
        fleet_by_tech, fleet_checked = _scan_fleet_catalog(Path(fleet_catalog_path))

    local_by_tech: dict[str, list[str]] = {}
    local_checked = False
    if projects_root is not None:
        local_by_tech, local_checked = _scan_local_repos(Path(projects_root))

    wl_tech = sorted({canonical_tech(t) for t in (getattr(wl, "tech_stack", None) or []) if canonical_tech(t)})

    return {
        "total_live_hosts_checked": len(hs_list) if hs_list else sum(1 for m in host_meta.values() if m.get("http_status")),
        "live_hosts_by_tech": {k: sorted(v)[:20] for k, v in sorted(tech_hosts.items())},
        "host_meta": host_meta,
        "fleet_checked": fleet_checked,
        "fleet_services_by_tech": fleet_by_tech,
        "local_repos_checked": local_checked,
        "local_repos_by_tech": local_by_tech,
        "watchlist_tech": wl_tech,
    }


def empty_universe_context() -> dict:
    """Return a uniform non-null empty universe_context dict."""
    return {
        "exposure_status": "direct_asset",
        "where_da": "",
        "where_en": "",
        "what_it_means_da": "",
        "what_it_means_en": "",
        "next_step_da": "",
        "next_step_en": "",
        "matched_live_hosts": [],
        "matched_repos": [],
        "hosting": "",
        "owner_label": "",
    }


def _extract_stack_tokens(finding: dict, wl_tech: list[str]) -> list[str]:
    detail = str(finding.get("detail") or "")
    title = str(finding.get("title") or "")
    ev_lines = [str(x) for x in (finding.get("evidence") or []) if str(x).strip()]
    found: list[str] = []

    def _add_list(raw: str) -> None:
        for part in re.split(r"[,;/\s]+", raw):
            tk = canonical_tech(part)
            if tk and tk != "-" and tk not in found:
                found.append(tk)

    for m in re.finditer(r"Stack-match:\s*([^·|\n]+)", detail, re.I):
        _add_list(m.group(1))
    for ev in ev_lines:
        for m in re.finditer(r"Matched stack:\s*([^·|\n]+)", ev, re.I):
            _add_list(m.group(1))
    for m in re.finditer(r"matcher stack\s*\(([^)]+)\)", title, re.I):
        _add_list(m.group(1))
    for m in re.finditer(r"\(([^)]+)\)\s*$", title):
        cand = canonical_tech(m.group(1))
        if cand in wl_tech and cand not in found:
            found.append(cand)
    if not found:
        hay = f"{title} {detail}".lower()
        for tk in wl_tech:
            if re.search(rf"(?<![a-z0-9]){re.escape(tk)}(?![a-z0-9])", hay):
                found.append(tk)
    return found[:5]


def _extract_host_from_finding(finding: dict, wl_domains: list[str]) -> str:
    ev_all = " ".join(str(x) for x in (finding.get("evidence") or []))
    pivot = str(finding.get("pivot_from") or "")
    title = str(finding.get("title") or "")
    eid = str(finding.get("entity_id") or "")
    for src in (pivot, title, ev_all):
        for m in DOMAIN_RE.finditer(src):
            cand = m.group(1).lower().rstrip(".")
            if any(cand == d or cand.endswith("." + d) for d in wl_domains):
                return cand
    if eid.startswith("domain:"):
        return eid.split(":", 1)[1].lower().rstrip(".")
    return ""


def _owner_label_for(finding: dict, graph: Any) -> str:
    eid = str(finding.get("entity_id") or "")
    ent = (getattr(graph, "entities", {}) or {}).get(eid)
    if ent is None:
        return eid
    if ent.type in ("company", "person"):
        return str(ent.display_label or ent.label)
    for rid in getattr(ent, "links", []) or []:
        rent = graph.entities.get(rid)
        if rent and rent.type == "company":
            return str(rent.display_label or rent.label)
    for rid in getattr(ent, "links", []) or []:
        rent = graph.entities.get(rid)
        if rent and rent.type == "person":
            return str(rent.display_label or rent.label)
    return str(ent.display_label or ent.label)


def _lookup_hosting(host: str, inventory: dict) -> str:
    hmeta = inventory.get("host_meta") or {}
    if host in hmeta:
        hm = hmeta[host]
        return str(hm.get("hosting") or hm.get("server") or "").strip()
    if f"www.{host}" in hmeta:
        hm = hmeta[f"www.{host}"]
        return str(hm.get("hosting") or hm.get("server") or "").strip()
    return ""


def enrich_finding_context(
    finding: dict,
    inventory: dict,
    graph: Any,
    wl: Any,
) -> tuple[dict, bool]:
    """Attach concrete 'where in your universe' context to a finding.

    Returns (context_dict, downgrade_unverified_stack).
    """
    kind = str(finding.get("kind") or "")
    title = str(finding.get("title") or "")
    detail = str(finding.get("detail") or "")
    wl_domains = [str(d).lower().rstrip(".") for d in (getattr(wl, "domains", None) or [])]
    wl_tech = list(inventory.get("watchlist_tech") or [])
    owner = _owner_label_for(finding, graph)
    total_hosts = int(inventory.get("total_live_hosts_checked") or 0)

    # 1. Stack / Advisory / KEV findings -> check real live hosts, fleet services, local repos
    if kind in STACK_KINDS:
        techs = _extract_stack_tokens(finding, wl_tech)
        tech_label = ", ".join(techs) or "stack"
        live_by_tech = inventory.get("live_hosts_by_tech") or {}
        fleet_by_tech = inventory.get("fleet_services_by_tech") or {}
        local_by_tech = inventory.get("local_repos_by_tech") or {}

        matched_hosts: list[str] = []
        matched_fleet: list[dict] = []
        matched_local: list[str] = []
        for tk in techs:
            for h in live_by_tech.get(tk) or []:
                if h not in matched_hosts:
                    matched_hosts.append(h)
            for fs in fleet_by_tech.get(tk) or []:
                if fs not in matched_fleet:
                    matched_fleet.append(fs)
            for lr in local_by_tech.get(tk) or []:
                if lr not in matched_local:
                    matched_local.append(lr)

        matched_repos = [
            f"{fs['repo']} (fleet:{fs['status']})" for fs in matched_fleet[:6]
        ] + matched_local[:6]

        if matched_hosts or matched_fleet:
            where_parts = []
            if matched_hosts:
                where_parts.append(f"live hosts: {', '.join(matched_hosts[:4])}")
            if matched_fleet:
                where_parts.append(f"fleet: {', '.join(fs['repo'] for fs in matched_fleet[:4])}")
            where_str = " · ".join(where_parts)
            return ({
                "exposure_status": "confirmed_live",
                "where_da": f"Bekræftet brug af `{tech_label}` i dit live miljø ({where_str}).",
                "where_en": f"Confirmed usage of `{tech_label}` in your live environment ({where_str}).",
                "what_it_means_da": f"Denne sårbarhed matcher faktisk teknologi observeret på dine aktive hosts/services under {owner}.",
                "what_it_means_en": f"This advisory matches technology actually observed on active hosts/services under {owner}.",
                "next_step_da": f"Tjek versionen af `{tech_label}` på {matched_hosts[0] if matched_hosts else matched_fleet[0]['repo']} og opdatér hvis sårbar.",
                "next_step_en": f"Verify the `{tech_label}` version on {matched_hosts[0] if matched_hosts else matched_fleet[0]['repo']} and patch if affected.",
                "matched_live_hosts": matched_hosts[:10],
                "matched_repos": matched_repos[:10],
                "hosting": _lookup_hosting(matched_hosts[0], inventory) if matched_hosts else "",
                "owner_label": owner,
            }, False)

        fleet_note_da = " og 0 live services i fleet" if inventory.get("fleet_checked") else ""
        fleet_note_en = " and 0 live services in fleet" if inventory.get("fleet_checked") else ""
        downgrade = total_hosts > 0

        if matched_local:
            repo_txt = ", ".join(matched_local[:4])
            return ({
                "exposure_status": "local_repo_only",
                "where_da": f"0 af {total_hosts} live hosts{fleet_note_da} kører `{tech_label}`. Kun fundet lokalt i {repo_txt} + deklareret i config/watchlist.yaml.",
                "where_en": f"0 of {total_hosts} live hosts{fleet_note_en} run `{tech_label}`. Found only locally in {repo_txt} + declared in config/watchlist.yaml.",
                "what_it_means_da": f"Lav aktuel risiko på din offentlige angrebsflade. Advarslen udløses fordi `{tech_label}` er deklareret på watchlisten ({owner}) og nævnt i lokal compose/manifest — ikke fordi dine live Vercel/Framer/Sliplane-hosts eksponerer det.",
                "what_it_means_en": f"Low current risk on your public attack surface. Triggered because `{tech_label}` is declared on your watchlist ({owner}) and appears in local compose/manifest files — not observed on your live Vercel/Framer/Sliplane hosts.",
                "next_step_da": f"Verificér om du selvhoster {matched_local[0].split(' ', 1)[0]} med `{tech_label}` offentligt. Hvis ikke, kan `{tech_label}` fjernes fra config/watchlist.yaml eller undertrykkes.",
                "next_step_en": f"Check whether you publicly self-host {matched_local[0].split(' ', 1)[0]} with `{tech_label}`. If not, remove `{tech_label}` from config/watchlist.yaml or suppress this alert.",
                "matched_live_hosts": [],
                "matched_repos": matched_local[:10],
                "hosting": "",
                "owner_label": owner,
            }, downgrade)

        return ({
            "exposure_status": "unverified_watchlist_only",
            "where_da": f"0 af {total_hosts} live hosts{fleet_note_da} og ingen skannede repos kører `{tech_label}` — fundet udløstes kun fordi `{tech_label}` står i config/watchlist.yaml.",
            "where_en": f"0 of {total_hosts} live hosts{fleet_note_en} and no scanned repos run `{tech_label}` — triggered solely because `{tech_label}` is listed in config/watchlist.yaml.",
            "what_it_means_da": f"Sandsynligvis støj i din nuværende drift. Dine offentlige hosts er primært hosted på Vercel, Framer, Cloudflare og Sliplane uden observeret `{tech_label}`.",
            "what_it_means_en": f"Likely noise for your current setup. Your public hosts run primarily on Vercel, Framer, Cloudflare, and Sliplane with no observed `{tech_label}`.",
            "next_step_da": f"Bekræft at du ikke selvhoster `{tech_label}` på en ekstern server, og fjern evt. `{tech_label}` fra tech_stack i config/watchlist.yaml.",
            "next_step_en": f"Confirm you do not self-host `{tech_label}` on an external server, and consider removing `{tech_label}` from tech_stack in config/watchlist.yaml.",
            "matched_live_hosts": [],
            "matched_repos": [],
            "hosting": "",
            "owner_label": owner,
        }, downgrade)

    # 2. Direct domain / host / deep-scan findings
    if kind in DIRECT_HOST_KINDS:
        host = _extract_host_from_finding(finding, wl_domains)
        hosting = _lookup_hosting(host, inventory) if host else ""
        host_txt = host or str(finding.get("entity_id") or "")
        plat_da = f" (hosted på {hosting})" if hosting else ""
        plat_en = f" (hosted on {hosting})" if hosting else ""

        if kind == "private_ip_dns_leak":
            mean_da = f"Offentlig DNS eksponerer en intern privat IP-adresse på {host_txt}. Ikke direkte nåbar udefra, men afslører intern netværkstopologi."
            mean_en = f"Public DNS exposes a private RFC1918 IP address on {host_txt}. Not directly reachable from the internet, but reveals internal network topology."
            nxt_da = f"Fjern den offentlige A-record for {host_txt} eller flyt den til intern split-horizon DNS."
            nxt_en = f"Remove the public A record for {host_txt} or move it to internal split-horizon DNS."
        elif kind == "csp_weak_or_missing":
            mean_da = f"Websitet på {host_txt}{plat_da} mangler eller har en svag Content-Security-Policy, hvilket øger konsekvensen ved evt. XSS/script-injection."
            mean_en = f"The site at {host_txt}{plat_en} has a missing or weak Content-Security-Policy, increasing impact if XSS or script injection occurs."
            nxt_da = f"Tilføj en streng Content-Security-Policy header i {hosting or 'hosting-'}opsætningen for {host_txt}."
            nxt_en = f"Add a strict Content-Security-Policy header in {hosting or 'hosting'} settings for {host_txt}."
        elif kind in ("dmarc_policy_none", "dmarc_policy_quarantine", "missing_dmarc", "missing_spf", "spf_permerror", "weak_dkim"):
            mean_da = f"E-mail-sikkerheden på domænet {host_txt} ({owner}) er ikke fuldt strammet, hvilket påvirker risikoen for spoofing/phishing i domænets navn."
            mean_en = f"Email authentication on {host_txt} ({owner}) is not fully enforced, affecting spoofing/phishing risk in your domain's name."
            nxt_da = f"Opdatér DNS-recorden for {host_txt} efter tjeklisten under Anbefalet rettelse nedenfor."
            nxt_en = f"Update the DNS record for {host_txt} using the Recommended Fix checklist below."
        elif kind == "exposed_sensitive_file":
            mean_da = f"En valideret følsom fil eller konfigurationssti svarer HTTP 200 direkte på {host_txt}{plat_da}."
            mean_en = f"A validated sensitive file or configuration path responds HTTP 200 directly on {host_txt}{plat_en}."
            nxt_da = f"Blokér stien øjeblikkeligt på {host_txt} og rotér evt. eksponerede hemmeligheder."
            nxt_en = f"Block the path immediately on {host_txt} and rotate any exposed secrets."
        elif kind == "dk_dns_regression":
            mean_da = f"Historisk .dk zone-scan (tredjepart: dhd.dk) viser en sikkerhedsregression i DNS/mail-opsætningen for {host_txt}."
            mean_en = f"Historical .dk zone scan (third-party: dhd.dk) detected a DNS/mail security regression on {host_txt}."
            nxt_da = f"Verificér ændringen direkte mod DNS (dig) og gendan DNSSEC/DMARC/MX/NS hvis uventet."
            nxt_en = f"Verify the change directly via DNS (dig) and restore DNSSEC/DMARC/MX/NS if unexpected."
        else:
            mean_da = f"Direkte observation på dit eget aktiv {host_txt}{plat_da} under {owner}."
            mean_en = f"Direct observation on your own asset {host_txt}{plat_en} under {owner}."
            nxt_da = f"Gennemgå evidens og anbefalet rettelse for {host_txt} nedenfor."
            nxt_en = f"Review the technical evidence and recommended fix for {host_txt} below."

        return ({
            "exposure_status": "direct_asset",
            "where_da": f"Direkte på {host_txt}{plat_da} · ejer: {owner}.",
            "where_en": f"Directly on {host_txt}{plat_en} · owner: {owner}.",
            "what_it_means_da": mean_da,
            "what_it_means_en": mean_en,
            "next_step_da": nxt_da,
            "next_step_en": nxt_en,
            "matched_live_hosts": [host] if host else [],
            "matched_repos": [],
            "hosting": hosting,
            "owner_label": owner,
        }, False)

    # 3. Lookalike & external brand findings
    if kind in BRAND_KINDS:
        if kind == "nordic_incident_hit":
            return ({
                "exposure_status": "brand_external",
                "where_da": f"Offentlig nordisk hændelsesrapport (FM CyberSecurity, CC BY 4.0) matcher watchlist under {owner}.",
                "where_en": f"Public Nordic incident dataset (FM CyberSecurity, CC BY 4.0) matches watchlist under {owner}.",
                "what_it_means_da": "Et offentligt omtalt nordisk cyberangreb/datalæk nævner dit selskabsnavn eller domæne — kan være direkte eller navnesammenfald.",
                "what_it_means_en": "A publicly reported Nordic cyber incident mentions your company name or domain — could be direct or a name collision.",
                "next_step_da": "Åbn kildelinket og bekræft om hændelsen faktisk vedrører dit selskab.",
                "next_step_en": "Open the cited source link and confirm whether the incident actually involves your company.",
                "matched_live_hosts": [],
                "matched_repos": [],
                "hosting": "",
                "owner_label": owner,
            }, False)
        has_mx = "aktiv mx" in title.lower() or "aktiv mx" in detail.lower()
        return ({
            "exposure_status": "brand_external",
            "where_da": f"Eksternt tredjeparts-domæne/omtale, der ligner dit brand under {owner} (ikke hostet på din infrastruktur).",
            "where_en": f"External third-party domain or mention imitating your brand under {owner} (not hosted on your infrastructure).",
            "what_it_means_da": (
                "Domænet har aktiv MX og kan bruges til at modtage/sende phishing-mails, der udgiver sig for at være jer."
                if has_mx
                else "Ingen aktiv mailserver (MX) eller direkte adgang til jeres systemer — typisk parkeret domæne til monitorering."
            ),
            "what_it_means_en": (
                "The domain has active MX records and could be used for brand-impersonating phishing email."
                if has_mx
                else "No active mail server (MX) or access to your systems — typically a parked lookalike for monitoring."
            ),
            "next_step_da": "Tjek ejerskab hos registrar. Ved misbrug: indberet takedown/abuse og blokér domænet i mailfilter." if has_mx else "Markér som falsk positiv/overvåget hvis parkeret og ufarlig.",
            "next_step_en": "Verify ownership at the registrar. If abusive, report takedown and block it in your email gateway." if has_mx else "Suppress as baseline/monitored if parked and benign.",
            "matched_live_hosts": [],
            "matched_repos": [],
            "hosting": "",
            "owner_label": owner,
        }, False)

    # 4. GitHub posture findings
    if kind in GITHUB_KINDS:
        rm = REPO_RE.search(f"{title} {detail}")
        repo_name = rm.group(1) if rm else ""
        return ({
            "exposure_status": "direct_asset",
            "where_da": f"Offentligt GitHub-repo: {repo_name or owner}.",
            "where_en": f"Public GitHub repository: {repo_name or owner}.",
            "what_it_means_da": (
                "En mulig hemmelighed er committet til et offentligt repo og skal betragtes som kompromitteret."
                if kind == "github_secret_leak"
                else "Hygiejne-/supply-chain-fund i et offentligt GitHub-repo, ikke en direkte lækket nøgle."
            ),
            "what_it_means_en": (
                "A potential secret was committed to a public repo and should be treated as compromised."
                if kind == "github_secret_leak"
                else "Hygiene / supply-chain posture finding in a public GitHub repo, not a leaked credential."
            ),
            "next_step_da": f"Åbn {repo_name} på GitHub og rotér nøglen / stram repo-indstillingerne." if repo_name else "Gennemgå repo-indstillinger på GitHub.",
            "next_step_en": f"Open {repo_name} on GitHub and rotate the key / tighten repository settings." if repo_name else "Review repository settings on GitHub.",
            "matched_live_hosts": [],
            "matched_repos": [repo_name] if repo_name else [],
            "hosting": "GitHub",
            "owner_label": owner,
        }, False)

    # 4b. Infected machines, network C2 & local endpoint posture
    if kind in ENDPOINT_NETWORK_KINDS:
        is_local = kind != "network_c2_ip_hit"
        return ({
            "exposure_status": "direct_asset",
            "where_da": f"Lokal arbejdsstation ({owner})." if is_local else f"Netværks- eller host-IP tilknyttet {owner}.",
            "where_en": f"Local workstation ({owner})." if is_local else f"Network or host IP associated with {owner}.",
            "what_it_means_da": detail or title,
            "what_it_means_en": detail or title,
            "next_step_da": (
                "Isolér straks forbindelsen/LaunchAgenten, scan enheden og rotér aktive sessioner/kodeord."
                if kind in ("network_c2_ip_hit", "endpoint_c2_connection", "endpoint_suspicious_persistence")
                else "Slå den manglende macOS-sikkerhedskontrol til i Systemindstillinger."
            ),
            "next_step_en": (
                "Isolate the connection/LaunchAgent immediately, inspect the host, and rotate active sessions/passwords."
                if kind in ("network_c2_ip_hit", "endpoint_c2_connection", "endpoint_suspicious_persistence")
                else "Enable the missing macOS security control in System Settings."
            ),
            "matched_live_hosts": [],
            "matched_repos": [],
            "hosting": "Local macOS" if is_local else "Network IP",
            "owner_label": owner,
        }, False)

    # 4c. Exact lockfile SBOM / dependency CVE findings
    if kind in SBOM_KINDS:
        ev = [str(x) for x in (finding.get("evidence") or [])]
        lock_line = next((x.split(":", 1)[1].strip() for x in ev if x.startswith("Lockfile:")), "")
        fix_line = next((x.split(":", 1)[1].strip() for x in ev if x.startswith("Fixed in:")), "")
        repo_names = [p.strip().split("/", 1)[0] for p in lock_line.split(",") if p.strip()]
        return ({
            "exposure_status": "direct_asset",
            "where_da": f"Konkret lockfile i dit repo: {lock_line or title}." ,
            "where_en": f"Exact dependency lockfile in your repo: {lock_line or title}.",
            "what_it_means_da": f"Verificeret via OSV.dev mod den faktiske låste pakkeversion i dit repo (ikke et bredt watchlist-gæt). Fixed i: {fix_line or 'se advisory'}.",
            "what_it_means_en": f"Verified via OSV.dev against the exact pinned package version in your repo (not a broad watchlist guess). Fixed in: {fix_line or 'see advisory'}.",
            "next_step_da": f"Opgradér pakken til {fix_line} og opdatér lockfilen." if fix_line and fix_line != "check advisory" else "Gennemgå advisory og opgradér pakken i lockfilen.",
            "next_step_en": f"Upgrade the package to {fix_line} and regenerate the lockfile." if fix_line and fix_line != "check advisory" else "Review the advisory and upgrade the package in the lockfile.",
            "matched_live_hosts": [],
            "matched_repos": repo_names[:6],
            "hosting": "Repository lockfile",
            "owner_label": owner,
        }, False)

    # 5. Identity / breach / Telegram
    if kind in IDENTITY_KINDS:
        return ({
            "exposure_status": "identity_exposure",
            "where_da": f"Knyttet til identitet/konto under {owner}.",
            "where_en": f"Linked to an identity/account under {owner}.",
            "what_it_means_da": f"Eksponerings- eller omtalesignal for {owner} (ekstern kilde: {finding.get('source_repo') or '-'}).",
            "what_it_means_en": f"Exposure or mention signal affecting {owner} (source: {finding.get('source_repo') or '-'}).",
            "next_step_da": "Bekræft at MFA/passkey er slået til og undgå genbrug af adgangskoder.",
            "next_step_en": "Verify MFA/passkey is enabled and passwords are unique.",
            "matched_live_hosts": [],
            "matched_repos": [],
            "hosting": "",
            "owner_label": owner,
        }, False)

    # Default fallback
    return ({
        "exposure_status": "direct_asset",
        "where_da": f"Tilordnet {owner} (kilde: {finding.get('source_repo') or '-'}).",
        "where_en": f"Attributed to {owner} (source: {finding.get('source_repo') or '-'}).",
        "what_it_means_da": detail or title,
        "what_it_means_en": detail or title,
        "next_step_da": "Gennemgå detaljerne og vurder relevans.",
        "next_step_en": "Review details and assess relevance.",
        "matched_live_hosts": [],
        "matched_repos": [],
        "hosting": "",
        "owner_label": owner,
    }, False)
