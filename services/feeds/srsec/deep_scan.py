"""On-demand Deep Subdomain & Website Scanner (passive/read-only, stdlib only).

Designed strictly for watchlisted domains and their verified subdomains:
- Multi-source subdomain discovery (crt.sh + cached HackerTarget + DoH wordlist w/ wildcard
  detection + optional local subfinder CLI).
- Strict SSRF guard: never HTTP-crawls hosts resolving to private, loopback, link-local,
  or reserved IP addresses.
- Same-domain website crawling (/robots.txt, /sitemap.xml incl. sitemapindex, internal links)
  capped by max_pages, max_js, and a soft time budget.
- CSP directive quality grading, security headers, cookies, forms, mixed content, and
  passive technology fingerprinting.
- Deep JS bundle inspection: API routes, backend URLs, verified .js.map source maps (HEAD),
  third-party scripts/SRI, masked secret scan, and passive Supabase /rest/v1/ OpenAPI table
  exposure check (never persists or prints keys; never queries table rows).
- Soft-404-guarded sensitive path & /.well-known/ metadata probes.

Usage:
  uv run python services/feeds/srsec/deep_scan.py --domain example.com --out out/deep_scans/example.com.json
"""

from __future__ import annotations

import argparse
import base64
import html as html_mod
import json
import re
import sys
import time
import urllib.parse
import xml.etree.ElementTree as ET
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

if __package__ in (None, ""):
    _here = str(Path(__file__).resolve().parent)
    sys.path = [p for p in sys.path if p != _here]
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from srsec import surface_deep, surface_monitor  # noqa: E402

SKIP_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".avif",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".pdf", ".zip", ".gz", ".tar", ".mp4", ".mp3", ".webm", ".css",
)

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
HREF_RE = re.compile(r"""<a\b[^>]*\bhref\s*=\s*["']([^"'#]+)["']""", re.IGNORECASE)
FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)
ATTR_ACTION_RE = re.compile(r"""\baction\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
PASS_INPUT_RE = re.compile(r"""<input\b[^>]*\btype\s*=\s*["']?password["']?""", re.IGNORECASE)
MIXED_RE = re.compile(r"""\b(?:src|href|action)\s*=\s*["'](http://[^"']+)["']""", re.IGNORECASE)
SCRIPT_TAG_RE = re.compile(r"<script\b([^>]*)>", re.IGNORECASE | re.DOTALL)
ATTR_SRC_RE = re.compile(r"""\bsrc\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
ATTR_INTEGRITY_RE = re.compile(r"""\bintegrity\s*=\s*["'][^"']+["']""", re.IGNORECASE)
SOURCEMAP_URL_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"<>]+)", re.IGNORECASE)
SITEMAP_DIR_RE = re.compile(r"^\s*sitemap\s*:\s*(\S+)", re.IGNORECASE | re.MULTILINE)
ENV_LINE_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,48}=[^\r\n]*$", re.MULTILINE)

API_ROUTE_RE = re.compile(
    r"""["'`](\/(?:api|v[1-9]|graphql|trpc)(?:\/[A-Za-z0-9._\-{}:[\]]+)*)["'`]"""
)
BACKEND_URL_RE = re.compile(
    r"""https://[a-z0-9.-]+\.(?:supabase\.co|sliplane\.app|vercel\.app|workers\.dev|amazonaws\.com|azurewebsites\.net)(?::\d+)?(?:/[A-Za-z0-9._\-/]*)?""",
    re.IGNORECASE,
)
SUPABASE_URL_RE = re.compile(r"""https://([a-z0-9-]{6,40}\.supabase\.co)""", re.IGNORECASE)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")

SENSITIVE_PROBES: tuple[str, ...] = (
    "/.env",
    "/.git/HEAD",
    "/.DS_Store",
    "/metrics",
    "/actuator/health",
    "/openapi.json",
    "/swagger.json",
    "/api/openapi.json",
    "/graphql",
)
WELL_KNOWN_PROBES: tuple[str, ...] = (
    "/.well-known/security.txt",
    "/.well-known/openid-configuration",
    "/.well-known/mcp.json",
    "/.well-known/oauth-authorization-server",
)
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _host_of(url: str) -> str:
    return (urllib.parse.urlparse(url).hostname or "").lower().rstrip(".")


def _in_domain(host: str, domain: str) -> bool:
    return surface_deep._in_domain(host, domain)


def _decode_jwt_payload(token: str) -> dict:
    parts = token.split(".")
    if len(parts) != 3:
        return {}
    pad = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode(pad.encode("ascii"))
        obj = json.loads(raw.decode("utf-8", errors="ignore"))
        return obj if isinstance(obj, dict) else {}
    except (ValueError, TypeError):
        return {}


def _clean_page_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    return urllib.parse.urlunparse((parsed.scheme, parsed.netloc.lower(), parsed.path or "/", "", "", ""))


def _is_skippable_asset(url: str) -> bool:
    path = urllib.parse.urlparse(url).path.lower()
    return any(path.endswith(ext) for ext in SKIP_EXTENSIONS)


def _extract_title(html_text: str) -> str:
    m = TITLE_RE.search(html_text or "")
    if not m:
        return ""
    txt = re.sub(r"\s+", " ", html_mod.unescape(m.group(1))).strip()
    return txt[:120]


def analyze_csp(csp: str) -> dict:
    """Parse Content-Security-Policy and grade directive strictness."""
    raw = str(csp or "").strip()
    if not raw:
        return {"grade": "missing", "raw": "", "issues": ["missing_csp"]}

    directives: dict[str, list[str]] = {}
    for part in raw.split(";"):
        toks = [t.strip() for t in part.strip().split() if t.strip()]
        if not toks:
            continue
        directives[toks[0].lower()] = [t.lower() for t in toks[1:]]

    issues: list[str] = []
    script_src = directives.get("script-src") or directives.get("default-src") or []
    if not script_src:
        issues.append("missing_script_src")
    else:
        if "'unsafe-inline'" in script_src and not any(t.startswith(("'nonce-", "'sha")) for t in script_src):
            issues.append("script_unsafe_inline")
        if "'unsafe-eval'" in script_src:
            issues.append("script_unsafe_eval")
        if "*" in script_src or "https:" in script_src or "http:" in script_src:
            issues.append("script_wildcard")
    if "frame-ancestors" not in directives:
        issues.append("missing_frame_ancestors")
    if "object-src" not in directives and "'none'" not in (directives.get("default-src") or []):
        issues.append("missing_object_src")

    if any(i in issues for i in ("script_unsafe_inline", "script_unsafe_eval", "script_wildcard", "missing_script_src")):
        grade = "weak"
    elif issues:
        grade = "moderate"
    else:
        grade = "strong"
    return {"grade": grade, "raw": raw[:400], "issues": issues}


def fingerprint_tech(headers: dict, html_text: str, script_urls: list[str]) -> list[str]:
    """Passively fingerprint frameworks, hosting platforms, CDNs, and trackers."""
    tech: list[str] = []
    seen: set[str] = set()

    def _add(name: str) -> None:
        if name not in seen:
            seen.add(name)
            tech.append(name)

    h = {str(k).lower(): str(v).lower() for k, v in (headers or {}).items()}
    html_low = (html_text or "").lower()
    scripts_low = " ".join(script_urls or []).lower()
    combined = f"{html_low} {scripts_low}"

    if "x-vercel-id" in h or "vercel" in h.get("server", ""):
        _add("Vercel")
    if "cf-ray" in h or "cloudflare" in h.get("server", ""):
        _add("Cloudflare")
    if "next" in h.get("x-powered-by", "") or "__next_data__" in html_low or "/_next/" in combined:
        _add("Next.js")
    if "react" in combined and "Next.js" not in seen:
        _add("React")
    if "framer" in h.get("server", "") or "framerusercontent.com" in combined or "data-framer" in html_low:
        _add("Framer")
    if "sliplane" in h.get("server", ""):
        _add("Sliplane")
    if "supabase.co" in combined:
        _add("Supabase")
    if "payload" in h.get("x-powered-by", "") or "/api/payload" in combined:
        _add("Payload CMS")
    if "tailwind" in combined or "__tw" in html_low:
        _add("Tailwind CSS")
    if "googletagmanager.com" in combined or "gtag(" in html_low:
        _add("Google Tag Manager / GA4")
    if "posthog.com" in combined or "posthog" in scripts_low:
        _add("PostHog")
    if "plausible.io" in combined:
        _add("Plausible")
    if "sentry.io" in combined or "sentry-cdn.com" in combined:
        _add("Sentry")
    if "js.stripe.com" in combined:
        _add("Stripe.js")
    if "intercom" in scripts_low or "widget.intercom.io" in combined:
        _add("Intercom")
    if "client.crisp.chat" in combined:
        _add("Crisp")
    if "hs-scripts.com" in combined or "hubspot" in scripts_low:
        _add("HubSpot")
    if "clarity.ms" in combined:
        _add("Microsoft Clarity")
    if "challenges.cloudflare.com" in combined:
        _add("Cloudflare Turnstile")
    return tech


def parse_sitemap_xml(xml_text: str) -> tuple[list[str], list[str]]:
    """Parse sitemap XML. Returns (page_urls, child_sitemap_urls)."""
    pages: list[str] = []
    children: list[str] = []
    if not xml_text or "<" not in xml_text:
        return pages, children
    try:
        root = ET.fromstring(xml_text.strip())
    except ET.ParseError:
        return pages, children
    root_tag = root.tag.rsplit("}", 1)[-1].lower()
    if root_tag == "sitemapindex":
        for elem in root.iter():
            if elem.tag.rsplit("}", 1)[-1].lower() == "loc" and elem.text:
                children.append(elem.text.strip())
    elif root_tag == "urlset":
        for elem in root.iter():
            if elem.tag.rsplit("}", 1)[-1].lower() == "loc" and elem.text:
                pages.append(elem.text.strip())
    return pages, children


def _extract_scripts_info(html_text: str, base_url: str, domain: str) -> tuple[list[str], list[dict]]:
    same_js: list[str] = []
    same_seen: set[str] = set()
    third_party: list[dict] = []
    tp_seen: set[str] = set()

    for m in SCRIPT_TAG_RE.finditer(html_text or ""):
        attrs = m.group(1) or ""
        sm = ATTR_SRC_RE.search(attrs)
        if not sm:
            continue
        src = sm.group(1).strip()
        if not src or src.startswith(("data:", "javascript:")):
            continue
        full = urllib.parse.urljoin(base_url, src)
        shost = _host_of(full)
        if not shost:
            continue
        if _in_domain(shost, domain):
            if full not in same_seen:
                same_seen.add(full)
                same_js.append(full)
        else:
            has_sri = bool(ATTR_INTEGRITY_RE.search(attrs))
            key = shost
            if key not in tp_seen:
                tp_seen.add(key)
                third_party.append({"host": shost, "has_sri": has_sri, "src_sample": full[:120]})
    return same_js, third_party


def _extract_page_signals(html_text: str, page_url: str) -> dict:
    forms_count = 0
    has_pw = False
    insecure_actions: list[str] = []
    for m in FORM_RE.finditer(html_text or ""):
        forms_count += 1
        fattrs = m.group(1) or ""
        fbody = m.group(2) or ""
        if PASS_INPUT_RE.search(fbody):
            has_pw = True
        am = ATTR_ACTION_RE.search(fattrs)
        if am:
            act = am.group(1).strip()
            if act.lower().startswith("http://"):
                insecure_actions.append(act[:120])

    mixed: list[str] = []
    if page_url.startswith("https://"):
        seen_m: set[str] = set()
        for m in MIXED_RE.finditer(html_text or ""):
            u = m.group(1)
            if u not in seen_m and not u.startswith(("http://www.w3.org/", "http://schema.org/")):
                seen_m.add(u)
                mixed.append(u[:120])
                if len(mixed) >= 8:
                    break

    return {
        "forms_count": forms_count,
        "has_password_form": has_pw,
        "insecure_form_actions": insecure_actions[:5],
        "mixed_content": mixed,
    }


def _extract_internal_links(html_text: str, page_url: str, target_host: str) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for m in HREF_RE.finditer(html_text or ""):
        raw = m.group(1).strip()
        if not raw or raw.startswith(("mailto:", "tel:", "javascript:", "data:")):
            continue
        full = urllib.parse.urljoin(page_url, raw)
        parsed = urllib.parse.urlparse(full)
        if parsed.scheme not in ("http", "https"):
            continue
        if (parsed.hostname or "").lower().rstrip(".") != target_host.lower().rstrip("."):
            continue
        if _is_skippable_asset(full):
            continue
        clean = _clean_page_url(full)
        if clean not in seen:
            seen.add(clean)
            out.append(clean)
    return out


def _matches_soft_404(resp: dict, baseline: dict | None) -> bool:
    if not baseline or not baseline.get("ok"):
        return False
    if int(resp.get("status") or 0) != int(baseline.get("status") or 0):
        return False
    b_body = str(baseline.get("body") or "")
    r_body = str(resp.get("body") or "")
    if not b_body:
        return False
    b_ct = str((baseline.get("headers") or {}).get("content-type") or "").split(";", 1)[0].strip().lower()
    r_ct = str((resp.get("headers") or {}).get("content-type") or "").split(";", 1)[0].strip().lower()
    if b_ct == r_ct and b_body[:240] == r_body[:240]:
        return True
    return False


def _validate_sensitive_hit(path: str, resp: dict, soft_404: dict | None) -> tuple[bool, str]:
    """Strictly validate sensitive/metadata probe responses to prevent SPA catch-all noise."""
    if not resp.get("ok") or int(resp.get("status") or 0) != 200:
        return False, ""
    if _matches_soft_404(resp, soft_404):
        return False, ""
    hdrs = resp.get("headers") or {}
    ctype = str(hdrs.get("content-type") or "").lower()
    body = str(resp.get("body") or "")
    stripped = body.lstrip()
    low = body[:4000].lower()

    if path == "/.env":
        if "text/html" in ctype or stripped.startswith(("<!doctype", "<html")):
            return False, ""
        kv_lines = ENV_LINE_RE.findall(body[:8000])
        if len(kv_lines) >= 2:
            # Never emit env values — only count keys.
            keys = [ln.split("=", 1)[0] for ln in kv_lines[:6]]
            return True, f"keys: {', '.join(keys)}"
        return False, ""

    if path == "/.git/HEAD":
        if "text/html" in ctype:
            return False, ""
        if stripped.startswith("ref: refs/"):
            return True, stripped.splitlines()[0][:80]
        return False, ""

    if path == "/.DS_Store":
        if "text/html" in ctype:
            return False, ""
        if stripped.startswith("\x00\x00\x00\x01Bud1") or body.startswith("Bud1"):
            return True, "binary DS_Store signature"
        return False, ""

    if path == "/metrics":
        if "text/html" in ctype:
            return False, ""
        if "# HELP " in body[:8000] or "# TYPE " in body[:8000]:
            return True, "Prometheus exposition format"
        return False, ""

    if path == "/actuator/health":
        if "json" in ctype and '"status"' in low:
            return True, "JSON health endpoint"
        return False, ""

    if path in ("/openapi.json", "/swagger.json", "/api/openapi.json"):
        if "text/html" in ctype:
            return False, ""
        if ("json" in ctype or stripped.startswith("{")) and ('"openapi"' in low or '"swagger"' in low):
            return True, "OpenAPI/Swagger schema"
        return False, ""

    if path == "/graphql":
        if "text/html" in ctype:
            return False, ""
        if "json" in ctype and ("graphql" in low or '"errors"' in low or '"data"' in low):
            return True, "GraphQL endpoint"
        return False, ""

    return False, ""


def _check_supabase_anon(
    supabase_url: str,
    anon_jwt: str,
    http_fn: Callable[..., dict],
) -> dict | None:
    """Single passive GET to /rest/v1/ OpenAPI schema. Never returns or stores the key."""
    base = supabase_url.rstrip("/")
    parsed = urllib.parse.urlparse(base)
    if parsed.scheme != "https" or not (parsed.hostname or "").lower().endswith(".supabase.co"):
        return None
    rest_url = f"{base}/rest/v1/"
    try:
        resp = http_fn(rest_url, method="GET", timeout=6, headers={"apikey": anon_jwt, "Accept": "application/openapi+json"})
    except TypeError:
        return None
    if not resp.get("ok") or int(resp.get("status") or 0) != 200:
        return None
    body = str(resp.get("body") or "")
    try:
        doc = json.loads(body)
    except ValueError:
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict):
        return None
    tables: list[str] = []
    for p in sorted(doc["paths"].keys()):
        ps = str(p).strip()
        if ps and ps != "/":
            tables.append(ps.lstrip("/"))
    if not tables:
        return None
    return {
        "project_host": parsed.hostname.lower(),
        "exposed_paths_count": len(tables),
        "tables": tables[:30],
    }


def _build_host_findings(host_report: dict, domain: str) -> list[dict]:
    findings: list[dict] = []
    host = host_report["host"]
    waf = host_report.get("waf_challenge") or ""
    is_waf_block = bool(waf) and int(host_report.get("http_status") or 0) in (403, 429)

    for s in host_report.get("client_secrets") or []:
        findings.append({
            "severity": "critical",
            "category": "threat",
            "kind": "client_js_secret",
            "host": host,
            "title": f"Mulig secret i client-side JS på {host} ({s['rule']})",
            "detail": f"Maskeret preview: {s['masked_preview']} · kilde: {s['script_url']}",
            "evidence": [f"Rule: {s['rule']}", f"Masked: {s['masked_preview']}", f"Source: {s['script_url']}"],
            "remediation": "Rotér nøglen med det samme og fjern hemmeligheden fra frontend-bundle (brug server-side env vars).",
            "verify_cmd": f"curl -sL {s['script_url']} | grep -c '{s['masked_preview'].rstrip('*')}'",
        })

    for ef in host_report.get("exposed_files") or []:
        p = ef["path"]
        sev = "critical" if p in ("/.env", "/.git/HEAD") else "high" if p in ("/metrics", "/.DS_Store") else "medium"
        findings.append({
            "severity": sev,
            "category": "threat" if sev in ("critical", "high") else "hardening",
            "kind": "exposed_sensitive_file",
            "host": host,
            "title": f"Eksponeret sti på {host}: {p}",
            "detail": ef.get("evidence") or "Svarer HTTP 200 med valideret indhold",
            "evidence": [f"URL: https://{host}{p}", f"Status: 200", ef.get("evidence") or ""],
            "remediation": f"Blokér ekstern adgang til {p} i reverse proxy/hosting-config og rotér evt. eksponerede secrets.",
            "verify_cmd": f"curl -i -s https://{host}{p} | head -n 20",
        })

    for sm in host_report.get("verified_sourcemaps") or []:
        findings.append({
            "severity": "medium",
            "category": "hardening",
            "kind": "verified_sourcemap",
            "host": host,
            "title": f"Verificeret .js.map sourcemap tilgængelig på {host}",
            "detail": f"HEAD returnerede HTTP {sm.get('status')} på {sm['map_url']}",
            "evidence": [f"JS: {sm['js_url']}", f"Map: {sm['map_url']} (HTTP {sm.get('status')})"],
            "remediation": "Upload sourcemaps kun privat til fejlsporing (fx Sentry) og slå offentlig servering fra i build-config.",
            "verify_cmd": f"curl -I -s {sm['map_url']} | head -n 5",
        })

    for sb in host_report.get("supabase_anon_tables") or []:
        findings.append({
            "severity": "high",
            "category": "threat",
            "kind": "supabase_anon_openapi",
            "host": host,
            "title": f"Supabase OpenAPI viser {sb['exposed_paths_count']} tabeller/RPC'er for anon ({sb['project_host']})",
            "detail": "Tjek at Row Level Security (RLS) og GRANTs er stramme på alle tabeller: " + ", ".join(sb["tables"][:8]),
            "evidence": [f"Project: {sb['project_host']}", f"Paths ({sb['exposed_paths_count']}): {', '.join(sb['tables'][:15])}"],
            "remediation": "Gennemgå RLS-policies og revokér unødige anon-rettigheder i Supabase Postgres.",
            "verify_cmd": f"curl -sI https://{sb['project_host']}/rest/v1/ | head -n 5",
        })

    if not host_report.get("cors_ok", True):
        findings.append({
            "severity": "high",
            "category": "threat",
            "kind": "cors_misconfig",
            "host": host,
            "title": f"Usikker CORS (credentials + wildcard/reflekteret Origin) på {host}",
            "detail": "Tillader tværgående autentificerede forespørgsler fra fremmed Origin.",
            "evidence": [f"Host: {host}", "Access-Control-Allow-Credentials: true with arbitrary/wildcard Origin"],
            "remediation": "Begræns Access-Control-Allow-Origin til en eksplicit allowlist af egne domæner.",
            "verify_cmd": f"curl -sI -H 'Origin: https://evil.example.test' https://{host}/ | grep -i access-control",
        })

    for ti in host_report.get("tls_issues") or []:
        findings.append({
            "severity": "high",
            "category": "hardening",
            "kind": "tls_weak",
            "host": host,
            "title": f"TLS-problem på {host}",
            "detail": ti.get("issue", ""),
            "evidence": [f"Host: {host}", ti.get("issue", "")],
            "remediation": "Opdatér TLS-konfiguration til TLS 1.2/1.3 og forny certifikatet.",
            "verify_cmd": f"echo | openssl s_client -connect {host}:443 -servername {host} 2>/dev/null | openssl x509 -noout -dates -issuer",
        })

    if not is_waf_block:
        csp = host_report.get("csp") or {}
        if host_report.get("is_html") and int(host_report.get("http_status") or 0) == 200 and csp.get("grade") in ("missing", "weak"):
            findings.append({
                "severity": "medium" if csp.get("grade") == "missing" else "low",
                "category": "hardening",
                "kind": "csp_weak_or_missing",
                "host": host,
                "title": f"CSP er {csp.get('grade')} på {host}",
                "detail": "Fund: " + ", ".join(csp.get("issues") or []),
                "evidence": [f"Grade: {csp.get('grade')}", f"Issues: {', '.join(csp.get('issues') or [])}"],
                "remediation": "Indfør streng Content-Security-Policy uden 'unsafe-inline'/'unsafe-eval' og med frame-ancestors 'none'.",
                "verify_cmd": f"curl -sI -L https://{host}/ | grep -i content-security-policy",
            })

        cookies = host_report.get("insecure_cookies") or []
        if cookies:
            findings.append({
                "severity": "medium",
                "category": "hardening",
                "kind": "insecure_cookie",
                "host": host,
                "title": f"Usikre auth/session-cookies på {host}",
                "detail": f"Mangler Secure/HttpOnly: {', '.join(cookies[:6])}",
                "evidence": [f"Host: {host}", f"Cookies: {', '.join(cookies[:6])}"],
                "remediation": "Sæt Secure, HttpOnly og SameSite=Lax/Strict på alle sessions-/auth-cookies.",
                "verify_cmd": f"curl -sI -L https://{host}/ | grep -i set-cookie",
            })

        mixed = [u for p in (host_report.get("pages") or []) for u in (p.get("mixed_content") or [])]
        if mixed:
            uniq_m = list(dict.fromkeys(mixed))[:5]
            findings.append({
                "severity": "medium",
                "category": "hardening",
                "kind": "mixed_content",
                "host": host,
                "title": f"Mixed HTTP-indhold på HTTPS-sider ({host})",
                "detail": f"{len(uniq_m)} usikre http:// ressourcer fundet",
                "evidence": uniq_m,
                "remediation": "Skift alle http:// links/ressourcer og formular-actions til https://.",
                "verify_cmd": f"curl -sL https://{host}/ | grep -i 'http://' | head -n 10",
            })

    return findings


def crawl_host(
    host: str,
    domain: str,
    *,
    max_pages: int = 18,
    max_js: int = 18,
    time_budget: float = 35.0,
    http_fn: Callable[..., dict] | None = None,
    tls_fn: Callable[[str, str], tuple[list[dict], dict]] | None = None,
    doh_fn: Callable[[str, str], dict] | None = None,
) -> dict:
    """Deeply crawl a single public host (redirects, robots, sitemap, pages, JS, sensitive paths)."""
    t0 = time.monotonic()
    http_call = http_fn or surface_deep._default_http_get
    doh_call = doh_fn or surface_monitor.doh
    clean_host = host.strip().lower().rstrip(".")
    clean_dom = domain.strip().lower().rstrip(".")

    cnames, ips, _ = surface_deep._resolve_cname_a(clean_host, doh_call)
    is_private = surface_deep._has_private_ip(ips)
    if is_private:
        return {
            "host": clean_host,
            "domain": clean_dom,
            "blocked_private_ip": True,
            "ips": ips[:4],
            "cname": cnames[0] if cnames else "",
            "http_status": 0,
            "final_url": "",
            "redirect_chain": [],
            "waf_challenge": "",
            "is_html": False,
            "hosting": "",
            "server": "",
            "powered_by": "",
            "tech_stack": [],
            "tls": {"protocol": "", "cipher": "", "issuer": "", "days_left": None},
            "tls_issues": [],
            "cors_ok": True,
            "headers_present": [],
            "missing_headers": [],
            "csp": {"grade": "missing", "raw": "", "issues": []},
            "insecure_cookies": [],
            "robots_sensitive": [],
            "sitemaps_checked": [],
            "pages": [],
            "js_bundles_scanned": 0,
            "api_routes": [],
            "backend_urls": [],
            "verified_sourcemaps": [],
            "third_party_scripts": [],
            "client_secrets": [],
            "supabase_anon_tables": [],
            "exposed_files": [],
            "well_known": [],
            "findings": [{
                "severity": "medium",
                "category": "hardening",
                "kind": "private_ip_dns_leak",
                "host": clean_host,
                "title": f"Offentlig DNS peger {clean_host} på privat IP",
                "detail": f"A-records: {', '.join(ips[:4])} — ikke crawlet (SSRF-beskyttelse)",
                "evidence": [f"Host: {clean_host}", f"A: {', '.join(ips[:4])}"],
                "remediation": "Fjern interne RFC1918-adresser fra offentlig DNS eller flyt dem til split-horizon intern DNS.",
                "verify_cmd": f"dig +short A {clean_host}",
            }],
        }

    # Entry request following same-domain redirects (e.g. apex -> www, / -> /login)
    entry_url = f"https://{clean_host}/"
    entry_resp, final_url, redirect_chain = surface_deep._fetch_following_same_domain(
        entry_url, clean_dom, http_call, max_redirects=4, timeout=8,
    )
    active_host = _host_of(final_url) if _in_domain(_host_of(final_url), clean_dom) else clean_host
    active_origin = f"https://{active_host}"
    status = int(entry_resp.get("status") or 0) if entry_resp.get("ok") else 0
    hdrs = (entry_resp.get("headers") or {}) if entry_resp.get("ok") else {}
    body = str(entry_resp.get("body") or "") if entry_resp.get("ok") else ""
    ct = str(hdrs.get("content-type") or "").lower()
    is_html = "text/html" in ct or body.lstrip()[:60].lower().startswith(("<!doctype html", "<html"))
    waf_challenge = surface_deep._waf_challenge_from_headers(hdrs)
    is_waf_block = bool(waf_challenge) and status in (403, 429)
    is_external_redirect = (
        status in (301, 302, 303, 307, 308)
        and bool(final_url)
        and not _in_domain(_host_of(final_url), clean_dom)
    )

    server = str(hdrs.get("server") or "")
    powered = str(hdrs.get("x-powered-by") or "")
    hosting = surface_deep.infer_hosting(server, powered, cnames[0] if cnames else "", ips)

    # TLS inspection
    if tls_fn is not None:
        tls_issues, tls_info = tls_fn(clean_host, clean_dom)
    else:
        tls_issues, tls_info = surface_deep.tls_inspect_host(clean_host, clean_dom)

    # CORS check on active host
    cors_hit = surface_deep.check_cors(active_host, clean_dom, http_call) if entry_resp.get("ok") and not is_waf_block else None

    # Security headers & CSP analysis
    headers_present: list[str] = []
    missing_hdrs: list[str] = []
    if not is_waf_block and entry_resp.get("ok"):
        for key, hname in (
            ("hsts", "strict-transport-security"),
            ("csp", "content-security-policy"),
            ("xfo", "x-frame-options"),
            ("xcto", "x-content-type-options"),
            ("rp", "referrer-policy"),
            ("pp", "permissions-policy"),
        ):
            val = str(hdrs.get(hname) or "")
            if val and not (key == "hsts" and "max-age=0" in val.lower()):
                headers_present.append(key)
            elif key in ("hsts", "csp", "xfo", "xcto"):
                missing_hdrs.append(key)
    csp_info = analyze_csp(str(hdrs.get("content-security-policy") or "")) if not is_waf_block else {"grade": "unknown", "raw": "", "issues": []}

    # robots.txt & sitemap.xml discovery
    robots_sensitive: list[str] = []
    sitemap_urls: list[str] = []
    sitemaps_checked: list[str] = []
    seed_urls: list[str] = []

    if not is_waf_block and not is_external_redirect and entry_resp.get("ok") and (time.monotonic() - t0) < time_budget:
        rb = http_call(f"{active_origin}/robots.txt", method="GET", timeout=6)
        if rb.get("ok") and int(rb.get("status") or 0) == 200:
            rb_body = str(rb.get("body") or "")
            robots_sensitive = surface_deep.parse_robots_sensitive(rb_body)
            for sm in SITEMAP_DIR_RE.findall(rb_body):
                sm_url = urllib.parse.urljoin(active_origin, sm.strip())
                if _in_domain(_host_of(sm_url), clean_dom) and sm_url not in sitemap_urls:
                    sitemap_urls.append(sm_url)

        default_sm = f"{active_origin}/sitemap.xml"
        if default_sm not in sitemap_urls:
            sitemap_urls.append(default_sm)

        sm_queue = deque(sitemap_urls[:3])
        seen_sm: set[str] = set()
        child_followed = 0
        while sm_queue and len(seed_urls) < max_pages * 2 and (time.monotonic() - t0) < time_budget:
            sm_u = sm_queue.popleft()
            if sm_u in seen_sm:
                continue
            seen_sm.add(sm_u)
            sr = http_call(sm_u, method="GET", timeout=6)
            if not sr.get("ok") or int(sr.get("status") or 0) != 200:
                continue
            sitemaps_checked.append(sm_u)
            pgs, children = parse_sitemap_xml(str(sr.get("body") or ""))
            for p_u in pgs:
                if _host_of(p_u) == active_host and not _is_skippable_asset(p_u):
                    cp = _clean_page_url(p_u)
                    if cp not in seed_urls:
                        seed_urls.append(cp)
            for ch_u in children:
                if child_followed >= 2:
                    break
                if _in_domain(_host_of(ch_u), clean_dom) and ch_u not in seen_sm:
                    sm_queue.append(ch_u)
                    child_followed += 1

    # Crawl pages (entry page + sitemap URLs + internal links)
    pages: list[dict] = []
    visited: set[str] = set()
    insecure_cookies: set[str] = set()
    all_js_urls: list[str] = []
    js_seen: set[str] = set()
    tp_scripts: list[dict] = []
    tp_seen: set[str] = set()
    entry_html = body if is_html else ""

    def _process_page(url_str: str, resp_obj: dict) -> list[str]:
        p_status = int(resp_obj.get("status") or 0)
        p_hdrs = resp_obj.get("headers") or {}
        p_ct = str(p_hdrs.get("content-type") or "").split(";", 1)[0].strip().lower()
        p_body = str(resp_obj.get("body") or "")
        for ck in surface_deep._parse_set_cookies(resp_obj.get("headers_raw") or []):
            insecure_cookies.add(ck)
        p_is_html = "text/html" in p_ct or p_body.lstrip()[:60].lower().startswith(("<!doctype html", "<html"))
        sig = _extract_page_signals(p_body, url_str) if p_is_html else {
            "forms_count": 0, "has_password_form": False, "insecure_form_actions": [], "mixed_content": [],
        }
        pages.append({
            "url": url_str[:160],
            "status": p_status,
            "title": _extract_title(p_body) if p_is_html else "",
            "content_type": p_ct[:40],
            "forms_count": sig["forms_count"],
            "has_password_form": sig["has_password_form"],
            "insecure_form_actions": sig["insecure_form_actions"],
            "mixed_content": sig["mixed_content"],
        })
        if not p_is_html:
            return []
        s_js, s_tp = _extract_scripts_info(p_body, url_str, clean_dom)
        for ju in s_js:
            if ju not in js_seen:
                js_seen.add(ju)
                all_js_urls.append(ju)
        for tp in s_tp:
            if tp["host"] not in tp_seen:
                tp_seen.add(tp["host"])
                tp_scripts.append(tp)
        return _extract_internal_links(p_body, url_str, active_host)

    queue: deque[str] = deque()
    if entry_resp.get("ok") and not is_waf_block:
        clean_final = _clean_page_url(final_url)
        visited.add(clean_final)
        for lnk in _process_page(clean_final, entry_resp):
            if not is_external_redirect and lnk not in visited:
                queue.append(lnk)
        if not is_external_redirect:
            for su in seed_urls:
                if su not in visited:
                    queue.append(su)

    while not is_external_redirect and queue and len(pages) < max_pages and (time.monotonic() - t0) < time_budget:
        nxt = queue.popleft()
        if nxt in visited:
            continue
        visited.add(nxt)
        pr = http_call(nxt, method="GET", timeout=6)
        if not pr.get("ok"):
            continue
        for lnk in _process_page(nxt, pr):
            if lnk not in visited and len(queue) < max_pages * 3:
                queue.append(lnk)

    # Deep JS bundle analysis
    api_routes: set[str] = set()
    backend_urls: set[str] = set()
    client_secrets: list[dict] = []
    seen_secrets: set[tuple[str, str]] = set()
    verified_sourcemaps: list[dict] = []
    seen_maps: set[str] = set()
    supabase_candidates: dict[str, str] = {}  # url -> anon jwt

    def _scan_text_assets(text: str, src_url: str) -> None:
        for m in API_ROUTE_RE.finditer(text or ""):
            api_routes.add(m.group(1)[:120])
        for m in BACKEND_URL_RE.finditer(text or ""):
            backend_urls.add(m.group(0).rstrip(".,);\"'")[:140])
        for sec in surface_deep.scan_text_for_secrets(text or "", active_host, src_url):
            sk = (sec["rule"], sec["masked_preview"])
            if sk not in seen_secrets:
                seen_secrets.add(sk)
                client_secrets.append(sec)
        # Collect Supabase URL + anon JWT pair strictly in memory (never persisted).
        sb_hosts = [f"https://{m.group(1).lower()}" for m in SUPABASE_URL_RE.finditer(text or "")]
        if sb_hosts:
            for jm in JWT_RE.finditer(text or ""):
                tok = jm.group(0)
                payload = _decode_jwt_payload(tok)
                if payload.get("role") == "anon":
                    for sh in sb_hosts:
                        supabase_candidates.setdefault(sh, tok)
                    break

    if entry_html and not is_waf_block and not is_external_redirect:
        _scan_text_assets(entry_html, final_url)

    js_scanned = 0
    for js_url in ([] if is_external_redirect else all_js_urls[:max_js]):
        if (time.monotonic() - t0) >= time_budget:
            break
        jr = http_call(js_url, method="GET", timeout=6)
        if not jr.get("ok") or int(jr.get("status") or 0) != 200:
            continue
        js_scanned += 1
        jbody = str(jr.get("body") or "")
        _scan_text_assets(jbody, js_url)

        for sm_match in SOURCEMAP_URL_RE.finditer(jbody):
            ref = sm_match.group(1).strip()
            if not ref or ref.startswith("data:"):
                continue
            map_url = urllib.parse.urljoin(js_url, ref)
            if not _in_domain(_host_of(map_url), clean_dom) or map_url in seen_maps:
                continue
            seen_maps.add(map_url)
            mr = http_call(map_url, method="HEAD", timeout=5)
            m_st = int(mr.get("status") or 0) if mr.get("ok") else 0
            m_ct = str((mr.get("headers") or {}).get("content-type") or "").lower()
            if m_st == 200 and "text/html" not in m_ct:
                verified_sourcemaps.append({"js_url": js_url[:160], "map_url": map_url[:160], "status": m_st})

    # Passive Supabase /rest/v1/ OpenAPI table exposure check (max 2 projects)
    supabase_anon_tables: list[dict] = []
    for sb_url, anon_tok in list(supabase_candidates.items())[:2]:
        if (time.monotonic() - t0) >= time_budget:
            break
        sb_hit = _check_supabase_anon(sb_url, anon_tok, http_call)
        if sb_hit:
            supabase_anon_tables.append(sb_hit)

    # Soft-404-guarded sensitive file & .well-known probes
    exposed_files: list[dict] = []
    well_known: list[dict] = []
    if entry_resp.get("ok") and not is_waf_block and not is_external_redirect and (time.monotonic() - t0) < time_budget:
        soft_404 = http_call(f"{active_origin}/__srsec-nonexistent-check-404", method="GET", timeout=4)
        if soft_404.get("ok"):
            consec_fail = 0
            for p in SENSITIVE_PROBES:
                if (time.monotonic() - t0) >= time_budget or consec_fail >= 2:
                    break
                rr = http_call(f"{active_origin}{p}", method="GET", timeout=4)
                if not rr.get("ok"):
                    consec_fail += 1
                    continue
                consec_fail = 0
                hit, ev = _validate_sensitive_hit(p, rr, soft_404)
                if hit:
                    exposed_files.append({"path": p, "status": 200, "evidence": ev})
            for p in WELL_KNOWN_PROBES:
                if (time.monotonic() - t0) >= time_budget or consec_fail >= 2:
                    break
                rr = http_call(f"{active_origin}{p}", method="GET", timeout=4)
                if not rr.get("ok"):
                    consec_fail += 1
                    continue
                consec_fail = 0
                if int(rr.get("status") or 0) == 200 and not _matches_soft_404(rr, soft_404):
                    w_ct = str((rr.get("headers") or {}).get("content-type") or "").split(";", 1)[0].strip().lower()
                    if p.endswith(".json") and "text/html" in w_ct:
                        continue
                    if p.endswith("security.txt") and "contact:" not in str(rr.get("body") or "").lower():
                        continue
                    well_known.append({"path": p, "status": 200, "content_type": w_ct[:40]})

    tech_stack = fingerprint_tech(hdrs, entry_html, [*all_js_urls[:max_js], *backend_urls]) if not is_waf_block else []

    host_report = {
        "host": clean_host,
        "domain": clean_dom,
        "blocked_private_ip": False,
        "ips": ips[:4],
        "cname": cnames[0] if cnames else "",
        "http_status": status,
        "final_url": final_url[:160],
        "redirect_chain": redirect_chain[:5],
        "waf_challenge": waf_challenge,
        "is_html": is_html,
        "hosting": hosting,
        "server": server[:50],
        "powered_by": powered[:50],
        "tech_stack": tech_stack,
        "tls": tls_info,
        "tls_issues": tls_issues[:10],
        "cors_ok": cors_hit is None,
        "headers_present": headers_present,
        "missing_headers": missing_hdrs,
        "csp": csp_info,
        "insecure_cookies": sorted(insecure_cookies)[:10],
        "robots_sensitive": robots_sensitive[:10],
        "sitemaps_checked": sitemaps_checked[:5],
        "pages": pages[:max_pages],
        "js_bundles_scanned": js_scanned,
        "api_routes": sorted(api_routes)[:40],
        "backend_urls": sorted(backend_urls)[:25],
        "verified_sourcemaps": verified_sourcemaps[:10],
        "third_party_scripts": tp_scripts[:25],
        "client_secrets": client_secrets[:15],
        "supabase_anon_tables": supabase_anon_tables,
        "exposed_files": exposed_files,
        "well_known": well_known,
    }
    host_report["findings"] = _build_host_findings(host_report, clean_dom)
    return host_report


def scan_host(
    host: str,
    domain: str,
    *,
    max_pages: int = 18,
    max_js: int = 18,
    time_budget: float = 45.0,
    http_fn: Callable[..., dict] | None = None,
    tls_fn: Callable[[str, str], tuple[list[dict], dict]] | None = None,
    doh_fn: Callable[[str, str], dict] | None = None,
) -> dict:
    """Run an on-demand deep scan for a single host and return a unified report dict."""
    t0 = time.monotonic()
    clean_host = host.strip().lower().rstrip(".")
    clean_dom = domain.strip().lower().rstrip(".")
    hr = crawl_host(
        clean_host,
        clean_dom,
        max_pages=max_pages,
        max_js=max_js,
        time_budget=time_budget,
        http_fn=http_fn,
        tls_fn=tls_fn,
        doh_fn=doh_fn,
    )
    findings = sorted(hr.get("findings") or [], key=lambda f: SEVERITY_RANK.get(f.get("severity", "info"), 4))
    dur = round(time.monotonic() - t0, 2)
    return {
        "target": clean_host,
        "domain": clean_dom,
        "mode": "host",
        "scanned_at": _now_iso(),
        "duration_s": dur,
        "discovery_sources": {},
        "wildcard_ips": [],
        "subdomains": [],
        "hosts": [hr],
        "dangling_cnames": [],
        "findings": findings,
        "summary": {
            "subdomains_total": 0,
            "subdomains_live": 0,
            "subdomains_private": 1 if hr.get("blocked_private_ip") else 0,
            "hosts_crawled": 0 if hr.get("blocked_private_ip") else 1,
            "pages_crawled": len(hr.get("pages") or []),
            "js_bundles_scanned": int(hr.get("js_bundles_scanned") or 0),
            "api_routes_found": len(hr.get("api_routes") or []),
            "backend_urls_found": len(hr.get("backend_urls") or []),
            "exposed_files_count": len(hr.get("exposed_files") or []),
            "findings_total": len(findings),
            "findings_high_crit": sum(1 for f in findings if f.get("severity") in ("critical", "high")),
        },
    }


def scan_domain(
    domain: str,
    *,
    crtsh_subdomains: list[str] | None = None,
    max_crawl_hosts: int = 5,
    max_pages: int = 18,
    max_js: int = 18,
    time_budget: float = 60.0,
    doh_fn: Callable[[str, str], dict] | None = None,
    http_fn: Callable[..., dict] | None = None,
    tls_fn: Callable[[str, str], tuple[list[dict], dict]] | None = None,
    hackertarget_fn: Callable[[str], list[str]] | None = None,
    use_subfinder: bool = True,
) -> dict:
    """Run full deep subdomain discovery + deep website crawl across a domain."""
    t0 = time.monotonic()
    clean_dom = domain.strip().lower().rstrip(".")
    doh_call = doh_fn or surface_monitor.doh
    http_call = http_fn or surface_deep._default_http_get

    # Gather crt.sh only when running live (caller did not inject list or mock doh_fn).
    # Run with a short bounded wait so a slow crt.sh never starves website crawling.
    ct_subs = list(crtsh_subdomains or [])
    if crtsh_subdomains is None and doh_fn is None:
        try:
            with ThreadPoolExecutor(max_workers=1) as ex:
                fut = ex.submit(surface_monitor.crtsh, clean_dom)
                ct_res = fut.result(timeout=12)
                ct_subs = list(ct_res.get("subdomains") or [])
        except Exception:
            ct_subs = []

    disc = surface_deep.discover_subdomains(
        clean_dom,
        crtsh_subdomains=ct_subs,
        doh_fn=doh_fn,
        hackertarget_fn=hackertarget_fn,
        use_subfinder=use_subfinder,
    )
    # Start crawl time budget after discovery so slow CT/DNS never starves HTTP crawling.
    crawl_t0 = time.monotonic()
    src_map = disc["sources"]
    candidates = surface_deep._select_subdomains(clean_dom, disc["candidates"], 100)

    sub_rows: list[dict] = []
    dangling_cnames: list[dict] = []
    live_public_hosts: list[str] = []

    if candidates:
        with ThreadPoolExecutor(max_workers=min(8, len(candidates))) as ex:
            resolved = list(ex.map(lambda h: (h, surface_deep._resolve_cname_a(h, doh_call)), candidates))
        for host, (cnames, ips, a_ok) in resolved:
            is_priv = surface_deep._has_private_ip(ips)
            cname = cnames[0] if cnames else ""
            row = {
                "host": host,
                "source": src_map.get(host, "crt.sh"),
                "live": bool(ips) and not is_priv,
                "is_private": is_priv,
                "ips": ips[:4],
                "cname": cname,
                "hosting": surface_deep.infer_hosting("", "", cname, ips),
                "http_status": 0,
                "tls_protocol": "",
                "tls_days_left": None,
            }
            sub_rows.append(row)
            if is_priv:
                continue
            if ips:
                live_public_hosts.append(host)
            for cn in cnames:
                if surface_deep._cname_takeover_suffix(cn) and not ips and a_ok:
                    dangling_cnames.append({"host": host, "domain": clean_dom, "cname": cn, "reason": "nxdomain_or_no_a"})

    # Quick status + TLS probe for up to 15 live public subdomains (in parallel)
    sub_by_host = {r["host"]: r for r in sub_rows}
    def _quick_probe(host: str) -> tuple[str, int, dict, dict]:
        sr = http_call(f"https://{host}/", method="HEAD", timeout=4)
        if not sr.get("ok") and sr.get("error") != "TimeoutError" and sr.get("error") != "URLError":
            sr = http_call(f"https://{host}/", method="GET", timeout=4)
        st = int(sr.get("status") or 0) if sr.get("ok") else 0
        sh = (sr.get("headers") or {}) if sr.get("ok") else {}
        if st:
            if tls_fn is None:
                _, tinfo = surface_deep.tls_inspect_host(host, clean_dom, timeout=4)
            else:
                _, tinfo = tls_fn(host, clean_dom)
        else:
            tinfo = {"protocol": "", "cipher": "", "issuer": "", "days_left": None}
        return host, st, sh, tinfo

    quick_targets = [h for h in live_public_hosts if not h.startswith(("autodiscover.", "mta-sts."))][:15]
    if quick_targets and (time.monotonic() - crawl_t0) < time_budget:
        with ThreadPoolExecutor(max_workers=min(6, len(quick_targets))) as ex:
            for host, st, sh, tinfo in ex.map(_quick_probe, quick_targets):
                if st:
                    sub_by_host[host]["http_status"] = st
                    if not sub_by_host[host]["hosting"]:
                        sub_by_host[host]["hosting"] = surface_deep.infer_hosting(
                            str(sh.get("server") or ""), str(sh.get("x-powered-by") or ""), sub_by_host[host]["cname"], sub_by_host[host]["ips"]
                        )
                sub_by_host[host]["tls_protocol"] = tinfo.get("protocol", "")
                sub_by_host[host]["tls_days_left"] = tinfo.get("days_left")

    # Prioritize crawl targets: www/apex first, then app/os/lp/portfolio/api/mcp/admin
    def _crawl_prio(h: str) -> tuple[int, str]:
        if h == f"www.{clean_dom}":
            return (0, h)
        if h == clean_dom:
            return (1, h)
        return (2 + surface_deep._priority_rank(h, clean_dom)[0], h)

    crawl_candidates = list(dict.fromkeys([clean_dom, *[h for h in live_public_hosts if not h.startswith(("autodiscover.", "mta-sts."))]]))
    crawl_candidates.sort(key=_crawl_prio)
    to_crawl = crawl_candidates[:max_crawl_hosts]

    hosts_out: list[dict] = []
    seen_final_hosts: set[str] = set()
    for ch in to_crawl:
        remaining = time_budget - (time.monotonic() - crawl_t0)
        if remaining <= 2.0 and hosts_out:
            break
        # Avoid re-crawling the exact same www host if apex already redirected there.
        if ch in seen_final_hosts:
            continue
        hr = crawl_host(
            ch,
            clean_dom,
            max_pages=max_pages,
            max_js=max_js,
            time_budget=max(5.0, min(20.0, remaining)),
            http_fn=http_call,
            tls_fn=tls_fn,
            doh_fn=doh_call,
        )
        fh = _host_of(hr.get("final_url") or "")
        if fh and fh in seen_final_hosts and not hr.get("blocked_private_ip"):
            continue
        hosts_out.append(hr)
        if fh:
            seen_final_hosts.add(fh)
        seen_final_hosts.add(ch)

    # Aggregate findings across dangling CNAMEs, private DNS leaks, and crawled hosts
    findings: list[dict] = []
    for dc in dangling_cnames:
        findings.append({
            "severity": "high",
            "category": "threat",
            "kind": "dangling_resource_takeover",
            "host": dc["host"],
            "title": f"Dangling CNAME på {dc['host']}",
            "detail": f"Peger på {dc['cname']} ({dc['reason']}) — mulig subdomain takeover",
            "evidence": [f"Host: {dc['host']}", f"CNAME: {dc['cname']}", f"Reason: {dc['reason']}"],
            "remediation": "Fjern DNS CNAME-recorden eller genopret den eksterne cloud-ressource.",
            "verify_cmd": f"dig +short CNAME {dc['host']} ; dig +short A {dc['host']}",
        })
    for r in sub_rows:
        if r["is_private"]:
            findings.append({
                "severity": "medium",
                "category": "hardening",
                "kind": "private_ip_dns_leak",
                "host": r["host"],
                "title": f"Offentlig DNS peger {r['host']} på privat IP",
                "detail": f"A-records: {', '.join(r['ips'])} — sprunget over af SSRF-beskyttelse",
                "evidence": [f"Host: {r['host']}", f"Source: {r['source']}", f"A: {', '.join(r['ips'])}"],
                "remediation": "Fjern interne RFC1918-adresser fra offentlig DNS eller brug intern split-horizon DNS.",
                "verify_cmd": f"dig +short A {r['host']}",
            })
    for hr in hosts_out:
        if hr.get("blocked_private_ip"):
            continue
        findings.extend(hr.get("findings") or [])

    findings.sort(key=lambda f: SEVERITY_RANK.get(f.get("severity", "info"), 4))
    dur = round(time.monotonic() - t0, 2)
    return {
        "target": clean_dom,
        "domain": clean_dom,
        "mode": "domain",
        "scanned_at": _now_iso(),
        "duration_s": dur,
        "discovery_sources": disc["source_counts"],
        "wildcard_ips": disc["wildcard_ips"],
        "subdomains": sub_rows[:80],
        "hosts": hosts_out,
        "dangling_cnames": dangling_cnames[:15],
        "findings": findings[:80],
        "summary": {
            "subdomains_total": len(sub_rows),
            "subdomains_live": sum(1 for r in sub_rows if r["live"]),
            "subdomains_private": sum(1 for r in sub_rows if r["is_private"]),
            "hosts_crawled": sum(1 for h in hosts_out if not h.get("blocked_private_ip")),
            "pages_crawled": sum(len(h.get("pages") or []) for h in hosts_out),
            "js_bundles_scanned": sum(int(h.get("js_bundles_scanned") or 0) for h in hosts_out),
            "api_routes_found": len({r for h in hosts_out for r in (h.get("api_routes") or [])}),
            "backend_urls_found": len({u for h in hosts_out for u in (h.get("backend_urls") or [])}),
            "exposed_files_count": sum(len(h.get("exposed_files") or []) for h in hosts_out),
            "findings_total": len(findings),
            "findings_high_crit": sum(1 for f in findings if f.get("severity") in ("critical", "high")),
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    grp = ap.add_mutually_exclusive_group(required=True)
    grp.add_argument("--domain", help="Domain to deeply discover and crawl")
    grp.add_argument("--host", help="Single host/subdomain to deeply crawl")
    ap.add_argument("--owner-domain", default="", help="Owner domain when using --host (defaults to --host)")
    ap.add_argument("--max-crawl-hosts", type=int, default=5)
    ap.add_argument("--max-pages", type=int, default=18)
    ap.add_argument("--max-js", type=int, default=18)
    ap.add_argument("--budget", type=float, default=60.0)
    ap.add_argument("--out", default="", help="Optional path to write JSON report")
    args = ap.parse_args(argv)

    if args.domain:
        report = scan_domain(
            args.domain,
            max_crawl_hosts=args.max_crawl_hosts,
            max_pages=args.max_pages,
            max_js=args.max_js,
            time_budget=args.budget,
        )
    else:
        owner = args.owner_domain or args.host
        report = scan_host(
            args.host,
            owner,
            max_pages=args.max_pages,
            max_js=args.max_js,
            time_budget=args.budget,
        )

    payload = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")
        print(f"Wrote {out_path} ({len(payload)} bytes)")
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
