"""Deep attack-surface monitor (passive, stdlib only).

Extends srsec.surface_monitor with high-impact external checks:
- Subdomain DNS resolution and dangling CNAME / cloud takeover detection.
- Live apex + subdomain HTTP probing: version disclosure, missing security headers,
  insecure auth/session cookies, exposed dev/staging/admin environments, debug traces
  and JS sourceMappingURL hints.
- Client-side JS supply-chain & leak checks: third-party scripts missing SRI without
  strict CSP, dangling cloud storage URLs, and masked secret scanning (Azure SAS, AWS,
  Stripe live, GitHub tokens, Google OAuth secrets, PEM keys, Supabase service_role JWTs).
- Passive /.well-known/security.txt and sensitive /robots.txt disallow paths.

Never prints or persists raw secret values. Only masked previews are emitted.
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import re
import shutil
import socket
import ssl
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

if __package__ in (None, ""):
    _here = str(Path(__file__).resolve().parent)
    sys.path = [p for p in sys.path if p != _here]
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import urllib.error  # noqa: E402
import urllib.parse  # noqa: E402
import urllib.request  # noqa: E402

from srsec import http as srsec_http  # noqa: E402
from srsec import surface_monitor  # noqa: E402
from srsec.watchlist import load_watchlist  # noqa: E402

USER_AGENT = "sr-ai-sec-public/1.0 (+https://github.com/srosenlund/sr-ai-sec-public)"
MAX_BODY_BYTES = 512 * 1024
HACKERTARGET_URL = "https://api.hackertarget.com/hostsearch/?q={domain}"

DEFAULT_SUBDOMAIN_WORDLIST: tuple[str, ...] = (
    "www", "app", "api", "os", "lp", "lps", "portfolio", "admin", "auth", "login",
    "sso", "id", "mcp", "docs", "status", "blog", "shop", "store", "mail", "webmail",
    "mta-sts", "autodiscover", "cdn", "static", "assets", "media", "files", "dev",
    "staging", "stage", "test", "qa", "preview", "sandbox", "beta", "demo", "internal",
    "intranet", "vpn", "remote", "portal", "dashboard", "console", "panel", "studio",
    "cms", "crm", "erp", "finance", "finance-os", "some-os", "billing", "pay",
    "checkout", "support", "help", "kb", "search", "graphql", "ws", "webhook",
    "webhooks", "hooks", "events", "analytics", "metrics", "grafana", "sentry", "git",
    "gitlab", "ci", "coder", "fleet", "db", "postgres", "supabase", "vault", "secrets",
    "dealflow", "signals", "investor", "investors", "partner", "partners",
)

PRIORITY_LABELS = (
    "dev", "staging", "stage", "test", "qa", "preview", "sandbox", "coder",
    "admin", "internal", "debug", "api", "app", "os", "lp", "lps", "portfolio",
    "finance", "some", "mcp", "auth", "login", "mail", "bounce", "www",
)
DKIM_SELECTORS = (
    "selector1", "selector2", "google", "default", "k1", "dkim", "s1", "s2", "mail", "resend", "pm",
)
WEAK_PROTOCOLS = {"SSLv3", "TLSv1", "TLSv1.1"}
WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES", "MD5", "NULL", "EXPORT")
DEV_ENV_LABELS = {
    "dev", "staging", "stage", "test", "qa", "preview", "sandbox",
    "coder", "admin", "internal", "debug",
}
AUTH_REDIRECT_HINTS = ("/login", "/signin", "/sign-in", "/auth", "login.microsoftonline", "accounts.google")

TAKEOVER_SUFFIXES = (
    "amazonaws.com",
    "s3.amazonaws.com",
    "azurewebsites.net",
    "blob.core.windows.net",
    "github.io",
    "herokuapp.com",
    "netlify.app",
    "cname.vercel-dns.com",
    "fly.dev",
    "myshopify.com",
    "fastly.net",
    "ghost.io",
    "pantheonsite.io",
    "zendesk.com",
    "surge.sh",
)
UNCLAIMED_SIGNATURES = (
    "nosuchbucket",
    "there isn't a github pages site here",
    "no such app",
    "containernotfound",
    "deployment_not_found",
    "fastly error: unknown domain",
)
DEBUG_INDICATORS = (
    "Whoops!",
    "APP_DEBUG",
    "Traceback (most recent call last)",
    "SQLSTATE[",
    "laravel_session",
)
SENSITIVE_COOKIE_RE = re.compile(r"(sess|sid|token|auth|csrf|sb-|laravel|phpsessid)", re.IGNORECASE)
VERSION_RE = re.compile(r"/\d+\.\d+")
SCRIPT_TAG_RE = re.compile(r"<script\b([^>]*)>", re.IGNORECASE | re.DOTALL)
ATTR_SRC_RE = re.compile(r"""\bsrc\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
ATTR_INTEGRITY_RE = re.compile(r"""\bintegrity\s*=\s*["'][^"']+["']""", re.IGNORECASE)
SOURCEMAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=", re.IGNORECASE)
ROBOTS_SENSITIVE_TOKENS = (
    "/admin", "/api/audit", "/debug", "/internal", "/backup", "/.env", "/phpmyadmin", "/graphql",
)
CLOUD_URL_RE = re.compile(
    r"""https://(?:[a-z0-9.-]+\.s3[a-z0-9.-]*\.amazonaws\.com|s3[a-z0-9.-]*\.amazonaws\.com/[a-z0-9._-]+|[a-z0-9-]+\.blob\.core\.windows\.net|storage\.googleapis\.com/[a-z0-9._-]+)(?:/[^\s"'<>)]*)?""",
    re.IGNORECASE,
)
AZURE_SAS_RE = re.compile(
    r"""[?&]sv=\d{4}-\d{2}-\d{2}[^"'\s<>)]*[&]sig=[A-Za-z0-9%+/=]{16,}""",
    re.IGNORECASE,
)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("stripe_live_key", re.compile(r"\bsk_live_[A-Za-z0-9]{20,}\b")),
    ("github_token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b")),
    ("google_oauth_secret", re.compile(r"\bGOCSPX-[A-Za-z0-9_\-]{20,}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _mask_preview(val: str) -> str:
    s = str(val or "").strip()
    if len(s) <= 6:
        return "***"
    return s[:6] + "***"


def _jwt_is_service_role(token: str) -> bool:
    parts = token.split(".")
    if len(parts) != 3:
        return False
    payload_b64 = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode(payload_b64.encode("ascii"))
        obj = json.loads(raw.decode("utf-8", errors="ignore"))
        return isinstance(obj, dict) and obj.get("role") == "service_role"
    except (ValueError, TypeError):
        return False


def scan_text_for_secrets(text: str, host: str, source_url: str) -> list[dict]:
    """Scan HTML/JS text for leaked secrets. Returns masked previews only."""
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def _add(rule: str, raw_val: str) -> None:
        key = (rule, _mask_preview(raw_val))
        if key in seen:
            return
        seen.add(key)
        findings.append(
            {
                "host": host,
                "script_url": source_url[:160],
                "rule": rule,
                "masked_preview": key[1],
            }
        )

    for m in AZURE_SAS_RE.finditer(text or ""):
        # Mask the signature parameter value immediately.
        sig_match = re.search(r"sig=([^&\"'\s]+)", m.group(0), re.IGNORECASE)
        _add("azure_sas_token", f"sv+sig:{sig_match.group(1)[:4]}" if sig_match else "sv+sig")

    for rule, pat in SECRET_PATTERNS:
        for m in pat.finditer(text or ""):
            _add(rule, m.group(0))

    for m in JWT_RE.finditer(text or ""):
        tok = m.group(0)
        if _jwt_is_service_role(tok):
            _add("supabase_service_role_jwt", tok)

    return findings


def _host_of(url: str) -> str:
    return (urllib.parse.urlparse(url).hostname or "").lower().rstrip(".")


def _in_domain(host: str, domain: str) -> bool:
    h = host.lower().rstrip(".")
    d = domain.lower().rstrip(".")
    return h == d or h.endswith("." + d)


def _is_dev_env_label(host: str, domain: str) -> bool:
    h = host.lower().rstrip(".")
    d = domain.lower().rstrip(".")
    if h == d or not h.endswith("." + d):
        return False
    prefix = h[: -(len(d) + 1)]
    labels = [p for p in re.split(r"[.-]", prefix) if p]
    return any(lbl in DEV_ENV_LABELS for lbl in labels)


def _priority_rank(host: str, domain: str) -> tuple[int, str]:
    h = host.lower().rstrip(".")
    d = domain.lower().rstrip(".")
    prefix = h[: -(len(d) + 1)] if h.endswith("." + d) else h
    tokens = [p for p in re.split(r"[.-]", prefix) if p]
    for idx, label in enumerate(PRIORITY_LABELS):
        if label in tokens:
            return (idx, h)
    return (len(PRIORITY_LABELS) + 1, h)


def _select_subdomains(domain: str, subdomains: list[str] | None, max_subdomains: int) -> list[str]:
    dom = domain.lower().rstrip(".")
    seen: set[str] = set()
    clean: list[str] = []
    for raw in subdomains or []:
        h = str(raw or "").strip().lower().rstrip(".")
        if not h or "*" in h or h == dom:
            continue
        if not _in_domain(h, dom) or h in seen:
            continue
        seen.add(h)
        clean.append(h)
    clean.sort(key=lambda h: _priority_rank(h, dom))
    return clean[:max_subdomains]


def _is_private_ip(ip_str: str) -> bool:
    """Return True for private, loopback, link-local, or reserved IP addresses."""
    s = str(ip_str or "").strip()
    if not s:
        return False
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    return bool(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified)


def _has_private_ip(ips: list[str]) -> bool:
    return any(_is_private_ip(ip) for ip in ips or [])


def _waf_challenge_from_headers(headers: dict) -> str:
    """Detect Vercel/Cloudflare bot or WAF challenge headers."""
    v = str(headers.get("x-vercel-mitigated") or "").strip()
    if v:
        return f"vercel:{v}"
    cf = str(headers.get("cf-mitigated") or "").strip()
    if cf:
        return f"cloudflare:{cf}"
    return ""


def parse_hackertarget_hostsearch(text: str, domain: str) -> list[str]:
    """Parse HackerTarget CSV hostsearch output strictly scoped to domain."""
    dom = domain.lower().rstrip(".")
    low = (text or "").strip().lower()
    if not low or low.startswith(("error ", "api count exceeded", "no records")):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for line in (text or "").splitlines():
        raw = line.strip()
        if not raw or "," not in raw:
            continue
        host = raw.split(",", 1)[0].strip().lower().rstrip(".")
        if not host or "*" in host or host == dom or not _in_domain(host, dom):
            continue
        if not re.match(r"^[a-z0-9.-]+$", host):
            continue
        if host not in seen:
            seen.add(host)
            out.append(host)
    return out


def fetch_hackertarget(domain: str, *, ttl_seconds: float = 6 * 3600) -> list[str]:
    """Fetch passive subdomains from HackerTarget hostsearch (cached 6h)."""
    dom = domain.lower().rstrip(".")
    url = HACKERTARGET_URL.format(domain=urllib.parse.quote(dom, safe=""))
    try:
        status, body, _ = srsec_http.fetch_bytes(url, timeout=10, max_age=ttl_seconds, retries=1)
    except Exception:
        return []
    if status != 200:
        return []
    return parse_hackertarget_hostsearch(body.decode("utf-8", errors="replace"), dom)


def run_subfinder(domain: str, *, timeout: float = 25) -> list[str]:
    """Optionally invoke local subfinder CLI in silent passive mode if installed."""
    bin_path = shutil.which("subfinder")
    if not bin_path:
        return []
    dom = domain.lower().rstrip(".")
    try:
        proc = subprocess.run(
            [bin_path, "-silent", "-d", dom],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for line in (proc.stdout or "").splitlines():
        h = line.strip().lower().rstrip(".")
        if not h or "*" in h or h == dom or not _in_domain(h, dom):
            continue
        if h not in seen:
            seen.add(h)
            out.append(h)
    return out


def detect_wildcard_ips(domain: str, doh_fn: Callable[[str, str], dict]) -> set[str]:
    """Probe two synthetic nonexistent labels to detect wildcard DNS A responses."""
    dom = domain.lower().rstrip(".")
    ips_a: set[str] = set()
    ips_b: set[str] = set()
    res_a = doh_fn(f"__srsec-wc-a.{dom}", "A")
    res_b = doh_fn(f"__srsec-wc-b.{dom}", "A")
    if res_a.get("ok"):
        ips_a = {str(x.get("data") or "").strip() for x in (res_a.get("answers") or []) if x.get("type") == 1 and x.get("data")}
    if res_b.get("ok"):
        ips_b = {str(x.get("data") or "").strip() for x in (res_b.get("answers") or []) if x.get("type") == 1 and x.get("data")}
    if ips_a and ips_a == ips_b:
        return ips_a
    return set()


def discover_subdomains(
    domain: str,
    *,
    crtsh_subdomains: list[str] | None = None,
    doh_fn: Callable[[str, str], dict] | None = None,
    hackertarget_fn: Callable[[str], list[str]] | None = None,
    use_subfinder: bool = True,
    wordlist: tuple[str, ...] = DEFAULT_SUBDOMAIN_WORDLIST,
) -> dict:
    """Discover subdomains across crt.sh, HackerTarget, optional subfinder, and DoH wordlist."""
    dom = domain.lower().rstrip(".")
    doh_call = doh_fn or surface_monitor.doh
    sources: dict[str, str] = {}
    source_counts: dict[str, int] = {"crt.sh": 0, "hackertarget": 0, "subfinder": 0, "doh_wordlist": 0}

    def _record(host_raw: str, src: str) -> None:
        h = str(host_raw or "").strip().lower().rstrip(".")
        if not h or "*" in h or h == dom or not _in_domain(h, dom):
            return
        if not re.match(r"^[a-z0-9.-]+$", h):
            return
        if h not in sources:
            sources[h] = src
            source_counts[src] = source_counts.get(src, 0) + 1

    # 1. Existing crt.sh results
    for raw in crtsh_subdomains or []:
        _record(raw, "crt.sh")

    # 2. HackerTarget passive hostsearch (skip external call when doh_fn is mocked without override)
    ht_hosts: list[str] = []
    if hackertarget_fn is not None:
        try:
            ht_hosts = list(hackertarget_fn(dom) or [])
        except Exception:
            ht_hosts = []
    elif doh_fn is None:
        ht_hosts = fetch_hackertarget(dom)
    for raw in ht_hosts:
        _record(raw, "hackertarget")

    # 3. Optional local subfinder binary (only when running live)
    if use_subfinder and doh_fn is None:
        for raw in run_subfinder(dom):
            _record(raw, "subfinder")

    # 4. Cloudflare DoH wordlist with wildcard DNS detection
    wildcard_ips = detect_wildcard_ips(dom, doh_call)
    to_guess = [f"{lbl}.{dom}" for lbl in wordlist if f"{lbl}.{dom}" not in sources]
    if to_guess:
        def _probe_guess(h: str) -> tuple[str, list[str], list[str]]:
            a_res = doh_call(h, "A")
            as_ = [str(x.get("data") or "").strip() for x in (a_res.get("answers") or []) if x.get("type") == 1 and x.get("data")]
            if not as_:
                c_res = doh_call(h, "CNAME")
                cs_ = [str(x.get("data") or "").rstrip(".") for x in (c_res.get("answers") or []) if x.get("type") == 5 and x.get("data")]
                return h, [], cs_
            c_res = doh_call(h, "CNAME") if wildcard_ips else {"answers": []}
            cs_ = [str(x.get("data") or "").rstrip(".") for x in (c_res.get("answers") or []) if x.get("type") == 5 and x.get("data")]
            return h, as_, cs_

        with ThreadPoolExecutor(max_workers=min(8, len(to_guess))) as ex:
            for h, as_, cs_ in ex.map(_probe_guess, to_guess):
                if not as_ and not cs_:
                    continue
                if wildcard_ips and as_ and set(as_) == wildcard_ips and not cs_:
                    continue
                _record(h, "doh_wordlist")

    candidates = sorted(sources.keys(), key=lambda h: _priority_rank(h, dom))
    return {
        "candidates": candidates,
        "sources": sources,
        "source_counts": {k: v for k, v in source_counts.items() if v > 0},
        "wildcard_ips": sorted(wildcard_ips),
    }


def _cname_takeover_suffix(cname: str) -> str:
    target = (cname or "").lower().rstrip(".")
    for suf in TAKEOVER_SUFFIXES:
        if target == suf or target.endswith("." + suf):
            return suf
    return ""


def _parse_set_cookies(headers_raw: list[tuple[str, str]]) -> list[str]:
    insecure: list[str] = []
    seen: set[str] = set()
    for k, v in headers_raw:
        if k.lower() != "set-cookie":
            continue
        parts = [p.strip() for p in v.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        cname = parts[0].split("=", 1)[0].strip()
        if not SENSITIVE_COOKIE_RE.search(cname):
            continue
        flags = {p.lower().split("=", 1)[0] for p in parts[1:]}
        if "secure" not in flags or "httponly" not in flags:
            if cname not in seen:
                seen.add(cname)
                insecure.append(cname)
    return insecure


def _csp_is_weak(csp: str) -> bool:
    if not csp:
        return True
    low = csp.lower()
    return "unsafe-inline" in low or "*" in low


def extract_scripts_and_cloud_urls(html_text: str, base_url: str, domain: str, csp: str) -> tuple[list[str], list[str], list[str]]:
    """Return (same_origin_js_urls, third_party_no_sri_domains, cloud_urls)."""
    same_js: list[str] = []
    same_seen: set[str] = set()
    tp_no_sri: list[str] = []
    tp_seen: set[str] = set()
    weak_csp = _csp_is_weak(csp)

    for m in SCRIPT_TAG_RE.finditer(html_text or ""):
        attrs = m.group(1) or ""
        sm = ATTR_SRC_RE.search(attrs)
        if not sm:
            continue
        src_raw = sm.group(1).strip()
        if not src_raw or src_raw.startswith(("data:", "javascript:")):
            continue
        full = urllib.parse.urljoin(base_url, src_raw)
        shost = _host_of(full)
        if not shost:
            continue
        if _in_domain(shost, domain):
            if full not in same_seen and len(same_js) < 6:
                same_seen.add(full)
                same_js.append(full)
        elif weak_csp and not ATTR_INTEGRITY_RE.search(attrs):
            if shost not in tp_seen and len(tp_no_sri) < 15:
                tp_seen.add(shost)
                tp_no_sri.append(shost)

    cloud_urls: list[str] = []
    cloud_seen: set[str] = set()
    for m in CLOUD_URL_RE.finditer(html_text or ""):
        u = m.group(0).rstrip(".,);\"'")
        if u not in cloud_seen:
            cloud_seen.add(u)
            cloud_urls.append(u)

    return same_js, tp_no_sri, cloud_urls


def parse_robots_sensitive(body: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for line in (body or "").splitlines():
        s = line.strip()
        if not s.lower().startswith("disallow:"):
            continue
        path = s.split(":", 1)[1].strip()
        if not path:
            continue
        pl = path.lower()
        for tok in ROBOTS_SENSITIVE_TOKENS:
            if pl.startswith(tok) and path not in seen:
                seen.add(path)
                found.append(path[:60])
                break
    return found[:10]


def _default_http_get(
    url: str,
    *,
    method: str = "GET",
    timeout: float = 8,
    headers: dict[str, str] | None = None,
) -> dict:
    """Single non-redirecting HTTP(S) request returning normalized response dict."""
    req_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, method=method, headers=req_headers)
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        _NoRedirect,
        urllib.request.HTTPSHandler(context=ctx),
    )
    try:
        resp = opener.open(req, timeout=timeout)
        status = int(resp.status)
        raw_headers = list(resp.headers.items())
        body = b"" if method == "HEAD" else resp.read(MAX_BODY_BYTES)
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        raw_headers = list((exc.headers or {}).items())
        try:
            body = b"" if method == "HEAD" else exc.read(MAX_BODY_BYTES)
        except Exception:
            body = b""
    except Exception as exc:
        return {"ok": False, "status": 0, "headers": {}, "headers_raw": [], "body": "", "error": type(exc).__name__}
    hmap = {k.lower(): v for k, v in raw_headers}
    return {
        "ok": True,
        "status": status,
        "headers": hmap,
        "headers_raw": raw_headers,
        "body": body.decode("utf-8", errors="replace"),
        "error": "",
    }


def _rsa_key_bits_from_der(der: bytes) -> int:
    """Compute RSA key size in bits via cryptography if available, else DER modulus heuristic."""
    try:
        from cryptography.hazmat.primitives.serialization import load_der_public_key

        pub = load_der_public_key(der)
        ks = getattr(pub, "key_size", 0)
        if isinstance(ks, int) and ks > 0:
            return ks
    except Exception:
        pass
    # Conservative stdlib fallback: SubjectPublicKeyInfo adds ~24-38 bytes around RSA modulus.
    raw_len = len(der)
    if 140 <= raw_len <= 190:
        return 1024
    if 270 <= raw_len <= 330:
        return 2048
    if 520 <= raw_len <= 600:
        return 4096
    return 0


def _txt_unquote(raw: str) -> str:
    parts = re.findall(r'"([^"]*)"', raw or "")
    return "".join(parts) if parts else str(raw or "").strip().strip('"')


def infer_hosting(server: str = "", powered_by: str = "", cname: str = "", ips: list[str] | None = None) -> str:
    """Infer hosting/CDN provider from HTTP headers and CNAME (pure passive fingerprint)."""
    hay = f"{server} {powered_by} {cname}".lower()
    if "cloudflare" in hay:
        return "Cloudflare"
    if "vercel" in hay or "vercel-dns" in hay:
        return "Vercel"
    if "framer" in hay:
        return "Framer"
    if "sliplane" in hay:
        return "Sliplane"
    if "simply.com" in hay:
        return "Simply.com"
    if "netlify" in hay:
        return "Netlify"
    if "fly.dev" in hay or "fly.io" in hay:
        return "Fly.io"
    if "github.io" in hay or "github.com" in hay:
        return "GitHub Pages"
    if "fastly" in hay:
        return "Fastly"
    if "amazonaws.com" in hay or "cloudfront" in hay:
        return "AWS"
    if "azure" in hay or "microsoft" in hay:
        return "Azure"
    if "heroku" in hay:
        return "Heroku"
    return ""


def _probe_exposed_paths(host: str, http_fn: Callable[..., dict]) -> list[str]:
    """Passively check common public API/docs paths, rejecting HTML SPA catch-all responses."""
    found: list[str] = []
    for path in ("/openapi.json", "/swagger.json", "/graphql"):
        resp = http_fn(f"https://{host}{path}", method="GET", timeout=5)
        if not resp.get("ok"):
            continue
        st = int(resp.get("status") or 0)
        if st != 200:
            continue
        hdrs = resp.get("headers") or {}
        ctype = str(hdrs.get("content-type") or "").lower()
        body = str(resp.get("body") or "")[:4000]
        if "text/html" in ctype:
            continue
        low = body.lower()
        if path in ("/openapi.json", "/swagger.json"):
            if ("json" in ctype or body.lstrip().startswith("{")) and ('"openapi"' in low or '"swagger"' in low):
                found.append(path)
        elif path == "/graphql":
            if "json" in ctype and ("graphql" in low or '"errors"' in low or '"data"' in low):
                found.append(path)
    return found


def inspect_dkim_keys(domain: str, doh_fn: Callable[[str, str], dict]) -> tuple[int, list[dict], list[dict]]:
    """Inspect common DKIM selectors and return (checked_count, weak_list, all_records)."""
    checked = 0
    weak: list[dict] = []
    records: list[dict] = []
    seen_txt: set[str] = set()
    p_values: list[tuple[str, str]] = []

    for sel in DKIM_SELECTORS:
        res = doh_fn(f"{sel}._domainkey.{domain}", "TXT")
        if not res.get("ok"):
            continue
        txts = [
            _txt_unquote(str(a.get("data") or ""))
            for a in (res.get("answers") or [])
            if a.get("type") == 16
        ]
        for txt in txts:
            if "v=dkim1" not in txt.lower():
                continue
            pm = re.search(r"(?:^|;)\s*p\s*=\s*([A-Za-z0-9+/=\s]*)", txt, re.IGNORECASE)
            if not pm:
                continue
            p_b64 = re.sub(r"\s+", "", pm.group(1))
            if not p_b64:
                # Null DKIM record (explicitly revoked / no-mail domain).
                continue
            p_values.append((sel, p_b64))

    # Skip synthetic DNS wildcards returning the exact same TXT for many selectors.
    if len(p_values) >= 5 and len({p for _, p in p_values}) == 1:
        return 0, [], []

    for sel, p_b64 in p_values:
        if p_b64 in seen_txt:
            continue
        seen_txt.add(p_b64)
        checked += 1
        try:
            der = base64.b64decode(p_b64, validate=False)
        except ValueError:
            continue
        bits = _rsa_key_bits_from_der(der)
        if 0 < bits < 2048:
            st = "weak"
            weak.append({"domain": domain, "selector": sel, "key_bits": bits})
        elif bits >= 2048:
            st = "strong"
        else:
            st = "unknown"
        records.append({"domain": domain, "selector": sel, "key_bits": bits, "status": st})
    return checked, weak, records


def check_dkim_keys(domain: str, doh_fn: Callable[[str, str], dict]) -> tuple[int, list[dict]]:
    """Inspect common DKIM selectors for weak (<2048-bit) RSA public keys."""
    checked, weak, _ = inspect_dkim_keys(domain, doh_fn)
    return checked, weak


def tls_inspect_host(host: str, domain: str, timeout: float = 6) -> tuple[list[dict], dict]:
    """Return (issues, tls_info) for a TLS endpoint."""
    issues: list[dict] = []
    info = {"protocol": "", "cipher": "", "issuer": "", "days_left": None}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                proto = str(ss.version() or "")
                cipher = ss.cipher()
                cert = ss.getpeercert() or {}
    except ssl.SSLCertVerificationError as exc:
        issues.append({"host": host, "domain": domain, "issue": f"cert_verify_failed: {exc.verify_message}"[:100]})
        return issues, info
    except OSError:
        return issues, info

    cipher_name = str(cipher[0] if cipher else "")
    issuer_dict = {}
    for rdn in cert.get("issuer") or ():
        for k, v in rdn:
            issuer_dict[k] = v
    issuer = str(issuer_dict.get("commonName") or issuer_dict.get("organizationName") or "")[:60]

    days_left = None
    not_after = cert.get("notAfter")
    if not_after:
        try:
            dt = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=timezone.utc)
            days_left = (dt - datetime.now(timezone.utc)).days
        except (TypeError, ValueError, OSError):
            days_left = None

    info = {"protocol": proto, "cipher": cipher_name[:60], "issuer": issuer, "days_left": days_left}

    if proto in WEAK_PROTOCOLS:
        issues.append({"host": host, "domain": domain, "issue": f"weak_protocol: {proto}"})
    if cipher_name and any(tok in cipher_name.upper() for tok in WEAK_CIPHER_TOKENS):
        issues.append({"host": host, "domain": domain, "issue": f"weak_cipher: {cipher_name}"[:100]})
    if days_left is not None and days_left <= 21:
        issues.append({"host": host, "domain": domain, "issue": f"expiring_soon: {days_left}d"})
    return issues, info


def tls_deep_check(host: str, domain: str, timeout: float = 6) -> list[dict]:
    """Check TLS protocol version, cipher strength, certificate validity and expiry."""
    issues, _ = tls_inspect_host(host, domain, timeout=timeout)
    return issues


def check_cors(host: str, domain: str, http_fn: Callable[..., dict]) -> dict | None:
    """Detect dangerous CORS allowing credentials with wildcard or reflected arbitrary Origin."""
    evil_origin = "https://evil.example.test"
    try:
        resp = http_fn(f"https://{host}/", method="GET", timeout=6, headers={"Origin": evil_origin})
    except TypeError:
        resp = http_fn(f"https://{host}/", method="GET", timeout=6)
    if not resp.get("ok"):
        return None
    hdrs = resp.get("headers") or {}
    acao = str(hdrs.get("access-control-allow-origin") or "").strip()
    acac = str(hdrs.get("access-control-allow-credentials") or "").strip().lower()
    if acac == "true" and acao in ("*", evil_origin):
        return {"host": host, "domain": domain, "acao": acao, "acac": acac}
    return None


def _has_unclaimed_sig(body: str) -> str:
    low = (body or "").lower()
    for sig in UNCLAIMED_SIGNATURES:
        if sig in low:
            return sig
    return ""


def _resolve_cname_a(host: str, doh_fn: Callable[[str, str], dict]) -> tuple[list[str], list[str], bool]:
    cname_res = doh_fn(host, "CNAME")
    a_res = doh_fn(host, "A")
    cnames = [str(x.get("data") or "").rstrip(".") for x in (cname_res.get("answers") or []) if x.get("type") == 5]
    as_ = [str(x.get("data") or "") for x in (a_res.get("answers") or []) if x.get("type") == 1]
    return cnames, as_, bool(a_res.get("ok"))


def _fetch_following_same_domain(
    url: str,
    domain: str,
    http_fn: Callable[..., dict],
    *,
    max_redirects: int = 3,
    timeout: float = 8,
) -> tuple[dict, str, list[str]]:
    """Follow up to max_redirects strictly within domain. Returns (resp, final_url, redirect_chain)."""
    cur_url = url
    chain: list[str] = []
    resp: dict = {"ok": False, "status": 0, "headers": {}, "headers_raw": [], "body": "", "error": ""}
    for _ in range(max_redirects + 1):
        resp = http_fn(cur_url, method="GET", timeout=timeout)
        if not resp.get("ok"):
            return resp, cur_url, chain
        status = int(resp.get("status") or 0)
        hdrs = resp.get("headers") or {}
        loc = str(hdrs.get("location") or "").strip()
        if status not in (301, 302, 303, 307, 308) or not loc:
            return resp, cur_url, chain
        next_url = urllib.parse.urljoin(cur_url, loc)
        parsed = urllib.parse.urlparse(next_url)
        next_host = (parsed.hostname or "").lower().rstrip(".")
        if parsed.scheme not in ("http", "https") or not next_host:
            return resp, next_url, chain
        chain.append(next_url[:140])
        if not _in_domain(next_host, domain):
            # External redirect: stop here and preserve the redirect response.
            return resp, next_url, chain
        if next_url == cur_url:
            return resp, cur_url, chain
        cur_url = next_url
    return resp, cur_url, chain


def _probe_host(
    host: str,
    domain: str,
    http_fn: Callable[..., dict],
) -> tuple[dict | None, list[dict], list[str], list[str]]:
    url = f"https://{host}/"
    resp, final_url, redirect_chain = _fetch_following_same_domain(url, domain, http_fn, max_redirects=3, timeout=8)
    if not resp.get("ok"):
        return None, [], [], []

    status = int(resp.get("status") or 0)
    headers = resp.get("headers") or {}
    loc = str(headers.get("location") or "")
    body = str(resp.get("body") or "")
    waf_challenge = _waf_challenge_from_headers(headers)
    is_waf_block = bool(waf_challenge) and status in (403, 429)

    server = str(headers.get("server") or "")
    powered = str(headers.get("x-powered-by") or "")
    ver_disc = bool(VERSION_RE.search(server) or VERSION_RE.search(powered))

    missing_hdrs: list[str] = []
    headers_present: list[str] = []
    if not is_waf_block:
        for key, hname in (
            ("hsts", "strict-transport-security"),
            ("csp", "content-security-policy"),
            ("xfo", "x-frame-options"),
            ("xcto", "x-content-type-options"),
        ):
            val = str(headers.get(hname) or "")
            if val and not (key == "hsts" and "max-age=0" in val.lower()):
                headers_present.append(key)
            else:
                missing_hdrs.append(key)
        for key, hname in (("rp", "referrer-policy"), ("pp", "permissions-policy")):
            if headers.get(hname):
                headers_present.append(key)

    is_external_redirect = (
        status in (301, 302, 303, 307, 308)
        and bool(final_url)
        and not _in_domain(_host_of(final_url), domain)
    )
    probe_host = _host_of(final_url) if _in_domain(_host_of(final_url), domain) else host
    exposed_paths = (
        _probe_exposed_paths(probe_host, http_fn)
        if (200 <= status < 400 and not is_waf_block and not is_external_redirect)
        else []
    )

    insecure_cookies = [] if is_waf_block else _parse_set_cookies(resp.get("headers_raw") or [])
    auth_redir = (
        (status in (301, 302, 303, 307, 308) and any(h in loc.lower() for h in AUTH_REDIRECT_HINTS))
        or any(h in final_url.lower() for h in AUTH_REDIRECT_HINTS)
    )
    exposed_dev = _is_dev_env_label(host, domain) and status == 200 and not auth_redir and not is_waf_block
    debug_hits = [] if is_waf_block else [tok for tok in DEBUG_INDICATORS if tok in body][:4]

    csp = str(headers.get("content-security-policy") or "")
    same_js, tp_no_sri, cloud_urls = extract_scripts_and_cloud_urls(body, final_url, domain, csp) if not is_waf_block else ([], [], [])

    secrets = [] if is_waf_block else scan_text_for_secrets(body, host, final_url)
    sourcemap = False if is_waf_block else bool(SOURCEMAP_RE.search(body))

    # Scan up to 6 same-origin JS assets passively.
    for js_url in same_js:
        if _host_of(js_url) != host and not _in_domain(_host_of(js_url), domain):
            continue
        jr = http_fn(js_url, method="GET", timeout=8)
        if not jr.get("ok") or int(jr.get("status") or 0) != 200:
            continue
        jbody = str(jr.get("body") or "")
        if SOURCEMAP_RE.search(jbody):
            sourcemap = True
        secrets.extend(scan_text_for_secrets(jbody, host, js_url))
        for m in CLOUD_URL_RE.finditer(jbody):
            cu = m.group(0).rstrip(".,);\"'")
            if cu not in cloud_urls:
                cloud_urls.append(cu)

    # Flag cloud URLs that embed Azure SAS tokens (masked) directly.
    for cu in cloud_urls:
        if AZURE_SAS_RE.search(cu):
            sig_m = re.search(r"sig=([^&\"'\s]+)", cu, re.IGNORECASE)
            secrets.append(
                {
                    "host": host,
                    "script_url": cu.split("?", 1)[0][:160],
                    "rule": "azure_sas_token",
                    "masked_preview": f"sv+sig:{sig_m.group(1)[:4]}***" if sig_m else "sv+sig***",
                }
            )

    summary = {
        "host": host,
        "domain": domain,
        "http_status": status,
        "final_url": final_url[:140],
        "redirect_chain": redirect_chain[:4],
        "waf_challenge": waf_challenge,
        "server": server[:40],
        "powered_by": powered[:40],
        "version_disclosed": ver_disc,
        "headers_present": headers_present,
        "missing_headers": missing_hdrs,
        "insecure_cookies": insecure_cookies,
        "exposed_dev_env": exposed_dev,
        "debug_indicators": debug_hits,
        "sourcemap_exposed": sourcemap,
        "js_scripts_scanned": len(same_js),
        "exposed_paths": exposed_paths,
        "ips": [],
        "cname": "",
        "hosting": infer_hosting(server, powered, "", None),
        "tls_protocol": "",
        "tls_cipher": "",
        "tls_issuer": "",
        "tls_days_left": None,
        "cors_ok": True,
    }
    return summary, secrets, tp_no_sri, cloud_urls


def collect(
    domains: list[str],
    subdomains_by_domain: dict[str, list[str]] | None = None,
    *,
    extra_hosts: list[str] | None = None,
    max_subdomains: int = 60,
    max_live_hosts: int = 20,
    doh_fn: Callable[[str, str], dict] | None = None,
    http_fn: Callable[..., dict] | None = None,
    tls_fn: Callable[[str, str], list[dict]] | None = None,
    hackertarget_fn: Callable[[str], list[str]] | None = None,
    use_subfinder: bool = True,
) -> dict:
    """Run passive deep surface analysis across watchlist domains, subdomains and extra_hosts."""
    doh_call = doh_fn or surface_monitor.doh
    http_call = http_fn or _default_http_get
    tls_call = tls_fn or tls_deep_check
    sub_map = {str(k).lower(): list(v or []) for k, v in (subdomains_by_domain or {}).items()}

    subdomains_resolved = 0
    dkim_keys_checked = 0
    dkim_records: list[dict] = []
    resolved_subdomains: list[dict] = []
    private_ip_subdomains: list[dict] = []
    discovery_sources: dict[str, dict[str, int]] = {}
    weak_dkim_keys: list[dict] = []
    tls_issues: list[dict] = []
    cors_misconfigs: list[dict] = []
    dangling_cnames: list[dict] = []
    dangling_cloud: list[dict] = []
    client_secrets: list[dict] = []
    exposed_dev_hosts: list[dict] = []
    insecure_cookie_hosts: list[dict] = []
    version_disclosure_hosts: list[str] = []
    sourcemap_hosts: list[str] = []
    tp_no_sri_set: set[str] = set()
    robots_sensitive: list[dict] = []
    security_txt_missing: list[str] = []
    host_summaries: list[dict] = []
    seen_secrets: set[tuple[str, str, str]] = set()
    seen_cloud_checked: set[tuple[str, str]] = set()
    probed_hosts: set[str] = set()

    for raw_dom in domains:
        dom = str(raw_dom or "").strip().lower().rstrip(".")
        if not dom:
            continue
        checked_cnt, weak_dkim, dom_dkim_records = inspect_dkim_keys(dom, doh_call)
        dkim_keys_checked += checked_cnt
        weak_dkim_keys.extend(weak_dkim)
        dkim_records.extend(dom_dkim_records)

        disc = discover_subdomains(
            dom,
            crtsh_subdomains=sub_map.get(dom, []),
            doh_fn=doh_fn,
            hackertarget_fn=hackertarget_fn,
            use_subfinder=use_subfinder,
        )
        discovery_sources[dom] = dict(disc["source_counts"])
        src_map = disc["sources"]
        selected = _select_subdomains(dom, disc["candidates"], max_subdomains)
        live_candidates: list[str] = [dom]
        dns_meta: dict[str, dict] = {}
        apex_cnames, apex_as, _ = _resolve_cname_a(dom, doh_call)
        dns_meta[dom] = {"ips": apex_as[:4], "cname": apex_cnames[0] if apex_cnames else ""}

        # 1. Resolve subdomains, guard private/RFC1918 IPs, and detect dangling CNAMEs.
        if selected:
            with ThreadPoolExecutor(max_workers=min(8, len(selected))) as ex:
                res_list = list(ex.map(lambda h: (h, _resolve_cname_a(h, doh_call)), selected))
            for host, (cnames, as_, a_ok) in res_list:
                subdomains_resolved += 1
                is_priv = _has_private_ip(as_)
                dns_meta[host] = {"ips": as_[:4], "cname": cnames[0] if cnames else "", "is_private": is_priv}
                resolved_subdomains.append({
                    "host": host,
                    "domain": dom,
                    "ips": as_[:3],
                    "cname": cnames[0] if cnames else "",
                    "live": bool(as_) and not is_priv,
                    "source": src_map.get(host, "crt.sh"),
                    "is_private": is_priv,
                })
                if is_priv:
                    private_ip_subdomains.append({"host": host, "domain": dom, "ips": as_[:4]})
                    continue
                if as_:
                    if len(live_candidates) < max_live_hosts:
                        live_candidates.append(host)
                for cname in cnames:
                    suf = _cname_takeover_suffix(cname)
                    if not suf:
                        continue
                    if not as_ and a_ok:
                        dangling_cnames.append(
                            {"host": host, "domain": dom, "cname": cname, "reason": "nxdomain_or_no_a"}
                        )
                    elif len(live_candidates) < max_live_hosts:
                        live_candidates.append(host)
                    else:
                        pr = http_call(f"https://{host}/", method="GET", timeout=8)
                        sig = _has_unclaimed_sig(str(pr.get("body") or "")) if pr.get("ok") else ""
                        if sig:
                            dangling_cnames.append(
                                {"host": host, "domain": dom, "cname": cname, "reason": f"signature:{sig}"}
                            )

        # 2. Passive apex security.txt + robots.txt.
        st_resp = http_call(f"https://{dom}/.well-known/security.txt", method="GET", timeout=6)
        if not st_resp.get("ok") or int(st_resp.get("status") or 0) != 200:
            security_txt_missing.append(dom)
        rb_resp = http_call(f"https://{dom}/robots.txt", method="GET", timeout=6)
        if rb_resp.get("ok") and int(rb_resp.get("status") or 0) == 200:
            sens = parse_robots_sensitive(str(rb_resp.get("body") or ""))
            if sens:
                robots_sensitive.append({"domain": dom, "paths": sens})

        # 3. Probe live apex + subdomains.
        cloud_urls_dom: list[str] = []
        unique_live = list(dict.fromkeys(live_candidates))[:max_live_hosts]
        for host in unique_live:
            summary, secrets, tp_no_sri, c_urls = _probe_host(host, dom, http_call)
            if not summary:
                continue
            probed_hosts.add(host)
            dm = dns_meta.get(host) or {}
            summary["ips"] = list(dm.get("ips") or [])
            summary["cname"] = str(dm.get("cname") or "")
            summary["hosting"] = infer_hosting(summary["server"], summary["powered_by"], summary["cname"], summary["ips"])
            if tls_fn is None:
                t_issues, t_info = tls_inspect_host(host, dom)
                tls_issues.extend(t_issues)
                summary["tls_protocol"] = t_info["protocol"]
                summary["tls_cipher"] = t_info["cipher"]
                summary["tls_issuer"] = t_info["issuer"]
                summary["tls_days_left"] = t_info["days_left"]
            else:
                tls_issues.extend(tls_call(host, dom))
            cors_hit = check_cors(host, dom, http_call)
            if cors_hit:
                cors_misconfigs.append(cors_hit)
                summary["cors_ok"] = False
            host_summaries.append(summary)
            # Check unclaimed signature on CNAME takeover hosts already in unique_live.
            if summary.get("http_status") in (404, 400):
                # DoH check only for non-apex when response looks unclaimed.
                if host != dom:
                    cnames, _, _ = _resolve_cname_a(host, doh_call)
                    for cn in cnames:
                        if _cname_takeover_suffix(cn):
                            dangling_cnames.append(
                                {"host": host, "domain": dom, "cname": cn, "reason": f"http_{summary['http_status']}"}
                            )
            for s in secrets:
                skey = (s["host"], s["rule"], s["masked_preview"])
                if skey not in seen_secrets:
                    seen_secrets.add(skey)
                    client_secrets.append(s)
            if summary["exposed_dev_env"]:
                exposed_dev_hosts.append(
                    {"host": host, "domain": dom, "http_status": summary["http_status"]}
                )
            if summary["insecure_cookies"]:
                insecure_cookie_hosts.append(
                    {"host": host, "domain": dom, "cookies": summary["insecure_cookies"][:5]}
                )
            if summary["version_disclosed"]:
                version_disclosure_hosts.append(host)
            if summary["sourcemap_exposed"]:
                sourcemap_hosts.append(host)
            for d in tp_no_sri:
                tp_no_sri_set.add(d)
            for cu in c_urls:
                base_cu = cu.split("?", 1)[0]
                if base_cu not in cloud_urls_dom and len(cloud_urls_dom) < 5:
                    cloud_urls_dom.append(base_cu)

        # 4. Passive bucket existence check for up to 5 cloud URLs per domain.
        for base_cu in cloud_urls_dom:
            if (dom, base_cu) in seen_cloud_checked:
                continue
            seen_cloud_checked.add((dom, base_cu))
            cr = http_call(base_cu, method="GET", timeout=6)
            if cr.get("ok") and int(cr.get("status") or 0) == 404:
                sig = _has_unclaimed_sig(str(cr.get("body") or ""))
                if sig in ("nosuchbucket", "containernotfound"):
                    dangling_cloud.append({"domain": dom, "url": base_cu[:140], "reason": sig})

    # 5. Probe configured extra_hosts (e.g. fleet subdomains or PaaS URLs).
    for raw_h in extra_hosts or []:
        eh = str(raw_h or "").strip().lower().removeprefix("https://").removeprefix("http://").split("/", 1)[0].rstrip(".")
        if not eh or eh in probed_hosts:
            continue
        owner_dom = next((d for d in domains if _in_domain(eh, d)), eh)
        ecnames, eas, _ = _resolve_cname_a(eh, doh_call)
        if _has_private_ip(eas):
            private_ip_subdomains.append({"host": eh, "domain": owner_dom, "ips": eas[:4]})
            continue
        summary, secrets, tp_no_sri, _ = _probe_host(eh, owner_dom, http_call)
        if not summary:
            continue
        probed_hosts.add(eh)
        summary["ips"] = eas[:4]
        summary["cname"] = ecnames[0] if ecnames else ""
        summary["hosting"] = infer_hosting(summary["server"], summary["powered_by"], summary["cname"], summary["ips"])
        if tls_fn is None:
            t_issues, t_info = tls_inspect_host(eh, owner_dom)
            tls_issues.extend(t_issues)
            summary["tls_protocol"] = t_info["protocol"]
            summary["tls_cipher"] = t_info["cipher"]
            summary["tls_issuer"] = t_info["issuer"]
            summary["tls_days_left"] = t_info["days_left"]
        else:
            tls_issues.extend(tls_call(eh, owner_dom))
        cors_hit = check_cors(eh, owner_dom, http_call)
        if cors_hit:
            cors_misconfigs.append(cors_hit)
            summary["cors_ok"] = False
        host_summaries.append(summary)
        for s in secrets:
            skey = (s["host"], s["rule"], s["masked_preview"])
            if skey not in seen_secrets:
                seen_secrets.add(skey)
                client_secrets.append(s)
        if summary["exposed_dev_env"]:
            exposed_dev_hosts.append({"host": eh, "domain": owner_dom, "http_status": summary["http_status"]})
        if summary["insecure_cookies"]:
            insecure_cookie_hosts.append({"host": eh, "domain": owner_dom, "cookies": summary["insecure_cookies"][:5]})
        if summary["version_disclosed"]:
            version_disclosure_hosts.append(eh)
        if summary["sourcemap_exposed"]:
            sourcemap_hosts.append(eh)
        for d in tp_no_sri:
            tp_no_sri_set.add(d)

    return {
        "status": "ok",
        "hosts_checked": len(host_summaries),
        "subdomains_resolved": subdomains_resolved,
        "dkim_keys_checked": dkim_keys_checked,
        "dkim_records": dkim_records[:30],
        "resolved_subdomains": resolved_subdomains[:80],
        "private_ip_subdomains": private_ip_subdomains[:20],
        "discovery_sources": discovery_sources,
        "weak_dkim_keys": weak_dkim_keys[:10],
        "tls_issues": tls_issues[:15],
        "cors_misconfigs": cors_misconfigs[:10],
        "dangling_cnames": dangling_cnames[:15],
        "dangling_cloud_resources": dangling_cloud[:10],
        "client_secrets": client_secrets[:15],
        "exposed_dev_hosts": exposed_dev_hosts[:15],
        "insecure_cookie_hosts": insecure_cookie_hosts[:15],
        "version_disclosure_hosts": sorted(set(version_disclosure_hosts))[:15],
        "sourcemap_hosts": sorted(set(sourcemap_hosts))[:15],
        "third_party_no_sri_domains": sorted(tp_no_sri_set)[:20],
        "robots_sensitive": robots_sensitive[:10],
        "security_txt_missing": sorted(set(security_txt_missing)),
        "host_summaries": host_summaries[:30],
    }


def main(argv: list[str] | None = None) -> int:
    root = Path(__file__).resolve().parents[3]
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--watchlist", default=str(root / "config" / "watchlist.yaml"))
    args = ap.parse_args(argv)
    wl_path = Path(args.watchlist)
    if not wl_path.exists():
        wl_path = root / "config" / "watchlist.example.yaml"
    wl = load_watchlist(wl_path)
    sub_map: dict[str, list[str]] = {}
    for d in wl.domains:
        try:
            res = surface_monitor.crtsh(d)
            sub_map[d] = list(res.get("subdomains") or [])
        except Exception:
            sub_map[d] = []
    out = collect(wl.domains, sub_map, extra_hosts=wl.extra_hosts)
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
