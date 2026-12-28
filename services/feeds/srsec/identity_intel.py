"""Passive Identity & SaaS Exposure Intelligence collector (zero extra deps).

Checks (all public/read-only, verified live 2026-12-27):
- Microsoft Entra ID / M365 tenant discovery (OIDC well-known + getuserrealm.srf)
- DNS TXT SaaS verification footprint (provider names ONLY — never raw tokens)
- Email identity traces (Gravatar JSON + keys.openpgp.org VKS lookup)
- GitHub public identity exposure via `gh` CLI (SSH/GPG key counts + masked
  emails in recent public commits authored by the watched owner/aliases only)
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import urllib.parse
from typing import Callable

from .http import FetchError, fetch_bytes
from .watchlist import Watchlist

MS_OIDC_URL = "https://login.microsoftonline.com/{domain}/v2.0/.well-known/openid-configuration"
MS_USERREALM_URL = "https://login.microsoftonline.com/getuserrealm.srf?login=info@{domain}&json=1"
DOH_TXT_URL = "https://cloudflare-dns.com/dns-query?name={domain}&type=TXT"
GRAVATAR_URL = "https://gravatar.com/{md5}.json"
OPENPGP_URL = "https://keys.openpgp.org/vks/v1/by-email/{email}"

UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)

# Prefix/substring rules mapping DNS TXT verification records -> provider name ONLY.
# Raw verification token values are NEVER emitted or stored.
SAAS_TXT_RULES: tuple[tuple[str, str], ...] = (
    ("ms=", "Microsoft 365"),
    ("spf.protection.outlook.com", "Microsoft 365"),
    ("google-site-verification=", "Google Workspace"),
    ("_spf.google.com", "Google Workspace"),
    ("attio-domain-verification=", "Attio"),
    ("anthropic-domain-verification", "Anthropic"),
    ("openai-domain-verification=", "OpenAI"),
    ("xon_verification=", "XposedOrNot"),
    ("stripe-verification=", "Stripe"),
    ("atlassian-domain-verification=", "Atlassian"),
    ("notion-domain-verification=", "Notion"),
    ("apple-domain-verification=", "Apple"),
    ("slack-domain-verification=", "Slack"),
    ("hubspot-domain-verification=", "HubSpot"),
    ("vc-domain-verify=", "Vercel"),
    ("brevo-code:", "Brevo"),
    ("sendinblue-code:", "Brevo"),
    ("docusign=", "DocuSign"),
    ("adobe-idp-site-verification=", "Adobe"),
    ("adobe-sign-verification=", "Adobe"),
    ("facebook-domain-verification=", "Meta / Facebook"),
    ("1password-site-verification=", "1Password"),
    ("figma-domain-verification=", "Figma"),
    ("zoom_verify", "Zoom"),
    ("postman-domain-verification=", "Postman"),
    ("github-domain-verification=", "GitHub"),
    ("cloudflare-verify=", "Cloudflare"),
    ("miro-verification=", "Miro"),
    ("linear-domain-verification=", "Linear"),
    ("supabase-verification=", "Supabase"),
)

# Set SRSEC_GH_OWNERS="your-user,your-org" to enable GitHub public commit email checks.
DEFAULT_GH_OWNERS: tuple[str, ...] = ()


def mask_email(email: str) -> str:
    """Mask local part of an email address (e.g. mail@example.com -> m***@example.com)."""
    raw = str(email or "").strip().lower()
    if "@" not in raw:
        return "***"
    local, dom = raw.split("@", 1)
    if not local:
        return f"***@{dom}"
    head = local[0]
    return f"{head}***@{dom}"


def parse_ms_oidc(status: int | None, body: bytes) -> dict:
    """Extract Entra ID tenant_id and region from OIDC discovery metadata."""
    if status != 200 or not body:
        return {"entra_detected": False, "tenant_id": "", "tenant_region": ""}
    try:
        doc = json.loads(body)
    except ValueError:
        return {"entra_detected": False, "tenant_id": "", "tenant_region": ""}
    if not isinstance(doc, dict):
        return {"entra_detected": False, "tenant_id": "", "tenant_region": ""}
    issuer = str(doc.get("issuer") or "")
    m = UUID_RE.search(issuer)
    tenant_id = m.group(0).lower() if m else ""
    region = str(doc.get("tenant_region_scope") or "").upper()
    return {
        "entra_detected": bool(tenant_id),
        "tenant_id": tenant_id,
        "tenant_region": region,
    }


def parse_user_realm(status: int | None, body: bytes) -> dict:
    """Extract Managed/Federated namespace type and brand name from getuserrealm.srf."""
    if status != 200 or not body:
        return {"namespace_type": "Unknown", "brand_name": "", "cloud_instance": ""}
    try:
        doc = json.loads(body)
    except ValueError:
        return {"namespace_type": "Unknown", "brand_name": "", "cloud_instance": ""}
    if not isinstance(doc, dict):
        return {"namespace_type": "Unknown", "brand_name": "", "cloud_instance": ""}
    ns = str(doc.get("NameSpaceType") or "Unknown").strip() or "Unknown"
    brand = str(doc.get("FederationBrandName") or "").strip()[:80]
    cloud = str(doc.get("CloudInstanceName") or "").strip()[:60]
    return {
        "namespace_type": ns,
        "brand_name": brand,
        "cloud_instance": cloud,
    }


def parse_saas_txt(records: list[str]) -> list[str]:
    """Return sorted unique SaaS provider names detected in DNS TXT records.

    NEVER returns raw TXT record strings or verification tokens.
    """
    providers: set[str] = set()
    for raw in records or []:
        txt = str(raw or "").strip().strip('"').lower()
        # Cloudflare DoH splits long quoted TXT chunks as '"a" "b"'
        txt = txt.replace('" "', "")
        for needle, provider in SAAS_TXT_RULES:
            if needle in txt:
                providers.add(provider)
    return sorted(providers)


def _default_fetch(url: str, *, max_age: int, headers: dict[str, str] | None = None) -> tuple[int, bytes]:
    try:
        status, body, _ = fetch_bytes(url, timeout=12, max_age=max_age, headers=headers)
        return status, body
    except FetchError as exc:
        return int(exc.status or 0), b""
    except OSError:
        return 0, b""


def probe_domain_idp_saas(
    domain: str,
    *,
    fetcher: Callable[..., tuple[int, bytes]] | None = None,
) -> dict:
    """Discover Entra ID / M365 tenant posture and DNS TXT SaaS providers for domain."""
    dom = str(domain or "").strip().lower()
    call = fetcher or _default_fetch

    oidc_st, oidc_body = call(MS_OIDC_URL.format(domain=urllib.parse.quote(dom)), max_age=6 * 3600)
    oidc = parse_ms_oidc(oidc_st, oidc_body)

    ur_st, ur_body = call(MS_USERREALM_URL.format(domain=urllib.parse.quote(dom)), max_age=6 * 3600)
    realm = parse_user_realm(ur_st, ur_body)

    txt_st, txt_body = call(
        DOH_TXT_URL.format(domain=urllib.parse.quote(dom)),
        max_age=6 * 3600,
        headers={"Accept": "application/dns-json"},
    )
    raw_txt: list[str] = []
    if txt_st == 200 and txt_body:
        try:
            doc = json.loads(txt_body)
            for ans in (doc.get("Answer") or []) if isinstance(doc, dict) else []:
                if isinstance(ans, dict) and ans.get("type") == 16 and ans.get("data"):
                    raw_txt.append(str(ans["data"]))
        except ValueError:
            pass
    saas = parse_saas_txt(raw_txt)
    entra_detected = bool(oidc["entra_detected"] or realm["namespace_type"] in ("Managed", "Federated"))

    return {
        "domain": dom,
        "entra_detected": entra_detected,
        "tenant_id": oidc["tenant_id"],
        "tenant_region": oidc["tenant_region"],
        "namespace_type": realm["namespace_type"],
        "brand_name": realm["brand_name"],
        "cloud_instance": realm["cloud_instance"],
        "saas_providers": saas,
        "xon_dns_verified": "XposedOrNot" in saas,
    }


def probe_email_identity(
    email: str,
    *,
    fetcher: Callable[..., tuple[int, bytes]] | None = None,
) -> dict:
    """Check public Gravatar profile JSON and OpenPGP keyserver presence for an email."""
    em = str(email or "").strip().lower()
    call = fetcher or _default_fetch
    md5_hex = hashlib.md5(em.encode("utf-8")).hexdigest()  # Gravatar public lookup uses MD5

    g_st, g_body = call(GRAVATAR_URL.format(md5=md5_hex), max_age=12 * 3600)
    g_found = False
    g_name = ""
    g_url = ""
    g_accounts = 0
    if g_st == 200 and g_body:
        try:
            doc = json.loads(g_body)
            entries = doc.get("entry") if isinstance(doc, dict) else None
            if isinstance(entries, list) and entries and isinstance(entries[0], dict):
                e0 = entries[0]
                g_found = True
                g_name = str(e0.get("displayName") or e0.get("preferredUsername") or "").strip()[:80]
                g_url = str(e0.get("profileUrl") or "").strip()[:140]
                accts = e0.get("accounts")
                g_accounts = len(accts) if isinstance(accts, list) else 0
        except ValueError:
            pass

    p_st, _ = call(OPENPGP_URL.format(email=urllib.parse.quote(em, safe="")), max_age=12 * 3600)
    pgp_found = p_st == 200

    return {
        "email": em,
        "gravatar_found": g_found,
        "gravatar_display_name": g_name,
        "gravatar_url": g_url,
        "gravatar_accounts": g_accounts,
        "openpgp_found": pgp_found,
    }


def _default_run_cmd(args: list[str], timeout: int = 20) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)


def _gh_json(path: str, runner: Callable[..., subprocess.CompletedProcess]) -> tuple[int, object]:
    proc = runner(["gh", "api", path], timeout=20)
    if proc.returncode != 0:
        return proc.returncode, None
    try:
        return 0, json.loads(proc.stdout or "null")
    except ValueError:
        return 1, None


def _owners_list() -> list[str]:
    raw = os.environ.get("SRSEC_GH_OWNERS", "")
    if raw.strip():
        return [o.strip() for o in raw.split(",") if o.strip()]
    return list(DEFAULT_GH_OWNERS)


def _person_match_tokens(wl: Watchlist) -> tuple[str, set[str], set[str]]:
    """Return (primary_gh_user, allowed_logins, allowed_names)."""
    logins: set[str] = set()
    names: set[str] = set()
    primary = ""
    if wl.person:
        names.add(wl.person.strip().lower())
    for ent in wl.entities or []:
        if not isinstance(ent, dict) or ent.get("type") != "person":
            continue
        lbl = str(ent.get("label") or "").strip().lower()
        if lbl:
            names.add(lbl)
        for al in ent.get("aliases") or []:
            s = str(al or "").strip().lower()
            if s:
                if " " not in s and not primary:
                    primary = s
                logins.add(s)
                names.add(s)
    owners = _owners_list()
    if not primary:
        primary = owners[0] if owners else ""
    if primary:
        logins.add(primary.lower())
    return primary, logins, names


def probe_github_identity(
    wl: Watchlist,
    *,
    owners: list[str] | None = None,
    run_fn: Callable[..., subprocess.CompletedProcess] | None = None,
) -> dict:
    """Inspect public GitHub SSH/GPG key counts and masked author emails in recent commits."""
    runner = run_fn or _default_run_cmd
    if run_fn is None and not shutil.which("gh"):
        return {
            "status": "unavailable",
            "user": "",
            "ssh_keys_count": 0,
            "gpg_keys_count": 0,
            "repos_checked": 0,
            "exposed_emails": [],
        }
    auth = runner(["gh", "auth", "status"], timeout=15)
    if auth.returncode != 0:
        return {
            "status": "unavailable",
            "user": "",
            "ssh_keys_count": 0,
            "gpg_keys_count": 0,
            "repos_checked": 0,
            "exposed_emails": [],
        }

    owner_list = list(owners) if owners is not None else _owners_list()
    primary_user, allowed_logins, allowed_names = _person_match_tokens(wl)
    watched_domains = {d.lower() for d in wl.domains if d}

    ssh_count = 0
    gpg_count = 0
    if primary_user:
        rc_k, keys_obj = _gh_json(f"users/{primary_user}/keys", runner)
        if rc_k == 0 and isinstance(keys_obj, list):
            ssh_count = len(keys_obj)
        rc_g, gpg_obj = _gh_json(f"users/{primary_user}/gpg_keys", runner)
        if rc_g == 0 and isinstance(gpg_obj, list):
            gpg_count = len(gpg_obj)

    repos_to_check: list[str] = []
    for owner in owner_list:
        proc = runner(
            ["gh", "repo", "list", owner, "--visibility", "public", "--limit", "10", "--json", "name,isArchived"],
            timeout=20,
        )
        if proc.returncode != 0:
            continue
        try:
            items = json.loads(proc.stdout or "[]")
        except ValueError:
            continue
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict) or item.get("isArchived"):
                continue
            rname = str(item.get("name") or "").strip()
            if rname and len(repos_to_check) < 10:
                repos_to_check.append(f"{owner}/{rname}")

    # Map lowercased email -> {masked, scope, repos: set}
    found: dict[str, dict] = {}
    for full_name in repos_to_check:
        rc_c, commits = _gh_json(f"repos/{full_name}/commits?per_page=15", runner)
        if rc_c != 0 or not isinstance(commits, list):
            continue
        for cm in commits:
            if not isinstance(cm, dict):
                continue
            gh_author = cm.get("author") or {}
            author_login = str(gh_author.get("login") or "").strip().lower() if isinstance(gh_author, dict) else ""
            commit_obj = cm.get("commit") or {}
            c_author = commit_obj.get("author") if isinstance(commit_obj, dict) else {}
            if not isinstance(c_author, dict):
                continue
            email = str(c_author.get("email") or "").strip().lower()
            name = str(c_author.get("name") or "").strip().lower()
            if not email or "@" not in email:
                continue
            if email.endswith("@users.noreply.github.com") or "[bot]" in email or "[bot]" in name:
                continue
            if author_login and author_login not in allowed_logins and name not in allowed_names:
                continue
            if not author_login and name not in allowed_names:
                continue
            dom = email.split("@", 1)[1]
            scope = "watchlist_domain" if dom in watched_domains else "external_personal"
            rec = found.setdefault(email, {"masked_email": mask_email(email), "scope": scope, "repos": set()})
            if len(rec["repos"]) < 5:
                rec["repos"].add(full_name)

    exposed = [
        {
            "masked_email": rec["masked_email"],
            "scope": rec["scope"],
            "repos": sorted(rec["repos"]),
        }
        for rec in sorted(found.values(), key=lambda x: (0 if x["scope"] == "external_personal" else 1, x["masked_email"]))
    ]
    return {
        "status": "ok",
        "user": primary_user,
        "ssh_keys_count": ssh_count,
        "gpg_keys_count": gpg_count,
        "repos_checked": len(repos_to_check),
        "exposed_emails": exposed,
    }


def collect(
    wl: Watchlist,
    *,
    fetcher: Callable[..., tuple[int, bytes]] | None = None,
    run_fn: Callable[..., subprocess.CompletedProcess] | None = None,
) -> dict:
    """Collect passive domain IdP/SaaS, email identity, and GitHub identity intelligence."""
    domains_out = [probe_domain_idp_saas(d, fetcher=fetcher) for d in wl.domains]
    emails_out = [probe_email_identity(e, fetcher=fetcher) for e in wl.emails]
    gh_id = probe_github_identity(wl, run_fn=run_fn)
    return {
        "status": "ok",
        "domains": domains_out,
        "emails": emails_out,
        "github_identity": gh_id,
    }
