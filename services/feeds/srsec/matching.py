"""Keyword matching helpers."""

from __future__ import annotations

import re
from urllib.parse import urlparse

# Watchlist term -> spellings seen in CVE product/vendor/description text.
TECH_ALIASES: dict[str, list[str]] = {
    "nextjs": ["next.js", "nextjs", "next js"],
    "postgres": ["postgresql", "postgres"],
    "postgresql": ["postgresql", "postgres"],
    "openssh": ["openssh"],
    "nginx": ["nginx"],
    "tailscale": ["tailscale"],
    "docker": ["docker"],
    "linux": ["linux"],
    "chrome": ["google chrome", "chrome", "chromium"],
    "supabase": ["supabase"],
    "vercel": ["vercel"],
    "sliplane": ["sliplane"],
    "trigger.dev": ["trigger.dev", "triggerdev", "trigger dev"],
    "node": ["node.js", "nodejs", "node js", "node"],
    "deno": ["deno"],
    "python": ["python"],
}


# Core runtimes/servers where hyphenated or underscored compound package names
# (e.g. mcp-python-interpreter, postgres-operator, nginx-ingress) are unrelated third-party projects.
STRICT_PRODUCT_TECHS: frozenset[str] = frozenset({
    "python", "node", "deno", "postgresql", "postgres", "nginx", "chrome", "react",
})


def _term_re(term: str) -> re.Pattern[str]:
    # Word boundaries that also work for terms containing dots (next.js).
    return re.compile(r"(?<![a-z0-9])" + re.escape(term.lower()) + r"(?![a-z0-9])")


def _strict_term_re(term: str) -> re.Pattern[str]:
    # Reject hyphen/underscore-joined compound names like mcp-python-interpreter or postgres-operator.
    return re.compile(r"(?<![a-z0-9_-])" + re.escape(term.lower()) + r"(?![a-z0-9_-])")


def tech_terms(stack_item: str) -> list[str]:
    return TECH_ALIASES.get(stack_item.lower(), [stack_item.lower()])


def match_tech(stack_item: str, *texts: str) -> bool:
    joined = " ".join(t for t in texts if t).lower()
    compiler = _strict_term_re if stack_item.lower() in STRICT_PRODUCT_TECHS else _term_re
    return any(compiler(t).search(joined) for t in tech_terms(stack_item))


def host_matches_domain(host: str, domain: str) -> bool:
    host = (host or "").lower().strip().rstrip(".")
    domain = domain.lower().strip().rstrip(".")
    if not host or not domain:
        return False
    return host == domain or host.endswith("." + domain)


def website_host(website: str) -> str:
    website = (website or "").strip()
    if not website:
        return ""
    if "://" not in website:
        website = "http://" + website
    try:
        return (urlparse(website).hostname or "").lower()
    except ValueError:
        return ""


def text_mentions_domain(text: str, domain: str) -> bool:
    d = re.escape(domain.lower().strip())
    # Not preceded by a host char or dot-label, not followed by a host char or a further label.
    pat = r"(?<![a-z0-9.-])(?:[a-z0-9-]+\.)?" + d + r"(?![a-z0-9-]|\.[a-z0-9])"
    return bool(re.search(pat, (text or "").lower()))


def text_mentions_keyword(text: str, keyword: str) -> bool:
    kw = keyword.lower().strip()
    if not kw:
        return False
    return bool(re.search(r"(?<![a-z0-9])" + re.escape(kw) + r"(?![a-z0-9])", (text or "").lower()))


def is_null_mx(record) -> bool:
    """RFC 7505 null MX: the exchange is "." (preference 0), i.e. the domain accepts no mail.

    Accepts raw DoH data ("0 ."), preference-stripped hosts (".", "", "0" when the root
    dot was stripped) and whitespace-only values.
    """
    s = "" if record is None else str(record).strip().lower()
    if not s:
        return True
    parts = s.split()
    if len(parts) == 1 and parts[0][:1].isdigit() and set(parts[0].lstrip("0123456789")) <= {"."} and parts[0].lstrip("0123456789"):
        # "0." = preference 0 + root exchange, written without a space.
        return True
    if len(parts) == 2 and parts[0].isdigit():
        host = parts[1]
    elif len(parts) == 1:
        host = parts[0]
    else:
        return False
    host = host.strip()
    # "." -> root; "" -> root dot already stripped; "0" -> "0 ." with the root dot stripped.
    return host in (".", "", "0") or set(host) == {"."}


def real_mx_hosts(records) -> list[str]:
    """Drop null-MX / empty entries from an MX list, preserving order."""
    out: list[str] = []
    for m in records or []:
        if is_null_mx(m):
            continue
        s = str(m).strip()
        if s not in out:
            out.append(s)
    return out
