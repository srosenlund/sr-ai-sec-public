"""Reputation / blocklist checks against public GitHub threat feeds.

- stamparm/ipsum: daily aggregate of malicious IPs with the number of blacklists
  that list each IP. Checked against the A records of our domains, their MX hosts
  and every registered lookalike.
- Phishing-Database/Phishing.Database: active phishing domains and IPs (PyFunceble
  verified). Checked for our domains, their subdomains and every lookalike.

Feeds are cached on disk for 12 hours.
"""

from __future__ import annotations

from .http import FetchError, fetch_bytes

IPSUM = "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"
PHISH_DOMAINS = [
    "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE/phishing-domains-ACTIVE1.txt",
    "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE/phishing-domains-ACTIVE2.txt",
]
PHISH_IPS = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-IPs-ACTIVE/phishing-IPs-ACTIVE1.txt"
MAX_AGE = 12 * 3600


def parse_ipsum(text: str) -> tuple[dict[str, int], str]:
    scores: dict[str, int] = {}
    updated = ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("# Last update:"):
            updated = line.split(":", 1)[1].strip()
            continue
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            try:
                scores[parts[0]] = int(parts[1])
            except ValueError:
                continue
    return scores, updated


def parse_lines(text: str) -> set[str]:
    return {ln.strip().lower().rstrip(".") for ln in text.splitlines() if ln.strip() and not ln.startswith("#")}


def phishing_domain_hits(domains: set[str], phish: set[str]) -> list[dict]:
    """Exact matches plus phishing hosts that are subdomains of a watched domain."""
    hits = []
    watched = {d.lower().rstrip(".") for d in domains if d}
    for p in phish:
        for d in watched:
            if p == d or p.endswith("." + d):
                hits.append({"listed": p, "watched": d, "match": "exact" if p == d else "subdomain"})
                break
    return sorted(hits, key=lambda h: (h["watched"], h["listed"]))


def _fetch(url: str) -> tuple[str, str]:
    try:
        status, body, _ = fetch_bytes(url, timeout=40, max_age=MAX_AGE)
        if status != 200:
            return "", f"HTTP {status}"
        return body.decode("utf-8", "replace"), ""
    except (FetchError, OSError) as e:
        return "", str(e)


def collect(domain_ips: dict[str, list[str]], lookalikes: list[dict], subdomains: dict[str, list[str]] | None = None) -> dict:
    """domain_ips: {domain: [A records]}; lookalikes: [{"domain", "a": [...]}]."""
    errors: list[str] = []
    ipsum_txt, err = _fetch(IPSUM)
    if err:
        errors.append(f"ipsum: {err}")
    ipsum, ipsum_updated = parse_ipsum(ipsum_txt)
    phish_domains: set[str] = set()
    for url in PHISH_DOMAINS:
        txt, err = _fetch(url)
        if err:
            errors.append(f"phishing domains: {err}")
        phish_domains |= parse_lines(txt)
    pip_txt, err = _fetch(PHISH_IPS)
    if err:
        errors.append(f"phishing IPs: {err}")
    phish_ips = parse_lines(pip_txt)

    ip_rows = []

    def add_ip(ip: str, owner: str, role: str) -> None:
        ip_rows.append({
            "ip": ip,
            "owner": owner,
            "role": role,
            "ipsum_score": int(ipsum.get(ip, 0)),
            "phishing_ip": ip in phish_ips,
        })

    for d, ips in domain_ips.items():
        for ip in ips:
            add_ip(ip, d, "A")
    for l in lookalikes:
        for ip in (l.get("a") or [])[:2]:
            add_ip(ip, l.get("domain", ""), "lookalike A")

    watched = set(domain_ips)
    for d, subs in (subdomains or {}).items():
        watched |= {s for s in subs if not s.startswith("*.")}
    look_names = {l.get("domain", "") for l in lookalikes}
    dom_hits = phishing_domain_hits(watched, phish_domains)
    look_hits = phishing_domain_hits(look_names, phish_domains)

    flagged_ips = [r for r in ip_rows if r["ipsum_score"] > 0 or r["phishing_ip"]]
    return {
        "status": "ok" if not errors else ("partial" if (ipsum or phish_domains) else "error"),
        "errors": errors,
        "ipsum_entries": len(ipsum),
        "ipsum_updated": ipsum_updated,
        "phishing_domains_entries": len(phish_domains),
        "phishing_ips_entries": len(phish_ips),
        "ips_checked": ip_rows,
        "flagged_ips": flagged_ips,
        "phishing_domain_hits": dom_hits,
        "phishing_lookalike_hits": look_hits,
        "lookalikes_checked": len(look_names),
    }
