"""Typosquat / lookalike discovery with elceef/dnstwist, resolved over DNS-over-HTTPS.

dnstwist generates the permutations (addition, bitsquatting, homoglyph, hyphenation,
insertion, omission, plural, repetition, replacement, subdomain, transposition,
vowel-swap, tld-swap, various). DNS resolution deliberately does NOT use dnstwist's own
resolver: this host's system resolver (198.18.0.53) answers every name with a synthetic
198.18.0.0/15 address, so "dnstwist --registered" would report all permutations as
registered. Instead every permutation is resolved through Cloudflare DoH (JSON), where
NXDOMAIN is reliable. A candidate counts as registered when it has NS records (or, for
the dot-insertion "subdomain" fuzzer, an A record).

Dot-insertion permutations such as stefan.rosenlund.dk are hosts under a different
registrable domain; they are reported separately and not counted as lookalikes.
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from .matching import real_mx_hosts

DOH = "https://cloudflare-dns.com/dns-query"
USER_AGENT = "sr-ai-sec-public/1.0 (+https://github.com/srosenlund/sr-ai-sec-public)"
TLD_DICTIONARY = [
    "com", "net", "org", "io", "eu", "co", "dk", "app", "dev", "ai", "se", "no", "de",
    "info", "xyz", "online", "site", "nu", "cloud", "nl", "uk", "me",
]
_TYPES = {"A": 1, "NS": 2, "MX": 15}


def doh(name: str, rtype: str, timeout: float = 8) -> tuple[int | None, list[str]]:
    """Return (DNS rcode, answers of the requested type). rcode None = lookup failed."""
    try:
        qname = name.encode("idna").decode("ascii")
    except UnicodeError:
        qname = name
    url = DOH + "?" + urllib.parse.urlencode({"name": qname, "type": rtype})
    req = urllib.request.Request(url, headers={"accept": "application/dns-json", "User-Agent": USER_AGENT})
    for _ in range(2):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                doc = json.loads(resp.read())
            want = _TYPES.get(rtype)
            # Keep MX data verbatim ("0 ." = RFC 7505 null MX); other types drop the root dot.
            answers = [
                (a.get("data", "").strip() if rtype == "MX" else a.get("data", "").rstrip("."))
                for a in doc.get("Answer", []) if a.get("type") == want
            ]
            return doc.get("Status"), answers
        except Exception:  # noqa: BLE001 - retry once, then report failure
            continue
    return None, []


def permutations(domain: str, tlds: list[str] | None = None) -> list[dict]:
    import dnstwist  # lazy import

    f = dnstwist.Fuzzer(domain)
    f.tld_dictionary = list(tlds or TLD_DICTIONARY)
    f.generate()
    return [p for p in f.permutations() if p.get("fuzzer") != "*original"]


def classify(fuzzer: str, candidate: str) -> str:
    if fuzzer == "subdomain":
        return "dot-insertion"
    if fuzzer == "tld-swap":
        return "tld-swap"
    if fuzzer == "homoglyph" or candidate.startswith("xn--") or ".xn--" in candidate:
        return "homoglyph"
    return fuzzer


def check_candidate(item: tuple[str, str, str], resolver=doh) -> dict | None:
    base, fuzzer, cand = item
    kind = classify(fuzzer, cand)
    if kind == "dot-insertion":
        st, a = resolver(cand, "A")
        if st != 0 or not a:
            return None
        ns, mx = [], []
    else:
        st, ns = resolver(cand, "NS")
        if st != 0 or not ns:
            return None
        _, a = resolver(cand, "A")
        _, mx = resolver(cand, "MX")
    # RFC 7505 null MX ("0 .") means the domain accepts no mail: not an active MX.
    mx = real_mx_hosts(mx)
    return {
        "domain": cand,
        "base": base,
        "brand": base.rsplit(".", 1)[0],
        "fuzzer": fuzzer,
        "kind": kind,
        "a": a[:3],
        "ns": ns[:3],
        "mx": mx[:2],
        "has_a": bool(a),
        "has_mx": bool(mx),
    }


def scan(domains: list[str], owned: set[str] | None = None, workers: int = 64, resolver=doh) -> dict:
    owned = set(owned or set()) | set(domains)
    try:
        import dnstwist
        version = getattr(dnstwist, "__version__", "")
    except ImportError as e:
        return {"status": "error", "error": f"dnstwist not installed: {e}", "registered": [], "dot_insertions": []}
    items: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for d in domains:
        for p in permutations(d):
            cand = p["domain"]
            if cand in seen or cand in domains:
                continue
            seen.add(cand)
            items.append((d, p["fuzzer"], cand))
    with ThreadPoolExecutor(workers) as ex:
        found = [r for r in ex.map(lambda i: check_candidate(i, resolver), items) if r]
    registered, dots = [], []
    for r in found:
        r["owned"] = r["domain"] in owned
        (dots if r["kind"] == "dot-insertion" else registered).append(r)
    registered.sort(key=lambda r: (r["owned"], r["brand"], r["domain"]))
    return {
        "status": "ok",
        "engine": f"dnstwist {version}".strip(),
        "resolver": "Cloudflare DoH (system resolver returns synthetic 198.18.0.0/15 answers)",
        "permutations_checked": len(items),
        "registered": registered,
        "registered_unowned": sum(1 for r in registered if not r["owned"]),
        "dot_insertions": dots,
    }
