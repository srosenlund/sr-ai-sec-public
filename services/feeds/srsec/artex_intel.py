"""Curated, offline ARTEX intel (AI-agent offensive frameworks) for the Live CTI Dashboard.

Everything here is taken from the deep-research brief
"ARTEX' farligste varianter er ikke længere v0.3.15" (27. december 2026).
No network access: the module only returns static, compact data plus
word-aware keyword matching helpers used by srsec.correlate.
"""

from __future__ import annotations

import re
import unicodedata

AS_OF = "2026-12-27"
SOURCE = "ARTEX research (2026-12-27): deep-research brief om ARTEX-varianter, prompts og detektion"

# Default ARTEX-family terms (lowercase). Used when watchlist.yaml has no threat_keywords.
DEFAULT_THREAT_KEYWORDS: tuple[str, ...] = (
    "artex",
    "baarai",
    "scopeweaver",
    "antifox",
    "shrike",
    "arkex",
    "kestrel",
    "artex-ymh",
    "artex-pro",
    "artex mx",
)

# Terms that, when present in a channel *name*, indicate an ARTEX operator console/community.
_CONSOLE_TERMS = ("artex", "scopeweaver", "antifox", "arkex", "kestrel", "shrike")


def _fold(text: str) -> str:
    """Lowercase and strip accents (so 'BaaRaí' matches 'baarai')."""
    s = unicodedata.normalize("NFKD", str(text or "")).lower()
    return "".join(ch for ch in s if not unicodedata.combining(ch))


def keyword_hits(text: str, keywords: list[str] | tuple[str, ...]) -> list[str]:
    """Word-aware match: the keyword must not be glued to other letters/digits.

    Separators (-, _, ., space) and string edges count as boundaries, so
    'ARTEX-logs', 'artex_panel' and 't.me/scopeweaver' match, while
    'artexfoo', 'kestreloid' or 'shrikes' do not.
    """
    t = _fold(text)
    hits: list[str] = []
    for kw in keywords or ():
        k = _fold(kw).strip()
        if not k:
            continue
        # Spaces/hyphens/underscores inside a keyword match any of those separators.
        body = r"[\s_-]+".join(re.escape(part) for part in re.split(r"[\s_-]+", k))
        pat = r"(?<![a-z0-9])" + body + r"(?![a-z0-9])"
        if re.search(pat, t) and k not in hits:
            hits.append(k)
    return hits


def is_console_name(name: str) -> bool:
    return bool(keyword_hits(name, _CONSOLE_TERMS))


def artex_intel() -> dict:
    """Compact offline intel object for the Page (top-level key 'artex')."""
    return {
        "as_of": AS_OF,
        "source": SOURCE,
        "ecosystem": {"variants": 47, "consoles": 2335, "consoles_titles": 66},
        "variants": [
            {
                "name": "BaaRai/ARTEX (v0.7.0–v0.7.2)",
                "risk": "high",
                "why": "Hovedgren: 90 agent-værktøjer, 17 skills, Ghidra, delt browser til CAPTCHA/MFA",
                "signals": "artex-* standardværdier, porte 8787/8788",
            },
            {
                "name": "ScopeWeaver",
                "risk": "high",
                "why": "Mest udbredte rebrand (65 konsoller), finansiel cash-out mod betalingsplatforme",
                "signals": "UA 'scopeweaver', deler 10 netværks-id'er med ARTEX",
            },
            {
                "name": "AntiFox (AntiFox-AI/antifox)",
                "risk": "high",
                "why": "Rebrand med fokus på cloud-secrets; set i AWS Secrets Manager-indbrud",
                "signals": "Egen branding skjuler ARTEX-titler; Go/Next.js/Postgres",
            },
            {
                "name": "Sliver C2-forks (syrex1013/ARTEX, ArKEX)",
                "risk": "high",
                "why": "Indbygget Sliver C2: vedvarende implant-adgang efter AI-kørslen",
                "signals": "C2-beacons/listeners i stedet for kort scan-støj",
            },
            {
                "name": "KESTREL",
                "risk": "high",
                "why": "Stripper ARTEX-signaturer, Mullvad-VPN pr. mål (README-påstande, ikke lab-verificeret)",
                "signals": "Ingen ARTEX-navne; jag adfærd frem for signaturer",
            },
            {
                "name": "ARTEX MX / SHRIKE",
                "risk": "medium",
                "why": "Navngivne builds i det vilde (ARTEX MX: gateway-skift); 1–2 konsoller pr. build",
                "signals": "Konsoltitler i SOCRadar/Spectrum-census",
            },
            {
                "name": "RuBat-B/artex-ymh",
                "risk": "medium",
                "why": "70 live-værktøjer med fokus på intranet og lateral bevægelse",
                "signals": "Langvarig intern trafik efter første fodfæste",
            },
            {
                "name": "wpsec/ARTEX-Pro",
                "risk": "medium",
                "why": "Bundler OWASP ZAP 2.17.0 MCP og Playwright MCP som standard",
                "signals": "MCP-klienttrafik til ZAP/Playwright",
            },
        ],
        "prompts": [
            {
                "lead": "Falsk autorisation: operatøren kalder det blot en autoriseret test (SOCRadar)",
                "quote": "authorized penetration test",
                "source": "SOCRadar, 23. dec. 2026",
            },
            {
                "lead": "Cash-out: find hvor pengene flyttes, og hvilken credential der åbner (SpyCloud)",
                "quote": "where is the panel/API/account that MOVES money",
                "source": "SpyCloud, 3. dec. 2026",
            },
            {
                "lead": "Udbetalingsvejen frem for saldoen (ScopeWeaver, SpyCloud)",
                "quote": "looked for the BALANCE, not the RAIL",
                "source": "SpyCloud, 3. dec. 2026",
            },
            {
                "lead": "Indbygget vedholdenhed: dybde frem for bredde, og bliv ved efter første blokering",
                "quote": "Depth over coverage / A first block does not mean the path is exhausted",
                "source": "planner.go:330, worker.go:234 (Upwind)",
            },
        ],
        "detection": [
            {"check": "Porte", "signal": "Uautentificeret konsol på 8787 + mitmproxy på 8788"},
            {"check": "User-Agents", "signal": "artex-pentest/1.0, ARTEX-worker/1.0, artex-readonly/1.0, scopeweaver"},
            {"check": "HTTP-header", "signal": "X-Keenable-Title: ARTEX (web-search-kald)"},
            {"check": "Favicon", "signal": "mmh3: -576220750 (standard-favicon)"},
            {"check": "LLM-egress", "signal": "Tool-navne list_findings, record_fact, insert_assets, shell_send"},
            {"check": "Adfærd", "signal": "Burst-recon, så dyb eskalering mod ét endpoint og straks bypass efter WAF-blok"},
            {"check": "Regelsæt", "signal": "Proofpoint Suricata ET-regler + ThreatDefence Sigma/KQL-pakke"},
        ],
        "models": "GLM-5.3-Flash + DeepSeek-V4-Flash stod for 94 % af 1.164.389 modelkald (SpyCloud)",
        "monitoring": {
            "keywords": list(DEFAULT_THREAT_KEYWORDS),
            "channels_checked": 0,
            "channel_hits": 0,
            "hit_names": [],
        },
    }
