"""Watchlist loading."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class Watchlist:
    person: str = ""
    domains: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    keywords: list[str] = field(default_factory=list)
    tech_stack: list[str] = field(default_factory=list)
    # Threat-family terms (e.g. ARTEX variants) matched against Telegram/deepdarkCTI channel names.
    # Kept separate from `keywords`, which are identity terms used for ransomware/alias matching.
    threat_keywords: list[str] = field(default_factory=list)
    extra_hosts: list[str] = field(default_factory=list)
    network_ips: list[str] = field(default_factory=list)
    detect_wan_ip: bool = True
    entities: list[dict] = field(default_factory=list)


def _clean(values) -> list[str]:
    out: list[str] = []
    for v in values or []:
        s = str(v).strip().lower()
        if s and s not in out:
            out.append(s)
    return out


def load_watchlist(path: str | Path) -> Watchlist:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path}: watchlist must be a YAML mapping")
    domains = [d.removeprefix("https://").removeprefix("http://").strip("/") for d in _clean(data.get("domains"))]
    extra_hosts = [
        h.removeprefix("https://").removeprefix("http://").split("/", 1)[0].strip()
        for h in _clean(data.get("extra_hosts"))
    ]
    extra_hosts = [h for h in extra_hosts if h]
    network_ips = _clean(data.get("network_ips"))
    detect_wan_ip = bool(data.get("detect_wan_ip", True))
    raw_entities = data.get("entities") or []
    entities = [e for e in raw_entities if isinstance(e, dict)]
    return Watchlist(
        person=str(data.get("person") or "").strip(),
        domains=domains,
        emails=_clean(data.get("emails")),
        keywords=_clean(data.get("keywords")),
        tech_stack=_clean(data.get("tech_stack")),
        threat_keywords=_clean(data.get("threat_keywords")),
        extra_hosts=extra_hosts,
        network_ips=network_ips,
        detect_wan_ip=detect_wan_ip,
        entities=entities,
    )
