"""Offline unit tests for DK/EU advisory RSS collector."""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "feeds"))

from srsec import advisories  # noqa: E402
from srsec.http import FetchError  # noqa: E402
from srsec.watchlist import Watchlist  # noqa: E402

SAMSIK_RSS = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>SAMSIK</title>
  <item>
    <title>20 mio. kr. skal styrke beredskabet</title>
    <link>https://samsik.dk/artikler/2026/12/beredskab/</link>
    <pubDate>Tue, 22 Dec 2026 11:00:00 +0000</pubDate>
    <description><![CDATA[Ingen tech-stack match her [&#8230;]]]></description>
  </item>
</channel></rss>"""

DKCERT_RSS = b"""<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0"><channel><title>Nyheder</title>
  <item>
    <title>Kritisk s&#229;rbarhed i PostgreSQL og nginx (CVE-2026-12345)</title>
    <link>https://www.cert.dk/news/2026-12-18/pg-nginx</link>
    <description>&lt;span&gt;Aktivt udnyttet s&#229;rbarhed CVE-2026-12345 og cve-2026-12345&lt;/span&gt;&lt;br/&gt;&lt;span&gt;Opdater nu&lt;/span&gt;</description>
    <pubDate>Fri, 18 Dec 2026 09:06:42 +0000</pubDate>
  </item>
</channel></rss>"""

CERTEU_RSS = b"""<rss version="2.0"><channel><title>Security Advisories</title>
  <item>
    <title>2026-029: Critical Vulnerability in Next.js</title>
    <link>
        https://cert.europa.eu/publications/security-advisories/2026-029/
    </link>
    <description>Affects Next.js deployments (CVE-2026-54321).&lt;br&gt;Upgrade immediately.</description>
    <pubDate>Mon, 21 Dec 2026 16:48:57 CET</pubDate>
  </item>
</channel></rss>"""


def test_parse_rss_strips_html_and_extracts_stack_and_cves():
    dk = advisories.parse_rss(DKCERT_RSS, "DKCERT", ["postgresql", "nginx", "deno"])
    assert len(dk) == 1
    assert dk[0]["published"] == "2026-12-18"
    assert dk[0]["stack"] == ["postgresql", "nginx"]
    assert dk[0]["cves"] == ["CVE-2026-12345"]
    assert dk[0]["critical"] is True

    eu = advisories.parse_rss(CERTEU_RSS, "CERT-EU", ["nextjs", "openssh"])
    assert len(eu) == 1
    assert eu[0]["link"] == "https://cert.europa.eu/publications/security-advisories/2026-029/"
    assert eu[0]["published"] == "2026-12-21"
    assert eu[0]["stack"] == ["nextjs"]
    assert eu[0]["cves"] == ["CVE-2026-54321"]
    assert eu[0]["critical"] is True


def test_collect_handles_partial_failure():
    wl = Watchlist(tech_stack=["nextjs", "postgresql", "nginx"])
    feeds = [
        {"id": "samsik", "name": "SAMSIK", "url": "https://example.test/samsik"},
        {"id": "dkcert", "name": "DKCERT", "url": "https://example.test/dkcert"},
        {"id": "cert-eu", "name": "CERT-EU", "url": "https://example.test/certeu"},
    ]

    def fake_fetch(url: str) -> bytes:
        if url.endswith("samsik"):
            raise FetchError(url, 503, "HTTP 503")
        if url.endswith("dkcert"):
            return DKCERT_RSS
        return CERTEU_RSS

    now = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)
    out = advisories.collect(wl, days=14, feeds=feeds, fetcher=fake_fetch, now=now)
    assert out["status"] == "partial"
    assert out["counts"]["total"] == 2
    assert out["counts"]["recent"] == 2
    assert out["counts"]["stack_matches"] == 2
    assert out["stack_matches"][0]["source"] == "CERT-EU"
    assert out["sources"][0]["status"].startswith("error:")
    assert set(out["stack_matches"][0].keys()) == set(out["recent"][0].keys())
