"""Offline unit tests for Nordic CERT advisories & Danish/Nordic zero-key intel."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "feeds"))

from srsec import advisories, correlate as correlate_mod, nordic_dk_intel  # noqa: E402
from srsec.watchlist import Watchlist  # noqa: E402


NSM_RSS_092 = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="0.92"><channel><title>NSM</title>
  <item>
    <title>Kritisk s&#229;rbarhet i nginx (CVE-2026-99999)</title>
    <link>https://nsm.no/varsel/nginx-99999</link>
    <pubDate>Tue, 22 Dec 2026 10:00:00 +0100</pubDate>
    <description>Aktiv utnyttelse av CVE-2026-99999 i nginx.</description>
  </item>
</channel></rss>"""

CERT_SE_RSS = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>CERT-SE</title>
  <item>
    <title>Allvarlig s&#229;rbarhet i nginx (CVE-2026-99999)</title>
    <link>https://www.cert.se/2026/12/nginx</link>
    <pubDate>Mon, 21 Dec 2026 09:00:00 +0100</pubDate>
    <description>Allvarlig brist som p&#229;verkar nginx (CVE-2026-99999).</description>
  </item>
</channel></rss>"""

NCSC_FI_RSS = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>NCSC-FI</title>
  <item>
    <title>Advisory: Critical PostgreSQL flaw (CVE-2026-88888)</title>
    <link>https://www.kyberturvallisuuskeskus.fi/en/advisory/88888</link>
    <pubDate>Wed, 23 Dec 2026 08:00:00 GMT</pubDate>
    <description>Critical PostgreSQL update required.</description>
  </item>
</channel></rss>"""


def test_nordic_cert_feeds_and_cve_dedupe():
    ids = [f["id"] for f in advisories.DEFAULT_FEEDS]
    assert "nsm-no" in ids
    assert "cert-se" in ids
    assert "ncsc-fi" in ids

    wl = Watchlist(tech_stack=["nginx", "postgresql"])
    feeds = [
        {"id": "nsm-no", "name": "NSM Norway", "url": "https://example.test/nsm"},
        {"id": "cert-se", "name": "CERT-SE", "url": "https://example.test/se"},
        {"id": "ncsc-fi", "name": "NCSC-FI", "url": "https://example.test/fi"},
    ]

    def fake_fetch(url: str) -> bytes:
        if url.endswith("nsm"):
            return NSM_RSS_092
        if url.endswith("se"):
            return CERT_SE_RSS
        return NCSC_FI_RSS

    now = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
    out = advisories.collect(wl, days=14, feeds=feeds, fetcher=fake_fetch, now=now)
    assert out["status"] == "ok"
    assert out["counts"]["total"] == 3
    # CVE-2026-99999 reported by both NSM Norway and CERT-SE -> deduped to 1 entry
    assert out["counts"]["stack_matches"] == 2
    nginx_item = next(i for i in out["stack_matches"] if "CVE-2026-99999" in i["cves"])
    assert nginx_item["source"] == "NSM Norway"
    assert nginx_item["also_reported_by"] == ["CERT-SE"]
    assert nginx_item["critical"] is True
    assert set(out["stack_matches"][0].keys()) == set(out["recent"][0].keys())


def test_cvr_enrichment_exact_and_name_match():
    wl = Watchlist(
        entities=[
            {"id": "company:a", "type": "company", "label": "NordicSafe ApS", "cvr": "12345678"},
            {"id": "company:b", "type": "company", "label": "Acme Labs"},
        ]
    )

    def fake_fetch(url: str) -> bytes:
        if "/virksomhed/12345678" in url:
            return json.dumps({
                "data": {
                    "cvrNummer": 12345678,
                    "navn": "NordicSafe ApS",
                    "status": "NORMAL",
                    "virksomhedsform": "ApS",
                    "stiftelsesdato": "2020-01-15",
                    "branche": {"tekst": "IT-konsulentbistand"},
                }
            }).encode("utf-8")
        if "/soeg?q=Acme" in url:
            return json.dumps({
                "data": [
                    {
                        "cvrNummer": 87654321,
                        "navn": "ACME LABS A/S",
                        "status": "NORMAL",
                        "virksomhedsform": "A/S",
                        "postby": "København",
                    }
                ]
            }).encode("utf-8")
        return b""

    res = nordic_dk_intel.fetch_cvr_enrichment(wl, fetcher=fake_fetch)
    assert res["status"] == "ok"
    assert res["attribution"] == "BLOO / CVR (Erhvervsstyrelsen)"
    assert len(res["lookups"]) == 2
    assert res["lookups"][0]["match_confidence"] == "exact_cvr"
    assert res["lookups"][0]["cvr"] == "12345678"
    assert res["lookups"][1]["match_confidence"] == "name_match"
    assert res["lookups"][1]["candidates"][0]["cvr"] == "87654321"
    assert "does not prove" in res["lookups"][1]["note"].lower()


def test_dhd_dk_and_regression_detection():
    wl = Watchlist(domains=["example.dk", "example.com"])

    def fake_fetch(url: str) -> bytes:
        if url.endswith("/example.dk"):
            return json.dumps({
                "data": {
                    "scan": {"id": 200, "scanned_at": "2026-12-28 09:00:00"},
                    "ns": [{"nameserver": "ns1.example.dk"}],
                    "mx": [{"host": "mx1.example.dk"}],
                    "dnssec": {"status": "insecure"},
                    "dmarc": [{"txt": "v=DMARC1; p=reject"}],
                    "txt": [{"txt": "v=spf1 -all"}],
                    "mtasts": {"status": "missing", "txt_found": 0},
                    "caa": [{"value": "letsencrypt.org"}],
                }
            }).encode("utf-8")
        if url.endswith("/example.dk/history"):
            return json.dumps({
                "data": [
                    {"id": 200, "scanned_at": "2026-12-28 09:00:00", "ns_cnt": 1, "mx_cnt": 1, "dnssec": "insecure"},
                    {"id": 199, "scanned_at": "2026-12-21 09:00:00", "ns_cnt": 2, "mx_cnt": 1, "dnssec": "secure"},
                ]
            }).encode("utf-8")
        return b""

    res = nordic_dk_intel.fetch_dhd_dk(wl, fetcher=fake_fetch)
    assert res["status"] == "ok"
    assert res["source"] == "dhd.dk (third-party .dk zone scan)"
    assert len(res["domains"]) == 1  # skips .com
    dom = res["domains"][0]
    assert dom["history_scans_count"] == 2
    assert "dnssec_dropped" in dom["regressions"]
    assert "ns_changed" in dom["regressions"]
    assert res["regressions_count"] == 2

    # Direct full-snapshot regression checks
    regs = nordic_dk_intel.detect_dhd_regressions(
        {"dnssec": "insecure", "dmarc": "none", "mta_sts": "missing", "mx": ["a.test"], "ns": ["ns1.test"]},
        {"dnssec": "secure", "dmarc": "reject", "mta_sts": "enforce", "mx": ["b.test"], "ns": ["ns2.test"]},
    )
    assert set(regs) == {"dnssec_dropped", "dmarc_weakened", "mta_sts_dropped", "mx_changed", "ns_changed"}


def test_fm_incidents_bom_and_watchlist_match():
    csv_text = (
        "\ufeffdate,id,title,countries,tags,summary,details,caveat,sources,source_urls\n"
        "2026-12-27,inc-1,NordicSafe ApS vendor breach,DK,Denmark; Breach,Test summary,Details,,Src,https://example.test/1\n"
        "2026-12-20,inc-2,Other Org SE,SE,Sweden,Summary,Details,,Src,https://example.test/2\n"
        "2026-12-19,inc-3,Other Org NO,NO,Norway,Summary,Details,,Src,https://example.test/3\n"
        "2026-09-01,inc-old,Old Event,DK,Denmark,Summary,Details,,Src,https://example.test/old\n"
    ).encode("utf-8")

    wl = Watchlist(
        domains=["nordicsafe.dk"],
        entities=[{"id": "company:ns", "type": "company", "label": "NordicSafe ApS"}],
    )
    now = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
    res = nordic_dk_intel.fetch_fm_incidents(wl, days=30, fetcher=lambda _u: csv_text, now=now)
    assert res["status"] == "ok"
    assert res["attribution"] == "FM CyberSecurity (CC BY 4.0)"
    assert res["counts_by_country"] == {"DK": 1, "NO": 1, "SE": 1}
    assert len(res["recent"]) == 3
    assert res["recent"][0]["id"] == "inc-1"  # DK sorted first
    assert len(res["watchlist_hits"]) == 1
    assert "NordicSafe ApS" in res["watchlist_hits"][0]["matched"]


def test_correlate_emits_nordic_incident_and_dns_regression(tmp_path: Path):
    wl = Watchlist(
        person="Maja Example",
        domains=["nordicsafe.dk"],
        entities=[
            {"id": "person:maja", "type": "person", "label": "Maja Example", "links": ["company:ns"]},
            {"id": "company:ns", "type": "company", "label": "NordicSafe ApS", "links": ["domain:nordicsafe.dk"]},
            {"id": "domain:nordicsafe.dk", "type": "domain", "value": "nordicsafe.dk", "label": "nordicsafe.dk"},
        ],
    )
    digest = {
        "extensions": {
            "nordic_dk_intel": {
                "fm_incidents": {
                    "watchlist_hits": [
                        {
                            "id": "inc-1",
                            "date": "2026-12-27",
                            "title": "NordicSafe ApS vendor breach",
                            "countries": ["DK"],
                            "summary": "Public notice",
                            "matched": ["NordicSafe ApS"],
                            "source_url": "https://example.test/1",
                            "attribution": "FM CyberSecurity (CC BY 4.0)",
                        }
                    ]
                },
                "dhd_dk": {
                    "domains": [
                        {
                            "domain": "nordicsafe.dk",
                            "source": "dhd.dk (third-party .dk zone scan)",
                            "scanned_at": "2026-12-28 09:00:00",
                            "previous_scanned_at": "2026-12-21 09:00:00",
                            "regressions": ["dnssec_dropped"],
                        }
                    ]
                },
                "resources": list(nordic_dk_intel.DANISH_SMB_RESOURCES),
            }
        }
    }
    corr = correlate_mod.correlate(digest, wl, history_path=tmp_path / "h.json", trends_path=tmp_path / "t.json")
    kinds = {f["kind"]: f for f in corr["findings"]}
    assert "nordic_incident_hit" in kinds
    assert kinds["nordic_incident_hit"]["severity"] == "high"
    assert kinds["nordic_incident_hit"]["mitre"] == "T1589"
    assert kinds["nordic_incident_hit"]["category"] == "threat"
    assert "dk_dns_regression" in kinds
    assert kinds["dk_dns_regression"]["severity"] == "medium"
    assert kinds["dk_dns_regression"]["category"] == "hardening"
    assert kinds["dk_dns_regression"]["universe_context"]["exposure_status"] == "direct_asset"
