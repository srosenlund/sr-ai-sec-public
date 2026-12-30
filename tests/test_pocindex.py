from datetime import date

from srsec.pocindex_kev import build_report, stack_matches
from srsec.watchlist import Watchlist

WL = Watchlist(tech_stack=["nginx", "linux", "nextjs"])

CVE_LIST = [
    {"cve": "CVE-2026-1", "desc": "nginx resolver bug", "product": ["nginx"], "title": "nginx bug",
     "published": "2026-12-22", "poc": ["https://example.org/a"]},
    {"cve": "CVE-2026-2", "desc": "Something in a printer", "published": "2026-12-23", "poc": ["x"]},
    {"cve": "CVE-2026-3", "desc": "old linux issue", "product": ["Linux"], "published": "2026-01-01", "poc": ["x"]},
    {"cve": "CVE-2026-4", "desc": "no poc yet", "published": "2026-12-23"},
]
TRENDING = {"generated": "t", "landed": [
    {"cve": "CVE-2026-2", "released": "2026-12-24T10:00:00Z", "title": "printer", "kev": False, "url": "u", "page": "/CVE-2026-2"},
    {"cve": "CVE-2026-1", "released": "2026-12-01T10:00:00Z", "title": "old landing", "url": "u"},
]}
EPSS = {"CVE-2026-1": [0.5, 0.9], "CVE-2026-2": [0.01, 0.2]}
KEV = {"catalogVersion": "v", "vulnerabilities": [
    {"cveID": "CVE-2026-1", "dateAdded": "2026-12-21", "vendorProject": "F5", "product": "nginx",
     "vulnerabilityName": "n", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2026-9", "dateAdded": "2026-12-20", "vendorProject": "Acme", "product": "Widget",
     "vulnerabilityName": "w", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2020-1", "dateAdded": "2021-11-03", "vendorProject": "Old", "product": "Old"},
]}


def test_stack_matches_prefers_product():
    assert stack_matches(CVE_LIST[0], ["nginx"]) == (["nginx"], "product")
    # Free-text description is no longer used for stack matching.
    assert stack_matches({"desc": "a linux kernel flaw"}, ["linux"]) == ([], None)


def test_window_and_counts():
    r = build_report(CVE_LIST, TRENDING, EPSS, KEV, WL, days=7, today=date(2026, 12, 25))
    c = r["counts"]
    assert c["landed_pocs"] == 1
    assert c["kev_added"] == 2
    assert c["kev_added_with_poc"] == 1
    assert c["kev_added_stack"] == 1
    assert c["published_with_poc"] == 2  # CVE-2026-4 has no poc
    assert [m["cve"] for m in r["stack_matches"]] == ["CVE-2026-1"]
    assert r["stack_matches"][0]["kev"] is True
    assert r["stack_matches"][0]["epss"] == 0.5
