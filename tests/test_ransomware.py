from datetime import datetime, timezone

from srsec.ransomware import build_report, find_hits, normalize_intel, normalize_live
from srsec.watchlist import Watchlist

WL = Watchlist(domains=["acme-studio.example"], keywords=["alex morgan"])
NOW = datetime(2026, 12, 25, 12, tzinfo=timezone.utc)

LIVE = normalize_live([
    {"post_title": "Comcast", "group_name": "TheCabal", "website": "", "country": "US", "activity": "Technology",
     "discovered": "2026-12-25T08:29:21+00:00"},
    {"post_title": "Alex Morgan", "group_name": "akira", "website": "https://acme-studio.example", "country": "DK",
     "activity": "x", "discovered": "2026-12-24T08:29:21+00:00"},
    {"post_title": "Old victim", "group_name": "qilin", "website": "shop.acme-studio.example", "discovered": "2026-11-01T00:00:00+00:00"},
    {"post_title": "acme-studio.example.evil.com", "group_name": "qilin", "website": "acme-studio.example.evil.com",
     "discovered": "2026-12-24T00:00:00+00:00"},
])
INTEL = normalize_intel({"victims": [
    {"group": "akira", "victim": "Alex Morgan", "discovered": "2026-12-24T08:29:21.5"},
]})


def test_window_counts_and_dedup_hits():
    r = build_report(LIVE, INTEL, WL, days=7, now=NOW, v2_status=404)
    assert r["counts"]["victims_in_window"] == 3
    assert r["counts"]["groups_in_window"] == 3
    assert r["counts"]["hits"] == 1  # same victim in both sources counted once
    assert "domain:acme-studio.example" in r["hits"][0]["matched"]
    assert r["sources"]["ransomware.live_v2_recentvictims_status"] == 404


def test_lookalike_domain_not_hit():
    hits = find_hits([LIVE[3]], WL)
    assert hits == []
