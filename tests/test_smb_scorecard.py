"""Offline unit tests for CIS IG1 / NIS2 / Cyber Insurance SMB Scorecard."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "services" / "feeds"))

from srsec import smb_scorecard  # noqa: E402
from srsec.watchlist import Watchlist  # noqa: E402


def test_build_scorecard_and_render_html() -> None:
    wl = Watchlist(person="Alex Morgan", domains=["example.test"], emails=["alex@example.test"])
    digest = {
        "generated": "2026-12-28 10:00 UTC",
        "surface": {"domains": [{"domain": "example.test"}]},
        "extensions": {
            "mail_audit": {
                "domains": [{"domain": "example.test", "dmarc_policy": "none", "spf_valid": True, "spf_permerror": False, "mta_sts": False}],
            },
            "surface_deep": {"hosts": [{"host": "example.test"}]},
            "deep_scan": {"hosts_crawled": 2},
            "infected_machines": {
                "status": "ok",
                "summary": {"infected_domains": 0, "infected_emails": 0, "infected_ips": 0, "c2_ip_hits": 0, "flagged_outbound_connections": 0},
                "endpoint_posture": {"supported": True, "controls_passed": 4, "controls_total": 4, "hardening_gaps": [], "suspicious_persistence": []},
            },
            "hudsonrock": {"status": "ok"},
            "identity_intel": {"domains": [{"domain": "example.test", "entra_detected": True}]},
            "github_posture": {"status": "ok"},
            "sbom_audit": {"status": "ok", "repos_scanned": 2, "packages_checked": 120, "by_severity": {"critical": 0, "high": 0, "medium": 1, "low": 0}},
            "dnstwist": {"registered": []},
        },
        "correlation": {
            "trends": {"dates": ["2026-12-28"]},
            "findings": [
                {"kind": "dmarc_policy_none", "severity": "high", "status": "open"},
            ],
        },
    }
    sc = smb_scorecard.build_scorecard(digest, wl)
    assert sc["grade"] in ("A", "B", "C", "D", "F")
    assert len(sc["controls"]) == 12
    assert sc["cyber_insurance_ready"] is False
    assert "email_auth" in sc["cyber_insurance_gaps"]

    digest["extensions"]["smb_scorecard"] = sc
    html_da = smb_scorecard.render_scorecard_html(digest, lang="da")
    html_en = smb_scorecard.render_scorecard_html(digest, lang="en")
    assert "SMB Sikkerheds-scorecard" in html_da
    assert "SMB Security Scorecard" in html_en
    assert "Alex Morgan" in html_en
