"""Unit tests for srsec.universe_context asset attribution and downgrade rules."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "services" / "feeds"))

from srsec import correlate, universe_context  # noqa: E402
from srsec.watchlist import Watchlist  # noqa: E402


def _make_wl() -> Watchlist:
    return Watchlist(
        person="Example Owner",
        domains=["example.test", "app.example.test"],
        emails=["info@example.test"],
        keywords=["example"],
        tech_stack=["nginx", "nextjs", "deno"],
        entities=[
            {"id": "person:owner", "type": "person", "label": "Example Owner", "links": ["company:co", "email:info"]},
            {"id": "company:co", "type": "company", "label": "Example Co", "tech_stack": ["nginx", "nextjs", "deno"], "links": ["person:owner", "domain:example.test"]},
            {"id": "domain:example.test", "type": "domain", "label": "example.test", "value": "example.test", "links": ["company:co"]},
            {"id": "email:info", "type": "email", "label": "info@example.test", "value": "info@example.test", "links": ["person:owner"]},
        ],
    )


def test_nginx_local_repo_only_nextjs_confirmed_live_and_deno_watchlist_only(tmp_path: Path):
    # Fake sibling repos: sr-multica has nginx in docker-compose; web-app has Next.js in package.json
    (tmp_path / "projects" / "sr-multica").mkdir(parents=True)
    (tmp_path / "projects" / "sr-multica" / "docker-compose.selfhost.yml").write_text(
        "services:\n  proxy:\n    image: nginx:alpine\n", encoding="utf-8",
    )
    (tmp_path / "projects" / "web-app").mkdir(parents=True)
    (tmp_path / "projects" / "web-app" / "package.json").write_text(
        json.dumps({"dependencies": {"next": "15.0.0", "react": "19.0.0"}}), encoding="utf-8",
    )
    fleet = tmp_path / "catalog.json"
    fleet.write_text(json.dumps({"repos": [{"name": "web-app", "status": "live", "category": "vercel", "live": "https://lp.example.test"}]}), encoding="utf-8")

    deep_dir = tmp_path / "deep_scans"
    deep_dir.mkdir()
    (deep_dir / "example.test.json").write_text(json.dumps({
        "domain": "example.test",
        "hosts": [{"host": "lp.example.test", "domain": "example.test", "hosting": "Vercel", "server": "Vercel", "http_status": 200, "tech_stack": ["Next.js", "Vercel"]}],
    }), encoding="utf-8")

    wl = _make_wl()
    digest = {
        "extensions": {
            "surface_deep": {
                "host_summaries": [
                    {"host": "lp.example.test", "domain": "example.test", "hosting": "Vercel", "server": "Vercel", "http_status": 200},
                    {"host": "www.example.test", "domain": "example.test", "hosting": "Framer", "server": "Framer/abc", "http_status": 200},
                ],
            },
            "advisories": {
                "stack_matches": [
                    {"source": "CERT-EU", "title": "2026-022: Critical vulnerabilities in Nginx", "link": "https://cert.europa.eu/x", "published": "2026-11-18", "stack": ["nginx"], "cves": ["CVE-2026-123007"], "critical": True},
                    {"source": "CERT-EU", "title": "Critical Next.js RCE", "link": "https://cert.europa.eu/y", "published": "2026-12-01", "stack": ["nextjs"], "cves": ["CVE-2026-99999"], "critical": True},
                    {"source": "CERT-EU", "title": "Deno runtime issue", "link": "https://cert.europa.eu/z", "published": "2026-12-02", "stack": ["deno"], "cves": ["CVE-2026-88888"], "critical": True},
                ],
            },
        }
    }
    inv = universe_context.build_universe_inventory(
        digest, wl, deep_scans_dir=deep_dir, fleet_catalog_path=fleet, projects_root=tmp_path / "projects",
    )
    digest["extensions"]["universe_inventory"] = inv

    corr = correlate.correlate(digest, wl)
    by_title = {f["title"]: f for f in corr["findings"] if f["kind"] == "advisory_stack_match"}

    ng = by_title["CERT-EU: 2026-022: Critical vulnerabilities in Nginx"]
    assert ng["severity"] == "low"
    assert ng["mitre"] == ""
    assert ng["universe_context"]["exposure_status"] == "local_repo_only"
    assert "`nginx`" in ng["universe_context"]["where_da"]
    assert "0 af 2 live hosts" in ng["universe_context"]["where_da"]
    assert "sr-multica" in ng["universe_context"]["where_da"]
    assert "0 of 2 live hosts" in ng["universe_context"]["where_en"]

    nx = by_title["CERT-EU: Critical Next.js RCE"]
    assert nx["severity"] == "high"
    assert nx["mitre"] == "T1190"
    assert nx["universe_context"]["exposure_status"] == "confirmed_live"
    assert "lp.example.test" in nx["universe_context"]["matched_live_hosts"]

    dn = by_title["CERT-EU: Deno runtime issue"]
    assert dn["severity"] == "low"
    assert dn["mitre"] == ""
    assert dn["universe_context"]["exposure_status"] == "unverified_watchlist_only"


def test_direct_brand_github_and_identity_contexts():
    wl = _make_wl()
    digest = {
        "surface": {"domains": [{"domain": "example.test", "dmarc": "v=DMARC1; p=none", "server": "Framer"}]},
        "extensions": {
            "surface_deep": {"host_summaries": [{"host": "example.test", "domain": "example.test", "hosting": "Framer", "server": "Framer", "http_status": 200}]},
            "dnstwist": {"registered": [{"domain": "examp1e.test", "base": "example.test", "brand": "example", "fuzzer": "homoglyph", "a": ["1.2.3.4"], "mx": ["10 mx.examp1e.test"], "has_mx": True, "owned": False}]},
            "github_posture": {"public_repo_count": 1, "secret_scanning_disabled": [{"repo": "example-org/demo", "can_admin": True}]},
        },
    }
    corr = correlate.correlate(digest, wl)
    dmarc_f = next(f for f in corr["findings"] if f["kind"] == "dmarc_policy_none")
    assert dmarc_f["universe_context"]["exposure_status"] == "direct_asset"
    assert dmarc_f["universe_context"]["hosting"] == "Framer"
    assert dmarc_f["universe_context"]["owner_label"] == "Example Co"

    look_f = next(f for f in corr["findings"] if f["kind"] == "lookalike_registered")
    assert look_f["universe_context"]["exposure_status"] == "brand_external"
    assert "aktiv MX" in look_f["universe_context"]["what_it_means_da"]

    gh_f = next(f for f in corr["findings"] if f["kind"] == "github_secret_scanning_off")
    assert gh_f["universe_context"]["exposure_status"] == "direct_asset"
    assert "example-org/demo" in gh_f["universe_context"]["where_en"]
