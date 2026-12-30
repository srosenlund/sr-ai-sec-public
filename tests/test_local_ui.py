"""Tests for the local web UI backend, HTML bundler, HTTP server, and report CLI."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scripts import build_report, serve_ui  # noqa: E402
from srsec import ui_render  # noqa: E402


def _make_sample_digest(detail: str = "Sample detail text") -> dict:
    return {
        "generated": "2026-12-27 18:00 UTC",
        "days": 7,
        "watchlist": {
            "person": "Example Owner",
            "domains": ["example.test"],
            "emails": ["info@example.test"],
            "keywords": ["example"],
            "tech_stack": ["nextjs", "postgresql"],
        },
        "pocindex": {
            "counts": {"landed_pocs": 1, "kev_added": 0, "published_with_poc_stack": 1},
            "stack_matches": [
                {
                    "cve": "CVE-2026-99999",
                    "published": "2026-12-26",
                    "stack": ["nextjs"],
                    "kev": False,
                    "epss": 0.12,
                    "title": "Example Next.js advisory",
                }
            ],
            "kev_recent": [],
            "landed": [],
        },
        "ransomware": {
            "counts": {"victims_in_window": 2, "groups_in_window": 1, "hits": 0},
            "top_groups": [["examplegroup", 2]],
            "top_countries": [["DK", 2]],
            "top_sectors": [["Technology", 2]],
        },
        "breaches": {
            "domains": [{"domain": "example.test", "status": "ok", "breach_count": 0, "breach_emails": 0, "last_seen": ""}],
            "emails": [{"email": "info@example.test", "status": "clean", "breaches": []}],
        },
        "surface": {
            "domains": [
                {
                    "domain": "example.test",
                    "dns_a": ["192.0.2.1"],
                    "mx": ["10 mail.example.test"],
                    "ns": ["ns1.example.test"],
                    "caa": [],
                    "spf_status": "strict",
                    "dmarc_policy": "reject",
                    "dnssec": True,
                    "tls_days_left": 60,
                    "hsts": "max-age=31536000",
                    "csp": True,
                    "subdomains_count": 2,
                    "subdomains": ["app.example.test", "api.example.test"],
                    "findings": [],
                }
            ],
            "email_breaches": {"status": "ok", "breach_count": 0, "risk_score": 0, "risk_label": "Low", "breaches": []},
        },
        "extensions": {
            "dnstwist": {
                "permutations_checked": 100,
                "registered": [{"domain": "examp1e.test", "brand": "example", "fuzzer": "homoglyph", "a": ["198.51.100.1"], "mx": [], "has_mx": False, "owned": False}],
                "dot_insertions": [],
            },
            "mail_audit": {
                "domains": [{"domain": "example.test", "spf_valid": True, "dmarc_policy": "reject", "mta_sts": True, "tls_rpt": True}],
            },
            "reputation": {"ipsum_entries": 10, "phishing_domains_entries": 20, "phishing_ips_entries": 5, "flagged_ips": [], "ips_checked": []},
            "ssvc": {"decision_counts": {"act": 1, "attend": 2}},
            "advisories": {"counts": {"total": 1, "recent": 1, "stack_matches": 0}, "stack_matches": [], "recent": []},
            "telegram_preview": {"seed_public_channels": 10, "channels_scanned_run": 5, "channels_tracked": 5, "preview_ok": 4, "new_matches": 0, "counts_by_category": {}, "recent_matches": []},
            "surface_deep": {"hosts_checked": 2, "subdomains_resolved": 2, "dkim_keys_checked": 1, "weak_dkim_keys": [], "tls_issues": [], "cors_misconfigs": [], "dangling_cnames": [], "dangling_cloud_resources": [], "client_secrets": [], "exposed_dev_hosts": [], "insecure_cookie_hosts": [], "sourcemap_hosts": [], "third_party_no_sri_domains": [], "security_txt_missing": [], "robots_sensitive": []},
            "github_posture": {"status": "ok", "public_repo_count": 1, "repos_scanned_gitleaks": 1, "secret_leaks": [], "unpinned_actions": [], "secret_scanning_disabled": [], "unprotected_branches": [], "repos": []},
            "shadowserver": {"status": "awaiting_api_key", "api_key_present": False, "reports_parsed": 0, "findings_count": 0},
            "xon_domain": {"status": "awaiting_api_key", "api_key_present": False, "domains": []},
            "hibp": {"status": "awaiting_api_key", "api_key_present": False, "catalog_count": 100, "recent_breaches": []},
            "hudsonrock": {"status": "ok", "hits": 0, "domains": []},
            "footprint": {"username": "exampleuser", "claimed_count": 0, "top_sites": 10, "claimed": []},
        },
        "correlation": {
            "counts": {"total": 1, "active": 1, "new": 1, "open": 0, "changed": 0, "resolved": 0, "critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
            "mitre_counts": {"T1566": 1},
            "trends": {"dates": ["2026-12-26", "2026-12-27"], "active": [2, 1], "high_crit": [1, 1], "lookalikes": [1, 1], "tg_matches": [0, 0]},
            "entities": [{"id": "domain:example.test", "type": "domain", "label": "example.test", "risk_score": 25, "score_delta_7d": -5, "risk_level": "Middel", "open_findings": 1, "linked_findings": 0, "pivots_count": 0, "links": []}],
            "findings": [
                {
                    "finding_id": "f-1",
                    "entity_id": "domain:example.test",
                    "related_entity_ids": [],
                    "kind": "weak_dmarc",
                    "mitre": "T1566",
                    "severity": "high",
                    "confidence": 0.9,
                    "source_repo": "test",
                    "title": "Example finding",
                    "detail": detail,
                    "pivot_from": "",
                    "first_seen": "2026-12-27T18:00:00Z",
                    "last_seen": "2026-12-27T18:00:00Z",
                    "status": "new",
                }
            ],
            "remediations": [],
            "remediation_counts": {"open": 0, "shown": 0, "quick_wins": 0, "total_risk_drop": 0, "resolved": 0},
        },
    }


def _seed_temp_repo(tmp_path: Path) -> Path:
    (tmp_path / "config").mkdir(parents=True)
    (tmp_path / "watchlists").mkdir(parents=True)
    (tmp_path / "out" / "profiles" / "acme-aps").mkdir(parents=True)
    (tmp_path / "ui").mkdir(parents=True)

    # Copy real UI assets
    for name in ("index.html", "styles.css", "app.js"):
        (tmp_path / "ui" / name).write_text((ROOT / "ui" / name).read_text(encoding="utf-8"), encoding="utf-8")

    (tmp_path / "config" / "watchlist.yaml").write_text(
        yaml.safe_dump({"person": "Default Owner", "domains": ["example.test"]}),
        encoding="utf-8",
    )
    (tmp_path / "watchlists" / "example-company.yaml").write_text(
        yaml.safe_dump({"person": "Example Company ApS", "domains": ["example-co.test"]}),
        encoding="utf-8",
    )
    (tmp_path / "out" / "profiles" / "acme-aps" / "watchlist.yaml").write_text(
        yaml.safe_dump({"person": "Acme ApS", "domains": ["acme.test"]}),
        encoding="utf-8",
    )
    (tmp_path / "out" / "latest_digest.json").write_text(
        json.dumps(_make_sample_digest()),
        encoding="utf-8",
    )
    return tmp_path


def test_discover_and_resolve_profiles_blocks_traversal(tmp_path: Path) -> None:
    repo = _seed_temp_repo(tmp_path)
    profs = ui_render.discover_profiles(repo)
    ids = [p["id"] for p in profs]
    assert "default" in ids
    assert "watchlist:example-company" in ids
    assert "adhoc:acme-aps" in ids

    resolved = ui_render.resolve_profile(repo, "watchlist:example-company")
    assert resolved["label"] == "Example Company ApS"

    for bad in ("../etc/passwd", "watchlist:../../secret", "nonexistent"):
        with pytest.raises(KeyError):
            ui_render.resolve_profile(repo, bad)


def test_create_adhoc_profile_validates_domain(tmp_path: Path) -> None:
    repo = _seed_temp_repo(tmp_path)
    prof = ui_render.create_adhoc_profile(
        repo,
        "Nordic Demo ApS",
        "https://demo.example.test/",
        stack=["nextjs", "postgresql"],
        extra_hosts=["app.demo.example.test"],
    )
    assert prof["domains"] == ["demo.example.test"]
    assert prof["source"] == "adhoc"
    saved = yaml.safe_load((repo / prof["watchlist_path"]).read_text(encoding="utf-8"))
    assert saved["extra_hosts"] == ["app.demo.example.test"]

    for bad_dom in ("not a domain", "javascript:alert(1)", "example.test;rm -rf /", "../evil"):
        with pytest.raises(ValueError):
            ui_render.create_adhoc_profile(repo, "Bad Co", bad_dom)


def test_render_standalone_html_escapes_script_and_hides_secrets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _seed_temp_repo(tmp_path)
    fake_secret = "SYNTHETIC_UNIT_TEST_SECRET_VALUE_987654"
    monkeypatch.setenv("XPOSEDORNOT_API_KEY", fake_secret)
    monkeypatch.delenv("HIBP_API_KEY", raising=False)

    digest = _make_sample_digest(detail="</script><script>alert(1)</script>")
    html = ui_render.render_standalone_html(repo, digest, profile_id="default", profiles=ui_render.discover_profiles(repo))

    assert fake_secret not in html
    assert r"<\/script>" in html
    assert "</script><script>alert(1)" not in html
    assert "navigator.languages" in html
    assert "Overblik" in html
    assert "Overview" in html
    assert '"mode":"standalone"' in html
    assert '"xon":true' in html
    assert '"hibp":false' in html


def test_http_server_endpoints_and_security_headers(tmp_path: Path) -> None:
    repo = _seed_temp_repo(tmp_path)
    httpd, _ = serve_ui.create_server(repo, host="127.0.0.1", port=0, default_profile="default")
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        for route, expected_ct in (
            ("/", "text/html"),
            ("/styles.css", "text/css"),
            ("/app.js", "application/javascript"),
            ("/api/profiles", "application/json"),
            ("/api/digest?profile=default", "application/json"),
            ("/api/export.html?profile=default", "text/html"),
        ):
            with urllib.request.urlopen(base + route, timeout=5) as resp:
                assert resp.status == 200
                assert expected_ct in resp.headers.get("Content-Type", "")
                assert resp.headers.get("X-Content-Type-Options") == "nosniff"
                assert resp.headers.get("X-Frame-Options") == "DENY"
                assert resp.headers.get("Referrer-Policy") == "no-referrer"
                assert "default-src 'self'" in resp.headers.get("Content-Security-Policy", "")
                body = resp.read().decode("utf-8")
                if route == "/api/profiles":
                    data = json.loads(body)
                    assert len(data["profiles"]) >= 3
                if route == "/api/digest?profile=default":
                    data = json.loads(body)
                    assert data["digest"]["watchlist"]["domains"] == ["example.test"]
                    assert "autoSchedule" in data
                    assert data["autoSchedule"]["enabled"] is False
                if route == "/api/export.html?profile=default":
                    assert "__SRSEC_BOOTSTRAP__" in body

        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(base + "/api/digest?profile=../etc/passwd", timeout=5)
        assert exc.value.code == 404
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_profile_needs_refresh(tmp_path: Path) -> None:
    import os
    import time

    repo = _seed_temp_repo(tmp_path)
    prof = ui_render.resolve_profile(repo, "default")
    latest = repo / "out" / "latest_digest.json"
    ds_dir = repo / "out" / "deep_scans"

    # Missing deep scan JSON triggers refresh even when digest is fresh.
    needs, reason = ui_render.profile_needs_refresh(repo, prof, max_age_hours=6.0)
    assert needs is True and reason == "missing_deep_scan:example.test"

    # Fresh digest + deep scan JSON => no refresh needed.
    ds_dir.mkdir(parents=True, exist_ok=True)
    (ds_dir / "example.test.json").write_text("{}", encoding="utf-8")
    needs2, reason2 = ui_render.profile_needs_refresh(repo, prof, max_age_hours=6.0)
    assert needs2 is False and reason2 == "fresh"

    # Stale digest (> max_age_hours) triggers refresh.
    old_ts = time.time() - 7 * 3600
    os.utime(latest, (old_ts, old_ts))
    needs3, reason3 = ui_render.profile_needs_refresh(repo, prof, max_age_hours=6.0)
    assert needs3 is True and reason3.startswith("stale_digest_")

    # Missing digest triggers refresh.
    latest.unlink()
    needs4, reason4 = ui_render.profile_needs_refresh(repo, prof, max_age_hours=6.0)
    assert needs4 is True and reason4 == "missing_digest"


def test_build_report_cli_from_json(tmp_path: Path) -> None:
    src = tmp_path / "digest.json"
    out_html = tmp_path / "report.html"
    src.write_text(json.dumps(_make_sample_digest()), encoding="utf-8")
    rc = build_report.main(["--from-json", str(src), "--out", str(out_html)])
    assert rc == 0
    content = out_html.read_text(encoding="utf-8")
    assert "window.__SRSEC_BOOTSTRAP__" in content
    assert "example.test" in content


def test_run_all_persists_latest_digest(tmp_path: Path) -> None:
    hist_dir = tmp_path / "hist"
    out_json = tmp_path / "explicit.json"
    cmd = [
        sys.executable,
        str(ROOT / "services" / "feeds" / "run_all.py"),
        "--watchlist", str(ROOT / "config" / "watchlist.example.yaml"),
        "--history-dir", str(hist_dir),
        "--format", "json",
        "--out", str(out_json),
        "--skip", "pocindex",
        "--skip", "ransomware",
        "--skip", "breaches",
        "--skip", "surface",
        "--skip", "extensions",
        "--skip", "dnstwist",
        "--skip", "mail_audit",
        "--skip", "ssvc",
        "--skip", "footprint",
        "--skip", "hibp",
        "--skip", "hudsonrock",
        "--skip", "xon_domain",
        "--skip", "advisories",
        "--skip", "telegram_preview",
        "--skip", "surface_deep",
        "--skip", "deep_scan",
        "--skip", "github_posture",
        "--skip", "shadowserver",
        "--skip", "identity_intel",
    ]
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    latest = hist_dir / "latest_digest.json"
    assert latest.exists()
    data = json.loads(latest.read_text(encoding="utf-8"))
    assert "correlation" in data


def test_deep_scan_api_allowlist_and_persistence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _seed_temp_repo(tmp_path)
    fake_report = {
        "target": "example.test",
        "domain": "example.test",
        "mode": "domain",
        "scanned_at": "2026-12-27T21:00:00Z",
        "duration_s": 0.2,
        "discovery_sources": {"hackertarget": 1},
        "wildcard_ips": [],
        "subdomains": [],
        "hosts": [],
        "dangling_cnames": [],
        "findings": [],
        "summary": {"subdomains_total": 1, "subdomains_live": 1, "pages_crawled": 2, "js_bundles_scanned": 1, "api_routes_found": 0, "backend_urls_found": 0, "exposed_files_count": 0, "findings_total": 0, "findings_high_crit": 0},
    }
    monkeypatch.setattr(ui_render.deep_scan_mod, "scan_domain", lambda dom, **kw: fake_report)

    # Validate allowlist rejects out-of-scope targets and path traversal.
    clean, owner = ui_render.validate_deep_target(repo, ui_render.resolve_profile(repo, "default"), "https://app.example.test/")
    assert (clean, owner) == ("app.example.test", "example.test")
    for bad in ("evil.other.test", "../etc/passwd", "not a domain"):
        with pytest.raises(ValueError):
            ui_render.validate_deep_target(repo, ui_render.resolve_profile(repo, "default"), bad)

    # Persist via helper and verify listing + standalone export embedding.
    prof = ui_render.resolve_profile(repo, "default")
    saved = ui_render.run_deep_scan_target(repo, prof, "example.test", mode="domain")
    assert saved["target"] == "example.test"
    listed = ui_render.list_deep_scans(repo, prof)
    assert len(listed) == 1 and listed[0]["target"] == "example.test"
    assert ui_render.load_deep_scan(repo, prof, "../etc/passwd") is None

    html = ui_render.render_standalone_html(repo, _make_sample_digest(), profile_id="default", profiles=ui_render.discover_profiles(repo))
    assert '"deepReports":{"example.test":' in html

    # Verify HTTP API endpoints enforce allowlist and return saved report.
    httpd, _ = serve_ui.create_server(repo, host="127.0.0.1", port=0, default_profile="default")
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        with urllib.request.urlopen(base + "/api/deep-scan?profile=default", timeout=5) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert len(data["scans"]) == 1
        with urllib.request.urlopen(base + "/api/deep-scan?profile=default&target=example.test", timeout=5) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert data["report"]["target"] == "example.test"

        req = urllib.request.Request(
            base + "/api/deep-scan",
            data=json.dumps({"profile": "default", "target": "evil.other.test"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req, timeout=5)
        assert exc.value.code == 400
    finally:
        httpd.shutdown()
        httpd.server_close()
