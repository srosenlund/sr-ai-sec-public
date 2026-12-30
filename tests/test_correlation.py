"""Unit tests for the unified entity graph, normalized Finding correlation engine, and SetPageData schema consistency."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "services" / "feeds"))
sys.path.insert(0, str(ROOT / "scripts"))

from srsec.correlate import correlate  # noqa: E402
from srsec.entities import export_telescope_rules, load_entity_graph, normalize_phone  # noqa: E402
from srsec.watchlist import load_watchlist  # noqa: E402
import page_snapshot  # noqa: E402


def _json_kind(v) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "bool"
    if isinstance(v, (int, float)):
        return "number"
    if isinstance(v, str):
        return "string"
    if isinstance(v, list):
        return "array"
    if isinstance(v, dict):
        return "object"
    return type(v).__name__


def assert_setpagedata_uniform(obj, path: str = "$") -> None:
    """Assert zero None/null values and strictly one JSON kind per key across every array of objects."""
    assert obj is not None, f"Null/None value at {path}"
    if isinstance(obj, dict):
        for k, v in obj.items():
            assert_setpagedata_uniform(v, f"{path}.{k}")
    elif isinstance(obj, list):
        elem_kinds = {_json_kind(x) for x in obj}
        assert "null" not in elem_kinds, f"Null element in array at {path}"
        assert len(elem_kinds) <= 1, f"Mixed element kinds {elem_kinds} in array at {path}"
        if obj and isinstance(obj[0], dict):
            key_kinds: dict[str, set[str]] = {}
            all_keys = set(obj[0].keys())
            for i, item in enumerate(obj):
                assert set(item.keys()) == all_keys, f"Inconsistent keys at {path}[{i}]: {set(item.keys()) ^ all_keys}"
                for k, v in item.items():
                    key_kinds.setdefault(k, set()).add(_json_kind(v))
                    assert_setpagedata_uniform(v, f"{path}[{i}].{k}")
            for k, kinds in key_kinds.items():
                assert len(kinds) == 1, f"Mixed JSON kinds for {path}[].{k}: {kinds}"
        else:
            for i, item in enumerate(obj):
                assert_setpagedata_uniform(item, f"{path}[{i}]")


def test_normalize_phone_danish_and_masking():
    n = normalize_phone("+4555501234")
    assert n["e164"] == "+4555501234"
    assert n["masked"] == "+45 •••• 1234"
    assert n["variants"] == ["+4555501234", "004555501234", "55501234", "55 50 12 34"]

    n2 = normalize_phone("55 50 12 34")
    assert n2["e164"] == "+4555501234"
    assert n2["masked"] == "+45 •••• 1234"


def test_entity_graph_bidirectional_and_telescope_rules():
    wl = load_watchlist(ROOT / "config" / "watchlist.example.yaml")
    g = load_entity_graph(wl)
    assert len(g.entities) == 12
    # Bidirectional symmetry
    for src, neighbors in g.adjacency.items():
        for dst in neighbors:
            assert src in g.adjacency[dst], f"Missing reverse edge {dst} -> {src}"
    # Phone display label is masked
    assert g.entities["phone:alex-mobile"].display_label == "+45 •••• 1234"
    # TeleScope rules include phone variants, domains, emails, persons/companies
    rules = export_telescope_rules(g)
    all_kw = [kw for r in rules for kw in r["keywords"]]
    assert "+4555501234" in all_kw
    assert "55 50 12 34" in all_kw
    assert "alex@acme-studio.example" in all_kw
    assert "acme-labs.example" in all_kw


def _sample_digest() -> dict:
    return {
        "surface": {
            "person": "Alex Morgan",
            "email": "alex@acme-studio.example",
            "email_breaches": {
                "status": "ok",
                "risk_score": 16,
                "breach_count": 1,
                "breaches": [
                    {"name": "TLDRtech", "year": "2026", "data_classes": ["Email", "Name", "Social profiles"]}
                ],
            },
            "domains": [
                {"domain": "acme-studio.example", "caa": [], "dmarc": "v=DMARC1; p=quarantine;"},
                {"domain": "acme-labs.example", "caa": ["0 issue letsencrypt.org"], "dmarc": "v=DMARC1; p=none;"},
                {"domain": "northstar.example", "caa": [], "dmarc": None, "hsts": "max-age=0"},
            ],
        },
        "extensions": {
            "mail_audit": {
                "domains": [
                    {"domain": "acme-studio.example", "spf_valid": True, "dmarc_policy": "quarantine", "mta_sts": False},
                    {"domain": "acme-labs.example", "spf_valid": True, "dmarc_policy": "none", "mta_sts": False},
                    {"domain": "northstar.example", "spf_valid": False, "dmarc_policy": "missing", "mta_sts": False},
                ]
            },
            "dnstwist": {
                "registered": [
                    {"domain": "acme-labs.ai", "base": "acme-labs.example", "fuzzer": "tld-swap", "a": ["1.2.3.4"], "mx": ["mx.example"], "has_mx": True, "owned": False},
                    {"domain": "northstar.com", "base": "northstar.example", "fuzzer": "tld-swap", "a": ["5.6.7.8"], "mx": [], "has_mx": False, "owned": True},
                ]
            },
            "reputation": {"ips_checked": [], "phishing_domain_hits": [], "phishing_lookalike_hits": []},
            "ssvc": {"table": {"CVE-2026-9999": {"decision": "act", "sla_days": 14, "technical_impact": "total", "due_date": "2026-12-30"}}},
            "footprint": {"username": "alexmorgan", "top_sites": 150, "claimed_count": 13, "claimed": [{"site": "GitHub", "url": "https://github.com/alexmorgan"}]},
            "hibp": {"status": "awaiting_api_key", "api_key_present": False, "catalog_count": 1065, "catalog_domain_hits": [], "account_checks": {}},
        },
        "pocindex": {
            "stack_matches": [
                {"cve": "CVE-2026-125632", "title": "Linux issue", "kev": False, "epss": 0.05, "stack": ["linux"]},
            ],
            "kev_recent": [
                {"cve": "CVE-2026-9999", "vendor": "Supabase", "product": "Supabase Studio"},
            ],
        },
        "ransomware": {"hits": []},
    }


def test_correlate_diff_lifecycle_and_risk_scores(tmp_path: Path):
    wl = load_watchlist(ROOT / "config" / "watchlist.example.yaml")
    hist = tmp_path / "findings_history.json"
    d1 = _sample_digest()

    # Run 1: everything is "new"
    c1 = correlate(d1, wl, history_path=hist, now="2026-12-25T12:00:00Z")
    assert c1["counts"]["new"] == c1["counts"]["active"]
    assert c1["counts"]["resolved"] == 0
    assert_setpagedata_uniform(c1)

    # Phone must never leak unmasked number in graph entities or findings
    c1_json = json.dumps(c1, ensure_ascii=False)
    assert "55501234" not in c1_json
    assert "+45 •••• 1234" in c1_json

    # Entity risk scores are computed and bounded 0..100
    by_id = {e["id"]: e for e in c1["entities"]}
    assert 0 < by_id["domain:northstar.example"]["risk_score"] <= 100
    assert 0 < by_id["company:northstar"]["risk_score"] <= 100
    assert 0 < by_id["company:acme-labs"]["risk_score"] <= 100

    # Run 2: same digest -> all findings become "open", first_seen preserved
    c2 = correlate(d1, wl, history_path=hist, now="2026-12-25T12:30:00Z")
    assert c2["counts"]["new"] == 0
    assert c2["counts"]["open"] == c2["counts"]["active"]
    for f in c2["findings"]:
        assert f["first_seen"] == "2026-12-25T12:00:00Z"
        assert f["last_seen"] == "2026-12-25T12:30:00Z"

    # Run 3: fix DMARC on acme-labs.example -> missing/none finding resolves; change breach detail -> changed
    d3 = _sample_digest()
    d3["extensions"]["mail_audit"]["domains"][1]["dmarc_policy"] = "reject"
    d3["surface"]["email_breaches"]["risk_score"] = 55
    c3 = correlate(d3, wl, history_path=hist, now="2026-12-25T13:00:00Z")
    statuses = {(f["entity_id"], f["kind"]): f["status"] for f in c3["findings"]}
    assert statuses[("domain:acme-labs.example", "dmarc_policy_none")] == "resolved"
    assert statuses[("email:alex-work", "email_breach")] == "changed"
    assert_setpagedata_uniform(c3)


def test_compact_graph_and_page_snapshot_schema_uniformity():
    wl = load_watchlist(ROOT / "config" / "watchlist.example.yaml")
    corr = correlate(_sample_digest(), wl, history_path=None, now="2026-12-25T12:00:00Z")
    cg = page_snapshot.compact_graph(corr)
    assert_setpagedata_uniform(cg)
    # Also validate existing live out/page_snapshot.json if present
    live_snap = ROOT / "out" / "page_snapshot.json"
    if live_snap.exists():
        data = json.loads(live_snap.read_text(encoding="utf-8"))
        assert_setpagedata_uniform(data)


def test_advisories_and_telegram_preview_correlation_and_snapshot_uniformity():
    wl = load_watchlist(ROOT / "config" / "watchlist.example.yaml")
    d = _sample_digest()
    d["extensions"]["advisories"] = {
        "status": "ok",
        "window_days": 30,
        "counts": {"total": 10, "recent": 3, "stack_matches": 1},
        "sources": [{"id": "cert-eu", "name": "CERT-EU", "status": "ok", "items": 10, "recent": 3, "stack_matches": 1}],
        "stack_matches": [
            {
                "source": "CERT-EU",
                "title": "Critical Vulnerability in Next.js",
                "published": "2026-12-21",
                "link": "https://cert.europa.eu/publications/security-advisories/2026-029/",
                "stack": ["nextjs"],
                "cves": ["CVE-2026-54321"],
                "critical": True,
            }
        ],
        "recent": [
            {
                "source": "CERT-EU",
                "title": "Critical Vulnerability in Next.js",
                "published": "2026-12-21",
                "link": "https://cert.europa.eu/publications/security-advisories/2026-029/",
                "stack": ["nextjs"],
                "cves": ["CVE-2026-54321"],
                "critical": True,
            }
        ],
    }
    d["extensions"]["telegram_preview"] = {
        "status": "ok",
        "seed_public_channels": 379,
        "channels_scanned_run": 10,
        "channels_tracked": 10,
        "preview_ok": 5,
        "preview_disabled": 4,
        "not_found": 1,
        "new_matches": 2,
        "counts_by_category": {"watchlist": 1, "phone": 1, "artex": 0, "stealer": 2, "creds": 0, "cve": 1, "iab": 0},
        "recent_matches": [
            {
                "channel": "chan_one",
                "post_id": 101,
                "timestamp": "2026-12-27T08:00:00",
                "rule": "Watchlist: person, domains and emails",
                "category": "watchlist",
                "severity": "critical",
                "permalink": "https://t.me/chan_one/101",
                "excerpt": "Mentioned northstar.com [REDACTED_CRED]",
            },
            {
                "channel": "chan_one",
                "post_id": 102,
                "timestamp": "2026-12-27T08:05:00",
                "rule": "Watchlist: phone variants (masked)",
                "category": "phone",
                "severity": "critical",
                "permalink": "https://t.me/chan_one/102",
                "excerpt": "Matched +45 •••• 1234 · [REDACTED_PHONE]",
            },
            {
                "channel": "chan_one",
                "post_id": 103,
                "timestamp": "2026-12-27T08:10:00",
                "rule": "Stealer logs",
                "category": "stealer",
                "severity": "high",
                "permalink": "https://t.me/chan_one/103",
                "excerpt": "General noise only",
            },
        ],
    }

    corr = correlate(d, wl, history_path=None, now="2026-12-27T12:00:00Z")
    kinds = {(f["entity_id"], f["kind"]) for f in corr["findings"]}
    assert ("company:acme-labs", "advisory_stack_match") in kinds or ("domain:acme-labs.example", "advisory_stack_match") in kinds or any(f["kind"] == "advisory_stack_match" for f in corr["findings"])
    assert ("person:alex", "telegram_watchlist_hit") in kinds
    assert ("phone:alex-mobile", "telegram_watchlist_hit") in kinds
    # Generic stealer noise must not emit a finding
    assert not any(f["kind"] == "telegram_watchlist_hit" and "chan_one/103" in f["pivot_from"] for f in corr["findings"])

    ext_snap = page_snapshot.denull(page_snapshot.compact_extensions(d["extensions"], d["pocindex"]))
    assert_setpagedata_uniform(ext_snap)
    assert_setpagedata_uniform(page_snapshot.compact_graph(corr))


def test_mitre_tags_daily_trends_and_surface_v2_correlation(tmp_path: Path):
    wl = load_watchlist(ROOT / "config" / "watchlist.example.yaml")
    hist = tmp_path / "findings_history.json"
    trends = tmp_path / "daily_trends.json"

    d1 = _sample_digest()
    d1["extensions"]["surface_deep"] = {
        "status": "ok",
        "hosts_checked": 2,
        "subdomains_resolved": 2,
        "dkim_keys_checked": 1,
        "weak_dkim_keys": [{"domain": "acme-labs.example", "selector": "default", "key_bits": 1024}],
        "tls_issues": [{"host": "os.acme-labs.example", "domain": "acme-labs.example", "issue": "weak_protocol: TLSv1.1"}],
        "cors_misconfigs": [{"host": "api.acme-labs.example", "domain": "acme-labs.example", "acao": "*", "acac": "true"}],
        "dangling_cnames": [],
        "dangling_cloud_resources": [],
        "client_secrets": [],
        "exposed_dev_hosts": [],
        "insecure_cookie_hosts": [],
        "version_disclosure_hosts": [],
        "sourcemap_hosts": [],
        "third_party_no_sri_domains": [],
        "security_txt_missing": [],
        "host_summaries": [],
    }
    c1 = correlate(d1, wl, history_path=hist, trends_path=trends, now="2026-12-20T12:00:00Z")
    kinds = {f["kind"] for f in c1["findings"]}
    assert "weak_dkim" in kinds
    assert "tls_weak" in kinds
    assert "cors_misconfig" in kinds
    assert c1["mitre_counts"].get("T1566", 0) >= 1
    assert c1["mitre_counts"].get("T1190", 0) >= 1
    assert c1["trends"]["dates"] == ["2026-12-20"]

    # Day 2 resolves weak_dkim -> delta on acme-labs.example should be negative.
    d2 = _sample_digest()
    c2 = correlate(d2, wl, history_path=hist, trends_path=trends, now="2026-12-25T12:00:00Z")
    assert c2["trends"]["dates"] == ["2026-12-20", "2026-12-25"]
    by_id = {e["id"]: e for e in c2["entities"]}
    assert by_id["domain:acme-labs.example"]["score_delta_7d"] < 0
    assert_setpagedata_uniform(page_snapshot.compact_graph(c2))
    assert_setpagedata_uniform(c2["trends"])


def test_surface_deep_github_shadowserver_and_mail_depth_correlation():
    wl = load_watchlist(ROOT / "config" / "watchlist.example.yaml")
    d = _sample_digest()
    d["extensions"]["mail_audit"]["domains"][0]["spf_lookups"] = 12
    d["extensions"]["mail_audit"]["domains"][0]["spf_permerror"] = True
    d["extensions"]["mail_audit"]["domains"][0]["dmarc_subdomain_policy"] = "none"
    d["extensions"]["surface_deep"] = {
        "status": "ok",
        "hosts_checked": 2,
        "subdomains_resolved": 3,
        "dangling_cnames": [{"host": "old.acme-labs.example", "domain": "acme-labs.example", "cname": "x.s3.amazonaws.com", "reason": "nxdomain_or_no_a"}],
        "dangling_cloud_resources": [{"domain": "acme-labs.example", "url": "https://b.s3.amazonaws.com/x", "reason": "nosuchbucket"}],
        "client_secrets": [{"host": "acme-labs.example", "rule": "aws_access_key", "masked_preview": "AKIA12***", "script_url": "https://acme-labs.example/app.js"}],
        "exposed_dev_hosts": [{"host": "staging.acme-labs.example", "domain": "acme-labs.example", "http_status": 200}],
        "insecure_cookie_hosts": [{"host": "acme-labs.example", "domain": "acme-labs.example", "cookies": ["session_id"]}],
        "version_disclosure_hosts": ["acme-labs.example"],
        "sourcemap_hosts": ["acme-labs.example"],
        "third_party_no_sri_domains": ["cdn.example.test"],
        "security_txt_missing": ["acme-labs.example"],
        "host_summaries": [{"host": "acme-labs.example", "domain": "acme-labs.example", "debug_indicators": ["Whoops!"]}],
    }
    d["extensions"]["github_posture"] = {
        "status": "ok",
        "public_repo_count": 2,
        "repos_scanned_gitleaks": 1,
        "repos_skipped_large": 1,
        "secret_leaks": [{"repo": "alexmorgan/demo", "rule_id": "test-key", "file": "a.py", "commit": "abc1234567", "line": 4}],
        "unpinned_actions": [{"repo": "alexmorgan/demo", "workflow": "ci.yml", "uses": "actions/checkout@v4"}],
        "secret_scanning_disabled": ["alexmorgan/demo"],
        "unprotected_branches": ["alexmorgan/demo"],
    }
    d["extensions"]["shadowserver"] = {
        "status": "awaiting_api_key",
        "api_key_present": False,
        "reports_parsed": 0,
        "findings_count": 0,
        "recent_findings": [],
    }

    corr = correlate(d, wl, history_path=None, now="2026-12-27T12:00:00Z")
    kinds = {f["kind"] for f in corr["findings"]}
    for expected in (
        "spf_permerror",
        "dmarc_subdomain_gap",
        "client_js_secret",
        "dangling_resource_takeover",
        "exposed_dev_environment",
        "insecure_cookie",
        "debug_or_sourcemap_exposed",
        "github_secret_leak",
        "github_unpinned_actions",
        "github_secret_scanning_off",
        "github_unprotected_branch",
        "shadowserver_awaiting_key",
    ):
        assert expected in kinds, f"missing {expected}"

    ext_snap = page_snapshot.denull(page_snapshot.compact_extensions(d["extensions"], d["pocindex"]))
    assert_setpagedata_uniform(ext_snap)
    assert_setpagedata_uniform(page_snapshot.compact_graph(corr))


def test_mitre_tags_daily_trends_and_surface_v2_correlation(tmp_path: Path):
    wl = load_watchlist(ROOT / "config" / "watchlist.example.yaml")
    hist = tmp_path / "findings_history.json"
    trends = tmp_path / "daily_trends.json"

    d1 = _sample_digest()
    d1["extensions"]["surface_deep"] = {
        "status": "ok",
        "hosts_checked": 2,
        "subdomains_resolved": 2,
        "dkim_keys_checked": 1,
        "weak_dkim_keys": [{"domain": "acme-labs.example", "selector": "default", "key_bits": 1024}],
        "tls_issues": [{"host": "os.acme-labs.example", "domain": "acme-labs.example", "issue": "weak_protocol: TLSv1.1"}],
        "cors_misconfigs": [{"host": "api.acme-labs.example", "domain": "acme-labs.example", "acao": "*", "acac": "true"}],
        "dangling_cnames": [],
        "dangling_cloud_resources": [],
        "client_secrets": [],
        "exposed_dev_hosts": [],
        "insecure_cookie_hosts": [],
        "version_disclosure_hosts": [],
        "sourcemap_hosts": [],
        "third_party_no_sri_domains": [],
        "security_txt_missing": [],
        "host_summaries": [],
    }
    c1 = correlate(d1, wl, history_path=hist, trends_path=trends, now="2026-12-20T12:00:00Z")
    kinds = {f["kind"] for f in c1["findings"]}
    assert "weak_dkim" in kinds
    assert "tls_weak" in kinds
    assert "cors_misconfig" in kinds
    assert c1["mitre_counts"].get("T1566", 0) >= 1
    assert c1["mitre_counts"].get("T1190", 0) >= 1
    assert c1["trends"]["dates"] == ["2026-12-20"]

    # Day 2 resolves weak_dkim -> delta on acme-labs.example should be negative.
    d2 = _sample_digest()
    c2 = correlate(d2, wl, history_path=hist, trends_path=trends, now="2026-12-25T12:00:00Z")
    assert c2["trends"]["dates"] == ["2026-12-20", "2026-12-25"]
    by_id = {e["id"]: e for e in c2["entities"]}
    assert by_id["domain:acme-labs.example"]["score_delta_7d"] < 0
    assert_setpagedata_uniform(page_snapshot.compact_graph(c2))
    assert_setpagedata_uniform(c2["trends"])
