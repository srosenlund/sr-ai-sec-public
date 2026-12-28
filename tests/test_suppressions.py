"""Tests for central suppressions, stricter stack CVE matching, GitHub posture hygiene, SSVC slimming, and UI triage API."""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import threading
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "services" / "feeds"))
sys.path.insert(0, str(ROOT))

import run_all  # noqa: E402
from scripts import serve_ui  # noqa: E402
from srsec import github_posture, pocindex_kev, suppressions  # noqa: E402
from srsec.correlate import correlate  # noqa: E402
from srsec.matching import match_tech  # noqa: E402
from srsec.watchlist import load_watchlist  # noqa: E402
import page_snapshot  # noqa: E402
from test_correlation import _sample_digest, assert_setpagedata_uniform  # noqa: E402


def test_strict_stack_matching_rejects_compound_and_title_mentions() -> None:
    # Hyphen/underscore compound names must not match core runtimes/servers
    assert not match_tech("python", "mcp-python-interpreter through 1.2.5 RCE")
    assert not match_tech("postgresql", "Zalando postgres-operator sql injection")
    assert not match_tech("nginx", "nginx-ingress path bypass")
    assert not match_tech("react", "react-native-widget crash")

    # Core products still match cleanly
    assert match_tech("python", "Python 3.11.4 urllib.parse bypass")
    assert match_tech("postgresql", "PostgreSQL 16 search_path injection")
    assert match_tech("nginx", "F5 NGINX resolver bug")
    assert match_tech("node", "Node.js permission bypass")
    assert match_tech("supabase", "Supabase Studio auth bypass")
    assert match_tech("nextjs", "Next.js middleware bypass")

    # Product/vendor populated + strict tech only in title must NOT match
    assert pocindex_kev.stack_matches(
        {
            "vendor": "goauthentik",
            "product": ["authentik"],
            "title": "authentik before 2026.5.9 Authentication Bypass via Nginx Forward-Auth",
        },
        ["nginx"],
    ) == ([], None)
    assert pocindex_kev.stack_matches(
        {
            "vendor": "Zalando",
            "product": ["postgres-operator"],
            "title": "Zalando postgres-operator Database syncPublication sql injection",
        },
        ["postgresql"],
    ) == ([], None)
    assert pocindex_kev.stack_matches(
        {
            "vendor": "Python",
            "product": ["CPython"],
            "title": "Python before 3.11.4 urllib.parse bypass",
        },
        ["python"],
    ) == (["python"], "product")


def test_suppressions_matching_expiry_and_baseline_mx_change(tmp_path: Path) -> None:
    local_yaml = tmp_path / "suppressions.local.yaml"
    rule = suppressions.add_suppression(
        local_yaml,
        kind="lookalike_registered",
        match="acmelabs.nl",
        baseline_mx="10 acmelabs.nl.",
        review_after="2027-06-30",
        reason="Existing Dutch agency baseline",
    )
    assert rule["id"]
    rules = suppressions.load_suppressions(local_yaml)
    assert len(rules) == 1

    same_mx = {
        "finding_id": "abc123",
        "kind": "lookalike_registered",
        "entity_id": "domain:acme-labs.example",
        "title": "Ekstern lookalike registreret: acmelabs.nl (aktiv MX)",
        "detail": "Fuzzer: tld-swap · A: 37.97.254.27 · MX: 10 acmelabs.nl.",
    }
    assert suppressions.match_suppression(same_mx, rules, today="2026-12-27") is not None

    # Expired after review_after -> re-alerts
    assert suppressions.match_suppression(same_mx, rules, today="2027-07-01") is None

    # Changed MX -> re-alerts automatically
    changed_mx = dict(same_mx, detail="Fuzzer: tld-swap · A: 37.97.254.27 · MX: 10 evil-phish.example.")
    assert suppressions.match_suppression(changed_mx, rules, today="2026-12-27") is None

    # Phishing hit on the same domain is a different kind -> NEVER suppressed
    phish = dict(same_mx, kind="phishing_hit", title="Phishing-listning matcher acmelabs.nl")
    assert suppressions.match_suppression(phish, rules, today="2026-12-27") is None

    assert suppressions.remove_suppression(local_yaml, rule["id"]) is True
    assert suppressions.remove_suppression(local_yaml, rule["id"]) is False


def test_correlate_applies_suppressions_and_info_weight_zero(tmp_path: Path) -> None:
    wl = load_watchlist(ROOT / "config" / "watchlist.example.yaml")
    d = _sample_digest()
    d["extensions"]["dnstwist"]["registered"].append(
        {
            "domain": "acmelabs.nl",
            "base": "acme-labs.example",
            "fuzzer": "tld-swap",
            "a": ["37.97.254.27"],
            "mx": ["10 acmelabs.nl."],
            "has_mx": True,
            "owned": False,
        }
    )

    c_plain = correlate(d, wl, history_path=tmp_path / "h1.json", now="2026-12-27T12:00:00Z")
    tc_plain = next(e for e in c_plain["entities"] if e["id"] == "domain:acme-labs.example")["risk_score"]

    cfg_rules = [
        {
            "id": "base-lookalike-tc-nl",
            "kind": "lookalike_registered",
            "entity_id": "domain:acme-labs.example",
            "title_contains": "acmelabs.nl",
            "reason": "Verified parked baseline lookalike",
        }
    ]
    c_supp = correlate(d, wl, history_path=tmp_path / "h2.json", now="2026-12-27T12:00:00Z", suppressions=cfg_rules)
    assert_setpagedata_uniform(c_supp)

    tc_supp = next(e for e in c_supp["entities"] if e["id"] == "domain:acme-labs.example")["risk_score"]
    assert tc_supp < tc_plain
    assert c_supp["counts"]["suppressed"] >= 1
    nl_finding = next(f for f in c_supp["findings"] if "acmelabs.nl" in f["title"])
    assert nl_finding["status"] == "suppressed"
    assert nl_finding["suppression_id"] == "base-lookalike-tc-nl"
    assert not any("acmelabs.nl" in r["title"] for r in c_supp["remediations"])

    # Status-only info findings do not inflate entity risk score
    phone_ent = next(e for e in c_supp["entities"] if e["id"] == "phone:alex-mobile")
    assert phone_ent["risk_score"] == 0


def test_github_posture_skips_archived_and_tags_can_admin(tmp_path: Path) -> None:
    wf_b64 = base64.b64encode(b"name: ci\njobs:\n  t:\n    steps:\n      - uses: foo/bar@main\n").decode()

    def fake_run(args: list[str], timeout: int = 60) -> subprocess.CompletedProcess:
        if args[:3] == ["gh", "auth", "status"]:
            return subprocess.CompletedProcess(args, 0, "", "")
        if args[:3] == ["gh", "repo", "list"]:
            return subprocess.CompletedProcess(
                args,
                0,
                json.dumps([
                    {"name": "arch", "diskUsage": 10, "defaultBranchRef": {"name": "main"}},
                    {"name": "ext", "diskUsage": 10, "defaultBranchRef": {"name": "main"}},
                ]),
                "",
            )
        if args[:2] == ["gh", "api"]:
            path = args[2]
            if path == "repos/org/arch":
                return subprocess.CompletedProcess(args, 0, json.dumps({"archived": True, "permissions": {"admin": True}}), "")
            if path == "repos/org/ext":
                return subprocess.CompletedProcess(args, 0, json.dumps({"archived": False, "permissions": {"admin": False, "push": False}}), "")
            if path.endswith("/protection"):
                return subprocess.CompletedProcess(args, 1, "", "")
            if path == "repos/org/ext/contents/.github/workflows":
                return subprocess.CompletedProcess(args, 0, json.dumps([{"name": "ci.yml"}]), "")
            if path == "repos/org/ext/contents/.github/workflows/ci.yml":
                return subprocess.CompletedProcess(args, 0, json.dumps({"content": wf_b64}), "")
        return subprocess.CompletedProcess(args, 1, "", "")

    out = github_posture.collect(owners=["org"], run_fn=fake_run, gitleaks_available=False)
    assert "org/arch" not in out["unprotected_branches"]
    assert not any(u["repo"] == "org/arch" for u in out["unpinned_actions"])
    ext_repo = next(r for r in out["repos"] if r["repo"] == "org/ext")
    assert ext_repo["can_admin"] is False

    # correlate downgrades non-admin unpinned actions to info & ignores unprotected_branch
    wl = load_watchlist(ROOT / "config" / "watchlist.example.yaml")
    d = _sample_digest()
    d["extensions"]["github_posture"] = out
    corr = correlate(d, wl, history_path=tmp_path / "gh.json", now="2026-12-27T12:00:00Z")
    ua = next(f for f in corr["findings"] if f["kind"] == "github_unpinned_actions")
    assert ua["severity"] == "info"
    assert not any(f["kind"] == "github_unprotected_branch" for f in corr["findings"])


def test_prune_ssvc_table_keeps_only_window_cves() -> None:
    digest = {
        "pocindex": {
            "kev_recent": [{"cve": "CVE-2026-0001"}],
            "stack_matches": [{"cve": "CVE-2026-0002"}],
            "landed": [],
        },
        "extensions": {
            "ssvc": {
                "entries": 1867,
                "decision_counts": {"act": 737, "attend": 1130},
                "table": {
                    "CVE-2026-0001": {"decision": "act"},
                    "CVE-2026-0002": {"decision": "attend"},
                    "CVE-2020-9999": {"decision": "track"},
                },
            }
        },
    }
    run_all.prune_ssvc_table(digest)
    assert sorted(digest["extensions"]["ssvc"]["table"].keys()) == ["CVE-2026-0001", "CVE-2026-0002"]
    assert digest["extensions"]["ssvc"]["entries"] == 1867
    assert digest["extensions"]["ssvc"]["decision_counts"]["act"] == 737


def test_ui_server_suppression_endpoints_recorrelate(tmp_path: Path) -> None:
    (tmp_path / "config").mkdir(parents=True)
    (tmp_path / "out").mkdir(parents=True)
    (tmp_path / "ui").mkdir(parents=True)
    for name in ("index.html", "styles.css", "app.js"):
        (tmp_path / "ui" / name).write_text((ROOT / "ui" / name).read_text(encoding="utf-8"), encoding="utf-8")

    wl_text = (ROOT / "config" / "watchlist.example.yaml").read_text(encoding="utf-8")
    (tmp_path / "config" / "watchlist.yaml").write_text(wl_text, encoding="utf-8")
    (tmp_path / "config" / "suppressions.yaml").write_text(yaml.safe_dump({"suppressions": []}), encoding="utf-8")

    wl = load_watchlist(tmp_path / "config" / "watchlist.yaml")
    digest = _sample_digest()
    digest["correlation"] = correlate(
        digest, wl, history_path=tmp_path / "out" / "findings_history.json", now="2026-12-27T12:00:00Z",
    )
    (tmp_path / "out" / "latest_digest.json").write_text(json.dumps(digest), encoding="utf-8")
    target = next(f for f in digest["correlation"]["findings"] if f["severity"] in ("high", "medium"))

    httpd, _ = serve_ui.create_server(tmp_path, host="127.0.0.1", port=0, default_profile="default")
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        req = urllib.request.Request(
            base + "/api/suppressions",
            data=json.dumps({
                "profile": "default",
                "finding_id": target["finding_id"],
                "kind": target["kind"],
                "entity_id": target["entity_id"],
                "reason": "Unit test FP",
                "review_after": "2027-06-30",
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 201
            body = json.loads(resp.read().decode("utf-8"))
            rid = body["rule"]["id"]
            assert body["digest"]["correlation"]["counts"]["suppressed"] == 1

        req_rm = urllib.request.Request(
            base + "/api/suppressions/remove",
            data=json.dumps({"profile": "default", "id": rid}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_rm, timeout=5) as resp:
            assert resp.status == 200
            body = json.loads(resp.read().decode("utf-8"))
            assert body["removed"] is True
            assert body["digest"]["correlation"]["counts"]["suppressed"] == 0
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_mitre_evidence_gates_and_threat_vs_hardening(tmp_path: Path) -> None:
    wl = load_watchlist(ROOT / "config" / "watchlist.example.yaml")
    d = _sample_digest()
    # Add parked no-MX lookalike (low) + active MX lookalike (medium)
    d["extensions"]["dnstwist"]["registered"] = [
        {
            "domain": "acmelabs.xyz",
            "base": "acme-labs.example",
            "fuzzer": "tld-swap",
            "a": ["198.51.100.1"],
            "mx": [],
            "has_mx": False,
            "owned": False,
        },
        {
            "domain": "acme-labs.ai",
            "base": "acme-labs.example",
            "fuzzer": "tld-swap",
            "a": ["198.51.100.2"],
            "mx": ["10 mail.acme-labs.ai."],
            "has_mx": True,
            "owned": False,
        },
    ]
    # Add GitHub posture with: official-only repo, 3rd-party repo, and non-admin repo
    d["extensions"]["github_posture"] = {
        "status": "ok",
        "repos": [
            {"repo": "alexmorgan/official-only", "can_admin": True},
            {"repo": "alexmorgan/third-party", "can_admin": True},
            {"repo": "ExampleOrg/no-admin", "can_admin": False},
        ],
        "unpinned_actions": [
            {"repo": "alexmorgan/official-only", "workflow": "ci.yml", "uses": "actions/checkout@v4"},
            {"repo": "alexmorgan/third-party", "workflow": "ci.yml", "uses": "gitleaks/gitleaks-action@v2"},
            {"repo": "ExampleOrg/no-admin", "workflow": "ci.yml", "uses": "actions/checkout@v4"},
        ],
        "secret_leaks": [],
        "secret_scanning_disabled": [],
        "unprotected_branches": [],
    }
    # Add dmarc_policy_quarantine domain
    d["extensions"]["mail_audit"]["domains"][0]["dmarc_policy"] = "quarantine"

    corr = correlate(d, wl, history_path=tmp_path / "m.json", now="2026-12-27T12:00:00Z")
    assert_setpagedata_uniform(corr)
    assert_setpagedata_uniform(page_snapshot.compact_graph(corr))

    # 1. Info phone check (0 hits) -> no MITRE tag, category=status, T1589.002 absent from mitre_counts
    phone_f = next(f for f in corr["findings"] if f["kind"] == "phone_exposure_check")
    assert phone_f["severity"] == "info"
    assert phone_f["mitre"] == ""
    assert phone_f["category"] == "status"
    assert "T1589.002" not in corr["mitre_counts"]

    # 2. dmarc_policy_quarantine -> no MITRE tag, category=hardening
    dm_q = next(f for f in corr["findings"] if f["kind"] == "dmarc_policy_quarantine")
    assert dm_q["mitre"] == ""
    assert dm_q["category"] == "hardening"

    # 3. Lookalike no-MX -> low, no MITRE, hardening; active MX -> medium, T1583.001, threat
    lk_nomx = next(f for f in corr["findings"] if "acmelabs.xyz" in f["title"])
    lk_mx = next(f for f in corr["findings"] if "acme-labs.ai" in f["title"])
    assert lk_nomx["severity"] == "low" and lk_nomx["mitre"] == "" and lk_nomx["category"] == "hardening"
    assert lk_mx["severity"] == "medium" and lk_mx["mitre"] == "T1583.001" and lk_mx["category"] == "threat"

    # 4. GitHub unpinned actions: official-only -> low/no-MITRE/hardening; 3rd-party -> medium/T1195.002; non-admin -> info/no-MITRE/status
    ua_off = next(f for f in corr["findings"] if "alexmorgan/official-only" in f["title"])
    ua_tp = next(f for f in corr["findings"] if "alexmorgan/third-party" in f["title"])
    ua_na = next(f for f in corr["findings"] if "ExampleOrg/no-admin" in f["title"])
    assert ua_off["severity"] == "low" and ua_off["mitre"] == "" and ua_off["category"] == "hardening"
    assert ua_tp["severity"] == "medium" and ua_tp["mitre"] == "T1195.002" and ua_tp["category"] == "hardening"
    assert ua_na["severity"] == "info" and ua_na["mitre"] == "" and ua_na["category"] == "status"
    assert corr["mitre_counts"].get("T1195.002") == 1
    assert corr["counts"]["threats"] >= 1
    assert corr["counts"]["hardening"] >= 1

    # 5. Deep evidence & copyable verify_cmd populated on findings
    assert "ci.yml: gitleaks/gitleaks-action@v2" in ua_tp["evidence"]
    assert "gh api repos/alexmorgan/third-party/contents/.github/workflows" in ua_tp["verify_cmd"]
    assert any("MX:" in ev for ev in lk_mx["evidence"])
    assert "dig +short A acme-labs.ai" in lk_mx["verify_cmd"]
    dm_none = next(f for f in corr["findings"] if f["kind"] == "dmarc_policy_none")
    assert any("DMARC TXT:" in ev for ev in dm_none["evidence"])
    assert "dig +short TXT _dmarc." in dm_none["verify_cmd"]
