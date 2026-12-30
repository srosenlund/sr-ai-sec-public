"""Offline unit tests for srsec.github_posture."""

from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "feeds"))

from srsec import github_posture  # noqa: E402


def _cp(rc: int, stdout: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=[], returncode=rc, stdout=stdout, stderr="")


def test_audit_workflow_yaml_detects_unpinned_and_permissions():
    wf = """name: ci
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - uses: actions/setup-node@v4
      - uses: ./local-action
      - uses: docker://alpine:3.20
"""
    unpinned, perms = github_posture.audit_workflow_yaml("org/demo", "ci.yml", wf)
    assert unpinned == [{"repo": "org/demo", "workflow": "ci.yml", "uses": "actions/setup-node@v4"}]
    assert any("missing top-level permissions" in p for p in perms)


def test_parse_gitleaks_report_strips_secret_values():
    raw = json.dumps(
        [
            {
                "RuleID": "generic-api-key",
                "File": "config.py",
                "Commit": "abcdef1234567890",
                "StartLine": 12,
                "Secret": "SUPER_SECRET_SHOULD_NOT_APPEAR",
                "Match": "api_key = SUPER_SECRET_SHOULD_NOT_APPEAR",
            }
        ]
    )
    out = github_posture.parse_gitleaks_report("org/demo", raw)
    assert out == [
        {
            "repo": "org/demo",
            "rule_id": "generic-api-key",
            "file": "config.py",
            "commit": "abcdef1234",
            "line": 12,
        }
    ]
    assert "SUPER_SECRET" not in json.dumps(out)


def test_collect_unavailable_when_gh_not_authed():
    out = github_posture.collect(owners=["org"], run_fn=lambda args, timeout=60: _cp(1), gitleaks_available=True)
    assert out["status"] == "unavailable"
    assert out["public_repo_count"] == 0


def test_collect_skips_large_repo_and_reports_findings():
    wf_b64 = base64.b64encode(b"name: ci\njobs:\n  t:\n    steps:\n      - uses: foo/bar@main\n").decode()

    def fake_run(args: list[str], timeout: int = 60) -> subprocess.CompletedProcess:
        if args[:3] == ["gh", "auth", "status"]:
            return _cp(0)
        if args[:3] == ["gh", "repo", "list"]:
            return _cp(
                0,
                json.dumps(
                    [
                        {"name": "small", "diskUsage": 200, "defaultBranchRef": {"name": "main"}},
                        {"name": "huge", "diskUsage": 999999, "defaultBranchRef": {"name": "main"}},
                    ]
                ),
            )
        if args[:2] == ["gh", "api"]:
            path = args[2]
            if path == "repos/org/small":
                return _cp(0, json.dumps({"security_and_analysis": {"secret_scanning": {"status": "disabled"}}}))
            if path == "repos/org/huge":
                return _cp(0, json.dumps({"security_and_analysis": {"secret_scanning": {"status": "enabled"}}}))
            if path.endswith("/protection"):
                return _cp(1)
            if path == "repos/org/small/contents/.github/workflows":
                return _cp(0, json.dumps([{"name": "ci.yml"}]))
            if path == "repos/org/small/contents/.github/workflows/ci.yml":
                return _cp(0, json.dumps({"content": wf_b64}))
            return _cp(1)
        return _cp(1)

    def fake_gl(owner: str, name: str):
        return "leaks_found", [{"repo": f"{owner}/{name}", "rule_id": "test-rule", "file": "a.py", "commit": "1234567890", "line": 3}]

    out = github_posture.collect(
        owners=["org"],
        max_kb=50000,
        run_fn=fake_run,
        gitleaks_available=True,
        gitleaks_scan_fn=fake_gl,
    )
    assert out["status"] == "ok"
    assert out["public_repo_count"] == 2
    assert out["repos_scanned_gitleaks"] == 1
    assert out["repos_skipped_large"] == 1
    assert out["secret_scanning_disabled"] == ["org/small"]
    assert out["unprotected_branches"] == ["org/small", "org/huge"]
    assert len(out["secret_leaks"]) == 1
    assert len(out["unpinned_actions"]) == 1


def test_collect_does_not_flag_missing_security_and_analysis():
    def fake_run(args: list[str], timeout: int = 60) -> subprocess.CompletedProcess:
        if args[:3] == ["gh", "auth", "status"]:
            return _cp(0)
        if args[:3] == ["gh", "repo", "list"]:
            return _cp(0, json.dumps([{"name": "no-admin", "diskUsage": 50, "defaultBranchRef": {"name": "main"}}]))
        if args[:2] == ["gh", "api"] and args[2] == "repos/org/no-admin":
            return _cp(0, json.dumps({"name": "no-admin"}))
        return _cp(1)

    out = github_posture.collect(owners=["org"], run_fn=fake_run, gitleaks_available=False)
    assert out["secret_scanning_disabled"] == []
    assert out["repos"][0]["secret_scanning"] == "unknown"
