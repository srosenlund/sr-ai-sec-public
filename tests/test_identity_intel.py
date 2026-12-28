"""Unit tests for srsec.identity_intel, multi-handle osint_footprint, multi-email breaches correlation, and snapshot uniformity."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "services" / "feeds"))
sys.path.insert(0, str(ROOT / "scripts"))

import page_snapshot  # noqa: E402
from srsec import identity_intel, osint_footprint  # noqa: E402
from srsec.correlate import correlate  # noqa: E402
from srsec.watchlist import load_watchlist  # noqa: E402
from test_correlation import _sample_digest, assert_setpagedata_uniform  # noqa: E402


def test_parse_ms_oidc_and_user_realm() -> None:
    oidc_body = json.dumps({
        "issuer": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
        "tenant_region_scope": "eu",
    }).encode("utf-8")
    res = identity_intel.parse_ms_oidc(200, oidc_body)
    assert res == {
        "entra_detected": True,
        "tenant_id": "11111111-2222-3333-4444-555555555555",
        "tenant_region": "EU",
    }
    assert identity_intel.parse_ms_oidc(404, b"")["entra_detected"] is False

    realm_body = json.dumps({
        "NameSpaceType": "Managed",
        "FederationBrandName": "Example ApS",
        "CloudInstanceName": "microsoftonline.com",
    }).encode("utf-8")
    realm = identity_intel.parse_user_realm(200, realm_body)
    assert realm == {
        "namespace_type": "Managed",
        "brand_name": "Example ApS",
        "cloud_instance": "microsoftonline.com",
    }


def test_parse_saas_txt_never_leaks_tokens() -> None:
    tok_ms = "ms99999999"
    tok_xon = "SECRET_XON_VERIFY_TOKEN_XYZ"
    tok_attio = "SECRET_ATTIO_VERIFY_TOKEN_ABC"
    tok_anthropic = "SECRET_ANTHROPIC_TOKEN_123"
    tok_google = "SECRET_GOOGLE_VERIFY_456"
    records = [
        f'"MS={tok_ms}"',
        '"v=spf1 include:spf.protection.outlook.com -all"',
        f'"xon_verification={tok_xon}"',
        f'"attio-domain-verification={tok_attio}"',
        f'"anthropic-domain-verification-xyz={tok_anthropic}"',
        f'"google-site-verification={tok_google}"',
    ]
    providers = identity_intel.parse_saas_txt(records)
    assert providers == [
        "Anthropic",
        "Attio",
        "Google Workspace",
        "Microsoft 365",
        "XposedOrNot",
    ]
    joined = json.dumps(providers)
    for tok in (tok_ms, tok_xon, tok_attio, tok_anthropic, tok_google):
        assert tok not in joined


def test_probe_email_identity_gravatar_and_openpgp() -> None:
    def fake_fetch(url: str, *, max_age: int, headers=None) -> tuple[int, bytes]:
        if "gravatar.com" in url:
            body = json.dumps({
                "entry": [{
                    "displayName": "Demo User",
                    "profileUrl": "https://gravatar.com/demo",
                    "accounts": [{"shortname": "github"}],
                }]
            }).encode("utf-8")
            return 200, body
        if "keys.openpgp.org" in url:
            return 200, b"-----BEGIN PGP PUBLIC KEY BLOCK-----"
        return 404, b""

    res = identity_intel.probe_email_identity("demo@example.test", fetcher=fake_fetch)
    assert res["gravatar_found"] is True
    assert res["gravatar_display_name"] == "Demo User"
    assert res["gravatar_accounts"] == 1
    assert res["openpgp_found"] is True

    res_404 = identity_intel.probe_email_identity(
        "clean@example.test",
        fetcher=lambda url, *, max_age, headers=None: (404, b""),
    )
    assert res_404["gravatar_found"] is False
    assert res_404["openpgp_found"] is False


def test_probe_github_identity_masks_emails_and_filters_third_parties() -> None:
    wl = load_watchlist(ROOT / "config" / "watchlist.example.yaml")

    def fake_run(args: list[str], timeout: int = 20) -> subprocess.CompletedProcess:
        if args[:3] == ["gh", "auth", "status"]:
            return subprocess.CompletedProcess(args, 0, "", "")
        if args[:3] == ["gh", "repo", "list"]:
            if args[3] == "alexmorgan":
                return subprocess.CompletedProcess(
                    args, 0, json.dumps([{"name": "demo-repo", "isArchived": False}]), "",
                )
            return subprocess.CompletedProcess(args, 0, "[]", "")
        if args[:2] == ["gh", "api"]:
            path = args[2]
            if path.endswith("/keys"):
                return subprocess.CompletedProcess(args, 0, json.dumps([{"id": 1}, {"id": 2}]), "")
            if path.endswith("/gpg_keys"):
                return subprocess.CompletedProcess(args, 0, json.dumps([{"id": 9}]), "")
            if "/commits" in path:
                commits = [
                    {
                        "author": {"login": "alexmorgan"},
                        "commit": {"author": {"name": "Alex Morgan", "email": "private.person@gmail.com"}},
                    },
                    {
                        "author": {"login": "alexmorgan"},
                        "commit": {"author": {"name": "Alex Morgan", "email": "alex@acme-studio.example"}},
                    },
                    {
                        "author": {"login": "alexmorgan"},
                        "commit": {"author": {"name": "Alex Morgan", "email": "1234+alexmorgan@users.noreply.github.com"}},
                    },
                    {
                        "author": {"login": "random-contributor"},
                        "commit": {"author": {"name": "Random Person", "email": "random@external.test"}},
                    },
                    {
                        "author": {"login": "dependabot[bot]"},
                        "commit": {"author": {"name": "dependabot[bot]", "email": "dependabot[bot]@users.noreply.github.com"}},
                    },
                ]
                return subprocess.CompletedProcess(args, 0, json.dumps(commits), "")
        return subprocess.CompletedProcess(args, 1, "", "")

    res = identity_intel.probe_github_identity(wl, owners=["alexmorgan"], run_fn=fake_run)
    assert res["status"] == "ok"
    assert res["ssh_keys_count"] == 2
    assert res["gpg_keys_count"] == 1
    raw = json.dumps(res)
    assert "private.person@gmail.com" not in raw
    assert "alex@acme-studio.example" not in raw
    assert "random@external.test" not in raw
    assert res["exposed_emails"] == [
        {"masked_email": "p***@gmail.com", "scope": "external_personal", "repos": ["alexmorgan/demo-repo"]},
        {"masked_email": "a***@acme-studio.example", "scope": "watchlist_domain", "repos": ["alexmorgan/demo-repo"]},
    ]


def test_footprint_handles_and_scan_many() -> None:
    wl = load_watchlist(ROOT / "config" / "watchlist.example.yaml")
    handles = osint_footprint.handles_from_watchlist(wl)
    assert "alexmorgan" in handles
    assert "acmelabs" in handles
    assert len(handles) <= 4

    def fake_scan(username: str, top: int = 150, timeout_s: int = 45) -> dict:
        return {
            "status": "ok",
            "username": username,
            "top_sites": top,
            "claimed": [{"site": "GitHub", "url": f"https://github.com/{username}", "tags": []}],
            "claimed_count": 1,
            "cached": True,
        }

    res = osint_footprint.scan_many(["alexmorgan", "acmelabs"], scanner=fake_scan)
    assert res["username"] == "alexmorgan"
    assert res["claimed_count"] == 1
    assert res["total_claimed_across_handles"] == 2
    assert len(res["handles"]) == 2


def test_correlate_identity_intel_and_multi_email_breach_uniform(tmp_path: Path) -> None:
    wl = load_watchlist(ROOT / "config" / "watchlist.example.yaml")
    d = _sample_digest()
    d["breaches"] = {
        "domains": [],
        "emails": [
            {
                "email": "alex@northstar.example",
                "status": "exposed",
                "breaches": ["ExampleLeak"],
                "risk_score": 55,
                "risk_label": "Medium",
                "paste_count": 0,
                "breaches_detail": [
                    {"name": "ExampleLeak", "year": "2026", "data_classes": ["Email addresses", "Passwords"]},
                ],
            }
        ],
    }
    d["extensions"]["identity_intel"] = {
        "status": "ok",
        "domains": [
            {
                "domain": "acme-studio.example",
                "entra_detected": True,
                "namespace_type": "Managed",
                "brand_name": "Alex Morgan",
                "tenant_region": "EU",
                "saas_providers": ["Microsoft 365", "XposedOrNot"],
                "xon_dns_verified": True,
            }
        ],
        "emails": [
            {"email": "alex@acme-studio.example", "gravatar_found": False, "openpgp_found": False},
        ],
        "github_identity": {
            "status": "ok",
            "user": "alexmorgan",
            "ssh_keys_count": 1,
            "gpg_keys_count": 0,
            "repos_checked": 2,
            "exposed_emails": [
                {"masked_email": "p***@gmail.com", "scope": "external_personal", "repos": ["alexmorgan/demo"]},
            ],
        },
    }
    d["extensions"]["footprint"]["handles"] = [
        {"username": "alexmorgan", "claimed_count": 1},
    ]

    corr = correlate(d, wl, history_path=tmp_path / "id.json", now="2026-12-27T12:00:00Z")
    eb_dc = next(f for f in corr["findings"] if f["kind"] == "email_breach" and f["entity_id"] == "email:alex-ns")
    assert eb_dc["severity"] == "high"
    gh_em = next(f for f in corr["findings"] if f["kind"] == "github_public_email_exposure")
    assert gh_em["severity"] == "low"
    assert gh_em["category"] == "hardening"
    assert gh_em["mitre"] == ""

    assert_setpagedata_uniform(corr)
    assert_setpagedata_uniform(page_snapshot.denull(page_snapshot.compact_extensions(d["extensions"], d["pocindex"])))
    assert_setpagedata_uniform(page_snapshot.compact_graph(corr))
