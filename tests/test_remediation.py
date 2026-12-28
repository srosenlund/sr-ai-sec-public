"""Tests for deterministic remediation playbooks and the diff-alert helper."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "services" / "feeds"))
sys.path.insert(0, str(ROOT / "scripts"))

from srsec.correlate import correlate  # noqa: E402
from srsec.remediation import EFFORT_MINUTES, REM_FIELDS, build_remediations  # noqa: E402
from srsec.watchlist import load_watchlist  # noqa: E402
from test_correlation import _sample_digest, assert_setpagedata_uniform  # noqa: E402
import diff_alert  # noqa: E402
import page_snapshot  # noqa: E402


def _corr(digest=None):
    wl = load_watchlist(ROOT / "config" / "watchlist.example.yaml")
    return correlate(digest or _sample_digest(), wl, history_path=None, now="2026-12-25T12:00:00Z")


def test_remediations_shape_uniform_and_ranked():
    c = _corr()
    rems = c["remediations"]
    assert rems, "expected remediations"
    assert len(rems) <= 15
    assert [r["priority_rank"] for r in rems] == list(range(1, len(rems) + 1))
    ratios = [r["risk_drop"] / EFFORT_MINUTES[r["effort"]] for r in rems]
    assert ratios == sorted(ratios, reverse=True)
    for r in rems:
        assert tuple(r.keys()) == REM_FIELDS
        assert r["effort"] in EFFORT_MINUTES
        assert isinstance(r["risk_drop"], int) and isinstance(r["priority_rank"], int)
        assert all(isinstance(r[k], str) for k in REM_FIELDS if k not in ("risk_drop", "priority_rank"))
    assert len({r["rem_id"] for r in rems}) == len(rems)
    assert_setpagedata_uniform(c)
    # Deterministic: same input -> same queue
    assert _corr()["remediations"] == rems
    # Phone number never leaks
    assert "55501234" not in json.dumps(c, ensure_ascii=False)


def test_playbooks_are_tailored():
    rems = {(r["entity_id"], r["finding_kind"]): r for r in _corr()["remediations"]}
    dream = rems[("domain:northstar.example", "missing_spf")]
    assert 'v=spf1 -all' in dream["copy_paste_fix"] and "p=reject" in dream["copy_paste_fix"]
    assert dream["effort"] == "2 min"
    tc = rems[("domain:acme-labs.example", "dmarc_policy_none")]
    assert "p=quarantine; pct=25" in tc["copy_paste_fix"] and "p=reject" in tc["copy_paste_fix"]
    assert "letsencrypt.org" in rems[("domain:northstar.example", "missing_caa")]["copy_paste_fix"]
    assert "max-age=31536000" in rems[("domain:northstar.example", "hsts_disabled")]["copy_paste_fix"]
    breach = rems[("email:alex-work", "email_breach")]
    assert "ingen adgangskoder eksponeret" in breach["copy_paste_fix"]
    assert rems[("email:alex-work", "hibp_awaiting_key")]["copy_paste_fix"].startswith("Gem HIBP_API_KEY i Bitwarden (folder: grok)")
    kev = [r for r in _corr()["remediations"] if r["finding_kind"] == "kev_ssvc_act"]
    assert kev and "CVE-2026-9999" in kev[0]["copy_paste_fix"] and "nvd.nist.gov" in kev[0]["copy_paste_fix"]
    look = rems[("domain:acme-labs.example", "lookalike_registered")]
    assert "acme-labs.ai" in look["copy_paste_fix"]


def test_password_breach_and_caa_issuer_mapping():
    d = _sample_digest()
    d["surface"]["email_breaches"]["breaches"][0]["data_classes"] = ["Email", "Passwords"]
    c = _corr(d)
    breach = next(r for r in c["remediations"] if r["finding_kind"] == "email_breach")
    assert "adgangskoder eksponeret" in breach["copy_paste_fix"] and breach["severity"] == "high"
    live = ROOT / "out" / "digest.json"
    if live.exists():
        digest = json.loads(live.read_text(encoding="utf-8"))
        wl = load_watchlist(ROOT / "config" / "watchlist.example.yaml")
        cc = correlate(digest, wl, history_path=None)
        caa = {r["entity_id"]: r["copy_paste_fix"] for r in cc["remediations"] if r["finding_kind"] == "missing_caa"}
        if "domain:acme-studio.example" in caa:
            assert 'CAA @ 0 issue "pki.goog"' in caa["domain:acme-studio.example"]


def test_resolved_findings_leave_queue():
    d = _sample_digest()
    c = _corr(d)
    before = len(c["remediations"])
    findings = [dict(f) for f in c["findings"]]
    for f in findings:
        if f["kind"] == "dmarc_policy_none":
            f["status"] = "resolved"
    out = build_remediations(findings, c["entities"], d)
    assert not any(r["finding_kind"] == "dmarc_policy_none" for r in out["remediations"])
    assert out["remediation_counts"]["resolved"] == 1
    assert out["remediation_counts"]["open"] == before - 1


def test_compact_graph_includes_remediations_and_is_uniform():
    cg = page_snapshot.compact_graph(_corr())
    assert "remediations" in cg and "remediation_counts" in cg
    assert_setpagedata_uniform(cg)
    live = ROOT / "out" / "page_snapshot.json"
    if live.exists():
        data = json.loads(live.read_text(encoding="utf-8"))
        assert_setpagedata_uniform(data)
        assert live.stat().st_size < 60 * 1024


def _snap(findings, counts=None, hits=0, flagged=0, phish=None):
    return {
        "graph": {
            "counts": counts or {"active": len(findings), "resolved": 0},
            "entities": [{"id": "domain:acme-labs.example", "label": "acme-labs.example"}],
            "findings": findings,
            "remediations": [{
                "entity_id": "domain:acme-labs.example", "finding_kind": "dmarc_policy_none",
                "copy_paste_fix": "TXT _dmarc ...",
            }],
        },
        "ransomware": {"counts": {"hits": hits}},
        "surface": {"watch_hits": []},
        "extensions": {"reputation": {"flagged_ip_count": flagged, "phishing_domain_hits": phish or [], "phishing_lookalike_hits": []}},
    }


def test_diff_alert_quiet_when_nothing_critical_changed():
    f = {"entity_id": "domain:acme-labs.example", "related_entity_ids": [], "kind": "dmarc_policy_none",
         "severity": "high", "status": "open", "title": "DMARC p=none"}
    low_new = dict(f, severity="low", status="new", kind="missing_caa")
    out = diff_alert.evaluate(_snap([f, low_new], counts={"active": 2, "resolved": 3}))
    assert out["has_alert"] is False
    assert out["new_high_critical"] == []
    assert out["resolved_count"] == 3
    assert out["snapshot_path"] == str(diff_alert.SNAPSHOT)
    assert_setpagedata_uniform(out)


def test_diff_alert_fires_on_new_high_ransomware_or_reputation():
    f = {"entity_id": "domain:acme-labs.example", "related_entity_ids": [], "kind": "dmarc_policy_none",
         "severity": "high", "status": "new", "title": "DMARC p=none"}
    out = diff_alert.evaluate(_snap([f]))
    assert out["has_alert"] is True
    assert out["new_high_critical"][0]["copy_paste_fix"] == "TXT _dmarc ..."
    assert out["new_high_critical"][0]["entity_label"] == "acme-labs.example"
    assert diff_alert.evaluate(_snap([], hits=1))["has_alert"] is True
    assert diff_alert.evaluate(_snap([], flagged=2))["has_alert"] is True
    assert diff_alert.evaluate(_snap([], phish=[{"listed": "x"}]))["has_alert"] is True
    changed_medium = dict(f, severity="medium", status="changed")
    assert diff_alert.evaluate(_snap([changed_medium]))["has_alert"] is False


def test_no_mx_domain_dmarc_omits_rua():
    # northstar.example has no MX, so rua=mailto:dmarc@<domain> would bounce.
    rems = {(r["entity_id"], r["finding_kind"]): r for r in _corr()["remediations"]}
    fix = rems[("domain:northstar.example", "missing_spf")]["copy_paste_fix"]
    assert 'TXT _dmarc "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s"' in fix
    assert "rua=" not in fix


def test_caa_includes_letsencrypt_when_pki_goog_apex_has_subdomains():
    d = _sample_digest()
    for dom in d["surface"]["domains"]:
        if dom["domain"] == "acme-studio.example":
            dom["tls_issuer"] = "Google Trust Services"
            dom["subdomains"] = ["*.dev.acme-studio.example", "coder.acme-studio.example"]
    c = _corr(d)
    caa = {r["entity_id"]: r["copy_paste_fix"] for r in c["remediations"] if r["finding_kind"] == "missing_caa"}
    assert caa["domain:acme-studio.example"] == (
        'CAA @ 0 issue "pki.goog"\n'
        'CAA @ 0 issue "letsencrypt.org"\n'
        'CAA @ 0 issuewild "pki.goog"\n'
        'CAA @ 0 issuewild "letsencrypt.org"'
    )
    # pki.goog apex without other subdomains keeps only pki.goog
    for dom in d["surface"]["domains"]:
        if dom["domain"] == "acme-studio.example":
            dom["subdomains"] = ["www.acme-studio.example"]
    c = _corr(d)
    caa = {r["entity_id"]: r["copy_paste_fix"] for r in c["remediations"] if r["finding_kind"] == "missing_caa"}
    assert caa["domain:acme-studio.example"] == 'CAA @ 0 issue "pki.goog"\nCAA @ 0 issuewild "pki.goog"'
