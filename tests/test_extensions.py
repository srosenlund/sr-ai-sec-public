import json
import subprocess
import sys
from pathlib import Path

from srsec import dnstwist_lookalikes as dl
from srsec import hibp, mail_audit, osint_footprint, reputation, ssvc

ROOT = Path(__file__).resolve().parent.parent


def fake_resolver(table):
    def r(name, rtype):
        rec = table.get(name)
        if rec is None:
            return 3, []
        return 0, rec.get(rtype, [])
    return r


def test_dnstwist_classify():
    assert dl.classify("subdomain", "acme.studio.example") == "dot-insertion"
    assert dl.classify("tld-swap", "acme-labs.com") == "tld-swap"
    assert dl.classify("homoglyph", "truecоllective.dk") == "homoglyph"
    assert dl.classify("omission", "acmelabs-typo.example") == "omission"


def test_dnstwist_permutations_include_tld_swaps():
    perms = dl.permutations("acme-labs.example")
    names = {p["domain"] for p in perms}
    assert "acme-labs.com" in names
    assert "acme-labs.example" not in names
    assert len(perms) > 300


def test_dnstwist_check_candidate_registered_and_dot():
    res = fake_resolver({
        "acme-labs.com": {"NS": ["ns1.example"], "A": ["1.2.3.4"], "MX": ["10 mx.example"]},
        "acme.studio.example": {"A": ["9.9.9.9"]},
    })
    hit = dl.check_candidate(("acme-labs.example", "tld-swap", "acme-labs.com"), res)
    assert hit and hit["has_mx"] and hit["kind"] == "tld-swap"
    assert dl.check_candidate(("acme-labs.example", "omission", "acmelabs-typo.example"), res) is None
    dot = dl.check_candidate(("acme-studio.example", "subdomain", "acme.studio.example"), res)
    assert dot and dot["kind"] == "dot-insertion"


def test_mail_audit_summarize():
    res = {
        "domain": "acme-labs.example",
        "spf": {"record": "v=spf1 include:spf.protection.outlook.com -all", "valid": True, "dns_lookups": 1,
                "parsed": {"all": "fail"}},
        "dmarc": {"valid": True, "tags": {"p": {"value": "none"}, "sp": {"value": "none"},
                                        "rua": {"value": [{"scheme": "mailto", "address": "a@b.c"}]}}},
        "mta_sts": {"valid": False, "error": "An MTA-STS DNS record does not exist."},
        "smtp_tls_reporting": {"valid": False},
        "bimi": {"valid": False},
        "mx": {"hosts": [{"hostname": "mx.example"}]},
    }
    s = mail_audit.summarize(res)
    assert s["spf_valid"] and s["spf_all"] == "fail" and s["spf_lookups"] == 1
    assert s["dmarc_policy"] == "none" and s["dmarc_rua"] == ["a@b.c"]
    assert not s["mta_sts"] and not s["tls_rpt"] and not s["bimi"]
    assert "DMARC p=none håndhæver ikke" in s["findings"]
    assert "MTA-STS mangler" in s["findings"]


def test_reputation_parsers_and_hits():
    scores, updated = reputation.parse_ipsum("# Last update: Fri\n# IP\tnumber\n1.2.3.4\t5\nbad\n")
    assert scores == {"1.2.3.4": 5} and updated == "Fri"
    phish = reputation.parse_lines("Login.Example.com\n# c\n\nx.acme-labs.example.\n")
    assert phish == {"login.example.com", "x.acme-labs.example"}
    hits = reputation.phishing_domain_hits({"acme-labs.example", "acme-studio.example"}, phish)
    assert hits == [{"listed": "x.acme-labs.example", "watched": "acme-labs.example", "match": "subdomain"}]


def test_ssvc_parse_and_annotate():
    csv_text = ("cve_id,decision,decision_label,sla_days,automatable,technical_impact,kev_due_date\n"
                "CVE-2026-1,act,Fix now,3,yes,total,2026-12-30\n"
                "CVE-2026-2,attend,Fix this sprint,14,no,partial,2026-12-31\n")
    table = ssvc.parse_csv(csv_text)
    assert table["CVE-2026-1"]["decision"] == "act" and table["CVE-2026-1"]["sla_days"] == 3
    rows = [{"cve": "cve-2026-2", "kev": True}, {"cve": "CVE-2026-9", "kev": False}]
    ssvc.annotate(rows, table)
    assert rows[0]["ssvc"] == "attend" and rows[0]["ssvc_sla_days"] == 14
    assert rows[1]["ssvc"] == "" and rows[1]["ssvc_label"] == "ikke på KEV"


def test_maigret_parse_report():
    doc = {
        "GitHub": {"status": {"status": "Claimed", "tags": ["coding"]}, "url_user": "https://github.com/alexmorgan"},
        "Foo": {"status": {"status": "Available"}, "url_user": "https://foo/x"},
    }
    rows = osint_footprint.parse_report(doc)
    assert rows == [{"site": "GitHub", "url": "https://github.com/alexmorgan", "tags": ["coding"]}]


def test_hibp_without_key(monkeypatch):
    def fake_get(path, key=None, timeout=20):
        if path == "/latestbreach":
            return 200, {"Name": "X", "Title": "X", "Domain": "x.io", "PwnCount": 5, "AddedDate": "2026-12-24T00:00:00Z"}, ""
        if path == "/breaches":
            return 200, [
                {"Name": "A", "Domain": "acme-studio.example", "AddedDate": "2026-01-01"},
                {"Name": "X", "Domain": "x.io", "AddedDate": "2026-12-24"},
            ], ""
        raise AssertionError("keyed endpoint called without key: " + path)
    monkeypatch.setattr(hibp, "_get", fake_get)
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    r = hibp.collect(["alex@acme-studio.example"], ["acme-studio.example"])
    assert r["status"] == "awaiting_api_key" and r["api_key_present"] is False
    assert r["latest_breach"]["name"] == "X" and r["catalog_count"] == 2
    assert [b["name"] for b in r["recent_breaches"]] == ["X", "A"]
    assert [b["name"] for b in r["catalog_domain_hits"]] == ["A"]
    assert r["account_checks"] == {"emails": [], "domains": []}


def test_hibp_with_key_statuses(monkeypatch):
    calls = []

    def fake_get(path, key=None, timeout=20):
        calls.append(path)
        if path == "/latestbreach":
            return 200, {"Name": "X"}, ""
        if path == "/breaches":
            return 200, [], ""
        assert key == "testkey-123"
        if path.startswith("/breachedaccount/"):
            return 200, [{"Name": "TLDRtech"}], ""
        if path.startswith("/stealerlogsbywebsite/"):
            return 401, None, "HTTP 401"
        return 404, None, "HTTP 404"
    monkeypatch.setattr(hibp, "_get", fake_get)
    r = hibp.collect(["alex@acme-studio.example"], ["acme-labs.example"], key="testkey-123")
    assert r["status"] == "ok"
    e = r["account_checks"]["emails"][0]
    assert e["breaches_status"] == "found" and [b["name"] for b in e["breaches"]] == ["TLDRtech"]
    assert e["pastes_status"] == "clean" and e["stealer_status"] == "clean"
    assert r["account_checks"]["domains"][0]["status"].startswith("unauthorized")
    assert "testkey-123" not in json.dumps(r)


def test_denull_snapshot_helper():
    sys.path.insert(0, str(ROOT / "scripts"))
    import page_snapshot
    out = page_snapshot.denull({"mx": None, "risk_score": None, "owned": None, "note": None,
                                "nested": [{"tls_days_left": None, "x": None}]})
    assert out == {"mx": [], "risk_score": 0, "owned": False, "note": "",
                   "nested": [{"tls_days_left": 0, "x": ""}]}


def test_surface_lookalike_mx_is_always_a_list():
    """The Page slot shape check needs one JSON kind per key across array items."""
    sys.path.insert(0, str(ROOT / "scripts"))
    import page_snapshot
    surface = {"domains": [], "lookalikes": [
        {"domain": "a.example", "brand": "a", "mx": ["mx.a.example"]},
        {"domain": "b.example", "brand": "b", "mx": []},
        {"domain": "c.example", "brand": "c", "mx": None},
        {"domain": "d.example", "brand": "d", "mx": "mx.d.example"},
    ]}
    out = page_snapshot.denull(page_snapshot.compact_surface(surface, {}, {}))
    assert [l["mx"] for l in out["lookalikes"]] == [["mx.a.example"], [], [], ["mx.d.example"]]
