"""Regression tests for false-positive noise: null MX, global KEV SSVC=Act attribution,
and word-bounded product/vendor/title stack matching."""

from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "services" / "feeds"))

from srsec import dnstwist_lookalikes as dl  # noqa: E402
from srsec.correlate import correlate  # noqa: E402
from srsec.matching import is_null_mx, match_tech, real_mx_hosts  # noqa: E402
from srsec.pocindex_kev import kev_stack_matches, stack_matches  # noqa: E402
from srsec.watchlist import load_watchlist  # noqa: E402
from test_correlation import _sample_digest  # noqa: E402

TC_STACK = ["supabase", "vercel", "node", "deno", "python", "postgresql"]


def _wl():
    return load_watchlist(ROOT / "config" / "watchlist.example.yaml")


def _active(corr, kind):
    return [f for f in corr["findings"] if f["kind"] == kind and f["status"] != "resolved"]


# ---------------------------------------------------------------- watchlist

def test_tc_stack_uses_real_products_not_linux_docker():
    wl = _wl()
    assert "linux" not in wl.tech_stack and "docker" not in wl.tech_stack
    for kw in TC_STACK:
        assert kw in wl.tech_stack
    tc = next(e for e in wl.entities if e["id"] == "company:acme-labs")
    assert "linux" not in tc["tech_stack"] and "docker" not in tc["tech_stack"]
    for kw in TC_STACK:
        assert kw in tc["tech_stack"]


# ---------------------------------------------------------------- null MX

def test_null_mx_detection():
    for v in ("0 .", "0.", ".", "", "   ", "0", None, "0  ."):
        assert is_null_mx(v), repr(v)
    for v in ("10 mx.example", "mx.example", "10 acmelabs.nl.", "0 mail.example.com"):
        assert not is_null_mx(v), repr(v)
    assert real_mx_hosts(["0 .", "10 mx.example", "."]) == ["10 mx.example"]


def test_dnstwist_null_mx_is_not_active_mx():
    def res(table):
        def resolver(name, rtype):
            rec = table.get(name, {})
            vals = rec.get(rtype, [])
            return (0 if rec else 3), list(vals)
        return resolver

    hit = dl.check_candidate(("acme-labs.example", "tld-swap", "acme-labs.com"), res({
        "acme-labs.com": {"NS": ["ns1.example"], "A": ["1.2.3.4"], "MX": ["0 ."]},
    }))
    assert hit is not None
    assert hit["has_mx"] is False
    assert hit["mx"] == []

    hit2 = dl.check_candidate(("acme-labs.example", "tld-swap", "acmelabs.xyz"), res({
        "acmelabs.xyz": {"NS": ["ns1.example"], "A": ["1.2.3.4"], "MX": ["0"]},
    }))
    assert hit2["has_mx"] is False and hit2["mx"] == []

    real = dl.check_candidate(("acme-labs.example", "tld-swap", "acmelabs.nl"), res({
        "acmelabs.nl": {"NS": ["ns1.example"], "A": ["1.2.3.4"], "MX": ["10 acmelabs.nl"]},
    }))
    assert real["has_mx"] is True and real["mx"] == ["10 acmelabs.nl"]


def test_correlate_null_mx_lookalike_is_low_without_aktiv_mx():
    d = _sample_digest()
    d["extensions"]["dnstwist"]["registered"] = [
        {"domain": "acme-labs.com", "base": "acme-labs.example", "fuzzer": "tld-swap",
         "a": ["1.2.3.4"], "mx": ["0"], "has_mx": True, "owned": False},
        {"domain": "acmelabs.xyz", "base": "acme-labs.example", "fuzzer": "tld-swap",
         "a": ["1.2.3.4"], "mx": ["0 ."], "has_mx": True, "owned": False},
        {"domain": "acmelabs.nl", "base": "acme-labs.example", "fuzzer": "tld-swap",
         "a": ["1.2.3.4"], "mx": ["10 acmelabs.nl"], "has_mx": True, "owned": False},
    ]
    c = correlate(d, _wl(), history_path=None, now="2026-12-27T06:00:00Z")
    by_dom = {f["title"]: f for f in _active(c, "lookalike_registered")}
    com = next(f for t, f in by_dom.items() if "acme-labs.com" in t)
    xyz = next(f for t, f in by_dom.items() if "acmelabs.xyz" in t)
    nl = next(f for t, f in by_dom.items() if "acmelabs.nl" in t)
    assert com["severity"] == "low" and "aktiv MX" not in com["title"]
    assert xyz["severity"] == "low" and "aktiv MX" not in xyz["title"]
    assert nl["severity"] == "medium" and "(aktiv MX)" in nl["title"]


# ---------------------------------------------------------------- KEV SSVC=Act

def test_global_kev_ssvc_act_without_stack_match_not_assigned_to_tc():
    d = _sample_digest()
    d["pocindex"]["kev_recent"] = [
        {"cve": "CVE-2026-125615", "vendor": "Six Apart", "product": "Movable Type", "name": "Six Apart Movable Type RCE"},
        {"cve": "CVE-2026-138442", "vendor": "ServiceNow", "product": "ServiceNow AI Platform"},
        {"cve": "CVE-2026-156441", "vendor": "Quantum", "product": "CatDV"},
    ]
    d["extensions"]["ssvc"]["table"] = {
        c: {"decision": "act", "sla_days": 3, "technical_impact": "total", "due_date": "2026-12-26"}
        for c in ("CVE-2026-125615", "CVE-2026-138442", "CVE-2026-156441")
    }
    c = correlate(d, _wl(), history_path=None, now="2026-12-27T06:00:00Z")
    assert _active(c, "kev_ssvc_act") == []
    assert not any(r["finding_kind"] == "kev_ssvc_act" for r in c["remediations"])


def test_kev_ssvc_act_with_stack_match_is_assigned():
    d = _sample_digest()
    d["pocindex"]["kev_recent"] = [
        {"cve": "CVE-2026-424242", "vendor": "Supabase", "product": "Supabase Studio"},
    ]
    d["extensions"]["ssvc"]["table"] = {
        "CVE-2026-424242": {"decision": "act", "sla_days": 3, "technical_impact": "total", "due_date": "2026-12-30"},
    }
    c = correlate(d, _wl(), history_path=None, now="2026-12-27T06:00:00Z")
    hits = _active(c, "kev_ssvc_act")
    assert [f["entity_id"] for f in hits] == ["company:acme-labs"]


# ---------------------------------------------------------------- stack matching

def test_stack_matching_word_boundaries_and_no_description():
    # description-only mentions are rejected
    assert stack_matches({"desc": "Samba stores data in postgres on a linux host", "product": ["Samba"],
                          "title": "Samba heap disclosure"}, ["postgresql", "linux"]) == ([], None)
    assert kev_stack_matches({"vendorProject": "Samba", "product": "Samba", "vulnerabilityName": "Samba flaw",
                              "shortDescription": "affects linux and docker"}, ["linux", "docker"]) == []
    # substrings are rejected
    assert not match_tech("node", "inode exhaustion in ext4")
    assert not match_tech("node", "denoise filter")
    assert not match_tech("deno", "denoise filter")
    assert not match_tech("go", "google chrome")
    # real product/title matches still work
    assert stack_matches({"product": ["Node.js"], "title": "Node.js permission bypass"}, ["node"]) == (["node"], "product")
    assert stack_matches({"product": ["PostgreSQL"], "title": "PostgreSQL search_path"}, ["postgresql"]) == (["postgresql"], "product")
    assert stack_matches({"vendor": "Supabase", "product": [], "title": "x"}, ["supabase"]) == (["supabase"], "product")
    assert stack_matches({"title": "trigger.dev task injection"}, ["trigger.dev"]) == (["trigger.dev"], "product")


def test_stack_poc_match_only_attached_to_entities_listing_the_tech():
    d = _sample_digest()
    d["pocindex"]["stack_matches"] = [
        {"cve": "CVE-2026-125632", "title": "Samba", "kev": False, "epss": 0.01, "stack": ["linux"]},
        {"cve": "CVE-2026-156317", "title": "Floci", "kev": False, "epss": 0.01, "stack": ["docker"]},
        {"cve": "CVE-2026-1", "title": "prose only", "kev": False, "epss": 0.01, "stack": ["python"],
         "stack_match_in": "description"},
        {"cve": "CVE-2026-2", "title": "Supabase Studio", "kev": False, "epss": 0.01, "stack": ["supabase"],
         "stack_match_in": "product"},
    ]
    c = correlate(d, _wl(), history_path=None, now="2026-12-27T06:00:00Z")
    hits = _active(c, "stack_poc_match")
    assert [(f["entity_id"], f["title"].split()[0]) for f in hits] == [("company:acme-labs", "CVE-2026-2")]
