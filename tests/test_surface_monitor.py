import json
from datetime import datetime, timezone

from srsec import surface_monitor as sm
from srsec.watchlist import load_watchlist


def test_spf_status():
    assert sm.spf_status("v=spf1 include:spf.protection.outlook.com -all") == "strict"
    assert sm.spf_status("v=spf1 include:_spf.google.com ~all") == "softfail"
    assert sm.spf_status("v=spf1 +all") == "pass_all"
    assert sm.spf_status("v=spf1 include:x.dk") == "no_all"
    assert sm.spf_status(None) == "missing"


def test_dmarc_policy():
    assert sm.dmarc_policy("v=DMARC1; p=quarantine; rua=mailto:a@b.dk;") == ("quarantine", "mailto:a@b.dk")
    assert sm.dmarc_policy("v=DMARC1; p=none") == ("none", None)
    assert sm.dmarc_policy(None) == ("missing", None)


def test_txt_join_split_strings():
    assert sm._txt_join('"v=spf1 " "include:x -all"') == "v=spf1 include:x -all"
    assert sm._txt_join('"v=DMARC1; p=reject"') == "v=DMARC1; p=reject"


def test_hsts_enabled():
    assert sm.hsts_enabled("max-age=31536000")
    assert not sm.hsts_enabled("max-age=0;")
    assert not sm.hsts_enabled(None)


def test_breach_analytics():
    doc = {"BreachMetrics": {"risk": [{"risk_label": "Low", "risk_score": 16}]},
           "ExposedBreaches": {"breaches_details": [{"breach": "TLDRtech", "domain": "TLDR.Tech", "industry": "News Media",
                                                     "xposed_data": "Email addresses;Names", "xposed_date": "2026",
                                                     "password_risk": "unknown", "xposed_records": 1230792}]},
           "PastesSummary": {"cnt": 0}}
    r = sm.parse_breach_analytics(200, json.dumps(doc).encode())
    assert r["status"] == "exposed" and r["breach_count"] == 1
    assert r["risk_score"] == 16 and r["risk_label"] == "Low"
    assert r["breaches"][0]["data_classes"] == ["Email addresses", "Names"]
    assert sm.parse_breach_analytics(429, b"")["status"] == "rate_limited"
    assert sm.parse_breach_analytics(None, b"")["status"] == "error_network"
    assert sm.parse_breach_analytics(200, json.dumps({"ExposedBreaches": None}).encode())["status"] == "clean"


def test_crtsh_parse():
    rows = [
        {"name_value": "acme-studio.example\nwww.acme-studio.example", "common_name": "acme-studio.example", "not_before": "2026-12-20T10:00:00"},
        {"name_value": "*.dev.acme-studio.example\nha.acme-studio.example", "common_name": "*.dev.acme-studio.example", "not_before": "2026-01-01T00:00:00"},
        {"name_value": "other.example.com", "common_name": "other.example.com", "not_before": "2026-12-24T00:00:00"},
    ]
    r = sm.parse_crtsh(rows, "acme-studio.example", now=datetime(2026, 12, 25, tzinfo=timezone.utc))
    assert r["subdomains"] == ["*.dev.acme-studio.example", "ha.acme-studio.example"]
    assert r["subdomains_count"] == 2
    assert r["recent_certs_30d"] == 2


def test_dk_whois_parse():
    txt = """Domain:               acme-studio.example
Registered:           2011-10-10
Expires:              2035-10-31
DNSSEC:               Signed delegation
Status:               Active

Nameservers
Hostname:             edna.ns.cloudflare.com
Hostname:             sam.ns.cloudflare.com
"""
    r = sm.parse_dk_whois(txt)
    assert r["status"] == "Active" and r["expires"] == "2035-10-31"
    assert r["nameservers"] == ["edna.ns.cloudflare.com", "sam.ns.cloudflare.com"]


def test_lookalike_candidates():
    c = sm.lookalike_candidates(["acme-studio.example", "acme-labs.example", "northstar.example"])
    names = [x[0] for x in c]
    assert len(names) >= 18
    for n in ["acme-studio.com", "acme-labs.com", "northstar.com"]:
        assert n in names
    assert "acme-studio.example" not in names


def test_findings():
    d = {"spf_status": "missing", "dmarc_policy": "missing", "dns_ok": True, "mx": [], "caa_present": False,
         "dnssec": True, "_tls": {"ok": True, "days_left": 40},
         "_http": {"ok": True, "hsts": "max-age=0;", "csp": None, "xfo": None, "xcto": None,
                   "external_redirect": "https://www.northstar.com"}}
    f = sm.domain_findings(d)
    for expected in ["SPF mangler", "DMARC mangler", "Ingen MX-records", "CAA mangler",
                     "HSTS slået fra (max-age=0)", "CSP mangler", "X-Frame-Options mangler",
                     "Viderestiller eksternt til www.northstar.com"]:
        assert expected in f
    assert "DNSSEC ikke valideret" not in f


def test_collect_never_raises_when_network_fails(monkeypatch):
    monkeypatch.setattr(sm, "_get", lambda *a, **k: (None, b"", {}, "offline"))
    monkeypatch.setattr(sm, "tls_check", lambda *a, **k: {"ok": False, "error": "offline"})
    monkeypatch.setattr(sm, "http_check", lambda *a, **k: {"ok": False, "error": "offline"})

    def boom(*a, **k):
        raise OSError("offline")
    monkeypatch.setattr(sm.socket, "create_connection", boom)
    wl = load_watchlist("config/watchlist.example.yaml")
    s = sm.collect(wl)
    assert len(s["domains"]) == 5
    assert s["lookalikes"] == []
    assert s["summary"]["domains_checked"] == 5
    assert sm.render_markdown(s)[0].startswith("## 4.")


def test_watchlist_person_and_tracked_config():
    wl = load_watchlist("config/watchlist.example.yaml")
    assert wl.person == "Alex Morgan"
    assert wl.domains == ["acme-studio.example", "acme-labs.example", "northstar.example", "northstar.com", "craftco.example"]
    assert wl.emails == ["alex@acme-studio.example", "alex@northstar.example"]
    assert "alexmorgan" in wl.keywords and "northstar co" in wl.keywords
