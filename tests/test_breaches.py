import json

from srsec.breaches import parse_domain_summary, parse_email_check


def test_email_exposed():
    body = json.dumps({"breaches": [["Adobe", "LinkedIn"]], "email": "a@b.c", "status": "success"}).encode()
    r = parse_email_check(200, body, "a@b.c")
    assert r["status"] == "exposed" and r["breaches"] == ["Adobe", "LinkedIn"]


def test_email_not_found_is_http_200():
    body = json.dumps({"Error": "Not found", "email": None}).encode()
    assert parse_email_check(200, body, "x@y.z")["status"] == "clean"
    assert parse_email_check(404, b"", "x@y.z")["status"] == "clean"


def test_rate_limited():
    assert parse_email_check(429, b"", "x@y.z")["status"] == "rate_limited"
    assert parse_domain_summary(429, b"", "d.dk")["status"] == "rate_limited"


def test_domain_summary():
    body = json.dumps({"sendDomains": {"breaches_details": [{"domain": "acme-studio.example", "breach_pastes": 0,
        "breach_emails": 1, "breach_total": 1, "breach_count": 1, "breach_last_seen": "01-Mar-2026",
        "truncated": False}]}, "SearchStatus": "Success"}).encode()
    r = parse_domain_summary(200, body, "acme-studio.example")
    assert r["status"] == "ok" and r["breach_count"] == 1 and r["last_seen"] == "01-Mar-2026"
