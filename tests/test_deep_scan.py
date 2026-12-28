"""Offline unit tests for srsec.deep_scan (synthetic example.test fixtures only)."""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "feeds"))

from srsec import deep_scan  # noqa: E402


def _make_jwt(payload: dict) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return f"{hdr}.{body}.sig1234567890"


def test_analyze_csp_grades():
    assert deep_scan.analyze_csp("")["grade"] == "missing"
    weak = deep_scan.analyze_csp("default-src 'self'; script-src 'self' 'unsafe-inline'")
    assert weak["grade"] == "weak"
    assert "script_unsafe_inline" in weak["issues"]
    assert "missing_frame_ancestors" in weak["issues"]
    mod = deep_scan.analyze_csp("default-src 'self'; script-src 'self' 'nonce-abc'")
    assert mod["grade"] == "moderate"
    strong = deep_scan.analyze_csp("default-src 'none'; script-src 'self'; frame-ancestors 'none'; object-src 'none'")
    assert strong["grade"] == "strong"
    assert strong["issues"] == []


def test_parse_sitemap_index_and_urlset():
    idx = """<?xml version="1.0" encoding="UTF-8"?>
    <sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
      <sitemap><loc>https://www.example.test/sitemap_da.xml</loc></sitemap>
    </sitemapindex>"""
    pages, children = deep_scan.parse_sitemap_xml(idx)
    assert pages == []
    assert children == ["https://www.example.test/sitemap_da.xml"]

    urlset = """<?xml version="1.0" encoding="UTF-8"?>
    <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
      <url><loc>https://www.example.test/about</loc></url>
      <url><loc>https://www.example.test/login</loc></url>
    </urlset>"""
    pages2, children2 = deep_scan.parse_sitemap_xml(urlset)
    assert pages2 == ["https://www.example.test/about", "https://www.example.test/login"]
    assert children2 == []


def test_scan_domain_full_pipeline_with_supabase_sourcemaps_soft404_and_ssrf_guard():
    anon_jwt = _make_jwt({"role": "anon", "ref": "demo"})

    def fake_doh(name: str, rtype: str) -> dict:
        if name == "www.example.test" and rtype == "A":
            return {"ok": True, "answers": [{"type": 1, "data": "1.2.3.10"}]}
        if name == "app.example.test" and rtype == "A":
            return {"ok": True, "answers": [{"type": 1, "data": "1.2.3.11"}]}
        if name == "lan.example.test" and rtype == "A":
            return {"ok": True, "answers": [{"type": 1, "data": "10.0.0.5"}]}
        if name == "old.example.test" and rtype == "CNAME":
            return {"ok": True, "answers": [{"type": 5, "data": "dead.s3.amazonaws.com."}]}
        return {"ok": True, "answers": []}

    def fake_ht(dom: str) -> list[str]:
        return ["www.example.test", "app.example.test", "lan.example.test", "old.example.test"]

    def fake_http(url: str, *, method: str = "GET", timeout: float = 8, headers=None) -> dict:
        if url == "https://example.test/":
            return {"ok": True, "status": 308, "headers": {"location": "https://www.example.test/"}, "headers_raw": [], "body": ""}
        if url == "https://www.example.test/":
            return {
                "ok": True, "status": 200,
                "headers": {
                    "content-type": "text/html; charset=utf-8",
                    "server": "Vercel",
                    "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
                },
                "headers_raw": [("Set-Cookie", "sb-session=abc; Path=/")],
                "body": (
                    '<html><head><title>Example Home</title></head><body>'
                    '<a href="/login">Login</a>'
                    '<script src="/_next/static/app.js"></script>'
                    '<script src="https://cdn.example-analytics.test/t.js"></script>'
                    '<img src="http://insecure.example.test/pic.png">'
                    '</body></html>'
                ),
            }
        if url == "https://www.example.test/robots.txt":
            return {"ok": True, "status": 200, "headers": {"content-type": "text/plain"}, "headers_raw": [], "body": "User-agent: *\nDisallow: /admin\nSitemap: https://www.example.test/sitemap.xml\n"}
        if url == "https://www.example.test/sitemap.xml":
            return {"ok": True, "status": 200, "headers": {"content-type": "text/xml"}, "headers_raw": [], "body": '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><sitemap><loc>https://www.example.test/sitemap_en.xml</loc></sitemap></sitemapindex>'}
        if url == "https://www.example.test/sitemap_en.xml":
            return {"ok": True, "status": 200, "headers": {"content-type": "text/xml"}, "headers_raw": [], "body": '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://www.example.test/pricing</loc></url></urlset>'}
        if url == "https://www.example.test/login":
            return {"ok": True, "status": 200, "headers": {"content-type": "text/html"}, "headers_raw": [], "body": '<title>Sign in</title><form action="/auth"><input type="password"></form>'}
        if url == "https://www.example.test/pricing":
            return {"ok": True, "status": 200, "headers": {"content-type": "text/html"}, "headers_raw": [], "body": '<title>Pricing</title>'}
        if url == "https://www.example.test/_next/static/app.js":
            return {
                "ok": True, "status": 200,
                "headers": {"content-type": "application/javascript"},
                "headers_raw": [],
                "body": f'fetch("/api/projects"); const u="https://demo1234.supabase.co"; const k="{anon_jwt}"; //# sourceMappingURL=app.js.map',
            }
        if url == "https://www.example.test/_next/static/app.js.map":
            return {"ok": True, "status": 200, "headers": {"content-type": "application/json"}, "headers_raw": [], "body": ""}
        if url == "https://demo1234.supabase.co/rest/v1/":
            assert (headers or {}).get("apikey") == anon_jwt
            return {"ok": True, "status": 200, "headers": {"content-type": "application/openapi+json"}, "headers_raw": [], "body": json.dumps({"paths": {"/": {}, "/profiles": {}, "/deals": {}}})}
        if url == "https://www.example.test/.env":
            return {"ok": True, "status": 200, "headers": {"content-type": "text/plain"}, "headers_raw": [], "body": "DB_HOST=localhost\nSECRET_KEY=supersecretvalue\n"}
        if url == "https://www.example.test/.git/HEAD":
            # SPA HTML fallback returning 200 must NOT false-positive!
            return {"ok": True, "status": 200, "headers": {"content-type": "text/html"}, "headers_raw": [], "body": "<!doctype html><html><body>ref: refs/heads/main</body></html>"}
        if url == "https://www.example.test/__srsec-nonexistent-check-404":
            return {"ok": True, "status": 200, "headers": {"content-type": "text/html"}, "headers_raw": [], "body": "<!doctype html><html>SPA fallback</html>"}
        if url == "https://www.example.test/metrics":
            return {"ok": True, "status": 200, "headers": {"content-type": "text/html"}, "headers_raw": [], "body": "<!doctype html><html>SPA fallback</html>"}
        if url == "https://www.example.test/.well-known/mcp.json":
            return {"ok": True, "status": 200, "headers": {"content-type": "application/json"}, "headers_raw": [], "body": '{"name":"demo"}'}
        if url == "https://app.example.test/":
            return {"ok": True, "status": 429, "headers": {"server": "Vercel", "x-vercel-mitigated": "challenge"}, "headers_raw": [], "body": "challenge"}
        return {"ok": True, "status": 404, "headers": {}, "headers_raw": [], "body": ""}

    rep = deep_scan.scan_domain(
        "example.test",
        crtsh_subdomains=[],
        doh_fn=fake_doh,
        http_fn=fake_http,
        tls_fn=lambda h, d: ([], {"protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "issuer": "Let's Encrypt", "days_left": 60}),
        hackertarget_fn=fake_ht,
        use_subfinder=False,
    )
    assert rep["mode"] == "domain"
    assert rep["summary"]["subdomains_private"] == 1
    assert rep["summary"]["subdomains_live"] == 2
    assert rep["summary"]["exposed_files_count"] == 1
    assert rep["summary"]["api_routes_found"] >= 1
    # Anon JWT must NEVER be persisted anywhere in the serialized report!
    raw_json = json.dumps(rep)
    assert anon_jwt not in raw_json
    assert "supersecretvalue" not in raw_json  # .env values never emitted

    www_hr = next(h for h in rep["hosts"] if h["final_url"] == "https://www.example.test/")
    assert www_hr["final_url"] == "https://www.example.test/"
    assert "Next.js" in www_hr["tech_stack"]
    assert "Vercel" in www_hr["tech_stack"]
    assert "Supabase" in www_hr["tech_stack"]
    assert "/api/projects" in www_hr["api_routes"]
    assert "https://demo1234.supabase.co" in www_hr["backend_urls"]
    assert len(www_hr["verified_sourcemaps"]) == 1
    assert www_hr["supabase_anon_tables"] == [{"project_host": "demo1234.supabase.co", "exposed_paths_count": 2, "tables": ["deals", "profiles"]}]
    assert [e["path"] for e in www_hr["exposed_files"]] == ["/.env"]
    assert [w["path"] for w in www_hr["well_known"]] == ["/.well-known/mcp.json"]
    assert any(p["has_password_form"] for p in www_hr["pages"])
    assert any(p["url"].endswith("/pricing") for p in www_hr["pages"])

    kinds = {f["kind"] for f in rep["findings"]}
    assert "exposed_sensitive_file" in kinds
    assert "verified_sourcemap" in kinds
    assert "supabase_anon_openapi" in kinds
    assert "dangling_resource_takeover" in kinds
    assert "private_ip_dns_leak" in kinds
    assert "mixed_content" in kinds
    assert "insecure_cookie" in kinds
    assert "csp_weak_or_missing" in kinds

    # WAF-challenged app.example.test must NOT emit csp_weak_or_missing false positive
    assert not any(f["host"] == "app.example.test" and f["kind"] == "csp_weak_or_missing" for f in rep["findings"])


def test_scan_host_blocks_private_ip():
    def fake_doh(name: str, rtype: str) -> dict:
        if rtype == "A":
            return {"ok": True, "answers": [{"type": 1, "data": "192.168.1.239"}]}
        return {"ok": True, "answers": []}

    called = []

    def fake_http(url: str, **kw):
        called.append(url)
        return {"ok": True, "status": 200, "headers": {}, "headers_raw": [], "body": ""}

    rep = deep_scan.scan_host("internal.example.test", "example.test", doh_fn=fake_doh, http_fn=fake_http)
    assert rep["hosts"][0]["blocked_private_ip"] is True
    assert called == []
    assert rep["findings"][0]["kind"] == "private_ip_dns_leak"


def test_crawl_host_skips_probes_on_external_redirect():
    def fake_doh(name: str, rtype: str) -> dict:
        if rtype == "A":
            return {"ok": True, "answers": [{"type": 1, "data": "1.2.3.10"}]}
        return {"ok": True, "answers": []}

    called: list[str] = []

    def fake_http(url: str, **kw):
        called.append(url)
        if url == "https://www.example.test/":
            return {
                "ok": True,
                "status": 301,
                "headers": {"location": "https://external.other.test/profile", "content-type": "text/html"},
                "headers_raw": [],
                "body": "<html>Moved</html>",
            }
        return {"ok": True, "status": 200, "headers": {}, "headers_raw": [], "body": ""}

    hr = deep_scan.crawl_host(
        "www.example.test",
        "example.test",
        doh_fn=fake_doh,
        http_fn=fake_http,
        tls_fn=lambda h, d: ([], {"protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "issuer": "CA", "days_left": 60}),
    )
    assert hr["http_status"] == 301
    assert hr["final_url"] == "https://external.other.test/profile"
    assert not any("/robots.txt" in u for u in called)
    assert not any("/.env" in u for u in called)
    assert not any("/sitemap.xml" in u for u in called)
    assert not any(f["kind"] == "csp_weak_or_missing" for f in hr["findings"])


def test_correlate_deep_scan_deduplicates_and_gates_mitre():
    from srsec import correlate
    from srsec.watchlist import Watchlist

    wl = Watchlist(
        person="Example Owner",
        domains=["example.test"],
        emails=[],
        keywords=["example"],
        tech_stack=[],
        entities=[
            {"id": "person:owner", "type": "person", "label": "Example Owner", "links": ["domain:example.test"]},
            {"id": "domain:example.test", "type": "domain", "label": "example.test", "value": "example.test", "links": ["person:owner"]},
        ],
    )
    digest = {
        "extensions": {
            "surface_deep": {
                "insecure_cookie_hosts": [{"host": "example.test", "domain": "example.test", "cookies": ["sid"]}],
            },
            "deep_scan": {
                "status": "ok",
                "findings": [
                    {
                        "severity": "critical",
                        "category": "threat",
                        "kind": "exposed_sensitive_file",
                        "host": "app.example.test",
                        "domain": "example.test",
                        "title": "Eksponeret sti på app.example.test: /.env",
                        "detail": "keys: DB_HOST",
                        "evidence": ["URL: https://app.example.test/.env"],
                        "verify_cmd": "curl -i https://app.example.test/.env",
                    },
                    {
                        "severity": "medium",
                        "category": "hardening",
                        "kind": "csp_weak_or_missing",
                        "host": "www.example.test",
                        "domain": "example.test",
                        "title": "CSP er missing på www.example.test",
                        "detail": "missing_csp",
                        "evidence": ["Grade: missing"],
                        "verify_cmd": "curl -sI https://www.example.test/",
                    },
                    {
                        "severity": "medium",
                        "category": "hardening",
                        "kind": "insecure_cookie",
                        "host": "example.test",
                        "domain": "example.test",
                        "title": "Duplicate cookie finding",
                        "detail": "should be skipped",
                        "evidence": [],
                        "verify_cmd": "",
                    },
                ],
            },
        }
    }
    corr = correlate.correlate(digest, wl)
    ds_findings = [f for f in corr["findings"] if f["source_repo"] == "sr-sec-app/deep_scan"]
    kinds = {f["kind"] for f in ds_findings}
    assert kinds == {"exposed_sensitive_file", "csp_weak_or_missing"}
    env_f = next(f for f in ds_findings if f["kind"] == "exposed_sensitive_file")
    assert env_f["mitre"] == "T1552.001"
    assert env_f["category"] == "threat"
    csp_f = next(f for f in ds_findings if f["kind"] == "csp_weak_or_missing")
    assert csp_f["mitre"] == ""


