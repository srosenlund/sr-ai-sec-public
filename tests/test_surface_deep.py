"""Offline unit tests for srsec.surface_deep (synthetic example.test fixtures only)."""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "feeds"))

from srsec import surface_deep  # noqa: E402


def _make_jwt(payload: dict) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return f"{hdr}.{body}.signaturepart123"


def test_secret_scan_masks_and_distinguishes_supabase_roles():
    anon_jwt = _make_jwt({"role": "anon", "ref": "demo"})
    svc_jwt = _make_jwt({"role": "service_role", "ref": "demo"})
    raw_aws = "AKIA" + "1234567890ABCDEF"
    raw_sas = "https://acct.blob.core.windows.net/c/f?sv=2025-01-01&sig=AbCdEfGhIjKlMnOpQrStUvWxYz123456"
    js = f'const a="{anon_jwt}"; const s="{svc_jwt}"; const k="{raw_aws}"; const u="{raw_sas}";'

    hits = surface_deep.scan_text_for_secrets(js, "app.example.test", "https://app.example.test/app.js")
    rules = {h["rule"] for h in hits}
    assert rules == {"supabase_service_role_jwt", "aws_access_key", "azure_sas_token"}
    serialized = json.dumps(hits)
    assert raw_aws not in serialized
    assert svc_jwt not in serialized
    assert "AbCdEfGhIjKlMnOpQrStUvWxYz123456" not in serialized


def test_collect_detects_dangling_cname_bucket_dev_cookies_sri_and_robots():
    def fake_doh(name: str, rtype: str) -> dict:
        if name == "old.example.test" and rtype == "CNAME":
            return {"ok": True, "answers": [{"type": 5, "data": "gone.s3.amazonaws.com."}]}
        if name == "old.example.test" and rtype == "A":
            return {"ok": True, "answers": []}
        if name == "staging.example.test" and rtype == "A":
            return {"ok": True, "answers": [{"type": 1, "data": "1.2.3.4"}]}
        if name == "login.example.test" and rtype == "A":
            return {"ok": True, "answers": [{"type": 1, "data": "1.2.3.5"}]}
        return {"ok": True, "answers": []}

    pages = {
        "https://example.test/": {
            "ok": True,
            "status": 200,
            "headers": {"server": "nginx/1.24.0"},
            "headers_raw": [("Set-Cookie", "session_id=abc; Path=/")],
            "body": (
                '<script src="/app.js"></script>'
                '<script src="https://cdn.thirdparty.test/track.js"></script>'
                '<img src="https://missing-bkt.s3.amazonaws.com/x.png">'
            ),
        },
        "https://example.test/app.js": {
            "ok": True,
            "status": 200,
            "headers": {},
            "headers_raw": [],
            "body": "//# sourceMappingURL=app.js.map\nconsole.log('ok');",
        },
        "https://example.test/robots.txt": {
            "ok": True,
            "status": 200,
            "headers": {},
            "headers_raw": [],
            "body": "User-agent: *\nDisallow: /admin\nDisallow: /public\nDisallow: /debug\n",
        },
        "https://staging.example.test/": {
            "ok": True,
            "status": 200,
            "headers": {},
            "headers_raw": [],
            "body": "<html>Whoops! debug page</html>",
        },
        "https://login.example.test/": {
            "ok": True,
            "status": 302,
            "headers": {"location": "/login"},
            "headers_raw": [],
            "body": "",
        },
        "https://missing-bkt.s3.amazonaws.com/x.png": {
            "ok": True,
            "status": 404,
            "headers": {},
            "headers_raw": [],
            "body": "<Error><Code>NoSuchBucket</Code></Error>",
        },
    }

    def fake_http(url: str, *, method: str = "GET", timeout: float = 8) -> dict:
        return pages.get(url, {"ok": True, "status": 404, "headers": {}, "headers_raw": [], "body": ""})

    out = surface_deep.collect(
        ["example.test"],
        {"example.test": ["old.example.test", "staging.example.test", "login.example.test"]},
        doh_fn=fake_doh,
        http_fn=fake_http,
    )
    assert out["status"] == "ok"
    assert out["dangling_cnames"][0]["host"] == "old.example.test"
    assert out["dangling_cloud_resources"][0]["reason"] == "nosuchbucket"
    assert [h["host"] for h in out["exposed_dev_hosts"]] == ["staging.example.test"]
    assert out["insecure_cookie_hosts"][0]["cookies"] == ["session_id"]
    assert "example.test" in out["version_disclosure_hosts"]
    assert "example.test" in out["sourcemap_hosts"]
    assert out["third_party_no_sri_domains"] == ["cdn.thirdparty.test"]
    assert out["robots_sensitive"] == [{"domain": "example.test", "paths": ["/admin", "/debug"]}]
    assert out["security_txt_missing"] == ["example.test"]


def test_dkim_key_strength_and_null_record():
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    def _b64_pub(bits: int) -> str:
        key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        der = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        return base64.b64encode(der).decode("ascii")

    p1024 = _b64_pub(1024)
    p2048 = _b64_pub(2048)

    def fake_doh(name: str, rtype: str) -> dict:
        if name == "selector1._domainkey.example.test":
            return {"ok": True, "answers": [{"type": 16, "data": f'"v=DKIM1; k=rsa; p={p1024}"'}]}
        if name == "selector2._domainkey.example.test":
            return {"ok": True, "answers": [{"type": 16, "data": f'"v=DKIM1; k=rsa; p={p2048}"'}]}
        if name == "default._domainkey.example.test":
            return {"ok": True, "answers": [{"type": 16, "data": '"v=DKIM1; p="'}]}
        return {"ok": True, "answers": []}

    checked, weak = surface_deep.check_dkim_keys("example.test", fake_doh)
    assert checked == 2
    assert weak == [{"domain": "example.test", "selector": "selector1", "key_bits": 1024}]


def test_cors_and_extra_hosts_and_tls_issues():
    def fake_doh(name: str, rtype: str) -> dict:
        return {"ok": True, "answers": []}

    def fake_http(url: str, *, method: str = "GET", timeout: float = 8, headers=None) -> dict:
        origin = (headers or {}).get("Origin")
        if url == "https://api.extra.test/":
            if origin:
                return {
                    "ok": True, "status": 200,
                    "headers": {
                        "access-control-allow-origin": origin,
                        "access-control-allow-credentials": "true",
                    },
                    "headers_raw": [], "body": "",
                }
            return {"ok": True, "status": 200, "headers": {}, "headers_raw": [], "body": "<html>ok</html>"}
        return {"ok": True, "status": 404, "headers": {}, "headers_raw": [], "body": ""}

    def fake_tls(host: str, domain: str) -> list[dict]:
        if host == "api.extra.test":
            return [{"host": host, "domain": domain, "issue": "weak_protocol: TLSv1.1"}]
        return []

    out = surface_deep.collect(
        ["example.test"],
        {},
        extra_hosts=["https://api.extra.test/health"],
        doh_fn=fake_doh,
        http_fn=fake_http,
        tls_fn=fake_tls,
    )
    assert out["cors_misconfigs"] == [
        {"host": "api.extra.test", "domain": "api.extra.test", "acao": "https://evil.example.test", "acac": "true"}
    ]
    assert out["tls_issues"] == [{"host": "api.extra.test", "domain": "api.extra.test", "issue": "weak_protocol: TLSv1.1"}]
    assert any(h["host"] == "api.extra.test" for h in out["host_summaries"])


def test_deep_inventory_dkim_hosting_and_exposed_paths():
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    def _b64_pub(bits: int) -> str:
        key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        der = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        return base64.b64encode(der).decode("ascii")

    p1024 = _b64_pub(1024)
    p2048 = _b64_pub(2048)

    def fake_doh(name: str, rtype: str) -> dict:
        if name == "selector1._domainkey.example.test" and rtype == "TXT":
            return {"ok": True, "answers": [{"type": 16, "data": f'"v=DKIM1; k=rsa; p={p1024}"'}]}
        if name == "selector2._domainkey.example.test" and rtype == "TXT":
            return {"ok": True, "answers": [{"type": 16, "data": f'"v=DKIM1; k=rsa; p={p2048}"'}]}
        if name == "app.example.test" and rtype == "CNAME":
            return {"ok": True, "answers": [{"type": 5, "data": "cname.vercel-dns.com."}]}
        if name == "app.example.test" and rtype == "A":
            return {"ok": True, "answers": [{"type": 1, "data": "76.76.21.21"}]}
        return {"ok": True, "answers": []}

    def fake_http(url: str, *, method: str = "GET", timeout: float = 8, headers=None) -> dict:
        if url == "https://app.example.test/":
            return {
                "ok": True, "status": 200,
                "headers": {
                    "server": "Vercel",
                    "strict-transport-security": "max-age=31536000",
                    "referrer-policy": "no-referrer",
                },
                "headers_raw": [], "body": "<html>ok</html>",
            }
        if url == "https://app.example.test/openapi.json":
            return {
                "ok": True, "status": 200,
                "headers": {"content-type": "application/json"},
                "headers_raw": [], "body": '{"openapi":"3.1.0","paths":{}}',
            }
        if url == "https://app.example.test/swagger.json":
            # SPA catch-all returning HTML must NOT false-positive!
            return {
                "ok": True, "status": 200,
                "headers": {"content-type": "text/html; charset=utf-8"},
                "headers_raw": [], "body": '<html>"swagger"</html>',
            }
        return {"ok": True, "status": 404, "headers": {}, "headers_raw": [], "body": ""}

    out = surface_deep.collect(
        ["example.test"],
        {"example.test": ["app.example.test"]},
        doh_fn=fake_doh,
        http_fn=fake_http,
        tls_fn=lambda h, d: [],
    )
    assert out["dkim_records"] == [
        {"domain": "example.test", "selector": "selector1", "key_bits": 1024, "status": "weak"},
        {"domain": "example.test", "selector": "selector2", "key_bits": 2048, "status": "strong"},
    ]
    assert out["resolved_subdomains"] == [
        {"host": "app.example.test", "domain": "example.test", "ips": ["76.76.21.21"], "cname": "cname.vercel-dns.com", "live": True, "source": "crt.sh", "is_private": False}
    ]
    app_h = next(h for h in out["host_summaries"] if h["host"] == "app.example.test")
    assert app_h["hosting"] == "Vercel"
    assert "hsts" in app_h["headers_present"] and "rp" in app_h["headers_present"]
    assert "csp" in app_h["missing_headers"]
    assert app_h["exposed_paths"] == ["/openapi.json"]
    assert surface_deep.infer_hosting("Framer/abc", "", "", []) == "Framer"
    assert surface_deep.infer_hosting("cloudflare", "", "", []) == "Cloudflare"


def test_discovery_wildcard_hackertarget_www_redirect_and_waf():
    def fake_doh(name: str, rtype: str) -> dict:
        # Wildcard returns 9.9.9.9 for random labels and unknown wordlist items.
        if name.startswith("__srsec-wc-") and rtype == "A":
            return {"ok": True, "answers": [{"type": 1, "data": "9.9.9.9"}]}
        if name == "www.example.test" and rtype == "A":
            return {"ok": True, "answers": [{"type": 1, "data": "1.2.3.10"}]}
        if name == "os.example.test" and rtype == "A":
            return {"ok": True, "answers": [{"type": 1, "data": "1.2.3.11"}]}
        if name == "lan.example.test" and rtype == "A":
            return {"ok": True, "answers": [{"type": 1, "data": "192.168.1.20"}]}
        if rtype == "A" and name.endswith(".example.test") and name != "example.test":
            return {"ok": True, "answers": [{"type": 1, "data": "9.9.9.9"}]}
        return {"ok": True, "answers": []}

    def fake_ht(dom: str) -> list[str]:
        return surface_deep.parse_hackertarget_hostsearch(
            "os.example.test,1.2.3.11\nlan.example.test,192.168.1.20\nevil.other.test,5.5.5.5\n",
            dom,
        )

    probed_urls: list[str] = []

    def fake_http(url: str, *, method: str = "GET", timeout: float = 8, headers=None) -> dict:
        probed_urls.append(url)
        if url == "https://example.test/":
            return {"ok": True, "status": 308, "headers": {"location": "https://www.example.test/"}, "headers_raw": [], "body": ""}
        if url == "https://www.example.test/":
            return {"ok": True, "status": 200, "headers": {"server": "Framer", "strict-transport-security": "max-age=31536000"}, "headers_raw": [], "body": "<html>Real home</html>"}
        if url == "https://os.example.test/":
            return {"ok": True, "status": 429, "headers": {"server": "Vercel", "x-vercel-mitigated": "challenge"}, "headers_raw": [], "body": "challenge"}
        return {"ok": True, "status": 404, "headers": {}, "headers_raw": [], "body": ""}

    out = surface_deep.collect(
        ["example.test"],
        {"example.test": []},
        doh_fn=fake_doh,
        http_fn=fake_http,
        tls_fn=lambda h, d: [],
        hackertarget_fn=fake_ht,
        use_subfinder=False,
    )
    hosts = {r["host"] for r in out["resolved_subdomains"]}
    assert "www.example.test" in hosts
    assert "os.example.test" in hosts
    assert "lan.example.test" in hosts
    assert "admin.example.test" not in hosts  # filtered by wildcard detection
    assert out["private_ip_subdomains"] == [{"host": "lan.example.test", "domain": "example.test", "ips": ["192.168.1.20"]}]
    assert all("lan.example.test" not in u for u in probed_urls)  # SSRF guard

    apex = next(h for h in out["host_summaries"] if h["host"] == "example.test")
    assert apex["http_status"] == 200
    assert apex["final_url"] == "https://www.example.test/"
    assert apex["redirect_chain"] == ["https://www.example.test/"]

    os_h = next(h for h in out["host_summaries"] if h["host"] == "os.example.test")
    assert os_h["waf_challenge"] == "vercel:challenge"
    assert os_h["missing_headers"] == []
    assert os_h["exposed_dev_env"] is False


def test_parse_hackertarget_rejects_errors():
    assert surface_deep.parse_hackertarget_hostsearch("API count exceeded - Increase Quota", "example.test") == []
    assert surface_deep.parse_hackertarget_hostsearch("error invalid host", "example.test") == []
    assert surface_deep.parse_hackertarget_hostsearch("*.example.test,1.2.3.4\napp.example.test,1.2.3.4", "example.test") == ["app.example.test"]
