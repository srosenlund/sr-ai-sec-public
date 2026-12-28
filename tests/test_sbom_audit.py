"""Offline unit tests for OSV.dev SBOM/dependency CVE scanner."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "services" / "feeds"))

from srsec import sbom_audit  # noqa: E402


def test_lockfile_parsers(tmp_path: Path) -> None:
    npm_lock = tmp_path / "package-lock.json"
    npm_lock.write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "my-app", "version": "1.0.0"},
            "node_modules/lodash": {"version": "4.17.15"},
            "node_modules/@scope/pkg": {"version": "2.3.4"},
            "node_modules/local-pkg": {"link": True, "version": "0.1.0"},
        },
    }), encoding="utf-8")
    assert sbom_audit.parse_package_lock(npm_lock) == [
        ("npm", "lodash", "4.17.15"),
        ("npm", "@scope/pkg", "2.3.4"),
    ]

    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(
        'version = 1\n\n[[package]]\nname = "requests"\nversion = "2.31.0"\n'
        '[[package]]\nname = "local"\nversion = "0.1.0"\nsource = { virtual = "." }\n',
        encoding="utf-8",
    )
    assert sbom_audit.parse_uv_lock(uv_lock) == [("PyPI", "requests", "2.31.0")]

    req = tmp_path / "requirements.txt"
    req.write_text("# comment\nurllib3==1.26.5\nflask>=3.0\npytest==8.0.0; python_version >= '3.10'\n", encoding="utf-8")
    assert sbom_audit.parse_requirements_txt(req) == [
        ("PyPI", "urllib3", "1.26.5"),
        ("PyPI", "pytest", "8.0.0"),
    ]


def test_sbom_collect_with_mock_osv(tmp_path: Path) -> None:
    repo = tmp_path / "demo-web"
    repo.mkdir()
    (repo / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "demo-web"},
            "node_modules/lodash": {"version": "4.17.15"},
            "node_modules/zod": {"version": "3.23.8"},
        },
    }), encoding="utf-8")

    def fake_fetcher(method: str, url: str, payload: dict | None = None, timeout: int = 20):
        if method == "POST" and "querybatch" in url:
            assert payload is not None
            res = []
            for q in payload["queries"]:
                if q["package"]["name"] == "lodash":
                    res.append({"vulns": [{"id": "GHSA-35jh-r3h4-6jhm"}]})
                else:
                    res.append({})
            return 200, {"results": res}
        if method == "GET" and "GHSA-35jh-r3h4-6jhm" in url:
            return 200, {
                "id": "GHSA-35jh-r3h4-6jhm",
                "aliases": ["CVE-2021-23337"],
                "summary": "Command Injection in lodash",
                "database_specific": {"severity": "HIGH"},
                "affected": [{
                    "package": {"ecosystem": "npm", "name": "lodash"},
                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
                }],
                "references": [{"url": "https://github.com/advisories/GHSA-35jh-r3h4-6jhm"}],
            }
        return 404, {}

    out = sbom_audit.collect(tmp_path, fetcher=fake_fetcher)
    assert out["status"] == "ok"
    assert out["repos_scanned"] == 1
    assert out["packages_checked"] == 2
    assert out["vulnerable_count"] == 1
    assert out["by_severity"]["high"] == 1
    v = out["vulnerabilities"][0]
    assert v["cve"] == "CVE-2021-23337"
    assert v["fixed_version"] == "4.17.21"
    assert v["repos"] == ["demo-web"]
