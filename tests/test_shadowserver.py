"""Offline unit tests for srsec.shadowserver."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "feeds"))

from srsec import shadowserver  # noqa: E402


def test_awaiting_api_key_without_env(monkeypatch):
    monkeypatch.delenv("SHADOWSERVER_API_KEY", raising=False)
    monkeypatch.delenv("SHADOWSERVER_API_SECRET", raising=False)
    monkeypatch.delenv("SHADOWSERVER_REPORTS_DIR", raising=False)
    out = shadowserver.collect(["example.test"])
    assert out["status"] == "awaiting_api_key"
    assert out["api_key_present"] is False
    assert out["findings_count"] == 0


def test_parses_local_json_and_csv_filtered_by_domain(tmp_path: Path):
    (tmp_path / "open_redis.json").write_text(
        json.dumps(
            [
                {"hostname": "api.example.test", "ip": "1.2.3.4", "port": 6379, "timestamp": "2026-12-26T10:00:00Z", "service": "redis"},
                {"hostname": "other.test", "ip": "9.9.9.9", "port": 6379, "timestamp": "2026-12-26T10:00:00Z", "service": "redis"},
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "vulnerable_http.csv").write_text(
        "hostname,ip,port,timestamp,description\n"
        "web.example.test,1.2.3.5,443,2026-12-27T08:00:00Z,outdated tls\n",
        encoding="utf-8",
    )
    out = shadowserver.collect(["example.test"], reports_dir=tmp_path)
    assert out["status"] == "ok"
    assert out["reports_parsed"] == 2
    assert out["findings_count"] == 2
    assert out["counts_by_type"] == {"vulnerable_http": 1, "open_redis": 1}
    assert out["recent_findings"][0]["host"] == "web.example.test"
    assert out["recent_findings"][0]["severity"] == "high"
