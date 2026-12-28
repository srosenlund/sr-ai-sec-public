import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "feeds"))

from srsec import xon_domain  # noqa: E402

SAMPLE = {
    "status": "success",
    "metrics": {
        "Breaches_Details": [
            {"breach": "TLDRtech", "domain": "acme-studio.example", "email": "alex@acme-studio.example"},
            {"breach": "TLDRtech", "domain": "acme-studio.example", "email": "Alex@acme-studio.example"},
        ],
        "Domain_Summary": {"acme-studio.example": 1},
        "Detailed_Breach_Info": {"TLDRtech": {"breached_date": "2026", "xposed_data": "Email Addresses", "password_risk": "unknown"}},
    },
}


def test_skipped_without_key(monkeypatch):
    monkeypatch.delenv("XPOSEDORNOT_API_KEY", raising=False)
    called = []
    monkeypatch.setattr(xon_domain, "_post", lambda key: called.append(key) or (200, SAMPLE, ""))
    out = xon_domain.collect(["acme-studio.example"])
    assert out["status"] == "awaiting_api_key" and out["api_key_present"] is False
    assert called == []


def test_summary_masks_addresses(monkeypatch):
    monkeypatch.setattr(xon_domain, "_post", lambda key: (200, SAMPLE, ""))
    out = xon_domain.collect(["acme-studio.example", "acme-labs.example"], key="k")
    assert out["status"] == "ok"
    by = {d["domain"]: d for d in out["domains"]}
    assert by["acme-studio.example"]["exposed_addresses"] == 1
    assert by["acme-studio.example"]["breaches"] == ["TLDRtech"]
    assert by["acme-studio.example"]["masked_addresses"] == ["a***@acme-studio.example"]
    assert by["acme-labs.example"]["exposed_addresses"] == 0
    assert "alex@acme-studio.example" not in str(out).lower()
    assert out["breaches"][0]["breach"] == "TLDRtech"


def test_invalid_key(monkeypatch):
    monkeypatch.setattr(xon_domain, "_post", lambda key: (401, None, "HTTP 401"))
    out = xon_domain.collect(["acme-studio.example"], key="bad")
    assert out["status"].startswith("unauthorized")
