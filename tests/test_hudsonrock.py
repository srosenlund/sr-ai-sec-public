import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "feeds"))

from srsec import hudsonrock  # noqa: E402


def test_domain_row_counts(monkeypatch):
    doc = {"total": 3, "employees": 1, "users": 2, "third_parties": 0, "totalUrls": 4}
    monkeypatch.setattr(hudsonrock, "_fetch", lambda url: (200, doc, ""))
    row = hudsonrock.check_domain("example.dk")
    assert row["total"] == 3 and row["employees"] == 1 and row["exposed"] is True


def test_email_row_drops_credentials(monkeypatch):
    doc = {
        "stealers": [{"date_compromised": "2024-07-08T00:00:00.000Z", "top_passwords": ["secret"],
                      "top_logins": ["user"], "ip": "1.2.***.***"}],
        "total_corporate_services": 1,
        "total_user_services": 2,
    }
    monkeypatch.setattr(hudsonrock, "_fetch", lambda url: (200, doc, ""))
    row = hudsonrock.check_email("a@example.dk")
    assert row["stealer_count"] == 1 and row["last_compromised"] == "2024-07-08" and row["exposed"] is True
    assert "secret" not in str(row) and "top_passwords" not in row and "ip" not in row


def test_clean_email(monkeypatch):
    monkeypatch.setattr(hudsonrock, "_fetch", lambda url: (200, {"stealers": []}, ""))
    row = hudsonrock.check_email("a@example.dk")
    assert row["stealer_count"] == 0 and row["exposed"] is False
