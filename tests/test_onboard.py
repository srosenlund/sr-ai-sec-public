"""Offline unit tests for .env loader, .gitignore safety, and scripts/onboard.py."""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "feeds"))
sys.path.insert(0, str(ROOT / "scripts"))

import onboard  # noqa: E402
from srsec import env_loader  # noqa: E402


def test_parse_and_load_dotenv(tmp_path: Path, monkeypatch) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        '# comment\nexport FOO_KEY="bar_val"\nBAZ_KEY=\'qux\'\nEMPTY_KEY=\nINVALID-KEY=1\n',
        encoding="utf-8",
    )
    monkeypatch.delenv("FOO_KEY", raising=False)
    monkeypatch.setenv("BAZ_KEY", "already_set")
    loaded = env_loader.load_dotenv(env_file)
    assert loaded == ["FOO_KEY"]
    assert os.environ["FOO_KEY"] == "bar_val"
    assert os.environ["BAZ_KEY"] == "already_set"

    loaded_ov = env_loader.load_dotenv(env_file, override=True)
    assert "BAZ_KEY" in loaded_ov
    assert os.environ["BAZ_KEY"] == "qux"


def test_upsert_env_file_permissions_and_comments(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("# header comment\nXPOSEDORNOT_API_KEY=old\n", encoding="utf-8")
    env_loader.upsert_env_file(env_file, {"XPOSEDORNOT_API_KEY": "new-val", "HIBP_API_KEY": "hibp-val"})
    txt = env_file.read_text(encoding="utf-8")
    assert "# header comment" in txt
    assert "XPOSEDORNOT_API_KEY=new-val" in txt
    assert "HIBP_API_KEY=hibp-val" in txt
    assert "old" not in txt
    mode = stat.S_IMODE(env_file.stat().st_mode)
    assert mode == 0o600


def test_onboard_check_never_leaks_secrets(tmp_path: Path) -> None:
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "watchlist.yaml").write_text(
        "person: Alex\ndomains:\n  - example.test\nemails:\n  - alex@example.test\n",
        encoding="utf-8",
    )
    secret_xon = "SUPER_SECRET_XON_999"
    secret_hibp = "SUPER_SECRET_HIBP_888"
    rep = onboard.check_providers(
        tmp_path,
        env={"XPOSEDORNOT_API_KEY": secret_xon, "HIBP_API_KEY": secret_hibp, "SRSEC_GH_OWNERS": "acme"},
        xon_probe=lambda k: "ok" if k == secret_xon else "bad",
        hibp_probe=lambda k: "invalid_key",
        gh_probe=lambda: "ok",
    )
    dumped = json.dumps(rep)
    assert secret_xon not in dumped
    assert secret_hibp not in dumped
    by_id = {r["id"]: r for r in rep["providers"]}
    assert by_id["xposedornot"]["status"] == "ok"
    assert by_id["shadowserver"]["status"] == "not_configured"
    assert by_id["hibp"]["status"] == "invalid_key"
    assert by_id["github"]["status"] == "ok"


def test_gitignore_protects_watchlist_and_env() -> None:
    txt = (ROOT / ".gitignore").read_text(encoding="utf-8")
    lines = {ln.strip() for ln in txt.splitlines() if ln.strip() and not ln.strip().startswith("#")}
    assert "config/watchlist.yaml" in lines
    assert "config/suppressions.yaml" in lines
    assert ".env" in lines
