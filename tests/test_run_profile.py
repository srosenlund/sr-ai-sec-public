"""Offline unit tests for scripts/run_profile.py."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import run_profile  # noqa: E402
import yaml  # noqa: E402


def test_resolve_adhoc_profile_creates_isolated_watchlist(tmp_path: Path):
    slug, wl_path, hist_dir = run_profile.resolve_profile_paths(
        root=tmp_path,
        company="Demo Firma ApS",
        domain="https://example.test/",
        stack=["nextjs", "postgresql"],
        extra_hosts=["https://api.example.test/status"],
    )
    assert slug == "demo-firma-aps"
    assert hist_dir == tmp_path / "out" / "profiles" / "demo-firma-aps"
    assert wl_path == hist_dir / "watchlist.yaml"
    data = yaml.safe_load(wl_path.read_text(encoding="utf-8"))
    assert data["domains"] == ["example.test"]
    assert data["extra_hosts"] == ["api.example.test"]
    assert data["tech_stack"] == ["nextjs", "postgresql"]
    assert len(data["entities"]) == 2


def test_resolve_saved_profile_uses_watchlists_dir(tmp_path: Path):
    wdir = tmp_path / "watchlists"
    wdir.mkdir()
    pfile = wdir / "acme.yaml"
    pfile.write_text("person: Acme\ndomains:\n  - example.test\n", encoding="utf-8")

    slug, wl_path, hist_dir = run_profile.resolve_profile_paths(root=tmp_path, profile="acme")
    assert slug == "acme"
    assert wl_path == pfile
    assert hist_dir == tmp_path / "out" / "profiles" / "acme"
