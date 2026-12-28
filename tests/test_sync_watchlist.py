"""Offline unit tests for scripts/sync_watchlist.py."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import sync_watchlist  # noqa: E402


def test_diff_watchlist_finds_missing_domains_and_stack(tmp_path: Path):
    wl = tmp_path / "watchlist.yaml"
    wl.write_text(
        "person: Demo\ndomains:\n  - example.test\ntech_stack:\n  - nextjs\n  - python\n",
        encoding="utf-8",
    )
    catalog = tmp_path / "catalog.json"
    catalog.write_text(
        json.dumps(
            {
                "repos": [
                    {
                        "id": "app1",
                        "status": "live",
                        "category": "vercel",
                        "live": "https://os.example.test",
                        "notes": "Uses Supabase and Tailscale",
                    },
                    {
                        "id": "app2",
                        "status": "live",
                        "category": "sliplane",
                        "live": "https://www.newbrand.test",
                        "notes": "",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    projects = tmp_path / "projects"
    r1 = projects / "demo-web"
    r1.mkdir(parents=True)
    (r1 / "package.json").write_text(json.dumps({"dependencies": {"next": "16.0.0", "drizzle-orm": "0.40.0"}}), encoding="utf-8")
    (r1 / "Dockerfile").write_text("FROM postgres:16-alpine\nFROM redis:7\n", encoding="utf-8")
    r2 = projects / "demo-py"
    r2.mkdir(parents=True)
    (r2 / "pyproject.toml").write_text('[project]\ndependencies = ["fastapi>=0.115"]\n', encoding="utf-8")

    diff = sync_watchlist.diff_watchlist(wl, catalog, projects, repo_names=["demo-web", "demo-py"])
    assert diff["missing_domains"] == ["newbrand.test"]
    assert "os.example.test" in diff["fleet_subdomains"]
    for expected in ("drizzle", "fastapi", "postgresql", "redis", "sliplane", "supabase", "tailscale", "vercel"):
        assert expected in diff["missing_tech_stack"]
    assert "nextjs" not in diff["missing_tech_stack"]
    assert "python" not in diff["missing_tech_stack"]
    md = sync_watchlist.render_markdown(diff)
    assert "newbrand.test" in md
    assert "fastapi" in md
