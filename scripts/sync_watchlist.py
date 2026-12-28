#!/usr/bin/env python3
"""Read-only watchlist drift detector against service catalog JSON and sibling repos.

Scans service catalog JSON for live/gated domains and sibling repos for package.json,
pyproject.toml and Dockerfile technology signals, then prints a markdown or JSON diff
against config/watchlist.yaml so the watchlist stays current without editing it blindly.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "services" / "feeds"))

from srsec.matching import TECH_ALIASES  # noqa: E402
from srsec.watchlist import load_watchlist  # noqa: E402

PKG_JSON_MAP = {
    "next": "nextjs",
    "react": "react",
    "@supabase/supabase-js": "supabase",
    "drizzle-orm": "drizzle",
    "playwright": "playwright",
    "@playwright/test": "playwright",
    "prisma": "prisma",
    "ai": "vercel-ai-sdk",
    "tailwindcss": "tailwindcss",
}
PYPROJECT_MAP = {
    "fastapi": "fastapi",
    "django": "django",
    "sqlalchemy": "sqlalchemy",
    "httpx": "httpx",
}
DOCKER_MAP = {
    "nginx": "nginx",
    "postgres": "postgresql",
    "node": "node",
    "python": "python",
    "deno": "deno",
    "redis": "redis",
    "caddy": "caddy",
}
SHARED_HOST_SUFFIXES = ("vercel.app", "sliplane.app", "github.io", "netlify.app")


def _registrable_domain(host: str) -> str:
    h = (host or "").lower().strip().rstrip(".")
    parts = h.split(".")
    if len(parts) <= 2:
        return h
    return ".".join(parts[-2:])


def _canonical_tech(item: str) -> str:
    low = item.strip().lower()
    if low == "postgres":
        return "postgresql"
    for key, aliases in TECH_ALIASES.items():
        if key == "postgres":
            continue
        if low == key or low in aliases:
            return key
    return low


def scan_fleet_catalog(catalog_path: Path) -> tuple[set[str], set[str], set[str]]:
    """Return (apex_domains, custom_subdomains, tech_signals) from service catalog JSON."""
    if not catalog_path.exists():
        return set(), set(), set()
    try:
        data = json.loads(catalog_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set(), set(), set()
    apex: set[str] = set()
    subs: set[str] = set()
    tech: set[str] = set()
    for repo in data.get("repos") or []:
        if not isinstance(repo, dict):
            continue
        status = str(repo.get("status") or "").lower()
        live = str(repo.get("live") or "").strip()
        if live and status in ("live", "gated"):
            host = (urlparse(live).hostname or "").lower().rstrip(".")
            if host and not any(host.endswith("." + s) for s in SHARED_HOST_SUFFIXES):
                dom = _registrable_domain(host)
                apex.add(dom)
                if host != dom and host != f"www.{dom}":
                    subs.add(host)
        cat = str(repo.get("category") or "").lower()
        if cat in ("vercel", "sliplane"):
            tech.add(cat)
        notes = f"{repo.get('deploy') or ''} {repo.get('notes') or ''}".lower()
        for kw in ("coolify", "supabase", "tailscale", "coder", "vercel", "sliplane"):
            if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", notes):
                tech.add(kw)
    return apex, subs, tech


def scan_local_repos(projects_root: Path, repo_names: list[str] | None = None) -> set[str]:
    """Inspect sibling repo manifests for technology signals."""
    tech: set[str] = set()
    if not projects_root.exists() or not projects_root.is_dir():
        return tech
    if repo_names is not None:
        dirs = [projects_root / n for n in repo_names if (projects_root / n).is_dir()]
    else:
        dirs = [p for p in sorted(projects_root.iterdir()) if p.is_dir() and not p.name.startswith(".")]
    for rdir in dirs:
        pkg = rdir / "package.json"
        if pkg.exists():
            try:
                pdoc = json.loads(pkg.read_text(encoding="utf-8", errors="replace"))
                deps = {}
                for sec in ("dependencies", "devDependencies"):
                    if isinstance(pdoc.get(sec), dict):
                        deps.update(pdoc[sec])
                for dep, label in PKG_JSON_MAP.items():
                    if dep in deps:
                        tech.add(label)
            except (OSError, ValueError):
                pass
        pyp = rdir / "pyproject.toml"
        if pyp.exists():
            try:
                ptxt = pyp.read_text(encoding="utf-8", errors="replace").lower()
                for dep, label in PYPROJECT_MAP.items():
                    if re.search(rf"(?<![a-z0-9_-]){re.escape(dep)}(?![a-z0-9_-])", ptxt):
                        tech.add(label)
            except OSError:
                pass
        df = rdir / "Dockerfile"
        if df.exists():
            try:
                dtxt = df.read_text(encoding="utf-8", errors="replace").lower()
                for line in dtxt.splitlines():
                    if line.strip().startswith("from "):
                        img = line.strip().split()[1]
                        for tok, label in DOCKER_MAP.items():
                            if re.search(rf"(?:^|/){re.escape(tok)}(?:[:\-]|$)", img):
                                tech.add(label)
            except OSError:
                pass
    return tech


def diff_watchlist(
    watchlist_path: Path,
    fleet_catalog_path: Path,
    projects_root: Path,
    repo_names: list[str] | None = None,
) -> dict:
    wl = load_watchlist(watchlist_path)
    wl_domains = {d.lower().rstrip(".") for d in wl.domains}
    wl_stack = {_canonical_tech(t) for t in wl.tech_stack}

    fleet_apex, fleet_subs, fleet_tech = scan_fleet_catalog(fleet_catalog_path)
    repo_tech = scan_local_repos(projects_root, repo_names=repo_names)
    all_tech = {_canonical_tech(t) for t in (fleet_tech | repo_tech)}

    missing_domains = sorted(fleet_apex - wl_domains)
    missing_stack = sorted(all_tech - wl_stack)
    discovered_subdomains = sorted(fleet_subs)

    return {
        "watchlist": str(watchlist_path),
        "fleet_catalog": str(fleet_catalog_path),
        "fleet_catalog_found": fleet_catalog_path.exists(),
        "missing_domains": missing_domains,
        "missing_tech_stack": missing_stack,
        "fleet_subdomains": discovered_subdomains,
    }


def render_markdown(diff: dict) -> str:
    lines = ["# sr-ai-sec-public watchlist sync diff (read-only)", ""]
    if not diff["fleet_catalog_found"]:
        lines.append(f"Fleet catalog ikke fundet: `{diff['fleet_catalog']}`")
        lines.append("")
    lines.append(f"## Manglende domæner ({len(diff['missing_domains'])})")
    if diff["missing_domains"]:
        lines.extend(f"- `{d}`" for d in diff["missing_domains"])
    else:
        lines.append("- Ingen")
    lines.append("")
    lines.append(f"## Manglende tech_stack ({len(diff['missing_tech_stack'])})")
    if diff["missing_tech_stack"]:
        lines.extend(f"- `{t}`" for t in diff["missing_tech_stack"])
    else:
        lines.append("- Ingen")
    lines.append("")
    lines.append(f"## Fleet-subdomæner på live/gated URLs ({len(diff['fleet_subdomains'])})")
    if diff["fleet_subdomains"]:
        lines.extend(f"- `{s}`" for s in diff["fleet_subdomains"])
    else:
        lines.append("- Ingen")
    lines.append("")
    if diff["missing_domains"] or diff["missing_tech_stack"]:
        lines.append("## YAML-snippet (til manuel opdatering af config/watchlist.yaml)")
        lines.append("```yaml")
        if diff["missing_domains"]:
            lines.append("domains:")
            lines.extend(f"  - {d}" for d in diff["missing_domains"])
        if diff["missing_tech_stack"]:
            lines.append("tech_stack:")
            lines.extend(f"  - {t}" for t in diff["missing_tech_stack"])
        lines.append("```")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--watchlist", default=str(ROOT / "config" / "watchlist.yaml"))
    ap.add_argument("--fleet-catalog", default=str(ROOT.parent / "fleet" / "catalog.json"))
    ap.add_argument("--projects-root", default=str(ROOT.parent))
    ap.add_argument("--format", choices=["markdown", "json"], default="markdown")
    args = ap.parse_args(argv)

    wl_path = Path(args.watchlist)
    if not wl_path.exists():
        wl_path = ROOT / "config" / "watchlist.example.yaml"
    diff = diff_watchlist(wl_path, Path(args.fleet_catalog), Path(args.projects_root))
    if args.format == "json":
        print(json.dumps(diff, indent=2, ensure_ascii=False))
    else:
        print(render_markdown(diff))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
