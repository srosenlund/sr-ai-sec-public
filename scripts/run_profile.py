#!/usr/bin/env python3
"""Multi-tenant runner for sr-ai-sec-public watchlist profiles.

Runs services/feeds/run_all.py against either:
  - a saved profile in watchlists/<name>.yaml (`--profile <name>`), or
  - an ad-hoc company/domain (`--company "Name" --domain example.test [--stack nextjs,postgresql]`)
with isolated history/trends/state under out/profiles/<slug>/.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def slugify(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", str(text or "").strip().lower()).strip("-")
    return s or "profile"


def build_adhoc_watchlist(
    company: str,
    domain: str,
    *,
    stack: list[str] | None = None,
    extra_hosts: list[str] | None = None,
) -> dict:
    """Build a minimal multi-tenant watchlist dict from a company name and domain."""
    dom = str(domain or "").strip().lower().removeprefix("https://").removeprefix("http://").strip("/")
    comp = str(company or "").strip() or dom
    slug = slugify(comp)
    brand_compact = re.sub(r"[^a-z0-9]", "", comp.lower())
    keywords = [k for k in dict.fromkeys([comp.lower(), brand_compact, dom.split(".", 1)[0]]) if k]
    tech_list = [t.strip().lower() for t in (stack or []) if t.strip()]
    eh_list = [
        h.strip().lower().removeprefix("https://").removeprefix("http://").split("/", 1)[0]
        for h in (extra_hosts or [])
        if h.strip()
    ]
    comp_id = f"company:{slug}"
    dom_id = f"domain:{dom}"
    return {
        "person": comp,
        "domains": [dom],
        "extra_hosts": eh_list,
        "emails": [],
        "keywords": keywords,
        "threat_keywords": ["artex"],
        "tech_stack": tech_list,
        "entities": [
            {
                "id": comp_id,
                "type": "company",
                "label": comp,
                "aliases": [brand_compact] if brand_compact and brand_compact != comp.lower() else [],
                "tech_stack": tech_list,
                "links": [dom_id],
            },
            {
                "id": dom_id,
                "type": "domain",
                "label": dom,
                "value": dom,
                "links": [comp_id],
            },
        ],
    }


def resolve_profile_paths(
    *,
    root: Path = ROOT,
    profile: str | None = None,
    company: str | None = None,
    domain: str | None = None,
    stack: list[str] | None = None,
    extra_hosts: list[str] | None = None,
) -> tuple[str, Path, Path]:
    """Return (slug, watchlist_path, history_dir). Writes ad-hoc watchlist if needed."""
    if profile:
        slug = slugify(profile)
        wl_path = root / "watchlists" / f"{profile}.yaml"
        if not wl_path.exists():
            raise FileNotFoundError(f"Profil ikke fundet: {wl_path}")
        hist_dir = root / "out" / "profiles" / slug
        hist_dir.mkdir(parents=True, exist_ok=True)
        return slug, wl_path, hist_dir

    if not domain:
        raise ValueError("Angiv enten --profile eller --domain")

    comp = company or domain
    slug = slugify(comp)
    hist_dir = root / "out" / "profiles" / slug
    hist_dir.mkdir(parents=True, exist_ok=True)
    wl_path = hist_dir / "watchlist.yaml"
    wl_data = build_adhoc_watchlist(comp, domain, stack=stack, extra_hosts=extra_hosts)
    wl_path.write_text(yaml.safe_dump(wl_data, sort_keys=False, allow_unicode=True), encoding="utf-8")
    return slug, wl_path, hist_dir


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--profile", help="saved profile name in watchlists/<name>.yaml")
    ap.add_argument("--company", help="ad-hoc company name")
    ap.add_argument("--domain", help="ad-hoc domain")
    ap.add_argument("--stack", default="", help="comma-separated tech_stack items")
    ap.add_argument("--extra-hosts", default="", help="comma-separated extra hosts")
    ap.add_argument("--format", choices=["markdown", "json"], default="markdown")
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--skip", default="", help="comma-separated feeds to skip")
    args = ap.parse_args(argv)

    stack_list = [s for s in args.stack.split(",") if s.strip()]
    eh_list = [s for s in args.extra_hosts.split(",") if s.strip()]
    slug, wl_path, hist_dir = resolve_profile_paths(
        root=ROOT,
        profile=args.profile,
        company=args.company,
        domain=args.domain,
        stack=stack_list,
        extra_hosts=eh_list,
    )

    ext = "json" if args.format == "json" else "md"
    out_file = hist_dir / f"digest.{ext}"
    cmd = [
        sys.executable,
        str(ROOT / "services" / "feeds" / "run_all.py"),
        "--watchlist", str(wl_path),
        "--history-dir", str(hist_dir),
        "--format", args.format,
        "--days", str(args.days),
        "--out", str(out_file),
    ]
    for s in [x.strip() for x in args.skip.split(",") if x.strip()]:
        cmd.extend(["--skip", s])

    proc = subprocess.run(cmd, cwd=ROOT, check=False)
    print(f"profile={slug} watchlist={wl_path} history_dir={hist_dir} out={out_file}")
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
