#!/usr/bin/env python3
"""Generate a standalone offline HTML report for sr-ai-sec-public.

Usage:
  uv run python scripts/build_report.py --out out/report.html
  uv run python scripts/build_report.py --profile default --scan --out out/report.html
  uv run python scripts/build_report.py --from-json out/latest_digest.json --out out/report.html
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "services" / "feeds"))

from srsec import ui_render  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", default="default", help="profile id (default: default)")
    ap.add_argument("--from-json", help="read digest JSON from this path instead of profile cache")
    ap.add_argument("--scan", action="store_true", help="run a fresh scan before rendering")
    ap.add_argument("--days", type=int, default=7, help="window days when using --scan")
    ap.add_argument("--out", default="out/report.html", help="output HTML file path")
    args = ap.parse_args(argv)

    profiles = ui_render.discover_profiles(ROOT)
    profile = ui_render.resolve_profile(ROOT, args.profile)

    if args.from_json:
        digest = json.loads(Path(args.from_json).read_text(encoding="utf-8"))
    else:
        if args.scan:
            rc, err = ui_render.run_profile_scan(ROOT, profile, days=args.days)
            if rc != 0:
                print(f"Warning: scan exited {rc}: {err}", file=sys.stderr)
        digest = ui_render.load_latest_digest(ROOT / profile["history_dir"])
        if digest is None:
            print(
                f"No cached digest found in {profile['history_dir']}. Run with --scan or run_all.py first.",
                file=sys.stderr,
            )
            return 1

    html = ui_render.render_standalone_html(ROOT, digest, profile_id=profile["id"], profiles=profiles)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html, encoding="utf-8")
    size_bytes = out_path.stat().st_size
    print(f"Wrote standalone report: {out_path} ({size_bytes} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
