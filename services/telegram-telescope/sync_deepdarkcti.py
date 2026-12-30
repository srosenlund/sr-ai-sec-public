#!/usr/bin/env python3
"""Sync Telegram channel lists from fastfire/deepdarkCTI into a seed file.

Sources (verified live 2026-12-25):
  https://raw.githubusercontent.com/fastfire/deepdarkCTI/main/telegram_infostealer.md
  https://raw.githubusercontent.com/fastfire/deepdarkCTI/main/telegram_threat_actors.md

Writes data/deepdarkcti_telegram_seed.json and, with --telescope-config,
a TeleScope config.json draft (public @channels only, all disabled).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

RAW = "https://raw.githubusercontent.com/fastfire/deepdarkCTI/main/{name}"
LISTS = {
    "telegram_infostealer.md": "infostealer",
    "telegram_threat_actors.md": "threat_actor",
}
ACTIVE = {"ONLINE", "VALID"}
HERE = Path(__file__).resolve().parent


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "sr-ai-sec-public/1.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("utf-8", errors="replace")


def link_kind(url: str) -> tuple[str, str | None]:
    """Return (kind, public username or None)."""
    m = re.match(r"https?://t\.me/(.+)$", url.strip())
    if not m:
        return "other", None
    rest = m.group(1).strip("/")
    if rest.startswith("+") or rest.lower().startswith("joinchat/"):
        return "invite", None
    user = rest.split("/")[0].split("?")[0]
    if re.fullmatch(r"[A-Za-z0-9_]{3,}", user):
        return "public", user.lower()
    return "other", None


def parse_table(md: str, category: str) -> list[dict]:
    rows = []
    for line in md.splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 3 or cells[0].lower() == "telegram" or set(cells[0]) <= set("-: "):
            continue
        url, status = cells[0], cells[1].upper()
        kind, username = link_kind(url)
        row = {
            "url": url,
            "status": status,
            "active": status in ACTIVE,
            "name": cells[2],
            "category": category,
            "link_kind": kind,
            "username": username,
        }
        if category == "threat_actor":
            row["attack_type"] = cells[3] if len(cells) > 3 else ""
        rows.append(row)
    return rows


def build_seed(texts: dict[str, str]) -> dict:
    channels: list[dict] = []
    per_list = {}
    for fname, category in LISTS.items():
        rows = parse_table(texts[fname], category)
        per_list[fname] = {
            "rows": len(rows),
            "active": sum(r["active"] for r in rows),
            "by_status": dict(Counter(r["status"] for r in rows)),
        }
        channels += rows
    active = [c for c in channels if c["active"]]
    return {
        "source": "https://github.com/fastfire/deepdarkCTI",
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "active_statuses": sorted(ACTIVE),
        "lists": per_list,
        "totals": {
            "rows": len(channels),
            "active": len(active),
            "active_public": sum(1 for c in active if c["link_kind"] == "public"),
            "active_invite": sum(1 for c in active if c["link_kind"] == "invite"),
        },
        "channels": channels,
    }


def telescope_sources(seed: dict) -> list[dict]:
    """TeleScope source entries for active public channels (disabled by default).

    Invite links cannot be used as TeleScope source keys; join them manually
    with the burner account, then run the discover command for chat_id keys.
    """
    out, seen = [], set()
    for c in seed["channels"]:
        if c["active"] and c["link_kind"] == "public" and c["username"] not in seen:
            seen.add(c["username"])
            out.append({"source_key": "@" + c["username"], "alias": c["name"] or c["username"], "enabled": False})
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=str(HERE / "data" / "deepdarkcti_telegram_seed.json"))
    ap.add_argument("--telescope-config", help="also write a TeleScope config draft here")
    ap.add_argument("--base-config", default=str(HERE / "config" / "config.example.json"))
    args = ap.parse_args(argv)

    texts = {f: fetch(RAW.format(name=f)) for f in LISTS}
    seed = build_seed(texts)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(seed, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    t = seed["totals"]
    print(f"deepdarkCTI: {t['rows']} Telegram rows, {t['active']} active "
          f"({t['active_public']} public @channels, {t['active_invite']} invite links)")
    for f, s in seed["lists"].items():
        print(f"  {f}: {s['rows']} rows, {s['active']} active, status {s['by_status']}")
    print(f"  seed -> {out}")

    if args.telescope_config:
        cfg = json.loads(Path(args.base_config).read_text(encoding="utf-8"))
        cfg["sources"] = telescope_sources(seed)
        Path(args.telescope_config).write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"  telescope config draft ({len(cfg['sources'])} disabled sources) -> {args.telescope_config}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
