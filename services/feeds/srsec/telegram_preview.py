"""Login-free Telegram public web-preview collector (https://t.me/s/<channel>).

Phase 1 design:
- Reads only public web previews for active public channels from the deepdarkCTI seed.
- Tracks last_post_id per channel in out/telegram_preview_state.json (gitignored).
- Never downloads attachments, media or external links.
- Never stores raw posts or credentials; only masked excerpts and rule metadata.
- Never sends Telegram text to AI models.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

if __package__ in (None, ""):
    _here = str(Path(__file__).resolve().parent)
    sys.path = [p for p in sys.path if p != _here]
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import urllib.error  # noqa: E402
import urllib.request  # noqa: E402

from srsec import artex_intel  # noqa: E402
from srsec.entities import load_entity_graph  # noqa: E402
from srsec.watchlist import Watchlist, load_watchlist  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
DEFAULT_SEED = ROOT / "services" / "telegram-telescope" / "data" / "deepdarkcti_telegram_seed.json"
DEFAULT_STATE = ROOT / "out" / "telegram_preview_state.json"
DEFAULT_CONFIG = ROOT / "services" / "telegram-telescope" / "config" / "config.example.json"

PREVIEW_URL = "https://t.me/s/{username}"
USER_AGENT = "Mozilla/5.0 (compatible; sr-ai-sec-public/1.0)"
CATEGORIES = ("watchlist", "phone", "artex", "stealer", "creds", "cve", "iab")

_MSG_BLOCK_RE = re.compile(
    r'data-post="(?P<post>[^"/]+/\d+)"(?P<body>.*?)(?=data-post="|\Z)',
    re.DOTALL | re.IGNORECASE,
)
_MSG_TEXT_RE = re.compile(
    r'<div[^>]*class="[^"]*tgme_widget_message_text[^"]*"[^>]*>(?P<text>.*?)</div>',
    re.DOTALL | re.IGNORECASE,
)
_DATETIME_RE = re.compile(r'datetime="(?P<dt>[^"]+)"', re.IGNORECASE)
_TAG_RE = re.compile(r"<[^>]+>")
_BR_RE = re.compile(r"<br\s*/?>", re.IGNORECASE)
_WS_RE = re.compile(r"\s+")

_CRED_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\s*[:;|]\s*[^\s,;\"']+",
)
_TOKEN_RE = re.compile(
    r"(?i)(?:"
    r"bearer\s+[A-Za-z0-9._\-]{16,}"
    r"|ghp_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|sk-[A-Za-z0-9_\-]{16,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|xox[baprs]-[A-Za-z0-9\-]{10,}"
    r"|\b[A-Fa-f0-9]{32,}\b"
    r"|\b[A-Za-z0-9+/=_\-]{40,}\b"
    r")"
)
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,64}$")


def _strip_html(fragment: str) -> str:
    txt = _BR_RE.sub(" ", fragment or "")
    txt = _TAG_RE.sub(" ", txt)
    return _WS_RE.sub(" ", html.unescape(txt)).strip()


def parse_preview_html(body: str, username: str) -> tuple[str, list[dict]]:
    """Parse t.me/s/<username> HTML into (status, posts).

    Returns:
      - ("ok", posts) sorted ascending by post_id
      - ("preview_disabled", []) when the channel exists without public post previews
      - ("not_found", []) otherwise
    """
    uname = (username or "").strip().lstrip("@").lower()
    posts: list[dict] = []
    seen: set[int] = set()
    for m in _MSG_BLOCK_RE.finditer(body or ""):
        post_ref = m.group("post")
        ch_part, _, id_part = post_ref.partition("/")
        if ch_part.lower() != uname or not id_part.isdigit():
            continue
        pid = int(id_part)
        if pid in seen:
            continue
        seen.add(pid)
        chunk = m.group("body")
        tm = _MSG_TEXT_RE.search(chunk)
        text = _strip_html(tm.group("text")) if tm else ""
        dm = _DATETIME_RE.search(chunk)
        ts = dm.group("dt").strip() if dm else ""
        posts.append(
            {
                "channel": uname,
                "post_id": pid,
                "timestamp": ts,
                "text": text,
                "permalink": f"https://t.me/{uname}/{pid}",
            }
        )
    if posts:
        posts.sort(key=lambda p: p["post_id"])
        return "ok", posts
    lower = (body or "").lower()
    if "tgme_page_title" in lower or "tgme_action_button_new" in lower:
        return "preview_disabled", []
    return "not_found", []


def redact_excerpt(text: str, phone_variants: list[str] | tuple[str, ...] = (), max_len: int = 160) -> str:
    """Mask credential pairs, tokens/keys and watched phone variants in a short excerpt."""
    out = _CRED_RE.sub("[REDACTED_CRED]", text or "")
    out = _TOKEN_RE.sub("[REDACTED_TOKEN]", out)
    for variant in sorted({v for v in phone_variants if v}, key=len, reverse=True):
        out = re.sub(re.escape(variant), "[REDACTED_PHONE]", out, flags=re.IGNORECASE)
    out = _WS_RE.sub(" ", out).strip()
    if len(out) > max_len:
        out = out[: max_len - 1] + "…"
    return out


def _tag_value(tags: list[str], prefix: str, default: str) -> str:
    for t in tags or []:
        if isinstance(t, str) and t.startswith(prefix):
            return t[len(prefix) :].strip().lower() or default
    return default


def load_rules(wl: Watchlist, config_path: Path | None = None) -> tuple[list[dict], list[str], dict[str, str]]:
    """Build matching rules from config.example.json plus live watchlist and entity graph.

    Returns (rules, all_phone_variants, phone_variant_to_masked_label).
    """
    cfg_path = config_path or DEFAULT_CONFIG
    rules: list[dict] = []

    # 1. General threat rules from TeleScope config.example.json (skip static watchlist/phone placeholders).
    if cfg_path.exists():
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        for r in cfg.get("rules") or []:
            if not isinstance(r, dict) or not r.get("enabled", True):
                continue
            tags = [str(t) for t in (r.get("tags") or [])]
            category = _tag_value(tags, "category:", "other")
            if category in ("watchlist", "phone"):
                continue
            rules.append(
                {
                    "name": str(r.get("name") or category),
                    "category": category,
                    "severity": _tag_value(tags, "severity:", "medium"),
                    "keywords": [str(k).strip().lower() for k in (r.get("keywords") or []) if str(k).strip()],
                    "regex": [str(p) for p in (r.get("regex") or []) if str(p).strip()],
                    "exclude_keywords": [
                        str(k).strip().lower() for k in (r.get("exclude_keywords") or []) if str(k).strip()
                    ],
                }
            )

    # 2. Live watchlist rule from config/watchlist.yaml.
    wl_terms: list[str] = []
    for item in list(wl.domains) + list(wl.emails) + list(wl.keywords):
        t = str(item).strip().lower()
        if t and t not in wl_terms:
            wl_terms.append(t)
    if wl_terms:
        rules.insert(
            0,
            {
                "name": "Watchlist: person, domains and emails",
                "category": "watchlist",
                "severity": "critical",
                "keywords": wl_terms,
                "regex": [],
                "exclude_keywords": [],
            },
        )

    # 3. Live ARTEX / threat-keyword rule.
    threat_terms = list(wl.threat_keywords or artex_intel.DEFAULT_THREAT_KEYWORDS)
    if threat_terms:
        rules.append(
            {
                "name": "ARTEX / AI-agent threat family",
                "category": "artex",
                "severity": "high",
                "keywords": [str(t).strip().lower() for t in threat_terms if str(t).strip()],
                "regex": [],
                "exclude_keywords": [],
            }
        )

    # 4. Normalized phone variants from entity graph (label is always masked).
    graph = load_entity_graph(wl)
    phone_variants: list[str] = []
    phone_labels: dict[str, str] = {}
    for ent in graph.find_by_type("phone"):
        for v in ent.phone_variants:
            if v and v not in phone_labels:
                phone_variants.append(v)
                phone_labels[v] = ent.display_label
    if phone_variants:
        rules.insert(
            1,
            {
                "name": "Watchlist: phone variants (masked)",
                "category": "phone",
                "severity": "critical",
                "keywords": [v.lower() for v in phone_variants],
                "regex": [],
                "exclude_keywords": [],
            },
        )

    return rules, phone_variants, phone_labels


def _term_pattern(term: str) -> re.Pattern[str]:
    return re.compile(r"(?<![a-z0-9])" + re.escape(term.lower()) + r"(?![a-z0-9])", re.IGNORECASE)


def match_post(text: str, rules: list[dict], phone_labels: dict[str, str] | None = None) -> list[dict]:
    """Match a single post text against rules. Never returns raw phone numbers."""
    if not text:
        return []
    lower = text.lower()
    hits: list[dict] = []
    labels_lower = {k.lower(): v for k, v in (phone_labels or {}).items()}
    for rule in rules:
        excludes = rule.get("exclude_keywords") or []
        if any(ex in lower for ex in excludes):
            continue
        matched_term = ""
        for kw in rule.get("keywords") or []:
            if _term_pattern(kw).search(lower):
                matched_term = labels_lower.get(kw, kw) if rule["category"] == "phone" else kw
                break
        if not matched_term:
            for pat in rule.get("regex") or []:
                try:
                    m = re.search(pat, text, re.IGNORECASE)
                except re.error:
                    continue
                if m:
                    matched_term = m.group(0)[:40]
                    break
        if matched_term:
            hits.append(
                {
                    "name": rule["name"],
                    "category": rule["category"],
                    "severity": rule["severity"],
                    "matched_term": matched_term,
                }
            )
    return hits


def _default_fetcher(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        if exc.code in (404, 410):
            return ""
        raise


def _load_json(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _empty_counts() -> dict[str, int]:
    return {cat: 0 for cat in CATEGORIES}


def _zero_result(status: str, seed_public: int = 0) -> dict:
    return {
        "status": status,
        "seed_public_channels": seed_public,
        "channels_scanned_run": 0,
        "channels_tracked": 0,
        "preview_ok": 0,
        "preview_disabled": 0,
        "not_found": 0,
        "new_matches": 0,
        "counts_by_category": _empty_counts(),
        "recent_matches": [],
    }


def collect(
    wl: Watchlist,
    *,
    seed_path: Path | None = None,
    state_path: Path | None = None,
    config_path: Path | None = None,
    max_channels: int | None = None,
    delay: float = 0.2,
    workers: int = 4,
    fetcher: Callable[[str], str] | None = None,
    now: str | None = None,
) -> dict:
    """Scan public t.me/s/ previews incrementally and return compact redacted metadata."""
    sp = Path(seed_path) if seed_path else DEFAULT_SEED
    stp = Path(state_path) if state_path else DEFAULT_STATE
    if not sp.exists():
        return _zero_result("no_seed")

    seed = _load_json(sp)
    public_channels: list[dict] = []
    seen_users: set[str] = set()
    for ch in seed.get("channels") or []:
        if not isinstance(ch, dict):
            continue
        if not ch.get("active") or ch.get("link_kind") != "public":
            continue
        uname = str(ch.get("username") or "").strip().lstrip("@").lower()
        if not _USERNAME_RE.match(uname) or uname in seen_users:
            continue
        seen_users.add(uname)
        public_channels.append({"username": uname, "category": str(ch.get("category") or "")})

    if not public_channels:
        return _zero_result("no_seed")

    state = _load_json(stp)
    ch_state: dict[str, dict] = state.get("channels") if isinstance(state.get("channels"), dict) else {}
    stored_matches: list[dict] = [m for m in (state.get("matches") or []) if isinstance(m, dict)]

    # Prioritise never-checked channels first, then oldest checked_at.
    public_channels.sort(key=lambda c: str((ch_state.get(c["username"]) or {}).get("checked_at") or ""))

    if max_channels is None:
        raw_env = os.environ.get("SRSEC_TG_MAX_CHANNELS", "40").strip()
        try:
            limit = int(raw_env)
        except ValueError:
            limit = 40
    else:
        limit = int(max_channels)

    batch = public_channels if limit <= 0 else public_channels[:limit]
    rules, phone_variants, phone_labels = load_rules(wl, config_path=config_path)
    fetch_fn = fetcher or _default_fetcher
    now_iso = now or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _scan_one(entry: dict) -> tuple[str, str, str, list[dict]]:
        uname = entry["username"]
        url = PREVIEW_URL.format(username=uname)
        try:
            body = fetch_fn(url)
            if delay > 0:
                time.sleep(delay)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            return uname, entry["category"], "error", []
        status, posts = parse_preview_html(body, uname)
        return uname, entry["category"], status, posts

    existing_keys = {
        (str(m.get("channel") or ""), int(m.get("post_id") or 0), str(m.get("category") or ""))
        for m in stored_matches
    }
    new_matches: list[dict] = []

    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(batch)))) as ex:
        for uname, ch_cat, status, posts in ex.map(_scan_one, batch):
            prev = ch_state.get(uname) if isinstance(ch_state.get(uname), dict) else {}
            last_id = int(prev.get("last_post_id") or 0)
            max_id = last_id

            if status == "ok":
                for p in posts:
                    pid = int(p["post_id"])
                    if pid > max_id:
                        max_id = pid
                    if pid <= last_id:
                        continue
                    for hit in match_post(p["text"], rules, phone_labels=phone_labels):
                        key = (uname, pid, hit["category"])
                        if key in existing_keys:
                            continue
                        existing_keys.add(key)
                        excerpt = redact_excerpt(p["text"], phone_variants=phone_variants)
                        if hit["category"] == "phone":
                            excerpt = f"Matched {hit['matched_term']} · {excerpt}"
                        new_matches.append(
                            {
                                "channel": uname,
                                "post_id": pid,
                                "timestamp": str(p.get("timestamp") or "")[:19],
                                "rule": hit["name"],
                                "category": hit["category"],
                                "severity": hit["severity"],
                                "permalink": str(p.get("permalink") or ""),
                                "excerpt": excerpt,
                            }
                        )

            ch_state[uname] = {
                "last_post_id": max_id,
                "status": status,
                "checked_at": now_iso,
                "category": ch_cat,
            }

    all_matches = new_matches + stored_matches
    all_matches.sort(key=lambda m: (str(m.get("timestamp") or ""), int(m.get("post_id") or 0)), reverse=True)
    all_matches = all_matches[:50]

    _save_json(stp, {"updated": now_iso, "channels": ch_state, "matches": all_matches})

    tracked = [v for v in ch_state.values() if isinstance(v, dict)]
    counts_by_cat = _empty_counts()
    for m in all_matches:
        cat = str(m.get("category") or "")
        if cat in counts_by_cat:
            counts_by_cat[cat] += 1

    return {
        "status": "ok",
        "seed_public_channels": len(public_channels),
        "channels_scanned_run": len(batch),
        "channels_tracked": len(tracked),
        "preview_ok": sum(1 for v in tracked if v.get("status") == "ok"),
        "preview_disabled": sum(1 for v in tracked if v.get("status") == "preview_disabled"),
        "not_found": sum(1 for v in tracked if v.get("status") == "not_found"),
        "new_matches": len(new_matches),
        "counts_by_category": counts_by_cat,
        "recent_matches": all_matches[:10],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--all", action="store_true", help="scan all active public channels in the seed")
    ap.add_argument("--max-channels", type=int, default=None, help="override SRSEC_TG_MAX_CHANNELS (0 = all)")
    ap.add_argument("--watchlist", default=str(ROOT / "config" / "watchlist.yaml"))
    args = ap.parse_args(argv)

    wl_path = Path(args.watchlist)
    if not wl_path.exists():
        wl_path = ROOT / "config" / "watchlist.example.yaml"
    wl = load_watchlist(wl_path)
    limit = 0 if args.all else args.max_channels
    out = collect(wl, max_channels=limit)
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0 if out["status"] == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
