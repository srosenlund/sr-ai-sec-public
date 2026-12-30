"""Offline unit tests for login-free Telegram t.me/s/ preview collector."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "feeds"))

from srsec import telegram_preview  # noqa: E402
from srsec.watchlist import load_watchlist  # noqa: E402

SAMPLE_HTML_OK = """
<div class="tgme_widget_message_wrap">
  <div class="tgme_widget_message" data-post="chan_one/101">
    <div class="tgme_widget_message_text js-message_text">Fresh stealer logs mention northstar.com and victim@example.com:SuperSecret99 plus ghp_1234567890abcdefghijklmnop and 55 50 12 34</div>
    <a class="tgme_widget_message_date"><time datetime="2026-12-26T10:00:00+00:00"></time></a>
  </div>
</div>
<div class="tgme_widget_message_wrap">
  <div class="tgme_widget_message" data-post="chan_one/102">
    <div class="tgme_widget_message_text js-message_text">Discussing CVE-2026-77777 and sk-abcdef1234567890abcdef1234567890</div>
    <a class="tgme_widget_message_date"><time datetime="2026-12-27T08:30:00+00:00"></time></a>
  </div>
</div>
"""

SAMPLE_HTML_DISABLED = """
<html><body>
  <div class="tgme_page_title"><span dir="auto">Private Preview Off</span></div>
  <a class="tgme_action_button_new shine" href="tg://resolve?domain=chan_off">View in Telegram</a>
</body></html>
"""


def test_parse_preview_html_states():
    st, posts = telegram_preview.parse_preview_html(SAMPLE_HTML_OK, "chan_one")
    assert st == "ok"
    assert [p["post_id"] for p in posts] == [101, 102]
    assert posts[0]["permalink"] == "https://t.me/chan_one/101"

    st_off, posts_off = telegram_preview.parse_preview_html(SAMPLE_HTML_DISABLED, "chan_off")
    assert st_off == "preview_disabled" and posts_off == []

    st_nf, posts_nf = telegram_preview.parse_preview_html("<html><body>empty</body></html>", "chan_none")
    assert st_nf == "not_found" and posts_nf == []


def test_redact_excerpt_masks_creds_tokens_and_phone():
    raw = "leak mail@example.com:MyPass123 ghp_1234567890abcdefghijklmnop sk-abcdef1234567890abcdef +4555501234 55 50 12 34"
    red = telegram_preview.redact_excerpt(raw, phone_variants=["+4555501234", "55 50 12 34"], max_len=200)
    assert "MyPass123" not in red
    assert "ghp_" not in red
    assert "sk-abcdef" not in red
    assert "55501234" not in red
    assert "55 50 12 34" not in red
    assert "[REDACTED_CRED]" in red
    assert "[REDACTED_TOKEN]" in red
    assert "[REDACTED_PHONE]" in red


def test_collect_no_seed_fallback(tmp_path: Path):
    wl = load_watchlist(ROOT / "config" / "watchlist.example.yaml")
    out = telegram_preview.collect(wl, seed_path=tmp_path / "missing.json", state_path=tmp_path / "state.json")
    assert out["status"] == "no_seed"
    assert out["seed_public_channels"] == 0
    assert out["recent_matches"] == []


def test_collect_incremental_state_and_no_secret_leaks(tmp_path: Path):
    wl = load_watchlist(ROOT / "config" / "watchlist.example.yaml")
    seed_path = tmp_path / "seed.json"
    state_path = tmp_path / "state.json"
    seed_path.write_text(
        json.dumps(
            {
                "channels": [
                    {"active": True, "link_kind": "public", "username": "chan_one", "category": "infostealer"},
                    {"active": True, "link_kind": "public", "username": "chan_off", "category": "threat_actor"},
                    {"active": True, "link_kind": "invite", "username": None, "category": "infostealer"},
                ]
            }
        ),
        encoding="utf-8",
    )

    pages = {
        "https://t.me/s/chan_one": SAMPLE_HTML_OK,
        "https://t.me/s/chan_off": SAMPLE_HTML_DISABLED,
    }

    out1 = telegram_preview.collect(
        wl,
        seed_path=seed_path,
        state_path=state_path,
        max_channels=10,
        delay=0.0,
        workers=2,
        fetcher=lambda u: pages.get(u, ""),
        now="2026-12-27T12:00:00Z",
    )
    assert out1["status"] == "ok"
    assert out1["seed_public_channels"] == 2
    assert out1["preview_ok"] == 1
    assert out1["preview_disabled"] == 1
    assert out1["new_matches"] > 0
    assert out1["counts_by_category"]["watchlist"] == 1
    assert out1["counts_by_category"]["phone"] == 1
    assert out1["counts_by_category"]["cve"] >= 0

    serialized = json.dumps(out1, ensure_ascii=False) + state_path.read_text(encoding="utf-8")
    assert "SuperSecret99" not in serialized
    assert "ghp_123456" not in serialized
    assert "sk-abcdef" not in serialized
    assert "55 50 12 34" not in serialized
    assert "55501234" not in serialized

    # Second run with same HTML must not double-count previously seen post_ids.
    out2 = telegram_preview.collect(
        wl,
        seed_path=seed_path,
        state_path=state_path,
        max_channels=10,
        delay=0.0,
        workers=2,
        fetcher=lambda u: pages.get(u, ""),
        now="2026-12-27T13:00:00Z",
    )
    assert out2["new_matches"] == 0
    assert out2["counts_by_category"]["watchlist"] == 1
