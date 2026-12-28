"""Tests for the offline ARTEX intel, ARTEX channel matching and ARTEX remediation playbooks."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "services" / "feeds"))
sys.path.insert(0, str(ROOT / "scripts"))

from srsec.artex_intel import DEFAULT_THREAT_KEYWORDS, artex_intel, is_console_name, keyword_hits  # noqa: E402
from srsec.correlate import correlate  # noqa: E402
from srsec.watchlist import load_watchlist  # noqa: E402
from test_correlation import _sample_digest, assert_setpagedata_uniform  # noqa: E402
import page_snapshot  # noqa: E402

WL = load_watchlist(ROOT / "config" / "watchlist.example.yaml")

FIXTURE_CHANNELS = [
    {"name": "ARTEX Panel Leaks", "url": "https://t.me/artex_panel", "category": "threat actor", "active": True},
    {"name": "Cloud Logs Daily", "url": "https://t.me/cloudlogs", "category": "infostealer", "description": "ScopeWeaver dumps", "active": True},
    {"name": "Artexfoo Market", "url": "https://t.me/artexfoo", "category": "infostealer", "active": True},
    {"name": "Shrikes bird watching", "url": "https://t.me/shrikes", "category": "other", "active": True},
    {"name": "GODELESS CLOUD Botnet Logs", "url": "https://t.me/+abc", "category": "infostealer", "active": True},
]


def _digest(channels=None):
    d = _sample_digest()
    d["telegram_channels"] = FIXTURE_CHANNELS if channels is None else channels
    return d


def _corr(d):
    return correlate(d, WL, history_path=None, now="2026-12-27T06:00:00Z")


# ------------------------------------------------------------ package 1
def test_artex_intel_shape_and_content():
    a = artex_intel()
    assert a["as_of"] == "2026-12-27"
    assert a["ecosystem"] == {"variants": 47, "consoles": 2335, "consoles_titles": 66}
    names = " | ".join(v["name"] for v in a["variants"])
    for must in ("BaaRai/ARTEX", "ScopeWeaver", "AntiFox", "ArKEX", "KESTREL", "SHRIKE", "artex-ymh", "ARTEX-Pro"):
        assert must in names, must
    assert 6 <= len(a["variants"]) <= 8
    assert all(v["risk"] in ("high", "medium") for v in a["variants"])
    assert len(a["prompts"]) == 4
    quotes = " ".join(p["quote"] for p in a["prompts"])
    assert "authorized penetration test" in quotes and "MOVES money" in quotes
    det = " ".join(x["signal"] for x in a["detection"])
    for sig in ("8787", "8788", "artex-pentest/1.0", "ARTEX-worker/1.0", "scopeweaver", "X-Keenable-Title: ARTEX",
                "-576220750", "list_findings", "record_fact", "insert_assets", "shell_send", "Suricata", "Sigma/KQL"):
        assert sig in det, sig
    assert "94 %" in a["models"] and "GLM-5.3-Flash" in a["models"]
    assert_setpagedata_uniform(a)
    assert len(json.dumps(a, ensure_ascii=False).encode()) < 5000


def test_compact_artex_monitoring_counts():
    c = _corr(_digest())
    seed = {"channels": FIXTURE_CHANNELS}
    a = page_snapshot.compact_artex(c, seed)
    assert a["monitoring"]["channels_checked"] == len(FIXTURE_CHANNELS)
    assert a["monitoring"]["channel_hits"] == 2
    assert len(a["monitoring"]["hit_names"]) == 2
    assert_setpagedata_uniform(a)


# ------------------------------------------------------------ package 2
def test_watchlist_has_threat_keywords_separate_from_identity():
    for kw in ("artex", "baarai", "scopeweaver", "antifox", "shrike", "arkex", "kestrel"):
        assert kw in WL.threat_keywords
        assert kw not in WL.keywords


def test_keyword_matching_is_word_aware():
    k = DEFAULT_THREAT_KEYWORDS
    assert keyword_hits("ARTEX-logs", k) == ["artex"]
    assert keyword_hits("BaaRaí tools", k) == ["baarai"]
    assert keyword_hits("artex_worker", k) == ["artex"]
    assert keyword_hits("Artexfoo Market", k) == []
    assert keyword_hits("shrikes", k) == []
    assert keyword_hits("kestreloid", k) == []
    assert keyword_hits("ARTEX MX console", k) == ["artex", "artex mx"]
    assert is_console_name("ARTEX Panel") and not is_console_name("Cloud Logs")


def test_channel_hits_become_findings_on_person():
    c = _corr(_digest())
    hits = [f for f in c["findings"] if f["kind"] == "artex_channel_hit"]
    assert len(hits) == 2
    by_title = {f["title"]: f for f in hits}
    console = next(f for f in hits if "ARTEX Panel" in f["title"])
    other = next(f for f in hits if "Cloud Logs" in f["title"])
    assert console["severity"] == "high"
    assert other["severity"] == "medium"
    for f in hits:
        assert f["entity_id"] == "person:alex"
        assert "company:acme-labs" in f["related_entity_ids"] and "company:northstar" in f["related_entity_ids"]
    assert not any("Artexfoo" in t or "Shrikes" in t for t in by_title)
    assert_setpagedata_uniform(c)


def test_baseline_posture_always_present_even_with_zero_hits():
    c = _corr(_digest(channels=[]))
    assert not [f for f in c["findings"] if f["kind"] == "artex_channel_hit"]
    posture = [f for f in c["findings"] if f["kind"] == "artex_intel_posture"]
    assert len(posture) == 1
    assert posture[0]["entity_id"] == "person:alex"
    assert posture[0]["severity"] == "info"


def test_live_seed_has_no_artex_false_positives():
    seed = ROOT / "services" / "telegram-telescope" / "data" / "deepdarkcti_telegram_seed.json"
    if not seed.exists():
        return
    rows = json.loads(seed.read_text(encoding="utf-8")).get("channels", [])
    bad = [r.get("name") for r in rows if keyword_hits(" ".join(str(r.get(k) or "") for k in ("name", "username", "category", "url")), WL.threat_keywords)]
    assert bad == []


# ------------------------------------------------------------ package 3
def test_artex_remediation_playbooks():
    c = _corr(_digest())
    rems = {r["finding_kind"]: r for r in c["remediations"]}
    assert "artex_channel_hit" in rems
    assert "artex_intel_posture" in rems
    hit = rems["artex_channel_hit"]
    assert hit["effort"] in ("10 min", "30 min") and 2 <= hit["risk_drop"] <= 8
    for s in ("8787/8788", "artex-pentest/1.0", "shell_send", "LLM-API"):
        assert s in hit["copy_paste_fix"], s
    post = rems["artex_intel_posture"]
    assert post["effort"] in ("10 min", "30 min") and 2 <= post["risk_drop"] <= 8
    for s in ("Suricata", "Sigma/KQL", "passkeys", "list_findings"):
        assert s in post["copy_paste_fix"], s
    assert post["entity_id"] == "person:alex"


def test_ai_agent_threat_hit_playbook():
    from srsec.remediation import build_remediations
    out = build_remediations(
        [{"finding_id": "x1", "entity_id": "person:alex", "kind": "ai_agent_threat_hit", "severity": "medium",
          "title": "AI-agent hit", "detail": "", "status": "open"}],
        [{"id": "person:alex", "label": "Alex Morgan"}],
    )
    assert out["remediations"][0]["finding_kind"] == "ai_agent_threat_hit"
    assert "8787/8788" in out["remediations"][0]["copy_paste_fix"]
