from pathlib import Path

import sync_deepdarkcti as s

FX = Path(__file__).parent / "fixtures"


def _seed():
    return s.build_seed({
        "telegram_infostealer.md": (FX / "deepdark_infostealer.md").read_text(),
        "telegram_threat_actors.md": (FX / "deepdark_threat_actors.md").read_text(),
    })


def test_parse_counts_and_status():
    seed = _seed()
    assert seed["lists"]["telegram_infostealer.md"]["rows"] == 5
    assert seed["lists"]["telegram_threat_actors.md"]["rows"] == 4
    assert seed["totals"]["rows"] == 9
    # VALID + ONLINE only
    assert seed["totals"]["active"] == 5
    assert seed["totals"]["active_invite"] == 2
    assert seed["totals"]["active_public"] == 3


def test_link_kind():
    assert s.link_kind("https://t.me/+abc") == ("invite", None)
    assert s.link_kind("https://t.me/joinchat/xyz") == ("invite", None)
    assert s.link_kind("https://t.me/BerserkLogs") == ("public", "berserklogs")


def test_telescope_sources_public_only_disabled_dedup():
    src = s.telescope_sources(_seed())
    keys = [x["source_key"] for x in src]
    assert keys == ["@berserklogs", "@someactor"]
    assert all(x["enabled"] is False for x in src)
    assert all(k.startswith("@") for k in keys)


def test_attack_type_kept():
    seed = _seed()
    actor = [c for c in seed["channels"] if c["name"] == "Some Actor"][0]
    assert actor["attack_type"] == "Ransomware gang"
