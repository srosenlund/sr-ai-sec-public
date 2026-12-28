from srsec.matching import (
    host_matches_domain, match_tech, text_mentions_domain, text_mentions_keyword, website_host,
)
from srsec.watchlist import load_watchlist
from pathlib import Path


def test_aliases():
    assert match_tech("nextjs", "Vercel Next.js middleware bypass")
    assert match_tech("postgres", "PostgreSQL logical replication")
    assert match_tech("chrome", "Chromium V8 type confusion")
    assert not match_tech("linux", "linuxmint helper")  # boundary
    assert match_tech("linux", "Linux kernel io_uring")


def test_domains():
    assert host_matches_domain("mail.acme-studio.example", "acme-studio.example")
    assert not host_matches_domain("notacme-studio.example", "acme-studio.example")
    assert website_host("https://www.example.com/a") == "www.example.com"
    assert website_host("example.com") == "example.com"
    assert text_mentions_domain("leak of acme-studio.example data", "acme-studio.example")


def test_keyword():
    assert text_mentions_keyword("Alex Morgan ApS", "alex morgan")
    assert not text_mentions_keyword("Rosenlundvej", "alex morgan")


def test_watchlist_example():
    wl = load_watchlist(Path(__file__).parents[1] / "config" / "watchlist.example.yaml")
    assert "acme-studio.example" in wl.domains
    assert "nextjs" in wl.tech_stack
