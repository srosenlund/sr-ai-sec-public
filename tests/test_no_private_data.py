"""Guardrail test ensuring zero private personal/company identifiers leak into the public repo."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN = (
    "stefanrosenlund",
    "rosenlund.dk",
    "stefan.rosenlund",
    "stefan's",
    "rosenlundvej",
    "truecollective",
    "dreamerscollective",
    "craftiveaps",
    "40529375",
    "dreamers-collective",
    "collectives-friends",
    "serpier",
    "instantcall",
    "firtal",
    "molly",
    "agent-stefan",
    "dc-team-agent",
    "sr-wealth",
    "sr-ops-os",
    "grok bot",
    "bitwarden",
    "folder: grok",
    "/users/",
    "sr-sec-app",
    "fleet/catalog.json",
)
SKIP_DIRS = {".git", ".venv", "__pycache__", ".pytest_cache", ".cache", "out", "node_modules"}
TEXT_SUFFIXES = {
    ".py", ".js", ".css", ".html", ".md", ".yaml", ".yml", ".json", ".toml", ".txt", ".sh", ".example",
}


def test_no_private_identifiers_in_repo() -> None:
    hits: list[str] = []
    this_file = Path(__file__).resolve()
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or path.resolve() == this_file:
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in (".env.example", ".gitignore", "Dockerfile"):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore").lower()
        except OSError:
            continue
        for token in FORBIDDEN:
            if token in text:
                hits.append(f"{path.relative_to(ROOT)}: {token}")
    assert not hits, "Private identifier(s) found in public repo:\n" + "\n".join(hits)
