"""Guardrail test ensuring zero private personal/company identifiers leak into the public repo.

Forbidden identifiers are stored exclusively as SHA-256 digests so the guard itself
never embeds private names, domains, or internal references in plaintext.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN_SHA256: frozenset[str] = frozenset({
    "0612f6ecb03a3958decdf5933b639c5b428fb1628708b7d04e431f9e6dda617e",
    "1af3a82f132271cb070abc3a8618464352bbe324f72f69008883302a3a169d77",
    "6611457c53906f980d223b70c777d2513c6ad502774739649f7bcb14ff0357ae",
    "670418942773d4892547cb918bf715b2af15424cafaa91c3caf39cc3fc4f12ae",
    "69001fbcd20f0d64fa420c2cee0078b1642117e4ae6029a9a62618557720f2dd",
    "70c871a2f9fb6f5982c5d9c3179f8752db230de99c35b4b535cce72d310484ef",
    "73ee3083d01e34c8790db72632f33eb5cce401691addaa4947cc20f342f76dc6",
    "836cc92b7c7730b77714243d94490bd253c3177c95b5b1d24bc5e9f70e8b9bf4",
    "9d36ddee9d5d8786dccb1f31c1f9a3f6fd9319a1885bb695cc94aa513d9a4bfb",
    "a81a73017f17239ab616b53dc5e07491dd274c3156c24ced38ee78b4339bec08",
    "afb501e2907ba20477b4259d945053d831750879de12df27fd9ab7722e642138",
    "b393c7217af0829a46c120c64676b8a8112b815a171a2943415ec27329a89b9e",
    "b409cbd75c597bfd39e10737361ef29dc313bd33605bcb35249958fa988b0ce2",
    "bf5b1a77289a1fcacf2eb34c8c1ae7a0b6243b7c58437d175ff8ca1921e1021a",
    "c3c23245d993a22cf4c4f0e295add0ec6256f46288f755de9550899970f30444",
    "c83bf172188e72301ce0e7b1dad62ebb9ef8fd62058b8486941a42c242f58b6d",
    "cd1406d45eb2d3e035906c12e32ef6c386c0d18a5561266d0d92310d06dec668",
    "daa9e5d5a2ef4c5b4f080abf3b6eb4061c114564f15118c134a1e849bca1db10",
    "de1733d9a4b805c7fec0c158f516b8709029a29f9084b91039592fbfe72b9909",
    "e359e07be6a3a12e72d7061f42ac76de6cb9035ffbf9f0d0bec5d3490404d997",
    "e776d709f02fb71e244983da0a632eb7222ab4ba8d9466e89fed8713a636ba28",
    "ee2f07e5ba3e316193083144ad4a8999858ca943aac92f638b9f211f2e60085f",
    "f551fc869cfcca10d87cad3cd922f00423a2e9bda6ee3c1a96c0dddb060aeac7",
    "f6f7e983afc59354c91673d637c22072ec68f710794f899ae7472dff7b7508e4",
})
USER_HOME_RE = re.compile(r"/users/[a-z0-9._-]+/")
STRIP_CHARS = ".,;:()[]{}\"'"
SKIP_DIRS = {".git", ".venv", "__pycache__", ".pytest_cache", ".cache", "out", "node_modules"}
TEXT_SUFFIXES = {
    ".py", ".js", ".css", ".html", ".md", ".yaml", ".yml", ".json", ".toml", ".txt", ".sh", ".example",
}


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _extract_candidates(text: str) -> set[str]:
    low = text.lower()
    cands: set[str] = set()
    words = re.findall(r"[a-z0-9._/':\"-]+", low)
    for i, w in enumerate(words):
        wc = w.strip(STRIP_CHARS)
        cands.add(w)
        cands.add(wc)
        if i + 1 < len(words):
            nc = words[i + 1].strip(STRIP_CHARS)
            cands.add(f"{wc} {nc}")
            cands.add(f"{w} {words[i + 1]}")
        for part in re.split(r"[@/:]", wc):
            if not part:
                continue
            pc = part.strip(STRIP_CHARS)
            cands.add(pc)
            dots = pc.split(".")
            for a in range(len(dots)):
                for b in range(a + 1, len(dots) + 1):
                    seg = ".".join(dots[a:b])
                    if seg:
                        cands.add(seg)
        slashes = wc.split("/")
        for a in range(len(slashes)):
            if slashes[a]:
                cands.add(slashes[a])
            if a + 1 < len(slashes) and slashes[a] and slashes[a + 1]:
                cands.add(f"{slashes[a]}/{slashes[a + 1]}")
                pd = slashes[a + 1].split(".")
                for k in range(1, len(pd) + 1):
                    cands.add(f"{slashes[a]}/{'.'.join(pd[:k])}")
    for m in re.findall(r"[a-z0-9'_-]+", low):
        cands.add(m)
    return cands


def _find_hits(text: str, forbidden_hashes: frozenset[str] = FORBIDDEN_SHA256) -> list[str]:
    low = text.lower()
    hits: list[str] = []
    seen: set[str] = set()
    for cand in _extract_candidates(low):
        digest = _sha256(cand)
        if digest in forbidden_hashes and digest not in seen:
            seen.add(digest)
            hits.append(f"sha256:{digest[:12]}")
    if USER_HOME_RE.search(low):
        hits.append("pattern:user-home-path")
    return sorted(hits)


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
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for hit in _find_hits(text):
            hits.append(f"{path.relative_to(ROOT)}: {hit}")
    assert not hits, "Private identifier(s) found in public repo:\n" + "\n".join(hits)


def test_privacy_guard_detects_hashed_token_and_home_path() -> None:
    sentinel = "__sr_guard_sentinel__"
    sentinel_hashes = frozenset({_sha256(sentinel)})
    assert any(h.startswith("sha256:") for h in _find_hits(f"email@{sentinel}.example", sentinel_hashes))
    assert "pattern:user-home-path" in _find_hits("path=/Users/exampleuser/project", sentinel_hashes)
    assert _find_hits("clean public sample text", sentinel_hashes) == []
