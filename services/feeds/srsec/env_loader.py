"""Pure-stdlib .env loader and atomic writer (never logs or returns secret values)."""

from __future__ import annotations

import os
import re
from pathlib import Path

_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _strip_quotes(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        return s[1:-1]
    return s


def parse_dotenv(text: str) -> dict[str, str]:
    """Parse KEY=VALUE lines from .env content (supports export prefix and quotes)."""
    out: dict[str, str] = {}
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        if not _KEY_RE.match(key):
            continue
        out[key] = _strip_quotes(val)
    return out


def load_dotenv(path: Path | None = None, *, override: bool = False) -> list[str]:
    """Load key/value pairs into os.environ and return loaded variable NAMES only."""
    env_path = Path(path) if path is not None else (Path(__file__).resolve().parents[3] / ".env")
    if not env_path.is_file():
        return []
    try:
        text = env_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    parsed = parse_dotenv(text)
    loaded: list[str] = []
    for key, val in parsed.items():
        if not val:
            continue
        if not override and key in os.environ and os.environ[key] != "":
            continue
        os.environ[key] = val
        loaded.append(key)
    return loaded


def upsert_env_file(path: Path, updates: dict[str, str]) -> None:
    """Atomically update/append keys in a .env file while preserving comments and enforcing 0600."""
    env_path = Path(path)
    clean_updates = {k.strip(): str(v).strip() for k, v in updates.items() if _KEY_RE.match(k.strip())}
    if not clean_updates:
        return

    existing_lines: list[str] = []
    if env_path.is_file():
        existing_lines = env_path.read_text(encoding="utf-8", errors="replace").splitlines()

    seen: set[str] = set()
    next_lines: list[str] = []
    for line in existing_lines:
        stripped = line.strip()
        probe = stripped[len("export ") :].strip() if stripped.startswith("export ") else stripped
        if probe and not probe.startswith("#") and "=" in probe:
            k = probe.split("=", 1)[0].strip()
            if k in clean_updates:
                seen.add(k)
                val = clean_updates[k]
                next_lines.append(f"{k}={val}")
                continue
        next_lines.append(line)

    for k, val in clean_updates.items():
        if k not in seen:
            next_lines.append(f"{k}={val}")

    env_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = env_path.with_suffix(".env.tmp")
    content = "\n".join(next_lines) + "\n"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    os.chmod(tmp, 0o600)
    tmp.replace(env_path)
    os.chmod(env_path, 0o600)
