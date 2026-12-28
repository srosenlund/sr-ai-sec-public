"""OSV.dev dependency / SBOM CVE scanner for local repositories (zero API key).

Reads ONLY lockfile package names and pinned versions (never source code, env files,
or secrets):
- package-lock.json (npm v1/v2/v3)
- uv.lock (PyPI)
- requirements*.txt (PyPI exact pins pkg==ver)

Queries the verified live OSV.dev batch API:
- POST https://api.osv.dev/v1/querybatch
- GET  https://api.osv.dev/v1/vulns/<id>
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable

try:
    import tomllib
except ImportError:  # pragma: no cover - Python 3.11+ always ships tomllib
    tomllib = None  # type: ignore[assignment]

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"
USER_AGENT = "sr-ai-sec-public/1.0 (+https://github.com/srosenlund/sr-ai-sec-public)"
SKIP_DIRS = frozenset({
    ".git", "node_modules", ".venv", "venv", "vendor", "dist", "build",
    "out", ".next", "__pycache__", "tests", "coverage",
    "_archive", "_wt", "worktrees",
})
CACHE_DIR = Path(os.environ.get("SRSEC_CACHE_DIR", Path(__file__).resolve().parents[3] / ".cache" / "http"))
BATCH_TTL = 12 * 3600
VULN_TTL = 24 * 3600

_REQ_PIN_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*([A-Za-z0-9.+!_-]+)")
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _clean_npm_name(key: str, meta: dict) -> str:
    name = str(meta.get("name") or "").strip()
    if name:
        return name
    k = key.replace("\\", "/")
    if "node_modules/" in k:
        return k.rsplit("node_modules/", 1)[1].strip()
    return k.strip()


def parse_package_lock(path: Path) -> list[tuple[str, str, str]]:
    """Return list of ('npm', name, version) tuples from package-lock.json."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return []
    if not isinstance(doc, dict):
        return []
    out: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    pkgs = doc.get("packages")
    if isinstance(pkgs, dict):
        for key, meta in pkgs.items():
            if not key or not isinstance(meta, dict) or meta.get("link"):
                continue
            ver = str(meta.get("version") or "").strip()
            if not ver or ver.startswith(("file:", "link:", "git+", "http:", "https:")):
                continue
            name = _clean_npm_name(str(key), meta)
            if not name or name.startswith("."):
                continue
            tup = ("npm", name, ver)
            if tup not in seen:
                seen.add(tup)
                out.append(tup)
    else:
        deps = doc.get("dependencies")
        if isinstance(deps, dict):
            def _walk(mapping: dict) -> None:
                for name, meta in mapping.items():
                    if not isinstance(meta, dict):
                        continue
                    ver = str(meta.get("version") or "").strip()
                    if ver and not ver.startswith(("file:", "link:", "git+", "http:", "https:")):
                        tup = ("npm", str(name).strip(), ver)
                        if tup not in seen:
                            seen.add(tup)
                            out.append(tup)
                    nested = meta.get("dependencies")
                    if isinstance(nested, dict):
                        _walk(nested)
            _walk(deps)
    return out


def parse_uv_lock(path: Path) -> list[tuple[str, str, str]]:
    """Return list of ('PyPI', name, version) tuples from uv.lock."""
    if tomllib is None:
        return []
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return []
    if not isinstance(doc, dict):
        return []
    out: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for pkg in doc.get("package") or []:
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name") or "").strip()
        ver = str(pkg.get("version") or "").strip()
        src = pkg.get("source")
        if isinstance(src, dict) and ("virtual" in src or "editable" in src):
            continue
        if name and ver:
            tup = ("PyPI", name, ver)
            if tup not in seen:
                seen.add(tup)
                out.append(tup)
    return out


def parse_requirements_txt(path: Path) -> list[tuple[str, str, str]]:
    """Return list of ('PyPI', name, version) exact pins from requirements*.txt."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    out: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for line in text.splitlines():
        raw = line.split("#", 1)[0].strip()
        if not raw or raw.startswith("-"):
            continue
        raw = raw.split(";", 1)[0].strip()
        m = _REQ_PIN_RE.match(raw)
        if not m:
            continue
        name, ver = m.group(1), m.group(2)
        tup = ("PyPI", name, ver)
        if tup not in seen:
            seen.add(tup)
            out.append(tup)
    return out


def _find_lockfiles(repo_dir: Path, max_depth: int = 2) -> list[Path]:
    found: list[Path] = []
    def _walk(cur: Path, depth: int) -> None:
        if depth > max_depth:
            return
        try:
            children = sorted(cur.iterdir())
        except OSError:
            return
        for p in children:
            if p.is_dir():
                if p.name in SKIP_DIRS or p.name.startswith("."):
                    continue
                _walk(p, depth + 1)
            elif p.is_file():
                low = p.name.lower()
                if low in ("package-lock.json", "uv.lock") or (low.startswith("requirements") and low.endswith(".txt")):
                    found.append(p)
    _walk(repo_dir, 0)
    return found


def discover_repo_packages(
    projects_root: Path | None,
    *,
    max_repos: int = 25,
    max_packages: int = 600,
) -> tuple[list[str], int, dict[tuple[str, str, str], list[tuple[str, str]]]]:
    """Scan direct child repos (and projects_root itself) for lockfiles.

    Returns (repos_scanned, lockfiles_count, pkg_map) where pkg_map maps
    (ecosystem, name, version) -> [(repo_name, relative_lockfile), ...].
    """
    if projects_root is None or not Path(projects_root).is_dir():
        return [], 0, {}
    root = Path(projects_root)
    candidate_dirs: list[Path] = []
    if _find_lockfiles(root, max_depth=1):
        candidate_dirs.append(root)
    try:
        for child in sorted(root.iterdir()):
            if child.is_dir() and not child.name.startswith(".") and child.name not in SKIP_DIRS:
                if (child / ".git").exists() or _find_lockfiles(child, max_depth=1):
                    candidate_dirs.append(child)
    except OSError:
        pass
    candidate_dirs = candidate_dirs[:max_repos]

    repos_scanned: list[str] = []
    lockfiles_count = 0
    pkg_map: dict[tuple[str, str, str], list[tuple[str, str]]] = {}

    for repo_dir in candidate_dirs:
        lfiles = _find_lockfiles(repo_dir, max_depth=2 if repo_dir != root else 0)
        if not lfiles:
            continue
        repos_scanned.append(repo_dir.name)
        for lf in lfiles:
            lockfiles_count += 1
            low = lf.name.lower()
            if low == "package-lock.json":
                pkgs = parse_package_lock(lf)
            elif low == "uv.lock":
                pkgs = parse_uv_lock(lf)
            else:
                pkgs = parse_requirements_txt(lf)
            rel = str(lf.relative_to(repo_dir))
            for tup in pkgs:
                if tup not in pkg_map and len(pkg_map) >= max_packages:
                    continue
                locs = pkg_map.setdefault(tup, [])
                if (repo_dir.name, rel) not in locs and len(locs) < 6:
                    locs.append((repo_dir.name, rel))
    return repos_scanned, lockfiles_count, pkg_map


def _cache_get(key: str, ttl: int) -> dict | None:
    path = CACHE_DIR / f"osv_{key}.json"
    if not path.is_file():
        return None
    try:
        if (time.time() - path.stat().st_mtime) > ttl:
            return None
        doc = json.loads(path.read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else None
    except (OSError, ValueError):
        return None


def _cache_put(key: str, data: dict) -> None:
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        path = CACHE_DIR / f"osv_{key}.json"
        path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass


def _default_fetcher(method: str, url: str, payload: dict | None = None, timeout: int = 20) -> tuple[int, dict]:
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"User-Agent": USER_AGENT}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            doc = json.loads(resp.read().decode("utf-8", errors="replace") or "{}")
            return int(resp.status or 200), doc if isinstance(doc, dict) else {}
    except urllib.error.HTTPError as exc:
        return int(exc.code), {}
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return 0, {}


def _severity_from_vuln(doc: dict) -> str:
    db_sev = str((doc.get("database_specific") or {}).get("severity") or "").strip().lower()
    if db_sev in ("critical", "high", "low"):
        return db_sev
    if db_sev in ("moderate", "medium"):
        return "medium"
    for s in doc.get("severity") or []:
        if not isinstance(s, dict):
            continue
        score_raw = str(s.get("score") or "")
        # Extract numeric CVSS if directly given; default to medium if only vector string
        m = re.search(r"^\s*(\d+(?:\.\d+)?)\s*$", score_raw)
        if m:
            val = float(m.group(1))
            if val >= 9.0:
                return "critical"
            if val >= 7.0:
                return "high"
            if val >= 4.0:
                return "medium"
            return "low"
    return "medium"


def _extract_fixed_version(doc: dict, pkg_name: str, ecosystem: str) -> str:
    want = pkg_name.lower()
    for aff in doc.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") or {}
        if str(pkg.get("ecosystem") or "").lower() != ecosystem.lower():
            continue
        if str(pkg.get("name") or "").lower() != want:
            continue
        for rng in aff.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for ev in rng.get("events") or []:
                if isinstance(ev, dict) and ev.get("fixed"):
                    return str(ev["fixed"])[:40]
    return ""


def collect(
    projects_root: Path | None,
    *,
    fetcher: Callable[..., tuple[int, dict]] | None = None,
    max_repos: int = 25,
    max_packages: int = 600,
    max_vuln_details: int = 25,
) -> dict:
    """Scan local repo lockfiles against OSV.dev batch API (zero API key)."""
    repos_scanned, lockfiles_count, pkg_map = discover_repo_packages(
        projects_root,
        max_repos=max_repos,
        max_packages=max_packages,
    )
    if not pkg_map:
        return {
            "status": "no_lockfiles" if projects_root else "skipped",
            "repos_scanned": len(repos_scanned),
            "lockfiles_scanned": lockfiles_count,
            "packages_checked": 0,
            "vulnerable_count": 0,
            "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "vulnerabilities": [],
        }

    call = fetcher or _default_fetcher
    use_cache = fetcher is None
    pkg_keys = sorted(pkg_map.keys())
    raw_hits: list[tuple[tuple[str, str, str], str]] = []
    errors = 0

    for i in range(0, len(pkg_keys), 100):
        chunk = pkg_keys[i : i + 100]
        payload = {"queries": [{"package": {"name": name, "ecosystem": eco}, "version": ver} for eco, name, ver in chunk]}
        ckey = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:24]
        doc = _cache_get(f"batch_{ckey}", BATCH_TTL) if use_cache else None
        if doc is None:
            st, doc = call("POST", OSV_BATCH_URL, payload=payload)
            if st != 200 or not isinstance(doc, dict):
                errors += 1
                continue
            if use_cache:
                _cache_put(f"batch_{ckey}", doc)
        results = doc.get("results") or []
        for idx, res in enumerate(results[: len(chunk)]):
            if not isinstance(res, dict):
                continue
            for v in res.get("vulns") or []:
                vid = str(v.get("id") or "").strip() if isinstance(v, dict) else ""
                if vid:
                    raw_hits.append((chunk[idx], vid))

    # Deduplicate by (pkg, vid) and cap detail fetches
    unique_vids: list[str] = []
    seen_vid: set[str] = set()
    for _, vid in raw_hits:
        if vid not in seen_vid:
            seen_vid.add(vid)
            if len(unique_vids) < max_vuln_details:
                unique_vids.append(vid)

    vuln_details: dict[str, dict] = {}
    for vid in unique_vids:
        vkey = hashlib.sha256(vid.encode("utf-8")).hexdigest()[:24]
        vdoc = _cache_get(f"v_{vkey}", VULN_TTL) if use_cache else None
        if vdoc is None:
            st, vdoc = call("GET", OSV_VULN_URL.format(vuln_id=vid))
            if st == 200 and isinstance(vdoc, dict) and vdoc:
                if use_cache:
                    _cache_put(f"v_{vkey}", vdoc)
            else:
                vdoc = {}
        vuln_details[vid] = vdoc

    vulnerabilities: list[dict] = []
    seen_pair: set[tuple[str, str, str, str]] = set()
    by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for (eco, name, ver), vid in raw_hits:
        pair = (eco, name, ver, vid)
        if pair in seen_pair:
            continue
        seen_pair.add(pair)
        vdoc = vuln_details.get(vid) or {}
        aliases = [str(a) for a in (vdoc.get("aliases") or []) if str(a).startswith("CVE-")]
        cve = aliases[0] if aliases else ""
        sev = _severity_from_vuln(vdoc) if vdoc else "medium"
        summary = str(vdoc.get("summary") or vdoc.get("details") or f"Vulnerability {vid} in {name}")[:140].replace("\n", " ").strip()
        fixed = _extract_fixed_version(vdoc, name, eco) if vdoc else ""
        refs = [str(r.get("url") or "") for r in (vdoc.get("references") or []) if isinstance(r, dict) and str(r.get("url") or "").startswith("https://")]
        url = refs[0] if refs else f"https://osv.dev/vulnerability/{vid}"
        locs = pkg_map.get((eco, name, ver)) or []
        repo_names = sorted({r for r, _ in locs})
        lockfiles = sorted({f"{r}/{lf}" for r, lf in locs})[:4]
        by_sev[sev] = by_sev.get(sev, 0) + 1
        vulnerabilities.append({
            "id": vid,
            "cve": cve,
            "ecosystem": eco,
            "package": name,
            "version": ver,
            "severity": sev,
            "summary": summary,
            "fixed_version": fixed,
            "url": url,
            "repos": repo_names,
            "lockfiles": lockfiles,
        })

    vulnerabilities.sort(key=lambda v: (_SEV_RANK.get(v["severity"], 9), (v["repos"][0] if v["repos"] else ""), v["package"]))
    total_chunks = (len(pkg_keys) + 99) // 100
    status = "ok" if errors == 0 else ("partial" if errors < total_chunks else "error")
    return {
        "status": status,
        "repos_scanned": len(repos_scanned),
        "lockfiles_scanned": lockfiles_count,
        "packages_checked": len(pkg_keys),
        "vulnerable_count": len(vulnerabilities),
        "by_severity": by_sev,
        "vulnerabilities": vulnerabilities[:60],
    }
