"""GitHub public repository secret-scanning and CI supply-chain posture (#4).

Checks public repositories across configured owners using `gh` CLI and local `gitleaks`:
- GitHub secret_scanning and secret_scanning_push_protection status.
- Default-branch protection status.
- GitHub Actions workflow hygiene: unpinned third-party `uses:` refs (not 40-char SHA)
  and missing/write-all top-level `permissions:`.
- Optional local `gitleaks` clone scan for repositories <= SRSEC_GH_MAX_KB (default 50 MB).
  Large repos (e.g. >50 MB) are recorded as `skipped_large`.

Never stores or outputs raw secret values or matched lines — only rule_id, file, commit and line.
Returns status="unavailable" cleanly when `gh` is missing or unauthenticated.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable

if __package__ in (None, ""):
    _here = str(Path(__file__).resolve().parent)
    sys.path = [p for p in sys.path if p != _here]
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Set SRSEC_GH_OWNERS="your-user,your-org" in the environment to scan public GitHub repos.
DEFAULT_OWNERS: tuple[str, ...] = ()
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)
_USES_RE = re.compile(r"""^\s*(?:-\s*)?uses:\s*["']?([^"'\s#]+)["']?""")
_TOP_PERMS_RE = re.compile(r"^permissions\s*:", re.MULTILINE)
_WRITE_ALL_RE = re.compile(r"^permissions\s*:\s*write-all\b", re.MULTILINE | re.IGNORECASE)


def audit_workflow_yaml(repo: str, workflow_name: str, text: str) -> tuple[list[dict], list[str]]:
    """Return (unpinned_actions, permission_issues) for one GitHub Actions workflow file."""
    unpinned: list[dict] = []
    perm_issues: list[str] = []

    for line in (text or "").splitlines():
        m = _USES_RE.match(line)
        if not m:
            continue
        ref_full = m.group(1).strip()
        if ref_full.startswith("./") or ref_full.startswith("docker://"):
            continue
        if "@" not in ref_full:
            unpinned.append({"repo": repo, "workflow": workflow_name, "uses": ref_full[:120]})
            continue
        _, _, ref = ref_full.rpartition("@")
        if not _SHA40_RE.match(ref):
            unpinned.append({"repo": repo, "workflow": workflow_name, "uses": ref_full[:120]})

    if _WRITE_ALL_RE.search(text or ""):
        perm_issues.append(f"{workflow_name}: permissions=write-all")
    elif not _TOP_PERMS_RE.search(text or ""):
        perm_issues.append(f"{workflow_name}: missing top-level permissions")

    return unpinned, perm_issues


def parse_gitleaks_report(repo: str, report_json: str) -> list[dict]:
    """Extract redacted metadata only from a gitleaks JSON report."""
    try:
        rows = json.loads(report_json or "[]")
    except ValueError:
        return []
    if not isinstance(rows, list):
        return []
    out: list[dict] = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        out.append(
            {
                "repo": repo,
                "rule_id": str(r.get("RuleID") or ""),
                "file": str(r.get("File") or "")[:120],
                "commit": str(r.get("Commit") or "")[:10],
                "line": int(r.get("StartLine") or 0),
            }
        )
    return out


def _run_cmd(args: list[str], *, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)


def _gh_json(path: str, run_fn: Callable[..., subprocess.CompletedProcess]) -> tuple[int, object]:
    proc = run_fn(["gh", "api", path], timeout=25)
    if proc.returncode != 0:
        return proc.returncode, None
    try:
        return 0, json.loads(proc.stdout or "null")
    except ValueError:
        return 1, None


def _default_gitleaks_scan(owner: str, name: str, run_fn: Callable[..., subprocess.CompletedProcess]) -> tuple[str, list[dict]]:
    url = f"https://github.com/{owner}/{name}.git"
    with tempfile.TemporaryDirectory(prefix="srsec-gl-") as tmp:
        dest = Path(tmp) / "repo"
        report = Path(tmp) / "report.json"
        clone = run_fn(["git", "clone", "--quiet", url, str(dest)], timeout=120)
        if clone.returncode != 0:
            return "clone_error", []
        gl = run_fn(
            [
                "gitleaks", "detect",
                "--source", str(dest),
                "--no-banner",
                "--redact=100",
                "--no-git=false",
                "--report-format", "json",
                "--report-path", str(report),
            ],
            timeout=120,
        )
        if gl.returncode == 0:
            return "clean", []
        if gl.returncode == 1 and report.exists():
            return "leaks_found", parse_gitleaks_report(f"{owner}/{name}", report.read_text(encoding="utf-8", errors="replace"))
        return f"error_{gl.returncode}", []


def _owners_list(owners: list[str] | tuple[str, ...] | None) -> list[str]:
    if owners is not None:
        return [o.strip() for o in owners if o.strip()]
    env_val = os.environ.get("SRSEC_GH_OWNERS", "").strip()
    if env_val:
        return [o.strip() for o in env_val.split(",") if o.strip()]
    return list(DEFAULT_OWNERS)


def collect(
    *,
    owners: list[str] | tuple[str, ...] | None = None,
    max_kb: int | None = None,
    run_fn: Callable[..., subprocess.CompletedProcess] | None = None,
    gitleaks_available: bool | None = None,
    gitleaks_scan_fn: Callable[[str, str], tuple[str, list[dict]]] | None = None,
) -> dict:
    """Inspect public GitHub repos for secret leaks and Actions supply-chain hygiene."""
    runner = run_fn or _run_cmd
    owner_list = _owners_list(owners)
    size_limit = int(os.environ.get("SRSEC_GH_MAX_KB", "50000")) if max_kb is None else int(max_kb)
    gl_ok = bool(shutil.which("gitleaks")) if gitleaks_available is None else bool(gitleaks_available)

    if not owner_list:
        return {
            "status": "not_configured",
            "owners": [],
            "public_repo_count": 0,
            "gitleaks_available": gl_ok,
            "repos_scanned_gitleaks": 0,
            "repos_skipped_large": 0,
            "secret_leaks": [],
            "unpinned_actions": [],
            "secret_scanning_disabled": [],
            "unprotected_branches": [],
            "repos": [],
        }

    # Verify gh CLI is installed and authenticated.
    if run_fn is None and not shutil.which("gh"):
        return {
            "status": "unavailable",
            "owners": owner_list,
            "public_repo_count": 0,
            "gitleaks_available": gl_ok,
            "repos_scanned_gitleaks": 0,
            "repos_skipped_large": 0,
            "secret_leaks": [],
            "unpinned_actions": [],
            "secret_scanning_disabled": [],
            "unprotected_branches": [],
            "repos": [],
        }

    auth = runner(["gh", "auth", "status"], timeout=15)
    if auth.returncode != 0:
        return {
            "status": "unavailable",
            "owners": owner_list,
            "public_repo_count": 0,
            "gitleaks_available": gl_ok,
            "repos_scanned_gitleaks": 0,
            "repos_skipped_large": 0,
            "secret_leaks": [],
            "unpinned_actions": [],
            "secret_scanning_disabled": [],
            "unprotected_branches": [],
            "repos": [],
        }

    secret_leaks: list[dict] = []
    unpinned_actions: list[dict] = []
    secret_scanning_disabled: list[str] = []
    unprotected_branches: list[str] = []
    repos_out: list[dict] = []
    scanned_gl = 0
    skipped_large = 0

    for owner in owner_list:
        proc = runner(
            [
                "gh", "repo", "list", owner,
                "--visibility", "public",
                "--limit", "50",
                "--json", "name,diskUsage,defaultBranchRef",
            ],
            timeout=25,
        )
        if proc.returncode != 0:
            continue
        try:
            items = json.loads(proc.stdout or "[]")
        except ValueError:
            continue
        for item in items if isinstance(items, list) else []:
            name = str(item.get("name") or "").strip()
            if not name:
                continue
            full_name = f"{owner}/{name}"
            disk_kb = int(item.get("diskUsage") or 0)
            branch_ref = item.get("defaultBranchRef") or {}
            default_branch = str(branch_ref.get("name") or "main") if isinstance(branch_ref, dict) else "main"

            # 1. security_and_analysis, archived, permissions
            rc, repo_meta = _gh_json(f"repos/{full_name}", runner)
            sec_scan = "unknown"
            push_prot = "unknown"
            archived = False
            can_admin = True
            if rc == 0 and isinstance(repo_meta, dict):
                archived = bool(repo_meta.get("archived"))
                perms = repo_meta.get("permissions")
                if isinstance(perms, dict):
                    can_admin = bool(perms.get("admin") or perms.get("push"))
                sa = repo_meta.get("security_and_analysis")
                if isinstance(sa, dict) and isinstance(sa.get("secret_scanning"), dict):
                    sec_scan = str(sa["secret_scanning"].get("status") or "unknown")
                    push_prot = str((sa.get("secret_scanning_push_protection") or {}).get("status") or "unknown")
                    if sec_scan == "disabled" and not archived:
                        secret_scanning_disabled.append(full_name)

            # 2. Branch protection (skip archived repos)
            bp_rc, _ = _gh_json(f"repos/{full_name}/branches/{default_branch}/protection", runner)
            branch_protected = bp_rc == 0
            if not branch_protected and not archived:
                unprotected_branches.append(full_name)

            # 3. GitHub Actions workflow audit (max 10 files per repo; skip archived repos)
            repo_unpinned: list[dict] = []
            repo_perm_issues: list[str] = []
            if not archived:
                wf_rc, wf_list = _gh_json(f"repos/{full_name}/contents/.github/workflows", runner)
                if wf_rc == 0 and isinstance(wf_list, list):
                    for wf in wf_list[:10]:
                        if not isinstance(wf, dict):
                            continue
                        wf_name = str(wf.get("name") or "")
                        if not wf_name.endswith((".yml", ".yaml")):
                            continue
                        c_rc, c_obj = _gh_json(f"repos/{full_name}/contents/.github/workflows/{wf_name}", runner)
                        if c_rc != 0 or not isinstance(c_obj, dict):
                            continue
                        raw_b64 = str(c_obj.get("content") or "").replace("\n", "")
                        if not raw_b64:
                            continue
                        try:
                            yaml_text = base64.b64decode(raw_b64).decode("utf-8", errors="replace")
                        except ValueError:
                            continue
                        up, pi = audit_workflow_yaml(full_name, wf_name, yaml_text)
                        repo_unpinned.extend(up)
                        repo_perm_issues.extend(pi)
            unpinned_actions.extend(repo_unpinned)

            # 4. Local gitleaks scan on small public repos
            if not gl_ok:
                gl_status = "no_gitleaks"
            elif disk_kb == 0:
                gl_status = "empty"
            elif disk_kb > size_limit:
                gl_status = "skipped_large"
                skipped_large += 1
            else:
                scanned_gl += 1
                if gitleaks_scan_fn is not None:
                    gl_status, leaks = gitleaks_scan_fn(owner, name)
                else:
                    gl_status, leaks = _default_gitleaks_scan(owner, name, runner)
                secret_leaks.extend(leaks)

            repos_out.append(
                {
                    "repo": full_name,
                    "disk_kb": disk_kb,
                    "default_branch": default_branch,
                    "secret_scanning": sec_scan,
                    "push_protection": push_prot,
                    "branch_protected": branch_protected,
                    "archived": archived,
                    "can_admin": can_admin,
                    "unpinned_actions_count": len(repo_unpinned),
                    "workflow_permission_issues": len(repo_perm_issues),
                    "gitleaks_status": gl_status,
                }
            )

    return {
        "status": "ok",
        "owners": owner_list,
        "public_repo_count": len(repos_out),
        "gitleaks_available": gl_ok,
        "repos_scanned_gitleaks": scanned_gl,
        "repos_skipped_large": skipped_large,
        "secret_leaks": secret_leaks[:20],
        "unpinned_actions": unpinned_actions[:20],
        "secret_scanning_disabled": secret_scanning_disabled,
        "unprotected_branches": unprotected_branches,
        "repos": repos_out,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--max-kb", type=int, default=None, help="max repo size in KB for local gitleaks clone")
    args = ap.parse_args(argv)
    out = collect(max_kb=args.max_kb)
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0 if out["status"] in ("ok", "unavailable") else 1


if __name__ == "__main__":
    raise SystemExit(main())
