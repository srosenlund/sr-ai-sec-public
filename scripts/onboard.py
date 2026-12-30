#!/usr/bin/env python3
"""Guided local onboarding wizard & key verifier for sr-ai-sec-public.

NEVER prints secret values and NEVER asks users to paste API keys into an AI chat.
Keys are entered locally via hidden getpass() input and saved to .env (chmod 0600, gitignored).

Usage:
  uv run python scripts/onboard.py                 # interactive setup + verification
  uv run python scripts/onboard.py --check         # verify configured providers & watchlist
  uv run python scripts/onboard.py --check --json  # machine-readable status (no secrets)
  uv run python scripts/onboard.py --list-providers
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "services" / "feeds"))

from srsec import env_loader, shadowserver, xon_domain  # noqa: E402
from srsec.watchlist import load_watchlist  # noqa: E402

PROVIDERS: tuple[dict, ...] = (
    {
        "id": "xposedornot",
        "name": "XposedOrNot (Verified Domain Breach Analytics)",
        "cost": "Free",
        "env_vars": ("XPOSEDORNOT_API_KEY",),
        "signup_url": "https://xposedornot.com/domain",
        "steps": (
            "1. Open https://xposedornot.com/domain and enter your owned domain.",
            "2. Add the DNS TXT record (`xon_verification=...`) to prove ownership.",
            "3. Copy your API key from the dashboard and paste it below (hidden input).",
        ),
        "unlocks": "Domain-wide breach counts, masked exposed emails & breach dates.",
    },
    {
        "id": "shadowserver",
        "name": "Shadowserver Foundation (Daily Botnet / Sinkhole Reports)",
        "cost": "Free (application required)",
        "env_vars": ("SHADOWSERVER_API_KEY", "SHADOWSERVER_API_SECRET"),
        "signup_url": "https://www.shadowserver.org/what-we-do/network-reporting/get-reports/",
        "steps": (
            "1. Apply for free daily reports covering your owned domains and/or IP ranges.",
            "2. Once approved, create an API v2 key + secret in the Shadowserver portal.",
            "3. Paste both values below (hidden input).",
        ),
        "unlocks": "Free daily botnet_drone, sinkhole_http_drone, and compromised_website reports.",
    },
    {
        "id": "hibp",
        "name": "Have I Been Pwned (Account & Stealer-Log Checks)",
        "cost": "Paid (Pwned 1+)",
        "env_vars": ("HIBP_API_KEY",),
        "signup_url": "https://haveibeenpwned.com/API/Key",
        "steps": (
            "1. Subscribe at https://haveibeenpwned.com/API/Key (Pwned 1 or higher).",
            "2. Copy your API key and paste it below (hidden input).",
        ),
        "unlocks": "Per-email breaches, paste exposures & stealer-log checks.",
    },
    {
        "id": "github",
        "name": "GitHub Public Repo Posture (Secret Scanning & Commit Emails)",
        "cost": "Free (gh CLI)",
        "env_vars": ("SRSEC_GH_OWNERS",),
        "signup_url": "https://cli.github.com/",
        "steps": (
            "1. Authenticate locally with: gh auth login",
            "2. Enter comma-separated GitHub usernames/orgs to scan (e.g. your-user,your-org).",
        ),
        "unlocks": "Public repo gitleaks scans, secret-scanning status, CI pinning & masked commit email leaks.",
    },
)


def _probe_xon(key: str) -> str:
    st, _, err = xon_domain._post(key)
    if st == 200:
        return "ok"
    if st in (401, 403):
        return "invalid_key"
    return err or f"http_{st}"


def _probe_hibp(key: str) -> str:
    req = urllib.request.Request(
        "https://haveibeenpwned.com/api/v3/breachedaccount/test@example.com",
        headers={"hibp-api-key": key, "user-agent": "sr-ai-sec-public"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return "ok" if resp.status in (200, 404) else f"http_{resp.status}"
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return "ok"
        if exc.code in (401, 403):
            return "invalid_key"
        if exc.code == 429:
            return "rate_limited_key_valid"
        return f"http_{exc.code}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return f"error_{type(exc).__name__}"


def _probe_shadowserver(key: str, secret: str) -> str:
    st, _ = shadowserver._probe_api_list(key, secret)
    if st == "http_401" or st == "http_403":
        return "invalid_key"
    return st


def _probe_github() -> str:
    if not shutil.which("gh"):
        return "gh_cli_missing"
    try:
        proc = subprocess.run(["gh", "auth", "status"], capture_output=True, text=True, timeout=10, check=False)
        return "ok" if proc.returncode == 0 else "gh_not_logged_in"
    except (OSError, subprocess.SubprocessError):
        return "gh_error"


def check_providers(
    root: Path = ROOT,
    *,
    env: dict[str, str] | None = None,
    xon_probe: Callable[[str], str] | None = None,
    shadowserver_probe: Callable[[str, str], str] | None = None,
    hibp_probe: Callable[[str], str] | None = None,
    gh_probe: Callable[[], str] | None = None,
) -> dict:
    """Verify watchlist + optional provider credentials without ever returning secret values."""
    environ = env if env is not None else os.environ
    wl_path = root / "config" / "watchlist.yaml"
    wl_status = "missing"
    wl_domains = 0
    if wl_path.is_file():
        try:
            wl = load_watchlist(wl_path)
            wl_status = "ok"
            wl_domains = len(wl.domains)
        except Exception as exc:  # noqa: BLE001
            wl_status = f"invalid:{type(exc).__name__}"

    results: list[dict] = []

    xon_key = str(environ.get("XPOSEDORNOT_API_KEY") or "").strip()
    results.append({
        "id": "xposedornot",
        "configured": bool(xon_key),
        "status": (xon_probe or _probe_xon)(xon_key) if xon_key else "not_configured",
        "env_vars": ["XPOSEDORNOT_API_KEY"],
    })

    ss_key = str(environ.get("SHADOWSERVER_API_KEY") or "").strip()
    ss_sec = str(environ.get("SHADOWSERVER_API_SECRET") or "").strip()
    ss_dir = str(environ.get("SHADOWSERVER_REPORTS_DIR") or "").strip()
    if ss_key and ss_sec:
        ss_status = (shadowserver_probe or _probe_shadowserver)(ss_key, ss_sec)
        ss_cfg = True
    elif ss_dir:
        ss_status = "ok_local_dir" if Path(ss_dir).is_dir() else "reports_dir_missing"
        ss_cfg = True
    else:
        ss_status = "not_configured"
        ss_cfg = False
    results.append({
        "id": "shadowserver",
        "configured": ss_cfg,
        "status": ss_status,
        "env_vars": ["SHADOWSERVER_API_KEY", "SHADOWSERVER_API_SECRET"],
    })

    hibp_key = str(environ.get("HIBP_API_KEY") or "").strip()
    results.append({
        "id": "hibp",
        "configured": bool(hibp_key),
        "status": (hibp_probe or _probe_hibp)(hibp_key) if hibp_key else "not_configured",
        "env_vars": ["HIBP_API_KEY"],
    })

    gh_owners = str(environ.get("SRSEC_GH_OWNERS") or "").strip()
    if gh_owners:
        gh_status = (gh_probe or _probe_github)()
        gh_cfg = True
    else:
        gh_status = "not_configured"
        gh_cfg = False
    results.append({
        "id": "github",
        "configured": gh_cfg,
        "status": gh_status,
        "env_vars": ["SRSEC_GH_OWNERS"],
    })

    return {
        "watchlist_exists": wl_path.is_file(),
        "watchlist_status": wl_status,
        "watchlist_domains": wl_domains,
        "env_file_exists": (root / ".env").is_file(),
        "providers": results,
    }


def _print_providers_list() -> None:
    print("Optional sr-ai-sec-public providers (all core feeds work with zero keys):\n")
    for p in PROVIDERS:
        print(f"- {p['name']} [{p['cost']}]")
        print(f"  Signup:  {p['signup_url']}")
        print(f"  Env:     {', '.join(p['env_vars'])}")
        print(f"  Unlocks: {p['unlocks']}")
        for step in p["steps"]:
            print(f"    {step}")
        print("")


def _print_check_report(report: dict) -> None:
    print(f"Watchlist: {report['watchlist_status']} ({report['watchlist_domains']} domains)")
    print(f".env file: {'present' if report['env_file_exists'] else 'not created (optional)'}\n")
    print(f"{'Provider':<15} {'Configured':<12} {'Status':<24} Env")
    print("-" * 78)
    for row in report["providers"]:
        print(f"{row['id']:<15} {'yes' if row['configured'] else 'no':<12} {row['status']:<24} {', '.join(row['env_vars'])}")


def _interactive_setup(root: Path) -> int:
    print("sr-ai-sec-public — Local Guided Onboarding")
    print("All API keys are read with hidden input and saved locally to .env (chmod 0600, gitignored).")
    print("Never paste API keys into an AI chat.\n")

    wl_path = root / "config" / "watchlist.yaml"
    ex_path = root / "config" / "watchlist.example.yaml"
    if not wl_path.is_file() and ex_path.is_file():
        ans = input("config/watchlist.yaml not found. Copy from watchlist.example.yaml now? [Y/n]: ").strip().lower()
        if ans in ("", "y", "yes", "j", "ja"):
            shutil.copy2(ex_path, wl_path)
            print("Created config/watchlist.yaml (gitignored). Edit it with your own domains/emails.\n")

    updates: dict[str, str] = {}
    env_path = root / ".env"
    for p in PROVIDERS:
        print(f"=== {p['name']} [{p['cost']}] ===")
        print(f"Signup: {p['signup_url']}")
        for step in p["steps"]:
            print(f"  {step}")
        for var in p["env_vars"]:
            existing = bool(os.environ.get(var, "").strip())
            prompt = f"  Enter {var}" + (" [already set — Enter to keep]: " if existing else " [Enter to skip]: ")
            if var == "SRSEC_GH_OWNERS":
                val = input(prompt).strip()
            else:
                val = getpass.getpass(prompt).strip()
            if val:
                updates[var] = val
                os.environ[var] = val
        print("")

    if updates:
        env_loader.upsert_env_file(env_path, updates)
        print(f"Saved {len(updates)} variable name(s) to {env_path.name} (chmod 0600): {', '.join(sorted(updates))}\n")
    else:
        print("No new keys entered — continuing with zero-key feeds.\n")

    print("Running live read-only verification...\n")
    report = check_providers(root)
    _print_check_report(report)
    print("\nNext step: uv run python scripts/serve_ui.py")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="verify watchlist and configured provider credentials")
    ap.add_argument("--json", action="store_true", help="output --check result as JSON (never contains secrets)")
    ap.add_argument("--list-providers", action="store_true", help="list optional providers with signup URLs and steps")
    args = ap.parse_args(argv)

    env_loader.load_dotenv(ROOT / ".env")

    if args.list_providers:
        _print_providers_list()
        return 0
    if args.check:
        report = check_providers(ROOT)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            _print_check_report(report)
        return 0
    return _interactive_setup(ROOT)


if __name__ == "__main__":
    raise SystemExit(main())
