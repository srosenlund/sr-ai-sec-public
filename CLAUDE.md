# CLAUDE.md — AI Assistant Onboarding Guide

When a user opens `sr-ai-sec-public` in **Claude Code**, **Claude Desktop**, **Codex**, **Cursor**, or **ChatGPT**, follow this safe 2-step workflow to help them inspect their own **Person**, **Companies**, and **Domains** locally:

## 1. Interview the user first
Ask for (never invent):
- Their **full name** and optional public handle/username
- Their **company name(s)** and aliases
- Their **owned domain(s)** (strictly domains they own or are authorized to assess)
- Their **email address(es)** to check for breaches/infostealers
- The **tech stack** they actually run in production (e.g. `nextjs`, `postgresql`, `supabase`, `vercel`, `node`, `python`, `nginx`, `tailscale`)
- Optional: public office/VPN exit IPs (`network_ips`), or leave `detect_wan_ip: true` so the local run checks the current outbound WAN IP without writing it to git

## 2. Create `config/watchlist.yaml` (gitignored) & launch on zero-key feeds first
- Copy `config/watchlist.example.yaml` to `config/watchlist.yaml` and fill in the user's answers plus matching `entities:` links.
- Confirm `config/watchlist.yaml`, `config/suppressions.yaml`, `out/`, and `.env` are all gitignored — **never commit personal data or secrets**.
- Launch immediately on the 20+ free zero-key feeds:
  ```sh
  uv sync --group dev
  uv run python scripts/serve_ui.py
  ```
- The UI runs strictly on `http://127.0.0.1:8787/` with a live `DA | EN` switcher and an autonomous 6-hour scheduler.
- The first full scan across all 20+ feeds and deep checks typically takes **1–3 minutes** (progress lines stream to `stderr` when running `services/feeds/run_all.py`).

## 3. Optional sign-up & API-key provider onboarding (never paste keys in chat!)
After the user sees their first live results, offer to activate any of the 4 optional providers:
1. Run `uv run python scripts/onboard.py --list-providers` and show the exact signup links and DNS/application steps:
   - **XposedOrNot Domain** (free · DNS TXT verification `xon_verification=...` → `XPOSEDORNOT_API_KEY`): https://xposedornot.com/domain
   - **Shadowserver** (free daily botnet/sinkhole reports · application required → `SHADOWSERVER_API_KEY` + `SHADOWSERVER_API_SECRET`): https://www.shadowserver.org/what-we-do/network-reporting/get-reports/
   - **Have I Been Pwned** (paid Pwned 1+ → `HIBP_API_KEY`): https://haveibeenpwned.com/API/Key
   - **GitHub Posture** (free · `gh auth login` + `SRSEC_GH_OWNERS`)
2. The user completes sign-up, DNS verification, CAPTCHA, or payment themselves in their browser.
3. **SECURITY RULE:** NEVER ask the user to paste API keys into the chat! Instruct them to run the local hidden-input wizard:
   ```sh
   uv run python scripts/onboard.py
   ```
   It saves values locally to `.env` (`chmod 600`, gitignored) and automatically loaded on startup by both `scripts/serve_ui.py` and `services/feeds/run_all.py`.
4. Verify configured keys (prints status only, never secret values):
   ```sh
   uv run python scripts/onboard.py --check
   ```

## 4. Walk through findings in plain language
Help the user prioritize by real impact:
1. **Infected Machines** tab — any Hudson Rock infostealer hits, C2/botnet IP hits, suspicious macOS LaunchAgents, or flagged outbound sockets come first.
2. **Findings & Triage** tab — open the **"Where in your universe?"** box on each finding to separate confirmed live exposures from watchlist-only noise.
3. **SMB Scorecard** tab — review the 12 CIS IG1 / NIS2 Art. 21 / Cyber Insurance controls and OSV.dev lockfile CVEs; click **Open 1-page PDF report** (`/api/scorecard.html`) for a shareable executive summary.
4. **Domains & Surface** tab — tighten DMARC (`p=none` → `quarantine` → `reject`), enable HSTS, rotate weak DKIM keys, and close exposed sensitive files or sourcemaps.

## Safety rules (always follow)
- Only perform passive/defensive checks against the user's own watchlisted assets.
- Never fetch, print, or store stolen credentials, passwords, API keys, or raw stealer logs.
- Never ask users to paste API keys into an AI chat; use `scripts/onboard.py` locally.
- Before pushing any fork or PR, run `uv run pytest` (includes `tests/test_no_private_data.py` and `tests/test_onboard.py`).
