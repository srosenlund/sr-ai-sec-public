# CLAUDE.md — AI Assistant Onboarding Guide

When a user opens `sr-ai-sec-public` in **Claude Code**, **Claude Desktop**, **Codex**, **Cursor**, or **ChatGPT**, follow this safe step-by-step workflow to help them inspect their own **Person**, **Companies**, and **Domains** locally:

## 1. Interview the user first
Ask for (never invent):
- Their **full name** and optional public handle/username
- Their **company name(s)** and aliases
- Their **owned domain(s)** (strictly domains they own or are authorized to assess)
- Their **email address(es)** to check for breaches/infostealers
- The **tech stack** they actually run in production (e.g. `nextjs`, `postgresql`, `supabase`, `vercel`, `node`, `python`, `nginx`, `tailscale`)
- Optional: public office/VPN exit IPs (`network_ips`), or leave `detect_wan_ip: true` so the local run checks the current outbound WAN IP without writing it to git

## 2. Create `config/watchlist.yaml` (gitignored)
- Copy `config/watchlist.example.yaml` to `config/watchlist.yaml` and fill in the user's answers plus matching `entities:` links.
- Confirm `config/watchlist.yaml` and `out/` remain gitignored — **never commit personal data**.
- Optional environment variables (never write into files):
  - `XPOSEDORNOT_API_KEY` (verified domain breach stats)
  - `HIBP_API_KEY` (Have I Been Pwned account & stealer-log checks)
  - `SHADOWSERVER_API_KEY` / `SHADOWSERVER_API_SECRET` (free daily botnet/sinkhole reports)
  - `SRSEC_GH_OWNERS` (comma-separated GitHub usernames/orgs to scan with `gh` CLI)

## 3. Run the local console
```sh
uv sync --group dev
uv run python scripts/serve_ui.py
```
The UI runs strictly on `http://127.0.0.1:8787/` with a live `DA | EN` switcher and an autonomous 6-hour scheduler.

## 4. Walk through findings in plain language
Help the user prioritize by real impact:
1. **Infected Machines** tab — any Hudson Rock infostealer hits, C2/botnet IP hits, suspicious macOS LaunchAgents, or flagged outbound sockets come first.
2. **Findings & Triage** tab — open the **"Where in your universe?"** box on each finding to separate confirmed live exposures from watchlist-only noise.
3. **SMB Scorecard** tab — review the 12 CIS IG1 / NIS2 Art. 21 / Cyber Insurance controls and OSV.dev lockfile CVEs; click **Open 1-page PDF report** (`/api/scorecard.html`) for a shareable executive summary.
4. **Domains & Surface** tab — tighten DMARC (`p=none` → `quarantine` → `reject`), enable HSTS, rotate weak DKIM keys, and close exposed sensitive files or sourcemaps.

## Safety rules (always follow)
- Only perform passive/defensive checks against the user's own watchlisted assets.
- Never fetch, print, or store stolen credentials, passwords, API keys, or raw stealer logs.
- Never add unverified upstream endpoints.
- Before pushing any fork or PR, run `uv run pytest` (includes `tests/test_no_private_data.py`).
