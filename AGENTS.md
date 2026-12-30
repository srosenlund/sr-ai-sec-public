# AGENTS.md

Follow [CLAUDE.md](CLAUDE.md) for onboarding users and operating `sr-ai-sec-public` safely.

## Repo rules
- Keep `config/watchlist.yaml`, `out/`, `.env`, and `*.session` gitignored.
- Zero hardcoded personal domains, emails, phone numbers, org names, or credentials anywhere in tracked files.
- Run before any commit or PR:
  ```sh
  uv run pytest
  node --check ui/app.js && node --check docs/app.js
  gitleaks detect --no-banner
  ```
- Defensive/read-only checks only against watchlisted assets the user owns or is authorized to inspect.
- Never store or display stolen credentials, passwords, or raw stealer logs.
