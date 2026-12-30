# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities, exploit details, or suspected credential exposure.

Report vulnerabilities privately via **GitHub Security Advisories** (`Security` tab -> **Report a vulnerability**) on this repository:
https://github.com/srosenlund/sr-ai-sec-public/security/advisories/new

Include:
- A clear description of the issue and affected file(s)
- Steps to reproduce (using fictional `.example` domains only)
- Suggested remediation, if available

We aim to acknowledge reports within 5 business days.

## Scope & Security Boundaries

`sr-ai-sec-public` is a **local-first, defensive blueprint** designed to run strictly on `127.0.0.1`:
- **No cloud backend or telemetry:** data stays on your machine in gitignored `out/`, `config/watchlist.yaml`, and `.env` (`chmod 600`).
- **No stored credentials:** the console never fetches, stores, or prints stolen passwords, cookies, or raw stealer logs.
- **Own assets only:** use this tool strictly against domains, emails, repositories, and networks you own or have explicit authorization to assess.
- **API keys:** never paste API keys into an AI chat; use `uv run python scripts/onboard.py` locally with hidden input.

## Out of Scope

- Findings involving third-party public threat-intelligence feeds, APIs, or demo screenshots (which use fictional `NordicSafe ApS` / `Maja Lindholm` data).
- Issues caused by exposing the local development server (`127.0.0.1:8787`) directly to the public internet.
