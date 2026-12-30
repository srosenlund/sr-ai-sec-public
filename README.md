# sr-ai-sec-public

**A local, autonomous AI security & attack surface console for founders and SMBs.**

Infostealers, SaaS breaches, typosquatted phishing domains, and AI-accelerated CVE PoCs are exploding — while most small and medium businesses still have zero visibility into their external footprint, leaked credentials, or software dependencies.

This open-source blueprint gives you a **CrowdStrike-inspired local console (`127.0.0.1`)** built on free, zero-auth threat intelligence feeds and defensive checks. No cloud SaaS, no tracking, no stolen passwords stored — run it locally in 5 minutes with **Claude**, **ChatGPT**, or the CLI.

👉 **[Interactive Setup Guide & Screenshots (DA | EN) → srosenlund.github.io/sr-ai-sec-public](https://srosenlund.github.io/sr-ai-sec-public/)**

![sr-ai-sec-public demo overview](docs/assets/overview.png)
*Demo data: fictional Danish SMB (`NordicSafe ApS` / `Maja Lindholm`).*

---

## What it monitors across 3 pillars

| Pillar | What you see |
|---|---|
| **Your Person** | Breach exposure (XposedOrNot, HIBP catalog), infostealer exposure (Hudson Rock Cavalier), username footprint (`maigret`), public GitHub commit email leaks, Gravatar & OpenPGP presence |
| **Your Companies** | Ransomware leak sites (`ransomware.live`), public GitHub secret scanning & CI pinning, exact lockfile **SBOM / dependency CVEs (`OSV.dev`)**, Entra ID / DNS TXT SaaS footprint, **Danish CVR enrichment (`BLOO / Erhvervsstyrelsen`)**, and a **12-control CIS IG1 / NIS2 Art. 21 / Cyber Insurance Scorecard** (printable 1-page PDF) + official Danish SMB / NIS 2 / DORA resources |
| **Your Domains & Network** | Multi-source subdomain discovery (`crt.sh`, HackerTarget, DoH wordlist), deep web/JS/API/sourcemap crawling, DMARC/SPF/DKIM/MTA-STS/TLS/HSTS/CSP/CORS checks, **`.dk` DNS/mail history (`dhd.dk`)**, `dnstwist` lookalikes, **6 Nordic/EU CERT RSS feeds** (`SAMSIK`, `DKCERT`, `CERT-EU`, `NSM Norway`, `CERT-SE`, `NCSC-FI`), **FM CyberSecurity Scandinavia incidents CSV (CC BY 4.0)**, **Infected Machines darkweb bridge** (Hudson Rock IP + Feodo C2 + Spamhaus DROP + Emerging Threats + CINS Army + Shadowserver + Telegram `t.me/s/` previews), and read-only local macOS posture & outbound socket C2 checks |

---

## 5-minute quickstart

```sh
git clone https://github.com/srosenlund/sr-ai-sec-public.git
cd sr-ai-sec-public
cp config/watchlist.example.yaml config/watchlist.yaml
# Edit config/watchlist.yaml with your own name, companies, domains & emails (gitignored!)
uv run python scripts/serve_ui.py
```

Open **`http://127.0.0.1:8787/`** — the built-in autonomous scheduler refreshes feeds & deep scans every 6 hours, or click **Scan now** on demand. *(The first full scan across all 20+ feeds and deep checks typically takes 1–3 minutes; CLI runs stream live progress to `stderr`, pass `--quiet` to suppress.)*

### Using Claude Code or ChatGPT?
Open the repo with your AI assistant and say:
> *"Read `CLAUDE.md` and help me set up `config/watchlist.yaml` for my name, companies, and domains. Then start the local security console and walk me through my top 5 findings in plain language."*

See ready-to-copy prompts in both **Danish and English** on the [GitHub Pages guide](https://srosenlund.github.io/sr-ai-sec-public/).

---

## Optional API keys (guided local onboarding)

Every core module works with **zero API keys**. When you want deeper breach, sinkhole, or GitHub coverage, run the local hidden-input wizard (never paste API keys into an AI chat):

```sh
uv run python scripts/onboard.py                 # interactive wizard -> .env (chmod 600, gitignored)
uv run python scripts/onboard.py --check         # verify configured keys (never prints secrets)
uv run python scripts/onboard.py --list-providers
```

See [`.env.example`](.env.example) for the 4 optional providers:
- `XPOSEDORNOT_API_KEY` — verified domain breach analytics (free · DNS TXT verification at https://xposedornot.com/domain)
- `SHADOWSERVER_API_KEY` + `SHADOWSERVER_API_SECRET` — free daily botnet/sinkhole reports (https://www.shadowserver.org/what-we-do/network-reporting/get-reports/)
- `HIBP_API_KEY` — Have I Been Pwned account & stealer-log checks (paid Pwned 1+ at https://haveibeenpwned.com/API/Key)
- `SRSEC_GH_OWNERS` — comma-separated GitHub usernames/orgs to scan (`gh auth login` required)

Both `scripts/serve_ui.py` and `services/feeds/run_all.py` auto-load `.env` on startup.

---

## Defensive & ethical boundaries

- **100 % local:** binds strictly to `127.0.0.1`. `config/watchlist.yaml` and `out/` are gitignored.
- **Data minimization:** never stores stolen passwords, credentials, or raw stealer logs — only masked metadata, counts, malware families, and dates.
- **Own assets only:** run strictly against domains, emails, and networks you own or have explicit authorization to assess.

---

## Tests

```sh
uv sync --group dev
uv run pytest        # includes automated privacy guard (tests/test_no_private_data.py)
node --check ui/app.js && node --check docs/app.js
```

## License

[MIT](LICENSE)
