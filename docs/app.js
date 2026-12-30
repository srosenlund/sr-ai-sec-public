(function () {
  "use strict";

  const I18N = {
    da: {
      nav: {
        setup: "Kom i gang",
        pillars: "3 søjler",
        darkweb: "Darkweb & C2",
        screenshots: "Screenshots",
        sources: "Kilder",
        console: "Konsollen",
      },
      onboard: {
        title: "Valgfri sign-up & API-nøgle onboarding",
        sub: "Alle kerne-feeds kræver nul nøgler. Indtast aldrig API-nøgler i en AI-chat — brug den lokale wizard, som gemmer dem sikkert i .env (chmod 600, gitignored).",
        foot: "Verificér derefter nøglerne uden at udskrive værdier: uv run python scripts/onboard.py --check",
        cards: [
          { name: "XposedOrNot Domain", badge: "Gratis · DNS TXT", env: "XPOSEDORNOT_API_KEY", desc: "Verificerede domæne-breaches & maskerede eksponerede adresser.", url: "https://xposedornot.com/domain", cta: "Opret & verificér domæne ↗" },
          { name: "Shadowserver", badge: "Gratis · ansøgning", env: "SHADOWSERVER_API_KEY", desc: "Daglige botnet-, sinkhole- & compromised-website rapporter.", url: "https://www.shadowserver.org/what-we-do/network-reporting/get-reports/", cta: "Ansøg om gratis rapporter ↗" },
          { name: "Have I Been Pwned", badge: "Betalt · Pwned 1+", env: "HIBP_API_KEY", desc: "Pr.-email breaches, pastes & stealer-log opslag.", url: "https://haveibeenpwned.com/API/Key", cta: "Køb API-nøgle ↗" },
          { name: "GitHub Posture", badge: "Gratis · gh CLI", env: "SRSEC_GH_OWNERS", desc: "Gitleaks, secret scanning & CI-pinning på offentlige repos.", url: "https://cli.github.com/", cta: "Opsæt gh auth login ↗" },
        ],
      },
      shots: {
        badge: "Demo-data · Fiktiv dansk SMV (NordicSafe ApS / Maja Lindholm)",
        title: "Se konsollen i aktion",
        sub: "Ægte 1024×640 screenshots fra den lokale Falcon-inspirerede UI mod en 100 % fiktiv demo-profil — klik på en fane for at udforske visningerne.",
        openFull: "Åbn fuld størrelse ↗",
        tOverview: "Overblik",
        tFindings: "Fund & kontekst",
        tInfected: "Inficerede maskiner",
        tSurface: "Domæner & Deep Scan",
        tScorecard: "SMB-scorecard",
        tSbom: "SBOM / OSV.dev",
        items: {
          overview: { t: "Overblik", d: "Samlet risikoscore pr. entitet (person, selskab, domæner, mail), 4 balancerede KPI-kort og 14-dages trendkurve." },
          findings: { t: "Fund & \"Hvor i dit univers?\"", d: "Nginx CVE-2026-123007 afsløres automatisk som watchlist-støj (0 af 3 live hosts) og nedjusteres til Lav med konkret forklaring." },
          infected: { t: "Inficerede maskiner (Darkweb-bro)", d: "Hudson Rock Cavalier på domæner, mails og kontor-IP samt Feodo C2, Spamhaus DROP, Emerging Threats, CINS Army og lokal macOS-posture." },
          surface: { t: "Domæner & Deep Scan", d: "Komplet domæne- og header-matrix (HSTS/CSP/XFO/XCTO/RP), subdomæne-discovery og dyb JS/API/sourcemap-scanning." },
          scorecard: { t: "SMB-scorecard (CIS IG1 / NIS2)", d: "12-kontrol compliance-matrix mappet til CIS Controls IG1, NIS2 Art. 21 og Cyberforsikring med printbar 1-sides PDF." },
          scorecard_sbom: { t: "SBOM / Dependency-CVE'er (OSV.dev)", d: "Præcise sårbarhedstræf direkte mod package-lock.json og uv.lock med konkrete fixed versioner." },
        },
      },
      hero: {
        eyebrow: "Open-source blueprint · 100 % lokal · MIT",
        title: "Dit eget lokale AI-sikkerhedsoverblik på 5 minutter",
        lead: "Infostealers, SaaS-datalæk, phishing-lookalikes og AI-accelererede sårbarheder eksploderer — men de fleste founders og SMV'er mangler et samlet overblik. Dette open-source repo lader dig køre en lokal sikkerhedskonsol på din egen maskine med hjælp fra Claude eller ChatGPT.",
        ctaPrimary: "Tag det i brug med Claude / ChatGPT",
        ctaSecondary: "Se koden på GitHub",
        statSources: "Gratis trusselskilder & open-source repos",
        statViews: "Falcon-inspirerede SOC-visninger",
        statControls: "CIS IG1 · NIS2 · Cyberforsikring kontroller",
        statCreds: "Stjålne kodeord gemt eller sendt til skyen",
      },
      why: {
        title: "Hvorfor det her betyder noget lige nu",
        sub: "Trusselsbilledet for mindre selskaber og founders har ændret sig fundamentalt.",
        c1t: "AI gør angreb billigere og hurtigere",
        c1p: "Fra nye CVE'er til offentlige PoCs og automatiserede agent-frameworks går der nu timer frem for uger — og alle offentlige domæner bliver scannet konstant.",
        c2t: "Infostealers rammer rigtige medarbejder-PC'er",
        c2p: "Én inficeret bærbar lækker browser-cookies, SaaS-logins og VPN-sessioner direkte til darkweb og Telegram-kanaler — ofte uden at antivirus fanger det i tide.",
        c3t: "SMV'er drukner i blinde vinkler & støj",
        c3p: "Glemte subdomæner, åbne sourcemaps, svag DMARC, gamle npm/PyPI-pakker og usynlige lookalike-domæner er langt oftere indgangsvejen end avancerede zero-days.",
      },
      setup: {
        title: "Tag repoet i brug med Claude, ChatGPT eller CLI",
        sub: "Kopiér prompten nedenfor. Din AI-assistent guider dig gennem navn, selskaber og domæner, opretter din lokale watchlist og starter konsollen på 127.0.0.1.",
        copy: "Kopiér prompt",
        copied: "Kopieret!",
        s1t: "Klon & opret lokal watchlist",
        s1p: "config/watchlist.yaml og .env er gitignored, så dine egne domæner, mails og API-nøgler aldrig pushes til GitHub.",
        s2t: "Start konsollen lokalt",
        s2p: "Kører på http://127.0.0.1:8787/ med indbygget 6-timers autonom opdatering og ingen cloud-lagring. Første fulde scan tager typisk 1–3 minutter med løbende fremdrift.",
        s3t: "Triage med konkret kontekst",
        s3p: "Hvert fund forklarer præcis hvor i dit univers det rammer — og skiller ægte eksponering fra støj.",
        tabs: {
          claude: {
            title: "Claude Code / Desktop",
            note: "Tip: Åbn den klonede mappe i Claude Code — så læser Claude automatisk CLAUDE.md og følger hele sikkerhedsflowet.",
            prompt: `Klon https://github.com/srosenlund/sr-ai-sec-public.git og læs CLAUDE.md.
Interview mig kort om:
1. Mit fulde navn og evt. brugernavn
2. Mine selskaber (navne og aliaser)
3. Mine egne domæner (kun domæner jeg ejer)
4. Mine e-mailadresser
5. Den tech-stack vi faktisk kører i produktion

Opret derefter config/watchlist.yaml (den er gitignored), kør uv sync --group dev og start konsollen lokalt med uv run python scripts/serve_ui.py (alle 20+ kerne-feeds kører uden nøgler).
Når første scanning er færdig:
- Gennemgå mine 5 vigtigste fund på dansk — og skelne tydeligt mellem bekræftede live-risici og ren watchlist-støj.
- Kør derefter uv run python scripts/onboard.py --list-providers og hjælp mig med at oprette de valgfri kilder (XposedOrNot, Shadowserver, HIBP, GitHub CLI). BED MIG ALDRIG om at indsætte API-nøgler i chatten — lad mig køre uv run python scripts/onboard.py lokalt og bekræft bagefter med uv run python scripts/onboard.py --check.`,
          },
          chatgpt: {
            title: "ChatGPT / Codex",
            note: "Brug Codex til at køre direkte lokalt — eller brug ChatGPT Plus til at generere din config/watchlist.yaml og tolke dine fund.",
            prompt: `Hjælp mig med at tage open-source repoet https://github.com/srosenlund/sr-ai-sec-public i brug lokalt på min egen maskine.
1. Stil mig spørgsmål så du kan lave en komplet config/watchlist.yaml til min person, mine selskaber, mine egne domæner, mine e-mails og min tech stack (ingen passwords eller API-nøgler).
2. Giv mig de præcise terminal-kommandoer til macOS/Linux for at klone repoet, installere med uv og starte http://127.0.0.1:8787/ på de 20+ gratis nul-nøgle feeds.
3. Guid mig bagefter gennem de valgfri sign-up kilder (XposedOrNot DNS-verifikation, Shadowserver, HIBP, GitHub CLI) via uv run python scripts/onboard.py og scripts/onboard.py --check (jeg må aldrig indsætte API-nøgler her i chatten).
4. Fortæl mig hvilke 3 ting jeg skal tjekke først i konsollens faner: Infected Machines, Findings & Triage og SMB Scorecard.`,
          },
          cli: {
            title: "CLI (3 kommandoer)",
            note: "Kræver kun Python 3.12–3.14 og uv. Alle kerne-feeds fungerer uden API-nøgler. Første fulde scan tager typisk 1–3 min. med fremdriftslinjer.",
            prompt: `git clone https://github.com/srosenlund/sr-ai-sec-public.git
cd sr-ai-sec-public
cp config/watchlist.example.yaml config/watchlist.yaml
# Redigér config/watchlist.yaml med dit navn, selskaber, domæner & mails
uv run python scripts/serve_ui.py`,
          },
        },
      },
      pillars: {
        title: "Indblik i dine 3 søjler",
        sub: "Én samlet entitetsgraf kobler din person, dine selskaber og dine domæner/netværk sammen.",
        p1badge: "Søjle 1",
        p1t: "Din person",
        p1items: [
          "Datalæk (XposedOrNot + Have I Been Pwned katalog)",
          "Infostealer-eksponering på mail & IP (Hudson Rock Cavalier)",
          "Brugernavns-footprint på tværs af 150+ sites (maigret)",
          "Lækkede commit-emails i offentlige GitHub-commits (maskeret)",
          "Gravatar- og OpenPGP-eksponering",
        ],
        p2badge: "Søjle 2",
        p2t: "Dine selskaber",
        p2items: [
          "Ransomware leak sites overvåget på selskabsnavne (ransomware.live)",
          "GitHub secret scanning, branch protection & CI-pinning",
          "SBOM / dependency-CVE'er direkte mod lokale lockfiles (OSV.dev)",
          "Entra ID / M365 tenant & DNS TXT SaaS-kortlægning",
          "12-kontrol CIS IG1 / NIS2 / Cyberforsikring Scorecard (PDF)",
        ],
        p3badge: "Søjle 3",
        p3t: "Dine domæner & netværk",
        p3items: [
          "Multi-kilde subdomæne-discovery (crt.sh, HackerTarget, DoH)",
          "Dyb web-, JS-bundle-, API-rute- & .js.map-scanning",
          "DMARC, SPF, DKIM-nøglelængde, MTA-STS, TLS, HSTS, CSP & CORS",
          "dnstwist typosquatting & phishing-blocklists",
          "Darkweb-bro til inficerede IP'er & lokal macOS-hærdning",
        ],
      },
      darkweb: {
        title: "Darkweb-broen til \"Infected Machines\"",
        sub: "Se om medarbejder-PC'er, e-mails eller jeres kontor-/hjemme-IP er ramt af infostealers eller snakker med kendte botnet-C2-servere — uden tunge agenter.",
        n1t: "Infostealer-eksponering",
        n1p: "Hudson Rock Cavalier (domæne + mail + netværks-IP), Telegram t.me/s/ previews & valgfri HIBP Stealer Logs.",
        n2t: "Botnet & netværks-IP'er",
        n2p: "abuse.ch Feodo Tracker, Spamhaus DROP, Emerging Threats, CINS Army og valgfri Shadowserver daglige rapporter.",
        n3t: "Lokal maskine & sockets",
        n3p: "Read-only macOS-tjek af FileVault, Firewall, Gatekeeper, SIP, XProtect, LaunchAgents og aktive udgående C2-sockets.",
        ethicsTitle: "Streng dataminimering & etik: ",
        ethicsBody: "App'en henter og gemmer aldrig stjålne kodeord, cookies eller rå stealer-logs. Kun maskerede uddrag, tællinger, malware-familie, OS og dato bevares. Brug udelukkende konsollen på egne eller godkendte aktiver.",
      },
      sources: {
        title: "Kilder & open-source repos",
        sub: "Alle moduler er bygget på verificerede offentlige feeds og open-source sikkerhedsværktøjer. Filtrér efter kategori eller søg.",
        catAll: "Alle",
        catThreats: "Trusler & CVE'er",
        catSurface: "Overflade & Mail",
        catDarkweb: "Darkweb & Breaches",
        catSupply: "Supply Chain & Endpoint",
        searchPh: "Søg i kilder…",
        colSource: "Kilde / repo",
        colCategory: "Kategori",
        colWhat: "Hvad den opdager",
        colAccess: "Adgang",
        free: "Gratis · nul nøgle",
        optionalKey: "Gratis · valgfri nøgle",
      },
      console: {
        title: "Indflyvning i konsollens 8 visninger",
        sub: "Et mørkt, skarpt SOC-layout bygget uden eksterne frameworks — med indbygget støjfilter og evidens-gatet MITRE ATT&CK.",
        contextTitle: "\"Hvor i dit univers?\" kontekstboks",
        contextBody: "I stedet for blindt at råbe over en CVE på din watchlist, krydstjekker konsollen dine live hosts og lokale repos. Hvis 0 af dine live sider kører teknologien, nedjusteres fundet automatisk til lav prioritet.",
        noiseTitle: "Støjfilter & evidens-gatet MITRE ATT&CK",
        noiseBody: "Parkerede lookalikes uden MX, info-statuslinjer og medium/lav pakke-støj får aldrig falske MITRE-tags. Med ét klik kan du undertrykke verificerede false positives med en automatisk review-dato.",
        views: [
          { t: "Overview", p: "4 KPI-kort, risikoscore pr. entitet, daglige trends og top-remediations sorteret efter effekt." },
          { t: "Findings & Triage", p: "Samlet liste med \"Hvor i dit univers?\"-boks, evidens, verifikationskommandoer og falsk-positiv filter." },
          { t: "Infected Machines", p: "Darkweb-broen: Hudson Rock IP/domæne/mail, Feodo/DROP/ET/CINS C2-hits og lokal macOS-posture." },
          { t: "Domains & Surface", p: "Multi-kilde subdomæner, header-matrix (HSTS/CSP/XFO/XCTO/RP), DKIM/TLS/CORS og dyb JS/API-crawl." },
          { t: "Lookalikes & Reputation", p: "dnstwist typosquats (med aktiv MX-markering), ipsum IP-reputation og Phishing.Database-tjek." },
          { t: "Threats & GitHub", p: "CISA KEV, pocindex PoCs, EPSS, SSVC, 6 nordiske/EU-CERT'er, FM CyberSecurity, ransomware og GitHub posture." },
          { t: "Identity & Breaches", p: "XposedOrNot, HIBP katalog, Entra ID tenant-kortlægning, DNS TXT SaaS og maigret-footprint." },
          { t: "SMB Scorecard", p: "12 CIS IG1 / NIS2 / Cyberforsikring-kontroller, 1-sides printbar PDF og OSV.dev SBOM CVE-tabel." },
        ],
      },
      footer: {
        note: "100 % lokal · MIT-licens · Kun defensive opslag på egne aktiver",
      },
    },
    en: {
      nav: {
        setup: "Get started",
        pillars: "3 pillars",
        darkweb: "Darkweb & C2",
        screenshots: "Screenshots",
        sources: "Sources",
        console: "Console",
      },
      onboard: {
        title: "Optional sign-up & API-key onboarding",
        sub: "Every core feed works with zero keys. Never paste API keys into an AI chat — use the local wizard to save them safely into .env (chmod 600, gitignored).",
        foot: "Verify configured keys without printing secret values: uv run python scripts/onboard.py --check",
        cards: [
          { name: "XposedOrNot Domain", badge: "Free · DNS TXT", env: "XPOSEDORNOT_API_KEY", desc: "Verified domain breaches & masked exposed addresses.", url: "https://xposedornot.com/domain", cta: "Sign up & verify domain ↗" },
          { name: "Shadowserver", badge: "Free · application", env: "SHADOWSERVER_API_KEY", desc: "Daily botnet, sinkhole & compromised-website reports.", url: "https://www.shadowserver.org/what-we-do/network-reporting/get-reports/", cta: "Apply for free reports ↗" },
          { name: "Have I Been Pwned", badge: "Paid · Pwned 1+", env: "HIBP_API_KEY", desc: "Per-email breaches, pastes & stealer-log checks.", url: "https://haveibeenpwned.com/API/Key", cta: "Get API key ↗" },
          { name: "GitHub Posture", badge: "Free · gh CLI", env: "SRSEC_GH_OWNERS", desc: "Gitleaks, secret scanning & CI pinning on public repos.", url: "https://cli.github.com/", cta: "Set up gh auth login ↗" },
        ],
      },
      shots: {
        badge: "Demo data · Fictional Danish SMB (NordicSafe ApS / Maja Lindholm)",
        title: "See the console in action",
        sub: "Real 1024×640 screenshots from the local Falcon-inspired UI running a 100% fictional demo profile — click a tab to explore each view.",
        openFull: "Open full size ↗",
        tOverview: "Overview",
        tFindings: "Findings & context",
        tInfected: "Infected Machines",
        tSurface: "Domains & Deep Scan",
        tScorecard: "SMB Scorecard",
        tSbom: "SBOM / OSV.dev",
        items: {
          overview: { t: "Overview", d: "Unified risk scores per entity (person, company, domains, email), 4 balanced KPI cards, and a 14-day trend curve." },
          findings: { t: "Findings & \"Where in your universe?\"", d: "Nginx CVE-2026-123007 is automatically flagged as watchlist-only noise (0 of 3 live hosts) and downgraded to Low with clear reasoning." },
          infected: { t: "Infected Machines (Darkweb bridge)", d: "Hudson Rock Cavalier across domains, emails, and office IP plus Feodo C2, Spamhaus DROP, Emerging Threats, CINS Army, and local macOS posture." },
          surface: { t: "Domains & Deep Scan", d: "Domain & header matrix (HSTS/CSP/XFO/XCTO/RP), subdomain discovery, and deep JS/API/sourcemap crawling." },
          scorecard: { t: "SMB Scorecard (CIS IG1 / NIS2)", d: "12-control compliance matrix mapped to CIS Controls IG1, NIS2 Art. 21, and Cyber Insurance with printable 1-page PDF." },
          scorecard_sbom: { t: "SBOM / Dependency CVEs (OSV.dev)", d: "Exact vulnerability matches against package-lock.json and uv.lock with concrete fixed versions." },
        },
      },
      hero: {
        eyebrow: "Open-source blueprint · 100% local · MIT",
        title: "Your own local AI security console in 5 minutes",
        lead: "Infostealers, SaaS breaches, phishing lookalikes, and AI-accelerated CVEs are exploding — yet most founders and SMBs still fly blind. This open-source repo lets you run a local security console on your own machine using Claude or ChatGPT.",
        ctaPrimary: "Set it up with Claude / ChatGPT",
        ctaSecondary: "View source on GitHub",
        statSources: "Free threat feeds & open-source repos",
        statViews: "Falcon-inspired SOC views",
        statControls: "CIS IG1 · NIS2 · Cyber Insurance controls",
        statCreds: "Stolen passwords stored or sent to the cloud",
      },
      why: {
        title: "Why this matters right now",
        sub: "The threat landscape for founders and SMBs has shifted dramatically.",
        c1t: "AI makes exploitation cheaper and faster",
        c1p: "The gap from CVE disclosure to public PoC and automated agent frameworks is now hours instead of weeks — every public domain is scanned continuously.",
        c2t: "Infostealers hit real employee laptops",
        c2p: "One compromised machine leaks browser cookies, SaaS logins, and VPN sessions straight to darkweb markets and Telegram — often before traditional AV reacts.",
        c3t: "SMBs drown in blind spots & noise",
        c3p: "Forgotten subdomains, public sourcemaps, weak DMARC, outdated npm/PyPI dependencies, and active lookalike domains are far more common entry points than zero-days.",
      },
      setup: {
        title: "Get started with Claude, ChatGPT, or CLI",
        sub: "Copy the prompt below. Your AI assistant interviews you about your person, companies, and domains, writes your gitignored watchlist, and launches the console on 127.0.0.1.",
        copy: "Copy prompt",
        copied: "Copied!",
        s1t: "Clone & create local watchlist",
        s1p: "config/watchlist.yaml and .env are gitignored so your domains, emails, and API keys are never pushed to GitHub.",
        s2t: "Start the console locally",
        s2p: "Binds strictly to http://127.0.0.1:8787/ with a built-in 6-hour autonomous scheduler and zero cloud storage. The first full scan typically takes 1–3 minutes with live progress.",
        s3t: "Triage with real context",
        s3p: "Every finding shows exactly where in your universe it applies — separating live exposure from noise.",
        tabs: {
          claude: {
            title: "Claude Code / Desktop",
            note: "Tip: Open the cloned folder in Claude Code — Claude automatically reads CLAUDE.md and follows the safe onboarding flow.",
            prompt: `Clone https://github.com/srosenlund/sr-ai-sec-public.git and read CLAUDE.md.
Briefly interview me about:
1. My full name and optional public handle
2. My company name(s) and aliases
3. My owned domains (strictly domains I own)
4. My email addresses
5. The tech stack we actually run in production

Then create config/watchlist.yaml (gitignored), run uv sync --group dev, and start the console locally with uv run python scripts/serve_ui.py (all 20+ core feeds need zero keys).
Once the first scan finishes:
- Walk me through my top 5 findings in plain English — clearly separating confirmed live risks from watchlist-only noise.
- Then run uv run python scripts/onboard.py --list-providers and guide me through optional sign-up providers (XposedOrNot, Shadowserver, HIBP, GitHub CLI). NEVER ask me to paste API keys into the chat — tell me to run uv run python scripts/onboard.py locally and verify with uv run python scripts/onboard.py --check.`,
          },
          chatgpt: {
            title: "ChatGPT / Codex",
            note: "Use Codex to execute locally — or ChatGPT Plus to generate your config/watchlist.yaml and interpret your results.",
            prompt: `Help me run the open-source repo https://github.com/srosenlund/sr-ai-sec-public locally on my own machine.
1. Ask me the questions needed to build a clean config/watchlist.yaml for my person, companies, owned domains, emails, and tech stack (no passwords or API keys).
2. Give me the exact macOS/Linux commands to clone the repo, install dependencies with uv, and launch http://127.0.0.1:8787/ on the 20+ free zero-key feeds.
3. Then guide me through optional sign-up providers (XposedOrNot DNS verification, Shadowserver, HIBP, GitHub CLI) using uv run python scripts/onboard.py and scripts/onboard.py --check (never ask me to paste API keys into this chat).
4. Explain the top 3 things I should check first across Infected Machines, Findings & Triage, and SMB Scorecard.`,
          },
          cli: {
            title: "CLI (3 commands)",
            note: "Requires only Python 3.12–3.14 and uv. Every core feed works with zero API keys. The first full scan typically takes 1–3 min. with live progress.",
            prompt: `git clone https://github.com/srosenlund/sr-ai-sec-public.git
cd sr-ai-sec-public
cp config/watchlist.example.yaml config/watchlist.yaml
# Edit config/watchlist.yaml with your name, companies, domains & emails
uv run python scripts/serve_ui.py`,
          },
        },
      },
      pillars: {
        title: "Visibility across 3 pillars",
        sub: "One unified entity graph links your person, companies, and domains/network.",
        p1badge: "Pillar 1",
        p1t: "Your person",
        p1items: [
          "Breach exposure (XposedOrNot + Have I Been Pwned catalog)",
          "Infostealer exposure by email & IP (Hudson Rock Cavalier)",
          "Username footprint across 150+ sites (maigret)",
          "Masked commit emails leaked in public GitHub repos",
          "Gravatar & OpenPGP presence checks",
        ],
        p2badge: "Pillar 2",
        p2t: "Your companies",
        p2items: [
          "Ransomware leak sites monitored by brand name (ransomware.live)",
          "GitHub secret scanning, branch protection & CI action pinning",
          "SBOM / dependency CVEs against real local lockfiles (OSV.dev)",
          "Entra ID / M365 tenant & DNS TXT SaaS footprint mapping",
          "12-control CIS IG1 / NIS2 / Cyber Insurance Scorecard (PDF)",
        ],
        p3badge: "Pillar 3",
        p3t: "Your domains & network",
        p3items: [
          "Multi-source subdomain discovery (crt.sh, HackerTarget, DoH)",
          "Deep web, JS bundle, API route & .js.map crawling",
          "DMARC, SPF, DKIM key length, MTA-STS, TLS, HSTS, CSP & CORS",
          "dnstwist typosquatting & phishing blocklists",
          "Darkweb bridge for infected IPs & read-only macOS hardening",
        ],
      },
      darkweb: {
        title: "The Darkweb bridge to \"Infected Machines\"",
        sub: "Check whether employee laptops, emails, or your office/home IP appear in infostealer logs or talk to known botnet C2 servers — with zero endpoint agents.",
        n1t: "Infostealer exposure",
        n1p: "Hudson Rock Cavalier (domain + email + network IP), Telegram t.me/s/ previews & optional HIBP Stealer Logs.",
        n2t: "Botnet & network IPs",
        n2p: "abuse.ch Feodo Tracker, Spamhaus DROP, Emerging Threats, CINS Army, and optional Shadowserver daily reports.",
        n3t: "Local host & sockets",
        n3p: "Read-only macOS posture for FileVault, Firewall, Gatekeeper, SIP, XProtect, LaunchAgents, and outbound C2 sockets.",
        ethicsTitle: "Strict data minimization & ethics: ",
        ethicsBody: "The app never downloads or stores stolen passwords, cookies, or raw stealer logs. Only masked excerpts, counts, malware families, OS, and dates are kept. Only scan assets you own or are authorized to assess.",
      },
      sources: {
        title: "Sources & open-source repos",
        sub: "Every module is built on verified public feeds and open-source security projects. Filter by category or search.",
        catAll: "All",
        catThreats: "Threats & CVEs",
        catSurface: "Surface & Mail",
        catDarkweb: "Darkweb & Breaches",
        catSupply: "Supply Chain & Endpoint",
        searchPh: "Search sources…",
        colSource: "Source / repo",
        colCategory: "Category",
        colWhat: "What it detects",
        colAccess: "Access",
        free: "Free · no key",
        optionalKey: "Free · optional key",
      },
      console: {
        title: "Tour the 8 console views",
        sub: "A sharp dark SOC layout built with zero external frameworks — with noise filtering and evidence-gated MITRE ATT&CK.",
        contextTitle: "\"Where in your universe?\" context box",
        contextBody: "Instead of crying wolf over a CVE listed on your watchlist, the console cross-checks live hosts and local repos. If 0 live assets run that tech, the alert is automatically downgraded.",
        noiseTitle: "Noise filter & evidence-gated MITRE ATT&CK",
        noiseBody: "Parked lookalikes without MX, status-only info lines, and medium/low package noise never emit misleading MITRE tags. One click suppresses verified false positives with a review date.",
        views: [
          { t: "Overview", p: "4 KPI cards, entity risk scores, daily trend curves, and top remediations ranked by impact." },
          { t: "Findings & Triage", p: "Actionable queue with \"Where in your universe?\" box, evidence, verify commands, and suppressions." },
          { t: "Infected Machines", p: "Darkweb bridge: Hudson Rock IP/domain/email, Feodo/DROP/ET/CINS C2 hits, and local macOS posture." },
          { t: "Domains & Surface", p: "Multi-source subdomains, single-line header matrix (HSTS/CSP/XFO/XCTO/RP), DKIM/TLS/CORS & JS crawl." },
          { t: "Lookalikes & Reputation", p: "dnstwist typosquats (MX-flagged), ipsum IP reputation, and Phishing.Database checks." },
          { t: "Threats & GitHub", p: "CISA KEV, pocindex PoCs, EPSS, SSVC, 6 Nordic/EU CERTs, FM CyberSecurity, ransomware, and GitHub posture." },
          { t: "Identity & Breaches", p: "XposedOrNot, HIBP catalog, Entra ID tenant discovery, DNS TXT SaaS, and maigret footprint." },
          { t: "SMB Scorecard", p: "12 CIS IG1 / NIS2 / Cyber Insurance controls, 1-page printable PDF & OSV.dev SBOM CVE table." },
        ],
      },
      footer: {
        note: "100% local · MIT License · Defensive lookups on owned assets only",
      },
    },
  };

  const SOURCES = [
    { name: "pocindex", url: "https://pocindex.io/", cat: "threats", key: false, da: "Nye offentlige CVE PoCs koblet med CVSS & EPSS", en: "Newly landed public CVE PoCs enriched with CVSS & EPSS" },
    { name: "CISA KEV", url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", cat: "threats", key: false, da: "Aktivt udnyttede sårbarheder i det vilde", en: "Actively exploited vulnerabilities in the wild" },
    { name: "FIRST EPSS", url: "https://www.first.org/epss/", cat: "threats", key: false, da: "Sandsynlighed for udnyttelse de næste 30 dage", en: "30-day exploitation probability scoring" },
    { name: "kev-ssvc-decisions", url: "https://github.com/jvcr/kev-ssvc-decisions", cat: "threats", key: false, da: "SSVC-beslutningstræ (Act / Attend / Track)", en: "SSVC prioritization decisions (Act / Attend / Track)" },
    { name: "SAMSIK / DKCERT / CERT-EU", url: "https://cert.europa.eu/publications/security-advisories/", cat: "threats", key: false, da: "Danske & europæiske advisories matchet mod din stack", en: "Danish & EU security advisories matched to your stack" },
    { name: "NSM Norway", url: "https://nsm.no/rss/sarbarhetsvarsler-fra-nsm", cat: "threats", key: false, da: "Norske sårbarhedsvarsler (RSS) deduplikeret på CVE", en: "Norwegian vulnerability advisories (RSS) deduplicated by CVE" },
    { name: "CERT-SE", url: "https://www.cert.se/feed/rss.xml", cat: "threats", key: false, da: "Svenske sikkerhedsvarsler (RSS) matchet mod din stack", en: "Swedish security advisories (RSS) matched to your stack" },
    { name: "NCSC-FI", url: "https://www.kyberturvallisuuskeskus.fi/feed/rss/en", cat: "threats", key: false, da: "Finske cyber-advisories på engelsk (RSS)", en: "Finnish cyber advisories in English (RSS)" },
    { name: "FM CyberSecurity Scandinavia CSV", url: "https://fmcybersecurity.com/data/attacks/scandinavia-en.csv", cat: "threats", key: false, da: "DK/NO/SE cyberhændelser (CC BY 4.0) matchet mod watchlist", en: "DK/NO/SE cyber incidents (CC BY 4.0) matched to watchlist" },
    { name: "BLOO CVR API", url: "https://bloo.dk/", cat: "surface", key: false, da: "Offentlig dansk CVR-berigelse (tredjepartsspejl af Erhvervsstyrelsen)", en: "Public Danish CVR enrichment (third-party registry mirror)" },
    { name: "dhd.dk .dk DNS History", url: "https://www.dhd.dk/", cat: "surface", key: false, da: "Historiske .dk DNS/mail-scans & regressionsdetektion (tredjepart)", en: "Historical .dk DNS/mail scans & regression detection (third-party)" },
    { name: "ransomware.live", url: "https://www.ransomware.live/", cat: "darkweb", key: false, da: "Offentlige ransomware leak sites matchet mod selskabsnavne", en: "Ransomware leak sites matched against company names" },
    { name: "Hudson Rock Cavalier", url: "https://www.hudsonrock.com/free-tools", cat: "darkweb", key: false, da: "Infostealer-eksponering for domæner, mails og netværks-IP'er", en: "Infostealer exposure for domains, emails & network IPs" },
    { name: "XposedOrNot", url: "https://xposedornot.com/", cat: "darkweb", key: true, da: "E-mail- & domæne-datalæk (nøgle kun til verificerede domæner)", en: "Email & domain breach exposure (key only for verified domains)" },
    { name: "Have I Been Pwned", url: "https://haveibeenpwned.com/", cat: "darkweb", key: true, da: "Offentligt breach-katalog + valgfri konto-/stealer-log tjek", en: "Public breach catalog + optional account & stealer-log checks" },
    { name: "Telegram t.me/s/ previews", url: "https://github.com/fastfire/deepdarkCTI", cat: "darkweb", key: false, da: "Login-fri offentlige previews (kun maskerede uddrag)", en: "Login-free public previews (masked excerpts only)" },
    { name: "abuse.ch Feodo Tracker", url: "https://feodotracker.abuse.ch/", cat: "darkweb", key: false, da: "Aktive botnet C2-server IP-lister", en: "Active botnet C2 server IP blocklists" },
    { name: "Spamhaus DROP", url: "https://www.spamhaus.org/drop/", cat: "darkweb", key: false, da: "Kaprede/ondartede CIDR-netblokke", en: "Hijacked/malicious CIDR netblocks" },
    { name: "Emerging Threats", url: "https://rules.emergingthreats.net/", cat: "darkweb", key: false, da: "Kompromitterede IP-adresser", en: "Compromised IP blocklists" },
    { name: "CINS Army", url: "https://cinsscore.com/", cat: "darkweb", key: false, da: "Kendte skadelige kilde-IP'er", en: "Known malicious source IPs" },
    { name: "Shadowserver", url: "https://www.shadowserver.org/", cat: "darkweb", key: true, da: "Gratis daglige botnet-/sinkhole-rapporter for egne domæner", en: "Free daily botnet/sinkhole reports for owned domains" },
    { name: "elceef/dnstwist", url: "https://github.com/elceef/dnstwist", cat: "surface", key: false, da: "Typosquatting / lookalike-domæner med MX-tjek", en: "Typosquatting / lookalike domains with MX checks" },
    { name: "domainaware/checkdmarc", url: "https://github.com/domainaware/checkdmarc", cat: "surface", key: false, da: "SPF, DMARC, MTA-STS, TLS-RPT & BIMI mail-audit", en: "SPF, DMARC, MTA-STS, TLS-RPT & BIMI mail audit" },
    { name: "stamparm/ipsum", url: "https://github.com/stamparm/ipsum", cat: "surface", key: false, da: "Daglig aggregat af ondsindede IP'er på tværs af blacklists", en: "Daily aggregate of malicious IPs across blacklists" },
    { name: "Phishing.Database", url: "https://github.com/Phishing-Database/Phishing.Database", cat: "surface", key: false, da: "Verificerede aktive phishing-domæner og -IP'er", en: "Verified active phishing domains and IPs" },
    { name: "crt.sh + DoH + deep_scan", url: "https://crt.sh/", cat: "surface", key: false, da: "Subdomæner, JS/API-ruter, .js.map, DKIM, TLS, CSP & CORS", en: "Subdomains, JS/API routes, .js.map, DKIM, TLS, CSP & CORS" },
    { name: "soxoj/maigret", url: "https://github.com/soxoj/maigret", cat: "surface", key: false, da: "Offentligt brugernavns-footprint på tværs af 150+ sites", en: "Public username footprint across 150+ sites" },
    { name: "OSV.dev API", url: "https://osv.dev/", cat: "supply", key: false, da: "Eksakte CVE'er i package-lock.json, uv.lock & requirements.txt", en: "Exact CVEs in package-lock.json, uv.lock & requirements.txt" },
    { name: "GitHub CLI + gitleaks", url: "https://github.com/gitleaks/gitleaks", cat: "supply", key: true, da: "Secret leaks, secret scanning status & upinnede CI Actions", en: "Secret leaks, secret scanning status & unpinned CI Actions" },
    { name: "Local macOS Posture", url: "https://support.apple.com/guide/security/welcome/web", cat: "supply", key: false, da: "FileVault, Firewall, Gatekeeper, SIP, LaunchAgents & C2-sockets", en: "FileVault, Firewall, Gatekeeper, SIP, LaunchAgents & C2 sockets" },
  ];

  const CAT_LABEL = {
    da: { threats: "Trusler & CVE'er", surface: "Overflade & Mail", darkweb: "Darkweb & Breaches", supply: "Supply Chain & Endpoint" },
    en: { threats: "Threats & CVEs", surface: "Surface & Mail", darkweb: "Darkweb & Breaches", supply: "Supply Chain & Endpoint" },
  };

  let lang = (navigator.language || "en").toLowerCase().startsWith("da") ? "da" : "en";
  let setupTab = "claude";
  let shotTab = "overview";
  let sourceCat = "all";
  let sourceQuery = "";

  function esc(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function getPath(obj, path) {
    return path.split(".").reduce((acc, k) => (acc && acc[k] !== undefined ? acc[k] : undefined), obj);
  }

  function renderI18n() {
    const tr = I18N[lang];
    document.documentElement.lang = lang;
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const val = getPath(tr, el.getAttribute("data-i18n"));
      if (typeof val === "string") el.textContent = val;
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
      const val = getPath(tr, el.getAttribute("data-i18n-placeholder"));
      if (typeof val === "string") el.setAttribute("placeholder", val);
    });
    document.querySelectorAll(".lang-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-lang") === lang);
    });

    const fillList = (id, items) => {
      const el = document.getElementById(id);
      if (el) el.innerHTML = items.map((s) => `<li>${esc(s)}</li>`).join("");
    };
    fillList("pillar-person-list", tr.pillars.p1items);
    fillList("pillar-company-list", tr.pillars.p2items);
    fillList("pillar-domain-list", tr.pillars.p3items);

    const viewsEl = document.getElementById("console-views-grid");
    if (viewsEl) {
      viewsEl.innerHTML = tr.console.views
        .map((v) => `<div class="view-card"><h4>${esc(v.t)}</h4><p>${esc(v.p)}</p></div>`)
        .join("");
    }

    const onboardEl = document.getElementById("onboard-grid");
    if (onboardEl && tr.onboard && tr.onboard.cards) {
      onboardEl.innerHTML = tr.onboard.cards
        .map((c) => `<div class="onboard-card"><span class="pill pill-cyan">${esc(c.badge)}</span><h4>${esc(c.name)}</h4><p>${esc(c.desc)}</p><code style="font-size:11px;color:var(--muted)">${esc(c.env)}</code><a href="${esc(c.url)}" target="_blank" rel="noopener noreferrer" style="font-size:12px;font-weight:600">${esc(c.cta)}</a></div>`)
        .join("");
    }

    renderSetupPanel();
    renderShotPanel();
    renderSources();
  }

  function renderShotPanel() {
    const tr = I18N[lang].shots;
    const item = tr.items[shotTab] || tr.items.overview;
    const src = `./assets/${shotTab}.png`;
    const imgEl = document.getElementById("shot-img");
    const linkEl = document.getElementById("shot-img-link");
    const fullEl = document.getElementById("shot-full-link");
    const tEl = document.getElementById("shot-cap-title");
    const dEl = document.getElementById("shot-cap-desc");
    if (imgEl) {
      imgEl.setAttribute("src", src);
      imgEl.setAttribute("alt", item.t);
    }
    if (linkEl) linkEl.setAttribute("href", src);
    if (fullEl) fullEl.setAttribute("href", src);
    if (tEl) tEl.textContent = item.t + " —";
    if (dEl) dEl.textContent = item.d;
    document.querySelectorAll("[data-shot]").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-shot") === shotTab);
    });
  }

  function renderSetupPanel() {
    const tr = I18N[lang].setup;
    const item = tr.tabs[setupTab] || tr.tabs.claude;
    const titleEl = document.getElementById("setup-panel-title");
    const codeEl = document.getElementById("setup-prompt-code");
    const noteEl = document.getElementById("setup-panel-note");
    const copyBtn = document.getElementById("btn-copy-prompt");
    if (titleEl) titleEl.textContent = item.title;
    if (codeEl) codeEl.textContent = item.prompt;
    if (noteEl) noteEl.textContent = item.note;
    if (copyBtn && !copyBtn.classList.contains("copied")) copyBtn.textContent = tr.copy;
    document.querySelectorAll("[data-setup-tab]").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-setup-tab") === setupTab);
    });
  }

  function renderSources() {
    const tbody = document.getElementById("sources-tbody");
    if (!tbody) return;
    const tr = I18N[lang].sources;
    const q = sourceQuery.trim().toLowerCase();
    const rows = SOURCES.filter((s) => {
      if (sourceCat !== "all" && s.cat !== sourceCat) return false;
      if (!q) return true;
      return (s.name + " " + s.da + " " + s.en + " " + s.cat).toLowerCase().includes(q);
    });
    tbody.innerHTML = rows.map((s) => `
      <tr>
        <td><a href="${esc(s.url)}" target="_blank" rel="noopener noreferrer"><strong>${esc(s.name)}</strong></a></td>
        <td><span class="pill ${s.cat === "darkweb" ? "pill-crit" : s.cat === "supply" ? "pill-warn" : s.cat === "threats" ? "pill-cyan" : "pill-ok"}">${esc(CAT_LABEL[lang][s.cat])}</span></td>
        <td>${esc(lang === "da" ? s.da : s.en)}</td>
        <td><span class="pill ${s.key ? "pill-warn" : "pill-ok"}">${esc(s.key ? tr.optionalKey : tr.free)}</span></td>
      </tr>
    `).join("") || `<tr><td colspan="4" style="color:var(--muted)">—</td></tr>`;
  }

  document.querySelectorAll(".lang-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      lang = btn.getAttribute("data-lang") === "da" ? "da" : "en";
      renderI18n();
    });
  });

  document.querySelectorAll("[data-setup-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      setupTab = btn.getAttribute("data-setup-tab") || "claude";
      renderSetupPanel();
    });
  });

  document.querySelectorAll("[data-shot]").forEach((btn) => {
    btn.addEventListener("click", () => {
      shotTab = btn.getAttribute("data-shot") || "overview";
      renderShotPanel();
    });
  });

  const copyBtn = document.getElementById("btn-copy-prompt");
  if (copyBtn) {
    copyBtn.addEventListener("click", () => {
      const text = (document.getElementById("setup-prompt-code") || {}).textContent || "";
      if (!text) return;
      navigator.clipboard.writeText(text).then(() => {
        copyBtn.classList.add("copied");
        copyBtn.textContent = I18N[lang].setup.copied;
        setTimeout(() => {
          copyBtn.classList.remove("copied");
          copyBtn.textContent = I18N[lang].setup.copy;
        }, 1800);
      }).catch(() => {});
    });
  }

  document.querySelectorAll("#source-filters .chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      sourceCat = chip.getAttribute("data-cat") || "all";
      document.querySelectorAll("#source-filters .chip").forEach((c) => {
        c.classList.toggle("active", c.getAttribute("data-cat") === sourceCat);
      });
      renderSources();
    });
  });

  const searchEl = document.getElementById("source-search");
  if (searchEl) {
    searchEl.addEventListener("input", () => {
      sourceQuery = searchEl.value || "";
      renderSources();
    });
  }

  renderI18n();
})();
