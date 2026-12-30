(function () {
  "use strict";

  const I18N = {
    da: {
      appSub: "CTI & Angrebsflade",
      scanNow: "Opdatér nu",
      scanning: "Scanner…",
      exportHtml: "Eksportér HTML",
      quickScan: "Ny scanning",
      quickScanTitle: "Hurtig selskabsscanning",
      quickScanDesc: "Opretter en isoleret ad-hoc profil under out/profiles/ og starter en passiv scanning.",
      companyName: "Selskabsnavn",
      primaryDomain: "Primært domæne",
      techStackOpt: "Tech stack (valgfri, komma-separeret)",
      extraHostsOpt: "Ekstra hosts (valgfri, komma-separeret)",
      cancel: "Annullér",
      createAndScan: "Opret & scan",
      createOnly: "Opret profil",
      themeLight: "Lyst tema",
      themeDark: "Mørkt tema",
      modeLive: "Lokal server",
      modeStandalone: "Offline-rapport",
      generated: "Genereret",
      windowDays: "vindue",
      days: "dage",
      exampleProfile: "eksempel",
      adhocProfile: "ad-hoc",
      noDigestTitle: "Ingen cached scanning for denne profil endnu",
      noDigestDesc: "Kør en scanning for at hente aktuelle feeds, angrebsflade og korrelerede fund.",
      scanFailed: "Scanning fejlede",
      scanDone: "Scanning færdig",
      copied: "Kopieret til udklipsholder",
      copyFix: "Kopiér tjekliste",
      showChecklist: "Vis tjekliste / kommando",
      emptyValue: "—",
      yes: "ja",
      no: "nej",
      tabs: {
        overview: "Overblik",
        findings: "Fund & Triage",
        infected: "Inficerede maskiner",
        surface: "Domæner & Overflade",
        lookalikes: "Lookalikes & Reputation",
        threats: "Trusler & GitHub",
        identity: "Identitet & Breaches",
        scorecard: "SMB-scorecard",
      },
      infected: {
        kpiStealers: "Infostealer-træf",
        kpiStealersSub: "Hudson Rock domæne / mail / IP",
        kpiC2: "Netværks- & C2-træf",
        kpiC2Sub: "Feodo · DROP · ET · CINS",
        kpiEndpoint: "Lokal endpoint-posture",
        kpiEndpointSub: "macOS kontroller & sockets",
        kpiDarkweb: "Darkweb- & sinkhole-signaler",
        kpiDarkwebSub: "Telegram · HIBP · Shadowserver",
        ipBridgeTitle: "Netværks- & WAN-IP darkweb-bro",
        ipBridgeSub: "Kontor-/hjemme-/VPN-IP'er krydstjekket mod Hudson Rock & C2-feeds",
        colIp: "IP-adresse",
        colRole: "Kilde / rolle",
        colExposed: "Infostealer",
        colFamilies: "Familier",
        colLastSeen: "Senest set",
        colC2Feeds: "C2 / botnet-feeds",
        noNetworkIps: "Ingen offentlige netværks-IP'er tjekket endnu (tilføj network_ips eller slå detect_wan_ip til).",
        hrMatrixTitle: "Hudson Rock Cavalier — inficerede maskiner",
        colTarget: "Domæne / e-mail",
        colEmployees: "Ansatte",
        colUsers: "Brugere",
        colThirdParty: "Tredjepart",
        colStealers: "Stealer-logs",
        endpointTitle: "Lokal arbejdsstation & aktive udgående sockets",
        endpointUnsupported: "Lokal endpoint-posture kører kun på macOS.",
        ctrlFilevault: "FileVault disk-kryptering",
        ctrlFirewall: "Application Firewall",
        ctrlGatekeeper: "Gatekeeper",
        ctrlSip: "System Integrity Protection",
        xprotectLabel: "XProtect",
        launchAgentsLabel: "LaunchAgents tjekket",
        suspiciousLabel: "Mistænkelige",
        outboundLabel: "Offentlige udgående IP'er tjekket",
        flaggedLabel: "Flaggede C2-sockets",
        cleanPersistence: "Ingen mistænkelige LaunchAgents fundet.",
        cleanSockets: "Ingen aktive udgående forbindelser matcher kendte C2/botnet-IP'er.",
        darkwebTitle: "Darkweb-, sinkhole- & blocklist-dækning",
        colFeed: "Feed",
        colCount: "Status / antal",
        clean: "ren",
        exposed: "eksponeret",
      },
      scorecard: {
        kpiScore: "Samlet SMB-score",
        kpiPassed: "Kontroller bestået",
        kpiNis2: "NIS2 Art. 21 klarhed",
        kpiInsurance: "Cyberforsikring",
        ready: "Klar",
        gaps: "mangler",
        printBtn: "Åbn 1-sides PDF-rapport",
        matrixTitle: "12-kontrol compliance-matrix (CIS IG1 · NIS2 · Cyberforsikring)",
        colControl: "Kontrol",
        colFramework: "Rammeværk",
        colStatus: "Status",
        colEvidence: "Aktuel evidens",
        colAction: "Næste handling",
        stPass: "Bestået",
        stWarn: "Advarsel",
        stFail: "Fejl",
        stNa: "Ikke målt",
        sbomTitle: "Software Supply Chain — SBOM / dependency-CVE'er (OSV.dev)",
        sbomSub: "Præcise sårbarhedstræf mod faktiske låste pakkeversioner i lokale repos",
        colPkg: "Pakke & version",
        colRepo: "Repo / lockfile",
        colId: "CVE / OSV",
        colFixed: "Fixed version",
        noSbom: "Ingen sårbare afhængigheder fundet.",
        reposScanned: "repos",
        pkgsChecked: "pakker tjekket",
      },
      kpi: {
        activeFindings: "Handlingsbare fund",
        peakRisk: "Højeste risikoscore",
        domainsHosts: "Domæner & live hosts",
        stackAlerts: "Stack-CVE'er & advisories",
        lookalikes: "Eksterne lookalikes",
        integrations: "Integrationer",
        critHigh: "kritisk/høj",
        newCount: "nye",
        infoCount: "info",
        suppressedCount: "undertrykte",
        threatsCount: "trusler",
        hardeningCount: "hærdning",
        liveHosts: "live hosts",
        subsResolved: "subdomæner opløst",
        stackCves: "stack-CVE'er",
        advisories: "advisories",
        activeMx: "med aktiv MX",
        checkedPerm: "permutationer",
      },
      sev: {
        critical: "Kritisk",
        high: "Høj",
        medium: "Middel",
        low: "Lav",
        info: "Info",
      },
      status: {
        active: "Aktive",
        all: "Alle",
        new: "Ny",
        changed: "Ændret",
        open: "Åben",
        suppressed: "Undertrykt",
        resolved: "Løst",
      },
      cat: {
        all: "Alle typer",
        threat: "Trussel",
        hardening: "Hærdning",
        status: "Status",
      },
      etype: {
        person: "Person",
        company: "Selskab",
        domain: "Domæne",
        email: "E-mail",
        phone: "Telefon",
      },
      rlevel: {
        Kritisk: "Kritisk",
        Høj: "Høj",
        Middel: "Middel",
        Lav: "Lav",
        Info: "Info",
        Critical: "Kritisk",
        High: "Høj",
        Medium: "Middel",
        Low: "Lav",
      },
      overview: {
        entities: "Risikoscore pr. entitet",
        entitiesSub: "Klik på en entitet for at filtrere fund",
        trends: "Daglige trends",
        trendsSub: "Historik fra out/daily_trends.json",
        trendsEmpty: "Ingen trend-punkter endnu — kør scanning over flere dage.",
        remediations: "Top-remediations (fiks først)",
        remediationsSub: "Sorteret efter risikoreduktion pr. indsats",
        direct: "direkte",
        linked: "koblede",
        riskDrop: "risikofald",
        quickWins: "quick wins",
        noRem: "Ingen åbne remediations.",
        legendActive: "Aktive fund",
        legendHighCrit: "Høj / Kritisk",
        legendLookalikes: "Lookalikes",
        legendTg: "Telegram-matches",
      },
      findings: {
        searchPlaceholder: "Søg i fund, domæner, CVE'er…",
        allEntities: "Alle entiteter",
        clearFilters: "Nulstil filtre",
        mitreFilter: "MITRE ATT&CK:",
        colStatus: "Status",
        colSeverity: "Alvor",
        colEntity: "Entitet",
        colTitle: "Fund",
        colMitre: "MITRE",
        colSource: "Kilde",
        detail: "Detaljer",
        pivot: "Pivot",
        confidence: "Konfidens",
        firstSeen: "Først set",
        lastSeen: "Sidst set",
        kind: "Type",
        noneMatch: "Ingen fund matcher de valgte filtre.",
        showing: "Viser",
        of: "af",
        showInfo: "Vis info",
        suppressBtn: "Markér false positive / Undertryk",
        restoreBtn: "Gendan fund",
        suppressModalTitle: "Undertryk fund (false positive / baseline)",
        suppressModalDesc: "Gemmes i profilens lokale suppressions.local.yaml og genåbner automatisk efter review-datoen.",
        suppressReason: "Begrundelse",
        suppressReasonPh: "Fx: Verificeret false positive eller kendt urelateret virksomhed",
        suppressReview: "Review efter (valgfrit, ÅÅÅÅ-MM-DD)",
        suppressSave: "Undertryk",
        suppressedBy: "Undertrykt af regel",
        configRuleNote: "Versioneret regel i config/suppressions.yaml",
        suppressedToast: "Fund undertrykt — risikoscore opdateret",
        restoredToast: "Fund gendannet — risikoscore opdateret",
        evidence: "Teknisk evidens",
        blastRadius: "Blast radius (koblede entiteter)",
        inspectDomain: "Åbn i Domæner & Overflade",
        recommendedFix: "Anbefalet rettelse",
        verifyCmd: "Verificér selv (kommando)",
        copyCmd: "Kopiér kommando",
      },
      surface: {
        matrix: "Domæne- og mail-matrix",
        matrixSub: "Klik på en række for DNS, RDAP, headers og subdomæner",
        colDomain: "Domæne",
        colSpf: "SPF",
        colDmarc: "DMARC",
        colDkim: "DKIM-nøgle",
        colMtaSts: "MTA-STS / TLS-RPT",
        colDnssec: "DNSSEC",
        colTls: "TLS-dage",
        colHeaders: "HSTS / CSP / CORS",
        colSubs: "Subdomæner",
        colFindings: "Fund",
        dnsA: "A-records",
        mx: "MX-records",
        ns: "NS-records",
        caa: "CAA",
        rdap: "Registrering",
        expires: "udløber",
        redirect: "Ekstern redirect",
        subSample: "Subdomæner (uddrag)",
        recentCerts: "Certifikater seneste 30 dage",
        surfaceFindings: "Overfladefund",
        deepTitle: "Dybde-overfladescanning (v2)",
        weakDkim: "Svage DKIM-nøgler (<2048-bit)",
        tlsIssues: "TLS-problemer",
        corsIssues: "CORS-fejlkonfigurationer",
        danglingCnames: "Dangling CNAMEs (takeover)",
        danglingCloud: "Dangling cloud-ressourcer",
        clientSecrets: "Maskerede JS secrets",
        devHosts: "Eksponerede dev/staging-hosts",
        insecureCookies: "Usikre cookies",
        sourcemaps: "Sourcemaps",
        tpNoSri: "3P-scripts uden SRI",
        secTxtMissing: "Mangler security.txt",
        robotsSensitive: "Følsomme robots.txt-stier",
        noneFound: "Ingen fund",
        strongOk: "≥2048-bit / OK",
        extraHosts: "Konfigurerede ekstra hosts",
        hostInventory: "Live host- og endpoint-inventar",
        hostInventorySub: "Klik på en host for IP, CNAME, hosting, TLS-cipher, headers og endpoints",
        colHost: "Host",
        colHttp: "HTTP / Redirect",
        colServerStack: "Server / Stack",
        colTlsProto: "TLS",
        colSecHeaders: "Sikkerhedsheaders",
        colExtras: "CORS / Cookies / Stier",
        rawSpf: "Rå SPF-record",
        rawDmarc: "Rå DMARC-record",
        dkimSelectors: "DKIM-selektorer",
        resolvedSubs: "Opløste subdomæner",
        hosting: "Hosting / CDN",
        cname: "CNAME",
        tlsCipher: "TLS-cipher",
        tlsIssuer: "TLS-udsteder",
        finalUrl: "Endelig URL",
        missingHeaders: "Manglende headers",
        jsScanned: "JS-scripts scannet",
        exposedPaths: "Eksponerede API/docs-stier",
        debugHits: "Debug-indikatorer",
        live: "live",
        noAnswer: "ingen A-record",
      },
      deepScan: {
        btn: "Dybdescan",
        btnView: "Vis dybdescan",
        btnRerun: "Kør igen",
        btnClose: "Luk",
        btnHost: "Dybdescan host",
        scanning: "Scanner…",
        started: "Dybdescanning startet for",
        finished: "Dybdescanning færdig for",
        savedScans: "Gemte dybdescanninger",
        panelTitle: "Dybdescan-rapport",
        sources: "Discovery-kilder",
        wildcardNote: "Wildcard DNS filtreret",
        kpiSubs: "Subdomæner",
        kpiPages: "Sider crawlet",
        kpiJs: "JS-bundles",
        kpiApi: "API & backends",
        kpiExposed: "Eksponerede filer",
        kpiFindings: "Dybdefund",
        findingsTitle: "Dybdefund",
        subdomainsTitle: "Opdagede subdomæner",
        hostsTitle: "Crawlede websites & JS/API-analyse",
        colSource: "Kilde",
        colState: "Status",
        colHosting: "Hosting",
        colAction: "Handling",
        privateIp: "Privat IP (ikke crawlet)",
        blockedPrivate: "Offentlig DNS peger på privat IP — sprunget over (SSRF-beskyttelse).",
        wafNote: "WAF/bot-challenge — header-tjek udeladt",
        redirects: "Redirect-kæde",
        cspGrade: "CSP-kvalitet",
        techStack: "Teknologi-stack",
        crawledPages: "Crawlede sider",
        apiRoutes: "JS API-ruter",
        backendUrls: "Backend-URL'er",
        sourcemaps: "Verificerede .js.map sourcemaps",
        supabaseTables: "Supabase anon OpenAPI-tabeller",
        thirdParty: "Tredjeparts-scripts",
        exposedFiles: "Eksponerede følsomme filer",
        wellKnown: ".well-known metadata",
        sitemaps: "Sitemaps",
        mixedContent: "mixed",
        pwForm: "login-formular",
        noDeepFindings: "Ingen høj/kritisk risiko fundet i dybdescanningen.",
        colUrl: "URL",
        colTitle: "Titel",
        colSignals: "Signaler",
      },
      auto: {
        pillPrefix: "Autonom · hver",
        next: "næste",
        updated: "Opdateret automatisk",
        allDomains: "Alle domæner scannes automatisk",
        hoursSuffix: "t",
      },
      context: {
        title: "Hvor i dit univers?",
        whyLabel: "Placering i dit miljø",
        impactLabel: "Hvad det betyder for dig",
        nextLabel: "Anbefalet næste skridt",
        liveHosts: "Berørte live hosts",
        repos: "Berørte repos / services",
        status: {
          confirmed_live: "Bekræftet live",
          direct_asset: "Direkte aktiv",
          local_repo_only: "Kun lokal repo (0 live hosts)",
          unverified_watchlist_only: "Kun watchlist (0 live hosts)",
          brand_external: "Eksternt brand-fund",
          identity_exposure: "Identitet / eksponering",
        },
      },
      lookalikes: {
        title: "Registrerede lookalike-domæner (dnstwist)",
        filterAll: "Alle",
        filterUnowned: "Kun ikke-ejede",
        filterMx: "Kun aktiv MX",
        colDomain: "Domæne",
        colBrand: "Brand",
        colFuzzer: "Fuzzer",
        colA: "A-records",
        colMx: "MX-records",
        colOwned: "Ejet",
        dotInsertions: "Punktum-indsættelser",
        repTitle: "IP- og phishing-reputation (ipsum + Phishing.Database)",
        ipsumEntries: "ipsum IP'er",
        phishDomains: "Phishing-domæner",
        phishIps: "Phishing-IP'er",
        flaggedIps: "Flaggede IP'er",
        phishHits: "Phishing-hits",
        colIp: "IP",
        colOwner: "Tilhører",
        colRole: "Rolle",
        colScore: "ipsum-score",
        colPhish: "Phishing-IP",
      },
      threats: {
        stackCves: "Stack-matchede PoC/CVE'er",
        kevRecent: "CISA KEV tilføjet i vinduet",
        newestPocs: "Nyeste offentlige PoC'er (pocindex)",
        ssvc: "SSVC-beslutninger",
        colCve: "CVE",
        colPub: "Dato",
        colStack: "Stack",
        colKev: "KEV",
        colEpss: "EPSS",
        colCvss: "CVSS",
        colTitle: "Titel",
        colVendor: "Leverandør / produkt",
        colPoc: "PoC",
        colRansom: "Ransomware",
        advisories: "DK/Nordiske/EU-advisories (SAMSIK, DKCERT, CERT-EU, NSM, CERT-SE, NCSC-FI)",
        fmTitle: "Nordiske & danske cyberhændelser (FM CyberSecurity · CC BY 4.0)",
        fmSub: "Skandinaviske hændelser matchet mod din watchlist",
        fmColDate: "Dato",
        fmColCountry: "Land",
        fmColEvent: "Hændelse",
        dhdTitle: ".dk DNS- & mail-historik (dhd.dk · tredjeparts-scan)",
        dhdSub: "Historiske zone-scans og sikkerhedsregressioner for .dk-domæner",
        dhdColScanned: "Senest scannet",
        dhdColHistory: "Scans i historik",
        dhdColRegs: "Regressioner",
        cvrTitle: "Dansk CVR-berigelse (BLOO / Erhvervsstyrelsen)",
        cvrSub: "Offentlige registerdata (tredjepartsspejl, op til 1 dags forsinkelse — navnesøgning beviser ikke domæneejerskab)",
        cvrColEntity: "Entitet",
        cvrColCvr: "CVR",
        cvrColStatus: "Status / form",
        cvrColMatch: "Match",
        dkResTitle: "Officielle danske SMV-, NIS 2- & DORA-ressourcer",
        stackMatches: "stack-matches",
        recentItems: "seneste",
        githubTitle: "GitHub offentlige repos & supply-chain (#4)",
        publicRepos: "Offentlige repos",
        gitleaksScanned: "Gitleaks scannet",
        secretLeaks: "Secret leaks",
        unpinned: "Upinnede Actions",
        noSecScan: "Uden secret scanning",
        unprotected: "Uden branch protection",
        colRepo: "Repo",
        colSize: "KB",
        colSecScan: "Secret scan",
        colBranchProt: "Branch prot.",
        colGitleaks: "Gitleaks",
        ransomTitle: "Ransomware leak sites",
        victims: "Ofre i vinduet",
        groups: "Grupper",
        wlHits: "Watchlist-hits",
        topGroups: "Top-grupper",
        topCountries: "Top-lande",
        topSectors: "Top-sektorer",
        tgTitle: "Telegram offentlige previews (t.me/s/, uden login)",
        seedPublic: "Seed (offentlige)",
        scannedRun: "Scannet denne kørsel",
        tracked: "Sporet",
        newMatches: "Nye matches",
        colChannel: "Kanal",
        colCategory: "Kategori",
        colExcerpt: "Uddrag (maskeret)",
        shadowTitle: "Shadowserver daglige rapporter (#5)",
        reportsParsed: "Rapporter parset",
        findingsCount: "Fund",
      },
      identity: {
        xonTitle: "XposedOrNot (e-mail & domæner)",
        xonVerifiedTitle: "XposedOrNot verificerede domæner",
        hibpTitle: "Have I Been Pwned (API v3)",
        hudsonTitle: "Hudson Rock Cavalier (infostealers)",
        maigretTitle: "Brugernavns-footprint (maigret)",
        colEmail: "E-mail",
        colStatus: "Status",
        colBreaches: "Breaches",
        colDomain: "Domæne",
        colExposed: "Eksponeret",
        colPastes: "Pastes",
        colLastSeen: "Sidst set",
        colYear: "År",
        colIndustry: "Industri",
        colData: "Eksponerede data",
        colSite: "Site",
        colUrl: "URL",
        colRecords: "Records",
        colAddresses: "Adresser",
        colMasked: "Maskerede",
        colEmployees: "Ansatte",
        colUsers: "Brugere",
        colThirdParty: "Tredjeparter",
        riskScore: "Risiko",
        catalog: "Katalog",
        latest: "Seneste",
        profilesFound: "profiler fundet blandt top",
        sites: "sites",
        awaitingKey: "Afventer API-nøgle",
        configured: "Aktiv",
        noBreaches: "Ingen kendte breaches.",
        idpTitle: "IdP & SaaS-identitetsflade (Entra ID + DNS TXT)",
        colEntra: "Entra ID",
        colNamespace: "Namespace",
        colBrandRegion: "Brand / Region",
        colSaas: "SaaS-udbydere",
        colXonDns: "XON DNS",
        tracesTitle: "E-mail-identitetsspor (Gravatar & OpenPGP)",
        colGravatar: "Gravatar",
        colOpenpgp: "OpenPGP",
        ghIdTitle: "GitHub offentlig identitetseksponering",
        ghSsh: "SSH-nøgler",
        ghGpg: "GPG-nøgler",
        ghReposChecked: "Repos tjekket",
        colScope: "Type",
        colRepos: "Repos",
        scopeWatchlist: "watchlist",
        scopeExternal: "ekstern/privat",
        ghNoExposed: "Ingen eksponerede commit-emails fundet.",
        hrStealers: "Stealers",
        hrCorp: "Erhverv",
        hrUser: "Bruger",
        allHandles: "Alle handles",
      },
    },
    en: {
      appSub: "CTI & Attack Surface",
      scanNow: "Scan now",
      scanning: "Scanning…",
      exportHtml: "Export HTML",
      quickScan: "Quick scan",
      quickScanTitle: "Quick company scan",
      quickScanDesc: "Creates an isolated ad-hoc profile under out/profiles/ and starts a passive scan.",
      companyName: "Company name",
      primaryDomain: "Primary domain",
      techStackOpt: "Tech stack (optional, comma-separated)",
      extraHostsOpt: "Extra hosts (optional, comma-separated)",
      cancel: "Cancel",
      createAndScan: "Create & scan",
      createOnly: "Create profile",
      themeLight: "Light theme",
      themeDark: "Dark theme",
      modeLive: "Local server",
      modeStandalone: "Offline report",
      generated: "Generated",
      windowDays: "window",
      days: "days",
      exampleProfile: "example",
      adhocProfile: "ad-hoc",
      noDigestTitle: "No cached scan for this profile yet",
      noDigestDesc: "Run a scan to fetch live feeds, attack surface posture, and correlated findings.",
      scanFailed: "Scan failed",
      scanDone: "Scan complete",
      copied: "Copied to clipboard",
      copyFix: "Copy checklist",
      showChecklist: "Show checklist / command",
      emptyValue: "—",
      yes: "yes",
      no: "no",
      tabs: {
        overview: "Overview",
        findings: "Findings & Triage",
        infected: "Infected Machines",
        surface: "Domains & Surface",
        lookalikes: "Lookalikes & Reputation",
        threats: "Threats & GitHub",
        identity: "Identity & Breaches",
        scorecard: "SMB Scorecard",
      },
      infected: {
        kpiStealers: "Infostealer hits",
        kpiStealersSub: "Hudson Rock domain / email / IP",
        kpiC2: "Network & C2 hits",
        kpiC2Sub: "Feodo · DROP · ET · CINS",
        kpiEndpoint: "Local endpoint posture",
        kpiEndpointSub: "macOS controls & sockets",
        kpiDarkweb: "Darkweb & sinkhole signals",
        kpiDarkwebSub: "Telegram · HIBP · Shadowserver",
        ipBridgeTitle: "Network & WAN IP darkweb bridge",
        ipBridgeSub: "Office/home/VPN IPs cross-checked against Hudson Rock & C2 feeds",
        colIp: "IP address",
        colRole: "Source / role",
        colExposed: "Infostealer",
        colFamilies: "Families",
        colLastSeen: "Last seen",
        colC2Feeds: "C2 / botnet feeds",
        noNetworkIps: "No public network IPs checked yet (set network_ips or enable detect_wan_ip).",
        hrMatrixTitle: "Hudson Rock Cavalier — infected machines",
        colTarget: "Domain / email",
        colEmployees: "Employees",
        colUsers: "Users",
        colThirdParty: "Third parties",
        colStealers: "Stealer logs",
        endpointTitle: "Local workstation & active outbound sockets",
        endpointUnsupported: "Local endpoint posture runs on macOS only.",
        ctrlFilevault: "FileVault disk encryption",
        ctrlFirewall: "Application Firewall",
        ctrlGatekeeper: "Gatekeeper",
        ctrlSip: "System Integrity Protection",
        xprotectLabel: "XProtect",
        launchAgentsLabel: "LaunchAgents checked",
        suspiciousLabel: "Suspicious",
        outboundLabel: "Public outbound IPs checked",
        flaggedLabel: "Flagged C2 sockets",
        cleanPersistence: "No suspicious LaunchAgents detected.",
        cleanSockets: "No active outbound connections match known C2/botnet IPs.",
        darkwebTitle: "Darkweb, sinkhole & blocklist coverage",
        colFeed: "Feed",
        colCount: "Status / count",
        clean: "clean",
        exposed: "exposed",
      },
      scorecard: {
        kpiScore: "Overall SMB score",
        kpiPassed: "Controls passed",
        kpiNis2: "NIS2 Art. 21 readiness",
        kpiInsurance: "Cyber insurance",
        ready: "Ready",
        gaps: "gaps",
        printBtn: "Open 1-page PDF report",
        matrixTitle: "12-control compliance matrix (CIS IG1 · NIS2 · Cyber Insurance)",
        colControl: "Control",
        colFramework: "Framework",
        colStatus: "Status",
        colEvidence: "Current evidence",
        colAction: "Next action",
        stPass: "Pass",
        stWarn: "Warn",
        stFail: "Fail",
        stNa: "N/A",
        sbomTitle: "Software Supply Chain — SBOM / dependency CVEs (OSV.dev)",
        sbomSub: "Exact vulnerability matches against pinned lockfile versions in local repos",
        colPkg: "Package & version",
        colRepo: "Repo / lockfile",
        colId: "CVE / OSV",
        colFixed: "Fixed version",
        noSbom: "No vulnerable dependencies detected.",
        reposScanned: "repos",
        pkgsChecked: "packages checked",
      },
      kpi: {
        activeFindings: "Actionable findings",
        peakRisk: "Peak risk score",
        domainsHosts: "Domains & live hosts",
        stackAlerts: "Stack CVEs & advisories",
        lookalikes: "External lookalikes",
        integrations: "Integrations",
        critHigh: "crit/high",
        newCount: "new",
        infoCount: "info",
        suppressedCount: "suppressed",
        threatsCount: "threats",
        hardeningCount: "hardening",
        liveHosts: "live hosts",
        subsResolved: "subdomains resolved",
        stackCves: "stack CVEs",
        advisories: "advisories",
        activeMx: "with active MX",
        checkedPerm: "permutations",
      },
      sev: {
        critical: "Critical",
        high: "High",
        medium: "Medium",
        low: "Low",
        info: "Info",
      },
      status: {
        active: "Active",
        all: "All",
        new: "New",
        changed: "Changed",
        open: "Open",
        suppressed: "Suppressed",
        resolved: "Resolved",
      },
      cat: {
        all: "All types",
        threat: "Threat",
        hardening: "Hardening",
        status: "Status",
      },
      etype: {
        person: "Person",
        company: "Company",
        domain: "Domain",
        email: "Email",
        phone: "Phone",
      },
      rlevel: {
        Kritisk: "Critical",
        Høj: "High",
        Middel: "Medium",
        Lav: "Low",
        Info: "Info",
        Critical: "Critical",
        High: "High",
        Medium: "Medium",
        Low: "Low",
      },
      overview: {
        entities: "Risk score by entity",
        entitiesSub: "Click an entity to filter findings",
        trends: "Daily trends",
        trendsSub: "History from out/daily_trends.json",
        trendsEmpty: "No trend points yet — run scans across multiple days.",
        remediations: "Top remediations (fix first)",
        remediationsSub: "Ranked by risk drop per effort",
        direct: "direct",
        linked: "linked",
        riskDrop: "risk drop",
        quickWins: "quick wins",
        noRem: "No open remediations.",
        legendActive: "Active findings",
        legendHighCrit: "High / Critical",
        legendLookalikes: "Lookalikes",
        legendTg: "Telegram matches",
      },
      findings: {
        searchPlaceholder: "Search findings, domains, CVEs…",
        allEntities: "All entities",
        clearFilters: "Reset filters",
        mitreFilter: "MITRE ATT&CK:",
        colStatus: "Status",
        colSeverity: "Severity",
        colEntity: "Entity",
        colTitle: "Finding",
        colMitre: "MITRE",
        colSource: "Source",
        detail: "Detail",
        pivot: "Pivot",
        confidence: "Confidence",
        firstSeen: "First seen",
        lastSeen: "Last seen",
        kind: "Kind",
        noneMatch: "No findings match the current filters.",
        showing: "Showing",
        of: "of",
        showInfo: "Show info",
        suppressBtn: "Mark false positive / Suppress",
        restoreBtn: "Restore finding",
        suppressModalTitle: "Suppress finding (false positive / baseline)",
        suppressModalDesc: "Saved to this profile's local suppressions.local.yaml and re-opens automatically after review_after.",
        suppressReason: "Reason",
        suppressReasonPh: "e.g. Verified false positive or known unrelated company",
        suppressReview: "Review after (optional, YYYY-MM-DD)",
        suppressSave: "Suppress",
        suppressedBy: "Suppressed by rule",
        configRuleNote: "Versioned rule in config/suppressions.yaml",
        suppressedToast: "Finding suppressed — risk score updated",
        restoredToast: "Finding restored — risk score updated",
        evidence: "Technical evidence",
        blastRadius: "Blast radius (linked entities)",
        inspectDomain: "Inspect in Domains & Surface",
        recommendedFix: "Recommended fix",
        verifyCmd: "Verify yourself (command)",
        copyCmd: "Copy command",
      },
      surface: {
        matrix: "Domain and mail matrix",
        matrixSub: "Click a row for DNS, RDAP, headers, and subdomains",
        colDomain: "Domain",
        colSpf: "SPF",
        colDmarc: "DMARC",
        colDkim: "DKIM key",
        colMtaSts: "MTA-STS / TLS-RPT",
        colDnssec: "DNSSEC",
        colTls: "TLS days",
        colHeaders: "HSTS / CSP / CORS",
        colSubs: "Subdomains",
        colFindings: "Findings",
        dnsA: "A records",
        mx: "MX records",
        ns: "NS records",
        caa: "CAA",
        rdap: "Registration",
        expires: "expires",
        redirect: "External redirect",
        subSample: "Subdomains (sample)",
        recentCerts: "Certificates last 30 days",
        surfaceFindings: "Surface findings",
        deepTitle: "Deep surface scan (v2)",
        weakDkim: "Weak DKIM keys (<2048-bit)",
        tlsIssues: "TLS issues",
        corsIssues: "CORS misconfigurations",
        danglingCnames: "Dangling CNAMEs (takeover)",
        danglingCloud: "Dangling cloud resources",
        clientSecrets: "Masked JS secrets",
        devHosts: "Exposed dev/staging hosts",
        insecureCookies: "Insecure cookies",
        sourcemaps: "Sourcemaps",
        tpNoSri: "3P scripts without SRI",
        secTxtMissing: "Missing security.txt",
        robotsSensitive: "Sensitive robots.txt paths",
        noneFound: "None found",
        strongOk: "≥2048-bit / OK",
        extraHosts: "Configured extra hosts",
        hostInventory: "Live host & endpoint inventory",
        hostInventorySub: "Click a host for IP, CNAME, hosting, TLS cipher, headers, and endpoints",
        colHost: "Host",
        colHttp: "HTTP / Redirect",
        colServerStack: "Server / Stack",
        colTlsProto: "TLS",
        colSecHeaders: "Security headers",
        colExtras: "CORS / Cookies / Paths",
        rawSpf: "Raw SPF record",
        rawDmarc: "Raw DMARC record",
        dkimSelectors: "DKIM selectors",
        resolvedSubs: "Resolved subdomains",
        hosting: "Hosting / CDN",
        cname: "CNAME",
        tlsCipher: "TLS cipher",
        tlsIssuer: "TLS issuer",
        finalUrl: "Final URL",
        missingHeaders: "Missing headers",
        jsScanned: "JS scripts scanned",
        exposedPaths: "Exposed API/docs paths",
        debugHits: "Debug indicators",
        live: "live",
        noAnswer: "no A record",
      },
      deepScan: {
        btn: "Deep scan",
        btnView: "View deep scan",
        btnRerun: "Re-run",
        btnClose: "Close",
        btnHost: "Deep scan host",
        scanning: "Scanning…",
        started: "Deep scan started for",
        finished: "Deep scan finished for",
        savedScans: "Saved deep scans",
        panelTitle: "Deep scan report",
        sources: "Discovery sources",
        wildcardNote: "Wildcard DNS filtered",
        kpiSubs: "Subdomains",
        kpiPages: "Pages crawled",
        kpiJs: "JS bundles",
        kpiApi: "API & backends",
        kpiExposed: "Exposed files",
        kpiFindings: "Deep findings",
        findingsTitle: "Deep findings",
        subdomainsTitle: "Discovered subdomains",
        hostsTitle: "Crawled websites & JS/API audit",
        colSource: "Source",
        colState: "State",
        colHosting: "Hosting",
        colAction: "Action",
        privateIp: "Private IP (skipped)",
        blockedPrivate: "Public DNS resolves to a private IP — skipped (SSRF guard).",
        wafNote: "WAF/bot challenge — header checks skipped",
        redirects: "Redirect chain",
        cspGrade: "CSP grade",
        techStack: "Tech stack",
        crawledPages: "Crawled pages",
        apiRoutes: "JS API routes",
        backendUrls: "Backend URLs",
        sourcemaps: "Verified .js.map sourcemaps",
        supabaseTables: "Supabase anon OpenAPI tables",
        thirdParty: "Third-party scripts",
        exposedFiles: "Exposed sensitive files",
        wellKnown: ".well-known metadata",
        sitemaps: "Sitemaps",
        mixedContent: "mixed",
        pwForm: "login form",
        noDeepFindings: "No issues found in deep scan.",
        colUrl: "URL",
        colTitle: "Title",
        colSignals: "Signals",
      },
      auto: {
        pillPrefix: "Autonomous · every",
        next: "next",
        updated: "Auto-updated",
        allDomains: "All domains scanned automatically",
        hoursSuffix: "h",
      },
      context: {
        title: "Where in your universe?",
        whyLabel: "Location in your environment",
        impactLabel: "What it means for you",
        nextLabel: "Recommended next step",
        liveHosts: "Affected live hosts",
        repos: "Affected repos / services",
        status: {
          confirmed_live: "Confirmed live",
          direct_asset: "Direct asset",
          local_repo_only: "Local repo only (0 live hosts)",
          unverified_watchlist_only: "Watchlist only (0 live hosts)",
          brand_external: "External brand",
          identity_exposure: "Identity / exposure",
        },
      },
      lookalikes: {
        title: "Registered lookalike domains (dnstwist)",
        filterAll: "All",
        filterUnowned: "Unowned only",
        filterMx: "Active MX only",
        colDomain: "Domain",
        colBrand: "Brand",
        colFuzzer: "Fuzzer",
        colA: "A records",
        colMx: "MX records",
        colOwned: "Owned",
        dotInsertions: "Dot insertions",
        repTitle: "IP & phishing reputation (ipsum + Phishing.Database)",
        ipsumEntries: "ipsum IPs",
        phishDomains: "Phishing domains",
        phishIps: "Phishing IPs",
        flaggedIps: "Flagged IPs",
        phishHits: "Phishing hits",
        colIp: "IP",
        colOwner: "Owner",
        colRole: "Role",
        colScore: "ipsum score",
        colPhish: "Phishing IP",
      },
      threats: {
        stackCves: "Stack-matched PoCs / CVEs",
        kevRecent: "CISA KEV added in window",
        newestPocs: "Newest public PoCs (pocindex)",
        ssvc: "SSVC decisions",
        colCve: "CVE",
        colPub: "Date",
        colStack: "Stack",
        colKev: "KEV",
        colEpss: "EPSS",
        colCvss: "CVSS",
        colTitle: "Title",
        colVendor: "Vendor / product",
        colPoc: "PoC",
        colRansom: "Ransomware",
        advisories: "DK/Nordic/EU advisories (SAMSIK, DKCERT, CERT-EU, NSM, CERT-SE, NCSC-FI)",
        fmTitle: "Nordic & Danish cyber incidents (FM CyberSecurity · CC BY 4.0)",
        fmSub: "Scandinavian incidents matched against your watchlist",
        fmColDate: "Date",
        fmColCountry: "Country",
        fmColEvent: "Incident",
        dhdTitle: ".dk DNS & mail history (dhd.dk · third-party scan)",
        dhdSub: "Historical zone scans and security regressions for .dk domains",
        dhdColScanned: "Last scanned",
        dhdColHistory: "Scans in history",
        dhdColRegs: "Regressions",
        cvrTitle: "Danish CVR enrichment (BLOO / Erhvervsstyrelsen)",
        cvrSub: "Public registry fields only (third-party mirror, up to 1 day lag — name match does not prove domain ownership)",
        cvrColEntity: "Entity",
        cvrColCvr: "CVR",
        cvrColStatus: "Status / form",
        cvrColMatch: "Match",
        dkResTitle: "Official Danish SMB, NIS 2 & DORA resources",
        stackMatches: "stack matches",
        recentItems: "recent",
        githubTitle: "GitHub public repos & supply-chain (#4)",
        publicRepos: "Public repos",
        gitleaksScanned: "Gitleaks scanned",
        secretLeaks: "Secret leaks",
        unpinned: "Unpinned Actions",
        noSecScan: "No secret scanning",
        unprotected: "No branch protection",
        colRepo: "Repo",
        colSize: "KB",
        colSecScan: "Secret scan",
        colBranchProt: "Branch prot.",
        colGitleaks: "Gitleaks",
        ransomTitle: "Ransomware leak sites",
        victims: "Victims in window",
        groups: "Groups",
        wlHits: "Watchlist hits",
        topGroups: "Top groups",
        topCountries: "Top countries",
        topSectors: "Top sectors",
        tgTitle: "Telegram public previews (t.me/s/, no login)",
        seedPublic: "Seed (public)",
        scannedRun: "Scanned this run",
        tracked: "Tracked",
        newMatches: "New matches",
        colChannel: "Channel",
        colCategory: "Category",
        colExcerpt: "Excerpt (masked)",
        shadowTitle: "Shadowserver daily reports (#5)",
        reportsParsed: "Reports parsed",
        findingsCount: "Findings",
      },
      identity: {
        xonTitle: "XposedOrNot (email & domains)",
        xonVerifiedTitle: "XposedOrNot verified domains",
        hibpTitle: "Have I Been Pwned (API v3)",
        hudsonTitle: "Hudson Rock Cavalier (infostealers)",
        maigretTitle: "Username footprint (maigret)",
        colEmail: "Email",
        colStatus: "Status",
        colBreaches: "Breaches",
        colDomain: "Domain",
        colExposed: "Exposed",
        colPastes: "Pastes",
        colLastSeen: "Last seen",
        colYear: "Year",
        colIndustry: "Industry",
        colData: "Exposed data",
        colSite: "Site",
        colUrl: "URL",
        colRecords: "Records",
        colAddresses: "Addresses",
        colMasked: "Masked",
        colEmployees: "Employees",
        colUsers: "Users",
        colThirdParty: "Third parties",
        riskScore: "Risk",
        catalog: "Catalog",
        latest: "Latest",
        profilesFound: "profiles found among top",
        sites: "sites",
        awaitingKey: "Awaiting API key",
        configured: "Active",
        noBreaches: "No known breaches.",
        idpTitle: "IdP & SaaS identity surface (Entra ID + DNS TXT)",
        colEntra: "Entra ID",
        colNamespace: "Namespace",
        colBrandRegion: "Brand / Region",
        colSaas: "SaaS providers",
        colXonDns: "XON DNS",
        tracesTitle: "Email identity traces (Gravatar & OpenPGP)",
        colGravatar: "Gravatar",
        colOpenpgp: "OpenPGP",
        ghIdTitle: "GitHub public identity exposure",
        ghSsh: "SSH keys",
        ghGpg: "GPG keys",
        ghReposChecked: "Repos checked",
        colScope: "Scope",
        colRepos: "Repos",
        scopeWatchlist: "watchlist",
        scopeExternal: "external/personal",
        ghNoExposed: "No exposed commit emails found.",
        hrStealers: "Stealers",
        hrCorp: "Corporate",
        hrUser: "User",
        allHandles: "All handles",
      },
    },
  };

  function detectLang() {
    try {
      const qs = new URLSearchParams(window.location.search).get("lang");
      if (qs === "da" || qs === "en") return qs;
    } catch (_) {}
    try {
      const saved = window.localStorage.getItem("srsec_lang");
      if (saved === "da" || saved === "en") return saved;
    } catch (_) {}
    const langs = Array.isArray(navigator.languages) && navigator.languages.length
      ? navigator.languages
      : (navigator.language ? [navigator.language] : []);
    for (const raw of langs) {
      const code = String(raw || "").toLowerCase();
      if (code.startsWith("da")) return "da";
      if (code.startsWith("en")) return "en";
    }
    return "en";
  }

  function detectTheme() {
    try {
      const saved = window.localStorage.getItem("srsec_theme");
      if (saved === "light" || saved === "dark") return saved;
    } catch (_) {}
    return "dark";
  }

  function esc(v) {
    return String(v == null ? "" : v)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function safeUrl(raw) {
    const s = String(raw || "").trim();
    if (/^https?:\/\//i.test(s)) return s;
    return "";
  }

  function fmtPct(v) {
    if (v == null || Number.isNaN(Number(v))) return "—";
    const n = Number(v);
    return (n <= 1 ? n * 100 : n).toFixed(1) + "%";
  }

  function fmtNum(v) {
    const n = Number(v || 0);
    try {
      return n.toLocaleString(state.lang === "da" ? "da-DK" : "en-US");
    } catch (_) {
      return String(n);
    }
  }

  function t() {
    return I18N[state.lang] || I18N.en;
  }

  function sevPill(sev) {
    const s = String(sev || "info").toLowerCase();
    const cls = s === "critical" ? "pill-crit"
      : s === "high" ? "pill-bad"
      : s === "medium" ? "pill-warn"
      : s === "low" ? "pill-primary"
      : "pill-unknown";
    return `<span class="pill ${cls}">${esc(t().sev[s] || s)}</span>`;
  }

  function statusPill(st) {
    const s = String(st || "open").toLowerCase();
    const cls = s === "new" ? "pill-bad"
      : s === "changed" ? "pill-warn"
      : s === "resolved" ? "pill-ok"
      : "pill-unknown";
    return `<span class="pill ${cls}">${esc(t().status[s] || s)}</span>`;
  }

  function catPill(cat) {
    const c = String(cat || "hardening").toLowerCase();
    const cls = c === "threat" ? "pill-warn"
      : c === "status" ? "pill-unknown"
      : "pill-primary";
    return `<span class="pill ${cls}">${esc(t().cat[c] || c)}</span>`;
  }

  function riskColor(score) {
    const n = Number(score || 0);
    if (n >= 75) return "var(--crit)";
    if (n >= 45) return "var(--warn)";
    if (n >= 20) return "var(--accent)";
    return "var(--ok)";
  }

  function riskPill(level, score) {
    const n = Number(score || 0);
    const cls = n >= 75 ? "pill-crit" : n >= 45 ? "pill-warn" : n >= 20 ? "pill-accent" : "pill-ok";
    return `<span class="pill ${cls}">${esc(t().rlevel[level] || level || "—")}</span>`;
  }

  function mitreLink(id) {
    const clean = String(id || "").trim();
    if (!/^T\d{4}(?:\.\d{3})?$/.test(clean)) return "";
    const path = clean.replace(".", "/");
    return `https://attack.mitre.org/techniques/${path}/`;
  }

  function toast(msg) {
    const root = document.getElementById("toast-root");
    if (!root) return;
    const el = document.createElement("div");
    el.className = "toast";
    el.textContent = msg;
    root.appendChild(el);
    window.setTimeout(() => el.remove(), 3200);
  }

  const bootstrap = window.__SRSEC_BOOTSTRAP__ || null;

  const state = {
    mode: bootstrap ? (bootstrap.mode || "standalone") : "server",
    lang: detectLang(),
    theme: detectTheme(),
    profiles: bootstrap ? (bootstrap.profiles || []) : [],
    profileId: bootstrap ? (bootstrap.profileId || "default") : "default",
    digest: bootstrap ? (bootstrap.digest || null) : null,
    keys: bootstrap ? (bootstrap.keys || {}) : {},
    loading: !bootstrap,
    error: "",
    activeTab: "overview",
    scanRunning: false,
    scanMessage: "",
    pollTimer: null,
    // Filters
    fSearch: "",
    fSeverity: "all",
    fStatus: "active",
    fCategory: "all",
    fShowInfo: false,
    fEntity: "all",
    fMitre: "",
    expandedFindings: new Set(),
    expandedDomains: new Set(),
    expandedHosts: new Set(),
    expandedDeepFindings: new Set(),
    deepReports: bootstrap ? (bootstrap.deepReports || {}) : {},
    deepScans: bootstrap && bootstrap.deepReports
      ? Object.values(bootstrap.deepReports).map((r) => ({
          target: r.target,
          domain: r.domain,
          mode: r.mode,
          scanned_at: r.scanned_at,
          duration_s: r.duration_s,
          summary: r.summary || {},
        })).sort((a, b) => String(b.scanned_at || "").localeCompare(String(a.scanned_at || "")))
      : [],
    deepScanRunning: {},
    activeDeepTarget: "",
    activeDeepReport: null,
    deepPollTimer: null,
    autoSchedule: null,
    autoRefreshTimer: null,
    lookFilter: "all",
    fHandle: "all",
    modalOpen: false,
    modalError: "",
    suppressTarget: null,
    suppressError: "",
    suppressions: [],
  };

  function applyThemeAndLang() {
    document.documentElement.setAttribute("data-theme", state.theme);
    document.documentElement.setAttribute("lang", state.lang);
  }

  function setLang(lang) {
    if (lang !== "da" && lang !== "en") return;
    state.lang = lang;
    try { window.localStorage.setItem("srsec_lang", lang); } catch (_) {}
    applyThemeAndLang();
    render();
  }

  function toggleTheme() {
    state.theme = state.theme === "dark" ? "light" : "dark";
    try { window.localStorage.setItem("srsec_theme", state.theme); } catch (_) {}
    applyThemeAndLang();
    render();
  }

  async function apiGet(url) {
    const res = await fetch(url, { headers: { Accept: "application/json" } });
    if (!res.ok) {
      let msg = `HTTP ${res.status}`;
      try {
        const body = await res.json();
        if (body && body.error) msg = body.error;
      } catch (_) {}
      throw new Error(msg);
    }
    return res.json();
  }

  async function loadServerInitial() {
    state.loading = true;
    state.error = "";
    render();
    try {
      const pData = await apiGet("/api/profiles");
      state.profiles = pData.profiles || [];
      state.keys = pData.keys || {};
      if (pData.autoSchedule) state.autoSchedule = pData.autoSchedule;
      const qsProfile = new URLSearchParams(window.location.search).get("profile");
      if (qsProfile && state.profiles.some((p) => p.id === qsProfile)) {
        state.profileId = qsProfile;
      } else if (pData.defaultProfile) {
        state.profileId = pData.defaultProfile;
      } else if (state.profiles.length) {
        state.profileId = state.profiles[0].id;
      }
      await loadDigest(state.profileId);
      startAutoRefresh();
    } catch (err) {
      state.error = String(err.message || err);
    } finally {
      state.loading = false;
      render();
    }
  }

  async function loadDigest(profileId) {
    if (state.mode !== "server") return;
    state.profileId = profileId;
    state.expandedFindings.clear();
    state.expandedDomains.clear();
    state.fEntity = "all";
    state.fMitre = "";
    const data = await apiGet(`/api/digest?profile=${encodeURIComponent(profileId)}`);
    state.digest = data.digest || null;
    if (data.keys) state.keys = data.keys;
    if (data.autoSchedule) state.autoSchedule = data.autoSchedule;
    try {
      const sData = await apiGet(`/api/suppressions?profile=${encodeURIComponent(profileId)}`);
      state.suppressions = sData.suppressions || [];
    } catch (_) {
      state.suppressions = [];
    }
    if (data.scanStatus && data.scanStatus.running) {
      state.scanRunning = true;
      startPolling(profileId);
    } else {
      state.scanRunning = false;
      stopPolling();
    }
    await loadDeepScans(profileId);
    render();
  }

  async function loadDeepScans(profileId) {
    if (state.mode !== "server") return;
    try {
      const ds = await apiGet(`/api/deep-scan?profile=${encodeURIComponent(profileId)}`);
      state.deepScans = ds.scans || [];
      const sts = ds.statuses || {};
      state.deepScanRunning = {};
      Object.entries(sts).forEach(([tgt, st]) => {
        if (st && st.running) state.deepScanRunning[tgt] = st;
      });
      if (Object.keys(state.deepScanRunning).length) {
        startDeepPolling(profileId);
      }
      if (state.activeDeepTarget && !state.deepScans.some((s) => s.target === state.activeDeepTarget)) {
        state.activeDeepTarget = "";
        state.activeDeepReport = null;
      }
      // Zero-click UX: auto-open newest deep scan report whenever none is selected.
      if (!state.activeDeepTarget && state.deepScans.length > 0) {
        const firstTgt = state.deepScans[0].target;
        state.activeDeepTarget = firstTgt;
        try {
          const detail = await apiGet(`/api/deep-scan?profile=${encodeURIComponent(profileId)}&target=${encodeURIComponent(firstTgt)}`);
          if (detail.report) {
            state.activeDeepReport = detail.report;
            state.deepReports[firstTgt] = detail.report;
          }
        } catch (_) {}
      }
    } catch (_) {
      state.deepScans = [];
    }
  }

  function startAutoRefresh() {
    if (state.mode !== "server" || state.autoRefreshTimer) return;
    state.autoRefreshTimer = window.setInterval(async () => {
      if (state.scanRunning) return;
      const pid = state.profileId;
      try {
        const data = await apiGet(`/api/digest?profile=${encodeURIComponent(pid)}`);
        if (data.autoSchedule) state.autoSchedule = data.autoSchedule;
        if (data.scanStatus && data.scanStatus.running) {
          state.scanRunning = true;
          startPolling(pid);
          render();
          return;
        }
        const prevGen = state.digest ? state.digest.generated : "";
        const nextGen = data.digest ? data.digest.generated : "";
        if (nextGen && nextGen !== prevGen) {
          state.digest = data.digest;
          await loadDeepScans(pid);
          if (state.activeDeepTarget) {
            try {
              const det = await apiGet(`/api/deep-scan?profile=${encodeURIComponent(pid)}&target=${encodeURIComponent(state.activeDeepTarget)}`);
              if (det.report) {
                state.activeDeepReport = det.report;
                state.deepReports[state.activeDeepTarget] = det.report;
              }
            } catch (_) {}
          }
          toast(`${t().auto.updated} (${nextGen})`);
          render();
        }
      } catch (_) {}
    }, 30000);
  }

  async function openDeepReport(target) {
    const clean = String(target || "").trim().toLowerCase();
    if (!clean) return;
    state.activeDeepTarget = clean;
    state.expandedDeepFindings.clear();
    if (state.mode !== "server") {
      state.activeDeepReport = state.deepReports[clean] || null;
      render();
      return;
    }
    try {
      const data = await apiGet(`/api/deep-scan?profile=${encodeURIComponent(state.profileId)}&target=${encodeURIComponent(clean)}`);
      state.activeDeepReport = data.report || null;
      if (data.report) state.deepReports[clean] = data.report;
      if (data.status && data.status.running) {
        state.deepScanRunning[clean] = data.status;
        startDeepPolling(state.profileId);
      }
      render();
      document.getElementById("deep-scan-panel")?.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
      toast(String(err.message || err));
    }
  }

  async function triggerDeepScan(target, mode = "auto") {
    if (state.mode !== "server") return;
    const clean = String(target || "").trim().toLowerCase();
    if (!clean) return;
    try {
      const res = await fetch("/api/deep-scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ profile: state.profileId, target: clean, mode }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        toast(body.error || `HTTP ${res.status}`);
        return;
      }
      state.deepScanRunning[clean] = body.status || { running: true };
      state.activeDeepTarget = clean;
      toast(`${t().deepScan.started} ${clean}`);
      startDeepPolling(state.profileId);
      render();
    } catch (err) {
      toast(String(err.message || err));
    }
  }

  function startDeepPolling(profileId) {
    if (state.deepPollTimer) return;
    state.deepPollTimer = window.setInterval(async () => {
      const activeTargets = Object.keys(state.deepScanRunning);
      if (!activeTargets.length || profileId !== state.profileId) {
        window.clearInterval(state.deepPollTimer);
        state.deepPollTimer = null;
        return;
      }
      try {
        const ds = await apiGet(`/api/deep-scan?profile=${encodeURIComponent(profileId)}`);
        state.deepScans = ds.scans || [];
        const sts = ds.statuses || {};
        for (const tgt of activeTargets) {
          const st = sts[tgt];
          if (!st || !st.running) {
            delete state.deepScanRunning[tgt];
            if (st && st.error) {
              toast(`${tgt}: ${st.error}`);
            } else {
              toast(`${t().deepScan.finished} ${tgt}`);
              if (state.activeDeepTarget === tgt) {
                const detail = await apiGet(`/api/deep-scan?profile=${encodeURIComponent(profileId)}&target=${encodeURIComponent(tgt)}`);
                if (detail.report) {
                  state.activeDeepReport = detail.report;
                  state.deepReports[tgt] = detail.report;
                }
              }
            }
          }
        }
        render();
      } catch (_) {}
      if (!Object.keys(state.deepScanRunning).length && state.deepPollTimer) {
        window.clearInterval(state.deepPollTimer);
        state.deepPollTimer = null;
      }
    }, 2000);
  }

  function stopPolling() {
    if (state.pollTimer) {
      window.clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  function startPolling(profileId) {
    stopPolling();
    state.pollTimer = window.setInterval(async () => {
      try {
        const st = await apiGet(`/api/scan/status?profile=${encodeURIComponent(profileId)}`);
        if (!st.running) {
          stopPolling();
          state.scanRunning = false;
          if (st.returncode === 0) {
            toast(t().scanDone);
            state.scanMessage = "";
          } else if (st.returncode != null) {
            state.scanMessage = `${t().scanFailed} (exit ${st.returncode})${st.stderr ? ": " + st.stderr.slice(0, 180) : ""}`;
          }
          const pData = await apiGet("/api/profiles");
          state.profiles = pData.profiles || state.profiles;
          await loadDigest(profileId);
        }
      } catch (_) {
        stopPolling();
        state.scanRunning = false;
        render();
      }
    }, 2500);
  }

  async function triggerScan(profileId) {
    if (state.mode !== "server" || state.scanRunning) return;
    state.scanRunning = true;
    state.scanMessage = "";
    render();
    try {
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ profile: profileId, days: 7 }),
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.error || `HTTP ${res.status}`);
      }
      startPolling(profileId);
    } catch (err) {
      state.scanRunning = false;
      state.scanMessage = `${t().scanFailed}: ${err.message || err}`;
      render();
    }
  }

  async function submitAdhoc(company, domain, stackStr, extraHostsStr, autoScan) {
    state.modalError = "";
    const stack = stackStr.split(",").map((s) => s.trim()).filter(Boolean);
    const extra_hosts = extraHostsStr.split(",").map((s) => s.trim()).filter(Boolean);
    try {
      const res = await fetch("/api/adhoc", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ company, domain, stack, extra_hosts, scan: autoScan }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        state.modalError = body.error || `HTTP ${res.status}`;
        renderModal();
        return;
      }
      state.modalOpen = false;
      const pData = await apiGet("/api/profiles");
      state.profiles = pData.profiles || [];
      await loadDigest(body.profile.id);
      if (autoScan) {
        state.scanRunning = true;
        startPolling(body.profile.id);
        render();
      }
    } catch (err) {
      state.modalError = String(err.message || err);
      renderModal();
    }
  }

  function navIcon(id) {
    const attrs = `width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"`;
    if (id === "overview") return `<svg ${attrs}><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>`;
    if (id === "findings") return `<svg ${attrs}><path d="M12 2l7 4v6c0 5-3.5 9-7 10-3.5-1-7-5-7-10V6l7-4z"/><path d="M12 8v4M12 16h.01"/></svg>`;
    if (id === "infected") return `<svg ${attrs}><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/><path d="M9 9l6 4M15 9l-6 4"/></svg>`;
    if (id === "surface") return `<svg ${attrs}><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 010 18M12 3a14 14 0 000 18"/></svg>`;
    if (id === "lookalikes") return `<svg ${attrs}><path d="M12 2l8 4v6c0 5-3.5 8-8 10-4.5-2-8-5-8-10V6l8-4z"/><path d="M9 12l2 2 4-4"/></svg>`;
    if (id === "threats") return `<svg ${attrs}><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>`;
    if (id === "scorecard") return `<svg ${attrs}><path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 01-2 2H5a2 2 0 01-2-2V5a2 2 0 012-2h11"/></svg>`;
    return `<svg ${attrs}><circle cx="12" cy="8" r="4"/><path d="M4 20c1.5-4 14.5-4 16 0"/></svg>`;
  }

  function renderSidebar() {
    const tr = t();
    const d = state.digest || {};
    const corr = d.correlation || {};
    const cc = corr.counts || {};
    const ext = d.extensions || {};
    const domCount = ((d.surface || {}).domains || []).length;
    const lookCount = ((ext.dnstwist || {}).registered || []).length;
    const stackCount = (((d.pocindex || {}).stack_matches || []).length) + (((ext.advisories || {}).stack_matches || []).length);
    const isServer = state.mode === "server";

    const xonOk = Boolean(state.keys.xon || (ext.xon_domain || {}).api_key_present);
    const hibpOk = Boolean(state.keys.hibp || (ext.hibp || {}).api_key_present);
    const ssOk = Boolean(state.keys.shadowserver || (ext.shadowserver || {}).api_key_present);
    const tgOk = Number((ext.telegram_preview || {}).preview_ok || 0) > 0;
    const auto = state.autoSchedule;
    const autoOn = Boolean(auto && auto.enabled);

    const profileOptions = state.profiles.map((p) => {
      const suffix = p.is_example ? ` (${tr.exampleProfile})`
        : p.source === "adhoc" ? ` (${tr.adhocProfile})`
        : "";
      return `<option value="${esc(p.id)}" ${p.id === state.profileId ? "selected" : ""}>${esc(p.label)}${esc(suffix)}</option>`;
    }).join("");

    const shieldIcon = `<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2l7 4v6c0 5-3.5 9-7 10-3.5-1-7-5-7-10V6l7-4z"/><path d="M9.5 12l1.8 1.8 3.7-3.8"/></svg>`;
    const infSum = ((ext.infected_machines || {}).summary) || {};
    const infHits = (Number(infSum.infected_domains || 0) + Number(infSum.infected_emails || 0) + Number(infSum.infected_ips || 0) + Number(infSum.c2_ip_hits || 0) + Number(infSum.flagged_outbound_connections || 0));
    const scObj = ext.smb_scorecard || {};
    const scLabel = scObj.grade && scObj.grade !== "-" ? `${scObj.score}` : null;
    const items = [
      { id: "overview", label: tr.tabs.overview, count: null },
      { id: "findings", label: tr.tabs.findings, count: cc.actionable != null ? cc.actionable : (cc.active || 0) },
      { id: "infected", label: tr.tabs.infected, count: infHits },
      { id: "surface", label: tr.tabs.surface, count: domCount },
      { id: "lookalikes", label: tr.tabs.lookalikes, count: lookCount },
      { id: "threats", label: tr.tabs.threats, count: stackCount },
      { id: "identity", label: tr.tabs.identity, count: null },
      { id: "scorecard", label: tr.tabs.scorecard, count: scLabel },
    ];

    return `
      <aside class="soc-sidebar">
        <div class="rail-brand">
          <div class="rail-mark">${shieldIcon}</div>
          <div class="rail-brand-text">
            <h1>sr-ai-sec-public</h1>
            <div class="rail-brand-sub">Local AI SOC &amp; EASM</div>
          </div>
        </div>
        ${state.profiles.length > 0 && isServer ? `
          <div class="rail-profile">
            <select id="profile-select" class="profile-select" aria-label="Profile">${profileOptions}</select>
          </div>
        ` : ""}
        <nav class="rail-nav" role="tablist">
          ${items.map((it) => `
            <button type="button" class="nav-item ${state.activeTab === it.id ? "active" : ""}" data-tab="${it.id}" role="tab">
              <span class="nav-item-left">${navIcon(it.id)}<span>${esc(it.label)}</span></span>
              ${it.count != null ? `<span class="tab-count">${fmtNum(it.count)}</span>` : ""}
            </button>
          `).join("")}
        </nav>
        <div class="rail-footer">
          <div class="rail-status-card">
            <div class="rail-status-head">
              <span class="pulse-dot ${autoOn ? "" : "off"}"></span>
              <span>${autoOn ? `${esc(tr.auto.pillPrefix)} ${esc(String(auto.interval_hours))}${esc(tr.auto.hoursSuffix)}` : esc(isServer ? tr.modeLive : tr.modeStandalone)}</span>
            </div>
            ${autoOn && auto.next_run_utc ? `<div class="rail-status-sub">${esc(tr.auto.next)}: ${esc(auto.next_run_utc)}</div>` : ""}
            <div class="rail-health-row">
              <span class="health-item"><span class="health-dot ${xonOk ? "ok" : ""}"></span>XON</span>
              <span class="health-item"><span class="health-dot ${hibpOk ? "ok" : ""}"></span>HIBP</span>
              <span class="health-item"><span class="health-dot ${ssOk ? "ok" : ""}"></span>SS</span>
              <span class="health-item"><span class="health-dot ${tgOk ? "ok" : ""}"></span>TG</span>
            </div>
          </div>
        </div>
      </aside>
    `;
  }

  function renderTopbar() {
    const tr = t();
    const d = state.digest;
    const isServer = state.mode === "server";
    const activeLabel = tr.tabs[state.activeTab] || tr.tabs.overview;

    const themeIcon = state.theme === "dark"
      ? `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>`
      : `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.79A9 9 0 1111.21 3 7 7 0 0021 12.79z"/></svg>`;

    return `
      <header class="soc-topbar">
        <div class="topbar-left">
          <h2 class="topbar-view-title">${esc(activeLabel)}</h2>
          ${d ? `<div class="topbar-meta">
            <span class="pill ${isServer ? "pill-ok" : "pill-accent"}">${esc(isServer ? tr.modeLive : tr.modeStandalone)}</span>
            <span>${esc(d.generated || "—")}</span>
            <span>·</span>
            <span>${esc(d.days || 7)}d</span>
          </div>` : ""}
        </div>
        <div class="topbar-controls">
          ${isServer ? `<button type="button" class="btn btn-icon" id="btn-quick-scan" title="${esc(tr.quickScan)}">+ ${esc(tr.quickScan)}</button>` : ""}
          <div class="segmented" role="group" aria-label="Language">
            <button type="button" data-lang="da" class="${state.lang === "da" ? "active" : ""}">DA</button>
            <button type="button" data-lang="en" class="${state.lang === "en" ? "active" : ""}">EN</button>
          </div>
          <button type="button" class="btn btn-icon" id="btn-theme" title="${esc(state.theme === "dark" ? tr.themeLight : tr.themeDark)}">${themeIcon}</button>
          ${isServer ? `
            <button type="button" class="btn" id="btn-scan" ${state.scanRunning ? "disabled" : ""}>
              ${state.scanRunning ? `<span class="spinner"></span> ${esc(tr.scanning)}` : esc(tr.scanNow)}
            </button>
            <a class="btn btn-primary" href="/api/export.html?profile=${encodeURIComponent(state.profileId)}">${esc(tr.exportHtml)}</a>
          ` : ""}
        </div>
      </header>
      ${state.scanMessage ? `<div style="padding:12px 22px 0"><div class="banner banner-warn" style="margin-bottom:0"><span>${esc(state.scanMessage)}</span></div></div>` : ""}
    `;
  }

  function renderTabs() {
    return "";
  }

  function renderTrendSvg(trends) {
    const tr = t();
    const dates = (trends && trends.dates) || [];
    if (!dates.length) {
      return `<div class="empty-state"><p>${esc(tr.overview.trendsEmpty)}</p></div>`;
    }
    const series = [
      { key: "active", label: tr.overview.legendActive, color: "var(--chart-1)", vals: (trends.active || []).map(Number) },
      { key: "high_crit", label: tr.overview.legendHighCrit, color: "var(--chart-2)", vals: (trends.high_crit || []).map(Number) },
      { key: "lookalikes", label: tr.overview.legendLookalikes, color: "var(--chart-3)", vals: (trends.lookalikes || []).map(Number) },
      { key: "tg_matches", label: tr.overview.legendTg, color: "var(--chart-4)", vals: (trends.tg_matches || []).map(Number) },
    ];
    const maxVal = Math.max(4, ...series.flatMap((s) => s.vals));
    const W = 560, H = 190, pl = 34, pr = 16, pt = 14, pb = 28;
    const pw = W - pl - pr, ph = H - pt - pb;
    const xAt = (i) => dates.length === 1 ? pl + pw / 2 : pl + (i / (dates.length - 1)) * pw;
    const yAt = (v) => pt + ph - (Math.max(0, v) / maxVal) * ph;

    let grid = "";
    for (let g = 0; g <= 4; g++) {
      const val = Math.round((maxVal * g) / 4);
      const y = yAt(val).toFixed(1);
      grid += `<line x1="${pl}" y1="${y}" x2="${W - pr}" y2="${y}" stroke="var(--hairline)" stroke-width="1"/>`;
      grid += `<text x="${pl - 6}" y="${Number(y) + 4}" text-anchor="end" font-size="10" fill="var(--muted)">${val}</text>`;
    }

    let paths = "";
    for (const s of series) {
      if (!s.vals.length) continue;
      if (s.vals.length > 1) {
        const pts = s.vals.map((v, i) => `${xAt(i).toFixed(1)},${yAt(v).toFixed(1)}`).join(" ");
        paths += `<polyline fill="none" stroke="${s.color}" stroke-width="2" points="${pts}"/>`;
      }
      s.vals.forEach((v, i) => {
        if (s.vals.length <= 16 || i === s.vals.length - 1 || i === 0) {
          paths += `<circle cx="${xAt(i).toFixed(1)}" cy="${yAt(v).toFixed(1)}" r="${s.vals.length === 1 ? 4.5 : 3}" fill="${s.color}"><title>${esc(s.label)}: ${v} (${esc(dates[i] || "")})</title></circle>`;
        }
      });
    }

    const xLabels = dates.length === 1
      ? `<text x="${xAt(0)}" y="${H - 8}" text-anchor="middle" font-size="10" fill="var(--muted)">${esc(dates[0])}</text>`
      : `<text x="${pl}" y="${H - 8}" text-anchor="start" font-size="10" fill="var(--muted)">${esc(dates[0])}</text>` +
        `<text x="${W - pr}" y="${H - 8}" text-anchor="end" font-size="10" fill="var(--muted)">${esc(dates[dates.length - 1])}</text>`;

    return `
      <div class="chart-wrap">
        <svg viewBox="0 0 ${W} ${H}" width="100%" height="190" role="img" aria-label="${esc(tr.overview.trends)}">
          ${grid}
          ${paths}
          ${xLabels}
        </svg>
      </div>
      <div class="chart-legend">
        ${series.map((s) => `<span><span class="legend-dot" style="background:${s.color}"></span>${esc(s.label)}: <strong class="num">${s.vals.length ? s.vals[s.vals.length - 1] : 0}</strong></span>`).join("")}
      </div>
    `;
  }

  function renderOverview() {
    const tr = t();
    const d = state.digest;
    const corr = d.correlation || {};
    const cc = corr.counts || {};
    const entities = corr.entities || [];
    const ext = d.extensions || {};
    const sd = ext.surface_deep || {};
    const poc = d.pocindex || {};
    const adv = ext.advisories || {};
    const dt = ext.dnstwist || {};
    const looks = dt.registered || [];
    const looksMx = looks.filter((l) => l.has_mx && !l.owned).length;
    const peakEntity = entities.reduce((acc, e) => (!acc || (e.risk_score || 0) > (acc.risk_score || 0)) ? e : acc, null);
    const liveHosts = sd.hosts_checked || ((d.surface || {}).domains || []).length;
    const subsResolved = sd.subdomains_resolved || 0;
    const stackCves = (poc.stack_matches || []).length;
    const advMatches = (adv.stack_matches || []).length;

    const xonOk = Boolean(state.keys.xon || (ext.xon_domain || {}).api_key_present);
    const hibpOk = Boolean(state.keys.hibp || (ext.hibp || {}).api_key_present);
    const ssOk = Boolean(state.keys.shadowserver || (ext.shadowserver || {}).api_key_present);

    const rems = corr.remediations || [];
    const rc = corr.remediation_counts || {};

    return `
      ${(d.watchlist?.domains || []).length ? `
        <div class="domain-strip">
          <div class="tag-row">
            ${d.watchlist.domains.slice(0, 8).map((dom) => `<span class="pill pill-unknown mono">${esc(dom)}</span>`).join("")}
          </div>
          <span class="mono muted">${esc(d.watchlist?.person || state.profileId)}</span>
        </div>
      ` : ""}
      <section class="kpi-grid-4">
        <div class="kpi-card accent-crit">
          <div class="kpi-label">${esc(tr.kpi.activeFindings)}</div>
          <div class="kpi-val">${fmtNum(cc.actionable != null ? cc.actionable : (cc.active || 0))}</div>
          <div class="kpi-foot">
            <span class="pill ${(cc.critical || 0) + (cc.high || 0) > 0 ? "pill-crit" : "pill-ok"}">${fmtNum((cc.critical || 0) + (cc.high || 0))} ${esc(tr.kpi.critHigh)}</span>
            ${cc.threats != null ? `<span class="pill pill-warn">${fmtNum(cc.threats)} ${esc(tr.kpi.threatsCount)}</span>` : ""}
            ${(cc.suppressed || 0) > 0 ? `<span class="pill pill-unknown">${fmtNum(cc.suppressed)} ${esc(tr.kpi.suppressedCount)}</span>` : ""}
          </div>
        </div>
        <div class="kpi-card accent-warn">
          <div class="kpi-label">${esc(tr.kpi.peakRisk)}</div>
          <div class="kpi-val" style="color:${peakEntity ? riskColor(peakEntity.risk_score) : "var(--ink)"}">${peakEntity ? fmtNum(peakEntity.risk_score) : "0"}</div>
          <div class="kpi-foot">${peakEntity ? `${esc(peakEntity.label)} · ${riskPill(peakEntity.risk_level, peakEntity.risk_score)}` : "—"}</div>
        </div>
        <div class="kpi-card accent-ok">
          <div class="kpi-label">${esc(tr.kpi.domainsHosts)}</div>
          <div class="kpi-val">${fmtNum(((d.surface || {}).domains || []).length)}</div>
          <div class="kpi-foot">${fmtNum(liveHosts)} ${esc(tr.kpi.liveHosts)} · ${fmtNum(subsResolved)} ${esc(tr.kpi.subsResolved)}</div>
        </div>
        <div class="kpi-card accent-info">
          <div class="kpi-label">${esc(state.lang === "da" ? "Trussels- & brandsignaler" : "Threat & brand signals")}</div>
          <div class="kpi-val">${fmtNum(stackCves + advMatches + looks.length)}</div>
          <div class="kpi-foot">
            <span class="pill ${stackCves + advMatches > 0 ? "pill-accent" : "pill-ok"}">${fmtNum(stackCves + advMatches)} CVE/Adv</span>
            <span class="pill ${looksMx > 0 ? "pill-warn" : "pill-unknown"}">${fmtNum(looks.length)} (${fmtNum(looksMx)} MX)</span>
          </div>
        </div>
      </section>

      <div class="two-col">
        <section class="card">
          <div class="section-header">
            <h2 class="section-title">${esc(tr.overview.entities)}</h2>
            <span class="section-sub">${esc(tr.overview.entitiesSub)}</span>
          </div>
          <div class="card-grid">
            ${entities.map((e) => {
              const delta = Number(e.score_delta_7d || 0);
              const dCls = delta > 0 ? "pill-bad" : delta < 0 ? "pill-ok" : "pill-unknown";
              const dTxt = delta > 0 ? `+${delta} 7d` : `${delta} 7d`;
              return `
                <button type="button" class="entity-card" data-entity-jump="${esc(e.id)}">
                  <div class="entity-top">
                    <div>
                      <div class="entity-type">${esc(tr.etype[e.type] || e.type)}</div>
                      <div class="entity-label">${esc(e.label)}</div>
                    </div>
                    ${riskPill(e.risk_level, e.risk_score)}
                  </div>
                  <div class="entity-score-row">
                    <span class="score-num" style="color:${riskColor(e.risk_score)}">${fmtNum(e.risk_score)}</span>
                    <div class="score-bar"><div class="score-fill" style="width:${Math.max(2, Math.min(100, Number(e.risk_score || 0)))}%;background:${riskColor(e.risk_score)}"></div></div>
                    <span class="pill ${dCls}">${esc(dTxt)}</span>
                  </div>
                  <div class="entity-meta">
                    <span>${fmtNum(e.open_findings)} ${esc(tr.overview.direct)}</span>
                    <span>·</span>
                    <span>${fmtNum(e.linked_findings)} ${esc(tr.overview.linked)}</span>
                  </div>
                </button>
              `;
            }).join("")}
          </div>
        </section>

        <section class="card">
          <div class="section-header">
            <h2 class="section-title">${esc(tr.overview.trends)}</h2>
            <span class="section-sub">${esc(tr.overview.trendsSub)}</span>
          </div>
          ${renderTrendSvg(corr.trends)}
        </section>
      </div>

      <section class="section">
        <div class="section-header">
          <h2 class="section-title">${esc(tr.overview.remediations)}</h2>
          <span class="section-sub">${fmtNum(rc.quick_wins || 0)} ${esc(tr.overview.quickWins)} · −${fmtNum(rc.total_risk_drop || 0)} ${esc(tr.overview.riskDrop)}</span>
        </div>
        ${rems.length ? `<div class="rem-list">${rems.map((r) => `
          <div class="rem-card sev-${esc(r.severity || "info")}">
            <div class="rem-head">
              <div class="rem-title">#${esc(r.priority_rank || "•")} ${esc(r.title)}</div>
              <div class="rem-meta">
                ${sevPill(r.severity)}
                <span class="pill pill-unknown">${esc(r.effort || "")}</span>
                <span class="pill pill-ok">−${fmtNum(r.risk_drop || 0)}</span>
                <span class="pill pill-primary">${esc(r.entity_label || r.entity_id)}</span>
              </div>
            </div>
            <div class="rem-body">${esc(r.why || "")}</div>
            ${r.steps ? `<div class="rem-body"><strong>${esc(r.steps)}</strong></div>` : ""}
            ${r.copy_paste_fix ? `
              <details class="rem-fix">
                <summary>${esc(tr.showChecklist)}</summary>
                <div style="margin-top:6px"><button type="button" class="btn" data-copy-idx="${esc(r.rem_id)}">${esc(tr.copyFix)}</button></div>
                <pre class="code-box" id="fix-${esc(r.rem_id)}">${esc(r.copy_paste_fix)}</pre>
              </details>
            ` : ""}
          </div>
        `).join("")}</div>` : `<div class="empty-state"><p>${esc(tr.overview.noRem)}</p></div>`}
      </section>
    `;
  }

  function exposurePill(status) {
    const s = String(status || "direct_asset");
    const cls = s === "confirmed_live" ? "pill-crit"
      : s === "direct_asset" ? "pill-warn"
      : s === "local_repo_only" || s === "unverified_watchlist_only" ? "pill-unknown"
      : "pill-accent";
    const label = (t().context.status && t().context.status[s]) || s;
    return `<span class="pill ${cls}">${esc(label)}</span>`;
  }

  function renderFindings() {
    const tr = t();
    const corr = state.digest.correlation || {};
    const all = corr.findings || [];
    const entities = corr.entities || [];
    const mitreCounts = corr.mitre_counts || {};
    const q = state.fSearch.trim().toLowerCase();

    const filtered = all.filter((f) => {
      if (state.fStatus === "active" && (f.status === "resolved" || f.status === "suppressed")) return false;
      if (state.fStatus !== "active" && state.fStatus !== "all" && f.status !== state.fStatus) return false;
      if (state.fSeverity === "all" && !state.fShowInfo && state.fStatus === "active" && f.severity === "info") return false;
      if (state.fSeverity !== "all" && f.severity !== state.fSeverity) return false;
      if (state.fCategory !== "all" && String(f.category || "hardening") !== state.fCategory) return false;
      if (state.fEntity !== "all" && f.entity_id !== state.fEntity && !(f.related_entity_ids || []).includes(state.fEntity)) return false;
      if (state.fMitre && f.mitre !== state.fMitre) return false;
      if (q) {
        const hay = `${f.title} ${f.detail} ${f.entity_id} ${f.source_repo} ${f.kind} ${f.mitre} ${f.suppression_reason || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const ruleSourceMap = Object.fromEntries((state.suppressions || []).map((r) => [r.id, r.source]));
    const remByEntityKind = Object.fromEntries((corr.remediations || []).map((r) => [`${r.entity_id}|${r.finding_kind}`, r]));
    const remByKind = {};
    for (const r of (corr.remediations || [])) {
      if (!remByKind[r.finding_kind]) remByKind[r.finding_kind] = r;
    }
    const infoCount = all.filter((f) => f.status !== "resolved" && f.status !== "suppressed" && f.severity === "info").length;
    const suppCount = all.filter((f) => f.status === "suppressed").length;
    const entityLabelMap = Object.fromEntries(entities.map((e) => [e.id, e.label]));
    const mitreChips = Object.entries(mitreCounts).map(([code, cnt]) => `
      <button type="button" class="chip ${state.fMitre === code ? "active" : ""}" data-mitre="${esc(code)}">
        <span class="mono">${esc(code)}</span> <span>${fmtNum(cnt)}</span>
      </button>
    `).join("");

    return `
      <section class="section">
        <div class="filter-bar">
          <input type="search" class="input" id="f-search" placeholder="${esc(tr.findings.searchPlaceholder)}" value="${esc(state.fSearch)}">
          <select class="select" id="f-status">
            ${["active", "all", "new", "changed", "open", "suppressed", "resolved"].map((st) => `<option value="${st}" ${state.fStatus === st ? "selected" : ""}>${esc(tr.status[st])}${st === "suppressed" && suppCount ? ` (${suppCount})` : ""}</option>`).join("")}
          </select>
          <select class="select" id="f-entity">
            <option value="all">${esc(tr.findings.allEntities)}</option>
            ${entities.map((e) => `<option value="${esc(e.id)}" ${state.fEntity === e.id ? "selected" : ""}>${esc(e.label)}</option>`).join("")}
          </select>
          <button type="button" class="chip ${state.fShowInfo ? "active" : ""}" id="f-toggle-info">${esc(tr.findings.showInfo)} (${fmtNum(infoCount)})</button>
          <button type="button" class="btn" id="f-reset">${esc(tr.findings.clearFilters)}</button>
          <span class="section-sub" style="margin-left:auto">${esc(tr.findings.showing)} ${fmtNum(filtered.length)} ${esc(tr.findings.of)} ${fmtNum(all.length)}</span>
        </div>
        <div class="filter-bar">
          ${["all", "threat", "hardening"].map((cat) => `
            <button type="button" class="chip ${state.fCategory === cat ? "active" : ""}" data-cat="${cat}">
              ${esc(tr.cat[cat])}
            </button>
          `).join("")}
          <span class="section-sub" style="margin:0 4px">·</span>
          ${["all", "critical", "high", "medium", "low", "info"].map((sev) => `
            <button type="button" class="chip ${state.fSeverity === sev ? "active" : ""}" data-sev="${sev}">
              ${esc(sev === "all" ? tr.status.all : tr.sev[sev])}
            </button>
          `).join("")}
        </div>
        ${mitreChips ? `<div class="filter-bar"><span class="section-sub">${esc(tr.findings.mitreFilter)}</span>${mitreChips}</div>` : ""}

        <div class="table-wrap">
          ${filtered.length ? `
            <table>
              <thead>
                <tr>
                  <th>${esc(tr.findings.colStatus)}</th>
                  <th>${esc(tr.findings.colSeverity)}</th>
                  <th>${esc(tr.findings.kind)}</th>
                  <th>${esc(tr.findings.colEntity)}</th>
                  <th>${esc(tr.findings.colTitle)}</th>
                  <th>${esc(tr.findings.colMitre)}</th>
                  <th>${esc(tr.findings.colSource)}</th>
                </tr>
              </thead>
              <tbody>
                ${filtered.map((f) => {
                  const open = state.expandedFindings.has(f.finding_id);
                  const mUrl = mitreLink(f.mitre);
                  return `
                    <tr class="clickable sev-${esc(f.severity || "info")}" data-finding="${esc(f.finding_id)}">
                      <td>${statusPill(f.status)}</td>
                      <td>${sevPill(f.severity)}</td>
                      <td>${catPill(f.category)}</td>
                      <td>${esc(entityLabelMap[f.entity_id] || f.entity_id)}</td>
                      <td>
                        <strong>${esc(f.title)}</strong>
                        ${f.universe_context && (f.universe_context.where_da || f.universe_context.where_en) ? `
                          <div class="ctx-preview">
                            ${exposurePill(f.universe_context.exposure_status)}
                            <span>${esc(state.lang === "da" ? f.universe_context.where_da : f.universe_context.where_en)}</span>
                          </div>
                        ` : ""}
                      </td>
                      <td>${f.mitre ? `<span class="pill pill-accent mono">${esc(f.mitre)}</span>` : "—"}</td>
                      <td class="muted">${esc(f.source_repo)}</td>
                    </tr>
                    ${open ? (() => {
                      const rem = remByEntityKind[`${f.entity_id}|${f.kind}`] || remByKind[f.kind] || null;
                      const evList = Array.isArray(f.evidence) ? f.evidence : [];
                      const relIds = Array.isArray(f.related_entity_ids) ? f.related_entity_ids : [];
                      const uc = f.universe_context || null;
                      const domJump = String(f.entity_id || "").startsWith("domain:")
                        ? String(f.entity_id).slice(7).toLowerCase()
                        : (relIds.find((rid) => String(rid).startsWith("domain:")) || "").slice(7).toLowerCase();
                      return `
                      <tr class="detail-row"><td colspan="7">
                        ${uc && (uc.where_da || uc.where_en) ? `
                          <div class="universe-box u-${esc(uc.exposure_status || "direct_asset")}">
                            <div class="universe-head">
                              <span class="universe-title">${esc(tr.context.title)}</span>
                              <div class="tag-row">
                                ${exposurePill(uc.exposure_status)}
                                ${uc.owner_label ? `<span class="pill pill-unknown">${esc(uc.owner_label)}</span>` : ""}
                                ${uc.hosting ? `<span class="pill pill-accent mono">${esc(uc.hosting)}</span>` : ""}
                              </div>
                            </div>
                            <div class="universe-grid">
                              <div>
                                <div class="universe-label">${esc(tr.context.whyLabel)}</div>
                                <div class="universe-text">${esc(state.lang === "da" ? uc.where_da : uc.where_en)}</div>
                              </div>
                              <div>
                                <div class="universe-label">${esc(tr.context.impactLabel)}</div>
                                <div class="universe-text">${esc(state.lang === "da" ? uc.what_it_means_da : uc.what_it_means_en)}</div>
                              </div>
                            </div>
                            ${((uc.matched_live_hosts || []).length || (uc.matched_repos || []).length) ? `
                              <div class="universe-assets">
                                ${(uc.matched_live_hosts || []).length ? `
                                  <div class="tag-row">
                                    <span class="universe-label" style="margin:0">${esc(tr.context.liveHosts)}:</span>
                                    ${uc.matched_live_hosts.map((lh) => `<button type="button" class="chip mono" data-domain-jump="${esc(domJump || lh)}">${esc(lh)}</button>`).join("")}
                                  </div>
                                ` : ""}
                                ${(uc.matched_repos || []).length ? `
                                  <div class="tag-row">
                                    <span class="universe-label" style="margin:0">${esc(tr.context.repos)}:</span>
                                    ${uc.matched_repos.map((rp) => `<span class="pill pill-unknown mono">${esc(rp)}</span>`).join("")}
                                  </div>
                                ` : ""}
                              </div>
                            ` : ""}
                            ${(uc.next_step_da || uc.next_step_en) ? `
                              <div class="universe-next">
                                <strong>${esc(tr.context.nextLabel)}:</strong> ${esc(state.lang === "da" ? uc.next_step_da : uc.next_step_en)}
                              </div>
                            ` : ""}
                          </div>
                        ` : ""}
                        <div class="detail-grid" style="margin-bottom:10px">
                          <div class="detail-item" style="grid-column:1/-1">
                            <dt>${esc(tr.findings.detail)}</dt>
                            <dd>${esc(f.detail || "—")}</dd>
                          </div>
                          ${evList.length ? `
                            <div class="detail-item" style="grid-column:1/-1">
                              <dt>${esc(tr.findings.evidence)}</dt>
                              <dd><ul class="list-compact">${evList.map((ev) => {
                                const u = safeUrl(ev);
                                return `<li class="mono">${u ? `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(ev)} ↗</a>` : esc(ev)}</li>`;
                              }).join("")}</ul></dd>
                            </div>
                          ` : ""}
                          ${relIds.length ? `
                            <div class="detail-item" style="grid-column:1/-1">
                              <dt>${esc(tr.findings.blastRadius)}</dt>
                              <dd class="tag-row" style="margin-top:4px">
                                ${relIds.map((rid) => `<button type="button" class="chip" data-entity-jump="${esc(rid)}">${esc(entityLabelMap[rid] || rid)}</button>`).join("")}
                                ${domJump ? `<button type="button" class="btn" data-domain-jump="${esc(domJump)}">${esc(tr.findings.inspectDomain)} (${esc(domJump)}) →</button>` : ""}
                              </dd>
                            </div>
                          ` : ""}
                        </div>
                        ${rem ? `
                          <div class="card" style="margin-bottom:10px;padding:10px 12px;background:var(--surface)">
                            <div class="rem-head">
                              <strong style="font-size:12.5px">${esc(tr.findings.recommendedFix)}: ${esc(rem.title)}</strong>
                              <span class="rem-meta">
                                <span class="pill pill-unknown">${esc(rem.effort || "")}</span>
                                <span class="pill pill-ok">−${fmtNum(rem.risk_drop || 0)}</span>
                              </span>
                            </div>
                            ${rem.why ? `<div class="rem-body">${esc(rem.why)}</div>` : ""}
                            ${rem.steps ? `<div class="rem-body"><strong>${esc(rem.steps)}</strong></div>` : ""}
                            ${rem.copy_paste_fix ? `
                              <details class="rem-fix">
                                <summary>${esc(tr.showChecklist)}</summary>
                                <div style="margin-top:6px"><button type="button" class="btn" data-copy-text="${esc(rem.copy_paste_fix)}">${esc(tr.copyFix)}</button></div>
                                <pre class="code-box">${esc(rem.copy_paste_fix)}</pre>
                              </details>
                            ` : ""}
                          </div>
                        ` : ""}
                        ${f.verify_cmd ? `
                          <div class="card" style="margin-bottom:10px;padding:9px 12px;background:var(--surface)">
                            <div class="rem-head" style="margin-bottom:4px">
                              <span style="font-size:11px;font-weight:650;text-transform:uppercase;letter-spacing:0.04em;color:var(--muted)">${esc(tr.findings.verifyCmd)}</span>
                              <button type="button" class="btn" data-copy-text="${esc(f.verify_cmd)}">${esc(tr.findings.copyCmd)}</button>
                            </div>
                            <pre class="code-box" style="margin-top:0">${esc(f.verify_cmd)}</pre>
                          </div>
                        ` : ""}
                        <dl class="detail-grid">
                          <div class="detail-item"><dt>${esc(tr.findings.kind)}</dt><dd class="mono">${esc(f.kind || "—")}</dd></div>
                          <div class="detail-item"><dt>${esc(tr.findings.pivot)}</dt><dd class="mono">${esc(f.pivot_from || "—")}</dd></div>
                          <div class="detail-item"><dt>${esc(tr.findings.confidence)}</dt><dd class="num">${fmtPct(f.confidence)}</dd></div>
                          <div class="detail-item"><dt>${esc(tr.findings.firstSeen)}</dt><dd class="mono">${esc(f.first_seen || "—")}</dd></div>
                          <div class="detail-item"><dt>${esc(tr.findings.lastSeen)}</dt><dd class="mono">${esc(f.last_seen || "—")}</dd></div>
                          ${mUrl ? `<div class="detail-item"><dt>MITRE ATT&amp;CK</dt><dd><a href="${esc(mUrl)}" target="_blank" rel="noopener noreferrer">${esc(f.mitre)} ↗</a></dd></div>` : ""}
                          ${f.status === "suppressed" ? `<div class="detail-item" style="grid-column:1/-1"><dt>${esc(tr.findings.suppressedBy)} (${esc(f.suppression_id || "—")})</dt><dd>${esc(f.suppression_reason || "—")}${ruleSourceMap[f.suppression_id] === "config" ? ` <span class="pill pill-unknown">${esc(tr.findings.configRuleNote)}</span>` : ""}</dd></div>` : ""}
                        </dl>
                        ${state.mode === "server" && f.status !== "resolved" ? `
                          <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap">
                            ${f.status === "suppressed" && ruleSourceMap[f.suppression_id] === "local"
                              ? `<button type="button" class="btn" data-restore-id="${esc(f.suppression_id)}">${esc(tr.findings.restoreBtn)}</button>`
                              : f.status !== "suppressed"
                                ? `<button type="button" class="btn" data-suppress-fid="${esc(f.finding_id)}">${esc(tr.findings.suppressBtn)}</button>`
                                : ""}
                          </div>
                        ` : ""}
                      </td></tr>`;
                    })() : ""}
                  `;
                }).join("")}
              </tbody>
            </table>
          ` : `<div class="empty-state"><p>${esc(tr.findings.noneMatch)}</p></div>`}
        </div>
      </section>
    `;
  }

  function renderDeepScanPanel() {
    const tr = t();
    const dsTr = tr.deepScan;
    const saved = state.deepScans || [];
    const runningKeys = Object.keys(state.deepScanRunning || {});
    if (!saved.length && !runningKeys.length && !state.activeDeepReport) {
      return "";
    }
    const rep = state.activeDeepReport;
    const sum = (rep && rep.summary) || {};
    const pillTargets = Array.from(new Set([...saved.map((s) => s.target), ...runningKeys]));
    const cspCls = (g) => g === "strong" ? "pill-ok" : g === "moderate" ? "pill-primary" : g === "weak" ? "pill-warn" : g === "missing" ? "pill-bad" : "pill-unknown";

    return `
      <section class="section" id="deep-scan-panel">
        <div class="section-header">
          <h2 class="section-title">${esc(dsTr.panelTitle)}${rep ? `: <span class="mono">${esc(rep.target)}</span>` : ""}</h2>
          <div class="tag-row">
            ${rep && state.mode === "server" ? `<button type="button" class="btn btn-sm" data-deep-run="${esc(rep.target)}" data-deep-mode="${esc(rep.mode || "auto")}" ${state.deepScanRunning[rep.target] ? "disabled" : ""}>${state.deepScanRunning[rep.target] ? `<span class="spinner"></span> ${esc(dsTr.scanning)}` : esc(dsTr.btnRerun)}</button>` : ""}
            ${rep ? `<button type="button" class="btn btn-sm" id="deep-close">${esc(dsTr.btnClose)}</button>` : ""}
          </div>
        </div>
        <div class="deep-tabs">
          ${pillTargets.map((tgt) => {
            const isRun = Boolean(state.deepScanRunning[tgt]);
            const isAct = rep && rep.target === tgt;
            return `<button type="button" class="deep-tab ${isAct ? "active" : ""}" data-deep-open="${esc(tgt)}">${isRun ? `<span class="spinner"></span>` : ""}${esc(tgt)}</button>`;
          }).join("")}
        </div>
        ${!rep ? `
          <div class="card section-sub">${esc(dsTr.savedScans)}: ${fmtNum(saved.length)}${runningKeys.length ? ` · ${esc(dsTr.scanning)} ${esc(runningKeys.join(", "))}` : ""}</div>
        ` : `
          <div class="card" style="margin-bottom:14px">
            <div class="topbar-meta" style="margin-bottom:12px">
              <span class="pill pill-primary mono">${esc(rep.mode || "domain")}</span>
              <span>${esc(rep.scanned_at || "—")}</span>
              <span>· ${esc(String(rep.duration_s || 0))}s</span>
              ${Object.keys(rep.discovery_sources || {}).length ? `<span>· ${esc(dsTr.sources)}: ${Object.entries(rep.discovery_sources).map(([k, v]) => `<span class="pill pill-unknown mono">${esc(k)}:${fmtNum(v)}</span>`).join(" ")}</span>` : ""}
              ${(rep.wildcard_ips || []).length ? `<span class="pill pill-warn">${esc(dsTr.wildcardNote)}</span>` : ""}
            </div>
            <div class="kpi-grid-6">
              <div class="kpi-card accent-ok"><div class="kpi-label">${esc(dsTr.kpiSubs)}</div><div class="kpi-val">${fmtNum(sum.subdomains_live || 0)} / ${fmtNum(sum.subdomains_total || 0)}</div></div>
              <div class="kpi-card accent-info"><div class="kpi-label">${esc(dsTr.kpiPages)}</div><div class="kpi-val">${fmtNum(sum.pages_crawled || 0)}</div></div>
              <div class="kpi-card accent-info"><div class="kpi-label">${esc(dsTr.kpiJs)}</div><div class="kpi-val">${fmtNum(sum.js_bundles_scanned || 0)}</div></div>
              <div class="kpi-card accent-warn"><div class="kpi-label">${esc(dsTr.kpiApi)}</div><div class="kpi-val">${fmtNum(sum.api_routes_found || 0)} / ${fmtNum(sum.backend_urls_found || 0)}</div></div>
              <div class="kpi-card ${Number(sum.exposed_files_count || 0) > 0 ? "accent-crit" : "accent-ok"}"><div class="kpi-label">${esc(dsTr.kpiExposed)}</div><div class="kpi-val">${fmtNum(sum.exposed_files_count || 0)}</div></div>
              <div class="kpi-card ${Number(sum.findings_high_crit || 0) > 0 ? "accent-crit" : "accent-warn"}"><div class="kpi-label">${esc(dsTr.kpiFindings)}</div><div class="kpi-val">${fmtNum(sum.findings_high_crit || 0)} / ${fmtNum(sum.findings_total || 0)}</div></div>
            </div>
          </div>

          <div class="section" style="margin-bottom:16px">
            <div class="section-header"><h3 class="section-title">${esc(dsTr.findingsTitle)} (${fmtNum((rep.findings || []).length)})</h3></div>
            ${(rep.findings || []).length ? `
              <div class="table-wrap">
                <table>
                  <thead><tr><th>${esc(tr.findings.colSev)}</th><th>${esc(tr.surface.colHost)}</th><th>${esc(tr.findings.colFinding)}</th></tr></thead>
                  <tbody>
                    ${(rep.findings || []).map((f, idx) => {
                      const fKey = `${rep.target}:${idx}`;
                      const fOpen = state.expandedDeepFindings.has(fKey);
                      return `
                        <tr class="clickable sev-${esc(f.severity || "info")}" data-deep-finding="${esc(fKey)}">
                          <td>${sevPill(f.severity)}</td>
                          <td class="mono">${esc(f.host || "")}</td>
                          <td><strong>${esc(f.title || "")}</strong><div class="section-sub">${esc(f.detail || "")}</div></td>
                        </tr>
                        ${fOpen ? `
                          <tr class="detail-row"><td colspan="3">
                            <div class="inspector-grid">
                              <div class="inspector-block">
                                <h4>${esc(tr.findings.evidence)}</h4>
                                ${(f.evidence || []).length ? `<ul class="evidence-list">${f.evidence.map((ev) => `<li class="mono">${esc(ev)}</li>`).join("")}</ul>` : `<div class="section-sub">—</div>`}
                              </div>
                              <div class="inspector-block">
                                <h4>${esc(tr.findings.recommendedFix)}</h4>
                                <p style="margin:0 0 8px;font-size:12.5px">${esc(f.remediation || "")}</p>
                                ${f.verify_cmd ? `<div class="verify-cmd"><code class="mono">${esc(f.verify_cmd)}</code><button type="button" class="btn btn-sm" data-copy-text="${esc(f.verify_cmd)}">${esc(tr.copyFix)}</button></div>` : ""}
                              </div>
                            </div>
                          </td></tr>
                        ` : ""}
                      `;
                    }).join("")}
                  </tbody>
                </table>
              </div>
            ` : `<div class="card section-sub">${esc(dsTr.noDeepFindings)}</div>`}
          </div>

          ${(rep.subdomains || []).length ? `
            <div class="section" style="margin-bottom:16px">
              <div class="section-header"><h3 class="section-title">${esc(dsTr.subdomainsTitle)} (${fmtNum(rep.subdomains.length)})</h3></div>
              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>${esc(tr.surface.colHost)}</th>
                      <th>${esc(dsTr.colSource)}</th>
                      <th>${esc(dsTr.colState)}</th>
                      <th>${esc(tr.surface.cname)}</th>
                      <th>${esc(dsTr.colHosting)}</th>
                      <th>HTTP</th>
                      <th>TLS</th>
                      ${state.mode === "server" ? `<th>${esc(dsTr.colAction)}</th>` : ""}
                    </tr>
                  </thead>
                  <tbody>
                    ${rep.subdomains.map((s) => `
                      <tr>
                        <td class="mono"><strong>${esc(s.host)}</strong></td>
                        <td><span class="pill pill-unknown mono">${esc(s.source || "—")}</span></td>
                        <td>${s.is_private ? `<span class="pill pill-warn">${esc(dsTr.privateIp)}</span>` : s.live ? `<span class="pill pill-ok">${esc(tr.surface.live)}</span>` : `<span class="pill pill-unknown">${esc(tr.surface.noAnswer)}</span>`}</td>
                        <td class="mono">${esc(s.cname || (s.ips || []).join(", ") || "—")}</td>
                        <td>${esc(s.hosting || "—")}</td>
                        <td class="num">${s.http_status ? `<span class="pill ${s.http_status < 400 ? "pill-ok" : "pill-warn"}">${esc(String(s.http_status))}</span>` : "—"}</td>
                        <td class="mono">${s.tls_protocol ? `${esc(s.tls_protocol)}${s.tls_days_left != null ? ` · ${fmtNum(s.tls_days_left)}d` : ""}` : "—"}</td>
                        ${state.mode === "server" ? `<td>${s.live && !s.is_private ? `<button type="button" class="btn btn-sm" data-deep-run="${esc(s.host)}" data-deep-mode="host" ${state.deepScanRunning[s.host] ? "disabled" : ""}>${state.deepScanRunning[s.host] ? `<span class="spinner"></span>` : esc(dsTr.btnHost)}</button>` : "—"}</td>` : ""}
                      </tr>
                    `).join("")}
                  </tbody>
                </table>
              </div>
            </div>
          ` : ""}

          <div class="section" style="margin-bottom:0">
            <div class="section-header"><h3 class="section-title">${esc(dsTr.hostsTitle)} (${fmtNum((rep.hosts || []).length)})</h3></div>
            <div class="deep-host-list">
              ${(rep.hosts || []).map((hr) => `
                <div class="card deep-host-card">
                  <div class="section-header" style="margin-bottom:8px">
                    <div class="tag-row">
                      <strong class="mono" style="font-size:13.5px">${esc(hr.host)}</strong>
                      ${hr.http_status ? `<span class="pill ${hr.http_status < 400 ? "pill-ok" : "pill-warn"} num">${esc(String(hr.http_status))}</span>` : ""}
                      ${hr.hosting ? `<span class="pill pill-primary">${esc(hr.hosting)}</span>` : ""}
                      <span class="pill ${cspCls((hr.csp || {}).grade)}">CSP: ${esc((hr.csp || {}).grade || "—")}</span>
                      ${hr.waf_challenge ? `<span class="pill pill-warn">${esc(dsTr.wafNote)} (${esc(hr.waf_challenge)})</span>` : ""}
                    </div>
                    <span class="section-sub mono">${fmtNum((hr.pages || []).length)} pages · ${fmtNum(hr.js_bundles_scanned || 0)} JS</span>
                  </div>
                  ${hr.blocked_private_ip ? `<div class="section-sub">${esc(dsTr.blockedPrivate)}</div>` : `
                    <dl class="detail-grid" style="margin-bottom:10px">
                      <div class="detail-item"><dt>${esc(tr.surface.finalUrl)}</dt><dd class="mono">${esc(hr.final_url || "—")}</dd></div>
                      ${(hr.redirect_chain || []).length ? `<div class="detail-item"><dt>${esc(dsTr.redirects)}</dt><dd class="mono">${esc(hr.redirect_chain.join(" → "))}</dd></div>` : ""}
                      <div class="detail-item"><dt>${esc(dsTr.techStack)}</dt><dd class="tag-row">${(hr.tech_stack || []).length ? hr.tech_stack.map((tc) => `<span class="pill pill-primary">${esc(tc)}</span>`).join("") : "—"}</dd></div>
                      <div class="detail-item"><dt>${esc(tr.surface.colSecHeaders)}</dt><dd class="tag-row">${(hr.headers_present || []).map((k) => `<span class="pill pill-ok">${esc(k.toUpperCase())}</span>`).join("")}${(hr.missing_headers || []).map((k) => `<span class="pill pill-unknown">${esc(k.toUpperCase())}</span>`).join("")}</dd></div>
                      ${(hr.csp && (hr.csp.issues || []).length) ? `<div class="detail-item"><dt>${esc(dsTr.cspGrade)}</dt><dd class="mono">${esc(hr.csp.issues.join(", "))}</dd></div>` : ""}
                      ${(hr.sitemaps_checked || []).length ? `<div class="detail-item"><dt>${esc(dsTr.sitemaps)}</dt><dd class="mono">${esc(hr.sitemaps_checked.join(", "))}</dd></div>` : ""}
                    </dl>
                    ${(hr.pages || []).length ? `
                      <div class="table-wrap" style="margin-bottom:10px">
                        <table>
                          <thead><tr><th>${esc(dsTr.colUrl)}</th><th>HTTP</th><th>${esc(dsTr.colTitle)}</th><th>${esc(dsTr.colSignals)}</th></tr></thead>
                          <tbody>
                            ${hr.pages.map((pg) => `
                              <tr>
                                <td class="mono">${esc(String(pg.url || "").replace(/^https?:\/\/[^/]+/, "") || "/")}</td>
                                <td class="num">${esc(String(pg.status || ""))}</td>
                                <td>${esc(pg.title || "—")}</td>
                                <td><div class="tag-row">
                                  ${pg.has_password_form ? `<span class="pill pill-primary">${esc(dsTr.pwForm)}</span>` : ""}
                                  ${(pg.mixed_content || []).length ? `<span class="pill pill-warn">${esc(dsTr.mixedContent)}:${fmtNum(pg.mixed_content.length)}</span>` : ""}
                                  ${pg.forms_count ? `<span class="pill pill-unknown">forms:${fmtNum(pg.forms_count)}</span>` : ""}
                                </div></td>
                              </tr>
                            `).join("")}
                          </tbody>
                        </table>
                      </div>
                    ` : ""}
                    <div class="card-grid">
                      ${(hr.api_routes || []).length ? `<div class="card" style="padding:10px 12px"><strong style="font-size:12px">${esc(dsTr.apiRoutes)} (${fmtNum(hr.api_routes.length)})</strong><ul class="list-compact mono">${hr.api_routes.slice(0, 15).map((r) => `<li>${esc(r)}</li>`).join("")}</ul></div>` : ""}
                      ${(hr.backend_urls || []).length ? `<div class="card" style="padding:10px 12px"><strong style="font-size:12px">${esc(dsTr.backendUrls)} (${fmtNum(hr.backend_urls.length)})</strong><ul class="list-compact mono">${hr.backend_urls.slice(0, 12).map((u) => `<li>${esc(u)}</li>`).join("")}</ul></div>` : ""}
                      ${(hr.verified_sourcemaps || []).length ? `<div class="card" style="padding:10px 12px"><strong style="font-size:12px">${esc(dsTr.sourcemaps)} (${fmtNum(hr.verified_sourcemaps.length)})</strong><ul class="list-compact mono">${hr.verified_sourcemaps.map((m) => `<li>${esc(m.map_url)}</li>`).join("")}</ul></div>` : ""}
                      ${(hr.supabase_anon_tables || []).length ? `<div class="card" style="padding:10px 12px"><strong style="font-size:12px">${esc(dsTr.supabaseTables)}</strong><ul class="list-compact mono">${hr.supabase_anon_tables.map((sb) => `<li><strong>${esc(sb.project_host)}</strong>: ${esc(sb.tables.slice(0, 10).join(", "))}</li>`).join("")}</ul></div>` : ""}
                      ${(hr.exposed_files || []).length ? `<div class="card" style="padding:10px 12px"><strong style="font-size:12px">${esc(dsTr.exposedFiles)} (${fmtNum(hr.exposed_files.length)})</strong><ul class="list-compact mono">${hr.exposed_files.map((ef) => `<li>${esc(ef.path)} — ${esc(ef.evidence || "")}</li>`).join("")}</ul></div>` : ""}
                      ${(hr.third_party_scripts || []).length ? `<div class="card" style="padding:10px 12px"><strong style="font-size:12px">${esc(dsTr.thirdParty)} (${fmtNum(hr.third_party_scripts.length)})</strong><div class="tag-row" style="margin-top:6px">${hr.third_party_scripts.slice(0, 18).map((tp) => `<span class="pill ${tp.has_sri ? "pill-ok" : "pill-unknown"} mono">${esc(tp.host)}${tp.has_sri ? " SRI" : ""}</span>`).join("")}</div></div>` : ""}
                      ${(hr.well_known || []).length ? `<div class="card" style="padding:10px 12px"><strong style="font-size:12px">${esc(dsTr.wellKnown)}</strong><ul class="list-compact mono">${hr.well_known.map((wk) => `<li>${esc(wk.path)} (${esc(wk.content_type || "ok")})</li>`).join("")}</ul></div>` : ""}
                    </div>
                  `}
                </div>
              `).join("")}
            </div>
          </div>
        `}
      </section>
    `;
  }

  function renderSurface() {
    const tr = t();
    const d = state.digest;
    const s = d.surface || {};
    const ext = d.extensions || {};
    const ma = ext.mail_audit || {};
    const sd = ext.surface_deep || {};
    const maByDom = Object.fromEntries((ma.domains || []).map((x) => [String(x.domain || "").toLowerCase(), x]));
    const weakDkimByDom = {};
    for (const w of sd.weak_dkim_keys || []) {
      const k = String(w.domain || "").toLowerCase();
      weakDkimByDom[k] = weakDkimByDom[k] || [];
      weakDkimByDom[k].push(w);
    }
    const corsByDom = {};
    for (const c of sd.cors_misconfigs || []) {
      const k = String(c.domain || c.host || "").toLowerCase();
      corsByDom[k] = c;
    }

    const dkimRecByDom = {};
    for (const r of sd.dkim_records || []) {
      const k = String(r.domain || "").toLowerCase();
      dkimRecByDom[k] = dkimRecByDom[k] || [];
      dkimRecByDom[k].push(r);
    }
    const resSubsByDom = {};
    for (const rs of sd.resolved_subdomains || []) {
      const k = String(rs.domain || "").toLowerCase();
      resSubsByDom[k] = resSubsByDom[k] || [];
      resSubsByDom[k].push(rs);
    }
    const hostSummaries = Array.isArray(sd.host_summaries) ? sd.host_summaries : [];

    const domains = s.domains || [];
    const deepPanels = [
      { title: tr.surface.weakDkim, items: (sd.weak_dkim_keys || []).map((w) => `${w.domain} (${w.selector}: ${w.key_bits}-bit)`), cls: "pill-bad" },
      { title: tr.surface.tlsIssues, items: (sd.tls_issues || []).map((i) => `${i.host}: ${i.issue}`), cls: "pill-bad" },
      { title: tr.surface.corsIssues, items: (sd.cors_misconfigs || []).map((c) => `${c.host}: ACAO=${c.acao} ACAC=${c.acac}`), cls: "pill-bad" },
      { title: tr.surface.danglingCnames, items: (sd.dangling_cnames || []).map((c) => `${c.host} → ${c.cname} (${c.reason})`), cls: "pill-bad" },
      { title: tr.surface.danglingCloud, items: (sd.dangling_cloud_resources || []).map((c) => `${c.domain}: ${c.url} (${c.reason})`), cls: "pill-bad" },
      { title: tr.surface.clientSecrets, items: (sd.client_secrets || []).map((c) => `${c.host} [${c.rule}] ${c.masked_preview}`), cls: "pill-crit" },
      { title: tr.surface.devHosts, items: (sd.exposed_dev_hosts || []).map((h) => typeof h === "string" ? h : `${h.host} (${h.http_status})`), cls: "pill-warn" },
      { title: tr.surface.insecureCookies, items: (sd.insecure_cookie_hosts || []).map((h) => typeof h === "string" ? h : `${h.host}: ${(h.cookies || []).join(", ")}`), cls: "pill-warn" },
      { title: tr.surface.sourcemaps, items: sd.sourcemap_hosts || [], cls: "pill-unknown" },
      { title: tr.surface.tpNoSri, items: sd.third_party_no_sri_domains || [], cls: "pill-unknown" },
      { title: tr.surface.secTxtMissing, items: sd.security_txt_missing || [], cls: "pill-unknown" },
      { title: tr.surface.robotsSensitive, items: (sd.robots_sensitive || []).map((r) => typeof r === "string" ? r : `${r.host}: ${(r.paths || []).join(", ")}`), cls: "pill-warn" },
    ].sort((a, b) => (b.items.length > 0 ? 1 : 0) - (a.items.length > 0 ? 1 : 0));

    return `
      <section class="section">
        <div class="section-header">
          <h2 class="section-title">${esc(tr.surface.matrix)}</h2>
          <span class="section-sub">${esc(tr.surface.matrixSub)}</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>${esc(tr.surface.colDomain)}</th>
                <th>${esc(tr.surface.colSpf)}</th>
                <th>${esc(tr.surface.colDmarc)}</th>
                <th>${esc(tr.surface.colDkim)}</th>
                <th>${esc(tr.surface.colMtaSts)}</th>
                <th>${esc(tr.surface.colDnssec)}</th>
                <th>${esc(tr.surface.colTls)}</th>
                <th>${esc(tr.surface.colHeaders)}</th>
                <th>${esc(tr.surface.colSubs)}</th>
                <th>${esc(tr.surface.colFindings)}</th>
                <th>${esc(tr.deepScan.colAction)}</th>
              </tr>
            </thead>
            <tbody>
              ${domains.map((dom) => {
                const key = String(dom.domain || "").toLowerCase();
                const m = maByDom[key] || {};
                const wdk = weakDkimByDom[key] || [];
                const corsHit = corsByDom[key];
                const dmarcPol = String(m.dmarc_policy || dom.dmarc_policy || "missing").toLowerCase();
                const dmarcCls = dmarcPol === "reject" ? "pill-ok" : dmarcPol === "quarantine" ? "pill-warn" : "pill-bad";
                const tlsDays = dom.tls_days_left;
                const tlsCls = tlsDays == null ? "pill-unknown" : tlsDays < 14 ? "pill-bad" : tlsDays < 30 ? "pill-warn" : "pill-ok";
                const open = state.expandedDomains.has(key);
                const hstsOk = Boolean(dom.hsts) && !String(dom.hsts).includes("max-age=0");
                const hasDeep = (state.deepScans || []).some((s) => s.target === key) || Boolean(state.deepReports[key]);
                const deepRun = Boolean(state.deepScanRunning[key]);
                return `
                  <tr class="clickable" data-domain="${esc(key)}">
                    <td class="mono"><strong>${esc(dom.domain)}</strong></td>
                    <td><span class="pill ${m.spf_permerror ? "pill-bad" : (m.spf_valid || dom.spf_status === "strict") ? "pill-ok" : "pill-warn"}">${esc(m.spf_permerror ? "permerror" : (dom.spf_status || (m.spf_valid ? "ok" : "—")))}</span></td>
                    <td><span class="pill ${dmarcCls}">${esc(dmarcPol)}${m.dmarc_subdomain_policy ? ` / sp=${esc(m.dmarc_subdomain_policy)}` : ""}</span></td>
                    <td>${wdk.length ? wdk.map((w) => `<span class="pill pill-bad mono">${esc(w.selector)} ${fmtNum(w.key_bits)}b</span>`).join(" ") : `<span class="pill pill-ok">${esc(tr.surface.strongOk)}</span>`}</td>
                    <td class="mono">${m.mta_sts ? `<span class="pill pill-ok">STS</span>` : `<span class="pill pill-unknown">STS—</span>`} ${m.tls_rpt ? `<span class="pill pill-ok">RPT</span>` : `<span class="pill pill-unknown">RPT—</span>`}</td>
                    <td><span class="pill ${dom.dnssec ? "pill-ok" : "pill-warn"}">${esc(dom.dnssec ? tr.yes : tr.no)}</span></td>
                    <td><span class="pill ${tlsCls} num">${tlsDays == null ? "—" : fmtNum(tlsDays) + "d"}</span></td>
                    <td>
                      <span class="pill ${hstsOk ? "pill-ok" : "pill-warn"}">HSTS</span>
                      <span class="pill ${dom.csp ? "pill-ok" : "pill-unknown"}">CSP</span>
                      <span class="pill ${corsHit ? "pill-bad" : "pill-ok"}">CORS</span>
                    </td>
                    <td class="num">${dom.subdomains_count == null ? "—" : fmtNum(dom.subdomains_count)}</td>
                    <td class="num">${fmtNum((dom.findings || []).length)}</td>
                    <td><div class="tag-row">
                      ${hasDeep ? `<button type="button" class="btn btn-sm" data-deep-open="${esc(key)}">${esc(tr.deepScan.btnView)}</button>` : ""}
                      ${state.mode === "server" ? `<button type="button" class="btn btn-sm ${hasDeep ? "" : "btn-primary"}" data-deep-run="${esc(key)}" data-deep-mode="domain" ${deepRun ? "disabled" : ""}>${deepRun ? `<span class="spinner"></span> ${esc(tr.deepScan.scanning)}` : esc(tr.deepScan.btn)}</button>` : ""}
                    </div></td>
                  </tr>
                  ${open ? `
                    <tr class="detail-row"><td colspan="11">
                      <dl class="detail-grid">
                        <div class="detail-item" style="grid-column:1/-1"><dt>${esc(tr.surface.rawSpf)}</dt><dd class="mono">${esc(dom.spf || "—")}</dd></div>
                        <div class="detail-item" style="grid-column:1/-1"><dt>${esc(tr.surface.rawDmarc)}</dt><dd class="mono">${esc(dom.dmarc || "—")}</dd></div>
                        ${(dkimRecByDom[key] || []).length ? `
                          <div class="detail-item" style="grid-column:1/-1"><dt>${esc(tr.surface.dkimSelectors)}</dt><dd class="tag-row">${dkimRecByDom[key].map((r) => `<span class="pill ${r.status === "weak" ? "pill-bad" : r.status === "strong" ? "pill-ok" : "pill-unknown"} mono">${esc(r.selector)}: ${r.key_bits ? fmtNum(r.key_bits) + "-bit" : r.status}</span>`).join("")}</dd></div>
                        ` : ""}
                        <div class="detail-item"><dt>${esc(tr.surface.dnsA)}</dt><dd class="mono">${esc((dom.dns_a || []).join(", ") || "—")}</dd></div>
                        <div class="detail-item"><dt>${esc(tr.surface.mx)}</dt><dd class="mono">${esc((dom.mx || []).join(", ") || "—")}</dd></div>
                        <div class="detail-item"><dt>${esc(tr.surface.ns)}</dt><dd class="mono">${esc((dom.ns || []).join(", ") || "—")}</dd></div>
                        <div class="detail-item"><dt>${esc(tr.surface.caa)}</dt><dd class="mono">${esc((dom.caa || []).join(", ") || "—")}</dd></div>
                        <div class="detail-item"><dt>${esc(tr.surface.rdap)}</dt><dd>${esc(dom.rdap_status || "—")}${dom.registration_expires ? ` · ${esc(tr.surface.expires)} ${esc(dom.registration_expires)}` : ""}</dd></div>
                        <div class="detail-item"><dt>${esc(tr.surface.recentCerts)}</dt><dd class="num">${fmtNum(dom.recent_certs_30d || 0)}</dd></div>
                        ${dom.external_redirect ? `<div class="detail-item"><dt>${esc(tr.surface.redirect)}</dt><dd class="mono">${esc(dom.external_redirect)}</dd></div>` : ""}
                        ${(dom.findings || []).length ? `<div class="detail-item" style="grid-column:1/-1"><dt>${esc(tr.surface.surfaceFindings)}</dt><dd>${esc(dom.findings.join(" · "))}</dd></div>` : ""}
                        ${(resSubsByDom[key] || []).length ? `
                          <div class="detail-item" style="grid-column:1/-1"><dt>${esc(tr.surface.resolvedSubs)}</dt><dd><ul class="list-compact">${resSubsByDom[key].map((rs) => `<li class="mono"><strong>${esc(rs.host)}</strong> — ${rs.live ? `<span class="pill pill-ok">${esc(tr.surface.live)}</span>` : `<span class="pill pill-unknown">${esc(tr.surface.noAnswer)}</span>`} ${rs.cname ? `CNAME: ${esc(rs.cname)} ` : ""}${(rs.ips || []).length ? `A: ${esc(rs.ips.join(", "))}` : ""}</li>`).join("")}</ul></dd></div>
                        ` : (dom.subdomains || []).length ? `<div class="detail-item" style="grid-column:1/-1"><dt>${esc(tr.surface.subSample)}</dt><dd class="mono">${esc(dom.subdomains.slice(0, 30).join(", "))}</dd></div>` : ""}
                      </dl>
                    </td></tr>
                  ` : ""}
                `;
              }).join("")}
            </tbody>
          </table>
        </div>
      </section>

      ${hostSummaries.length ? `
        <section class="section">
          <div class="section-header">
            <h2 class="section-title">${esc(tr.surface.hostInventory)}</h2>
            <span class="section-sub">${esc(tr.surface.hostInventorySub)} (${fmtNum(hostSummaries.length)})</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>${esc(tr.surface.colHost)}</th>
                  <th>${esc(tr.surface.colHttp)}</th>
                  <th>${esc(tr.surface.colServerStack)}</th>
                  <th>${esc(tr.surface.colTlsProto)}</th>
                  <th>${esc(tr.surface.colSecHeaders)}</th>
                  <th>${esc(tr.surface.colExtras)}</th>
                  <th>${esc(tr.deepScan.colAction)}</th>
                </tr>
              </thead>
              <tbody>
                ${hostSummaries.map((h) => {
                  const hk = String(h.host || "").toLowerCase();
                  const hOpen = state.expandedHosts.has(hk);
                  const stCode = Number(h.http_status || 0);
                  const stCls = stCode >= 200 && stCode < 300 ? "pill-ok" : stCode >= 300 && stCode < 400 ? "pill-primary" : stCode === 404 || stCode === 429 ? "pill-unknown" : "pill-warn";
                  const present = new Set(h.headers_present || []);
                  const missing = new Set(h.missing_headers || []);
                  const hdrList = ["hsts", "csp", "xfo", "xcto"];
                  if (present.has("rp")) hdrList.push("rp");
                  const tDays = h.tls_days_left;
                  const tCls = h.tls_protocol === "TLSv1.1" || h.tls_protocol === "TLSv1" ? "pill-bad" : tDays != null && tDays < 21 ? "pill-warn" : "pill-ok";
                  const srvStack = [h.hosting, h.server, h.powered_by].filter(Boolean).filter((v, i, a) => a.indexOf(v) === i).join(" · ") || "—";
                  const hasHostDeep = (state.deepScans || []).some((s) => s.target === hk) || Boolean(state.deepReports[hk]);
                  const hostDeepRun = Boolean(state.deepScanRunning[hk]);
                  return `
                    <tr class="clickable" data-host="${esc(hk)}">
                      <td class="mono"><strong>${esc(h.host)}</strong></td>
                      <td><span class="pill ${stCls} num">${stCode || "—"}</span>${h.final_url && !String(h.final_url).startsWith(`https://${h.host}`) ? ` <span class="section-sub mono">→ ${esc(String(h.final_url).replace(/^https?:\/\//, "").slice(0, 32))}</span>` : ""}</td>
                      <td>${esc(srvStack)}</td>
                      <td class="mono">${h.tls_protocol ? `<span class="pill ${tCls}">${esc(h.tls_protocol)}${tDays != null ? ` · ${fmtNum(tDays)}d` : ""}</span>` : "—"}</td>
                      <td><div class="hdr-row">${hdrList.map((hk2) => `<span class="hdr-badge ${missing.has(hk2) ? "miss" : "ok"}">${hk2.toUpperCase()}</span>`).join("")}</div></td>
                      <td><div class="tag-row">
                        <span class="pill ${h.cors_ok === false ? "pill-bad" : "pill-ok"}">CORS</span>
                        ${h.waf_challenge ? `<span class="pill pill-warn">WAF</span>` : ""}
                        ${(h.insecure_cookies || []).length ? `<span class="pill pill-warn">cookies:${fmtNum(h.insecure_cookies.length)}</span>` : ""}
                        ${(h.exposed_paths || []).length ? `<span class="pill pill-warn">${esc(h.exposed_paths.join(","))}</span>` : ""}
                      </div></td>
                      <td><div class="tag-row">
                        ${hasHostDeep ? `<button type="button" class="btn btn-sm" data-deep-open="${esc(hk)}">${esc(tr.deepScan.btnView)}</button>` : ""}
                        ${state.mode === "server" ? `<button type="button" class="btn btn-sm" data-deep-run="${esc(hk)}" data-deep-mode="host" ${hostDeepRun ? "disabled" : ""}>${hostDeepRun ? `<span class="spinner"></span>` : esc(tr.deepScan.btn)}</button>` : ""}
                      </div></td>
                    </tr>
                    ${hOpen ? `
                      <tr class="detail-row"><td colspan="7">
                        <dl class="detail-grid">
                          <div class="detail-item"><dt>${esc(tr.surface.finalUrl)}</dt><dd class="mono">${esc(h.final_url || "—")}</dd></div>
                          <div class="detail-item"><dt>${esc(tr.surface.hosting)}</dt><dd>${esc(h.hosting || "—")}</dd></div>
                          <div class="detail-item"><dt>${esc(tr.surface.dnsA)}</dt><dd class="mono">${esc((h.ips || []).join(", ") || "—")}</dd></div>
                          <div class="detail-item"><dt>${esc(tr.surface.cname)}</dt><dd class="mono">${esc(h.cname || "—")}</dd></div>
                          <div class="detail-item"><dt>${esc(tr.surface.tlsCipher)}</dt><dd class="mono">${esc(h.tls_cipher || "—")}</dd></div>
                          <div class="detail-item"><dt>${esc(tr.surface.tlsIssuer)}</dt><dd>${esc(h.tls_issuer || "—")}</dd></div>
                          <div class="detail-item"><dt>${esc(tr.surface.missingHeaders)}</dt><dd class="mono">${esc((h.missing_headers || []).join(", ") || "—")}</dd></div>
                          <div class="detail-item"><dt>${esc(tr.surface.jsScanned)}</dt><dd class="num">${fmtNum(h.js_scripts_scanned || 0)}</dd></div>
                          ${(h.exposed_paths || []).length ? `<div class="detail-item"><dt>${esc(tr.surface.exposedPaths)}</dt><dd class="mono">${esc(h.exposed_paths.join(", "))}</dd></div>` : ""}
                          ${(h.debug_indicators || []).length ? `<div class="detail-item"><dt>${esc(tr.surface.debugHits)}</dt><dd class="mono">${esc(h.debug_indicators.join(", "))}</dd></div>` : ""}
                        </dl>
                      </td></tr>
                    ` : ""}
                  `;
                }).join("")}
              </tbody>
            </table>
          </div>
        </section>
      ` : ""}

      ${renderDeepScanPanel()}

      ${(() => {
        const dhd = ((ext.nordic_dk_intel || {}).dhd_dk) || {};
        const dhdRows = dhd.domains || [];
        if (!dhdRows.length) return "";
        return `
      <section class="section">
        <div class="section-header">
          <h2 class="section-title">${esc(tr.threats.dhdTitle)}</h2>
          <span class="section-sub">${esc(tr.threats.dhdSub)}</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>${esc(tr.surface.colDomain)}</th>
                <th>${esc(tr.threats.dhdColScanned)}</th>
                <th>${esc(tr.threats.dhdColHistory)}</th>
                <th>DNSSEC / DMARC / MTA-STS</th>
                <th>${esc(tr.threats.dhdColRegs)}</th>
              </tr>
            </thead>
            <tbody>
              ${dhdRows.map((dr) => `
                <tr>
                  <td class="mono"><strong>${esc(dr.domain)}</strong></td>
                  <td class="mono">${esc(dr.scanned_at || "—")}</td>
                  <td class="num">${fmtNum(dr.history_scans_count || 0)}</td>
                  <td class="mono">${esc(dr.dnssec || "—")} / ${esc(dr.dmarc || "—")} / ${esc(dr.mta_sts || "—")}</td>
                  <td>${(dr.regressions || []).length ? (dr.regressions || []).map((rg) => `<span class="pill pill-bad">${esc(rg)}</span>`).join(" ") : `<span class="pill pill-ok">OK</span>`}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      </section>`;
      })()}

      <section class="section">
        <div class="section-header">
          <h2 class="section-title">${esc(tr.surface.deepTitle)}</h2>
          <span class="section-sub">hosts: ${fmtNum(sd.hosts_checked || 0)} · DKIM: ${fmtNum(sd.dkim_keys_checked || 0)} · subdomains: ${fmtNum(sd.subdomains_resolved || 0)}</span>
        </div>
        <div class="card-grid">
          ${deepPanels.map((p) => `
            <div class="card">
              <div class="section-header" style="margin-bottom:6px">
                <strong style="font-size:12.5px">${esc(p.title)}</strong>
                <span class="pill ${p.items.length ? p.cls : "pill-ok"}">${fmtNum(p.items.length)}</span>
              </div>
              ${p.items.length
                ? `<ul class="list-compact">${p.items.slice(0, 8).map((x) => `<li class="mono">${esc(x)}</li>`).join("")}</ul>`
                : `<div class="section-sub">${esc(tr.surface.noneFound)}</div>`}
            </div>
          `).join("")}
        </div>
      </section>
    `;
  }

  function renderLookalikes() {
    const tr = t();
    const ext = state.digest.extensions || {};
    const dt = ext.dnstwist || {};
    const rp = ext.reputation || {};
    const allLooks = dt.registered || [];
    const filtered = allLooks.filter((l) => {
      if (state.lookFilter === "unowned") return !l.owned;
      if (state.lookFilter === "mx") return Boolean(l.has_mx) && !l.owned;
      return true;
    });

    return `
      <section class="section">
        <div class="section-header">
          <h2 class="section-title">${esc(tr.lookalikes.title)}</h2>
          <span class="section-sub">${fmtNum(dt.permutations_checked || 0)} ${esc(tr.kpi.checkedPerm)} · ${fmtNum(allLooks.length)}</span>
        </div>
        <div class="filter-bar">
          <button type="button" class="chip ${state.lookFilter === "all" ? "active" : ""}" data-look="all">${esc(tr.lookalikes.filterAll)} (${fmtNum(allLooks.length)})</button>
          <button type="button" class="chip ${state.lookFilter === "unowned" ? "active" : ""}" data-look="unowned">${esc(tr.lookalikes.filterUnowned)} (${fmtNum(allLooks.filter((l) => !l.owned).length)})</button>
          <button type="button" class="chip ${state.lookFilter === "mx" ? "active" : ""}" data-look="mx">${esc(tr.lookalikes.filterMx)} (${fmtNum(allLooks.filter((l) => l.has_mx && !l.owned).length)})</button>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>${esc(tr.lookalikes.colDomain)}</th>
                <th>${esc(tr.lookalikes.colBrand)}</th>
                <th>${esc(tr.lookalikes.colFuzzer)}</th>
                <th>${esc(tr.lookalikes.colA)}</th>
                <th>${esc(tr.lookalikes.colMx)}</th>
                <th>${esc(tr.lookalikes.colOwned)}</th>
              </tr>
            </thead>
            <tbody>
              ${filtered.length ? filtered.map((l) => `
                <tr>
                  <td class="mono"><strong>${esc(l.domain)}</strong></td>
                  <td>${esc(l.brand)}</td>
                  <td class="mono">${esc(l.fuzzer || "—")}</td>
                  <td class="mono">${esc((l.a || []).join(", ") || "—")}</td>
                  <td class="mono">${l.has_mx ? `<span class="pill pill-warn">${esc((l.mx || []).join(", ") || "MX")}</span>` : "—"}</td>
                  <td><span class="pill ${l.owned ? "pill-ok" : "pill-unknown"}">${esc(l.owned ? tr.yes : tr.no)}</span></td>
                </tr>
              `).join("") : `<tr><td colspan="6" class="section-sub">${esc(tr.surface.noneFound)}</td></tr>`}
            </tbody>
          </table>
        </div>
        ${(dt.dot_insertions || []).length ? `
          <div class="card" style="margin-top:12px">
            <strong style="font-size:12.5px">${esc(tr.lookalikes.dotInsertions)}:</strong>
            <div class="tag-row" style="margin-top:6px">
              ${dt.dot_insertions.map((x) => `<span class="pill pill-unknown mono">${esc(typeof x === "string" ? x : x.domain)}</span>`).join("")}
            </div>
          </div>
        ` : ""}
      </section>

      <section class="section">
        <div class="section-header">
          <h2 class="section-title">${esc(tr.lookalikes.repTitle)}</h2>
        </div>
        <div class="kpi-grid">
          <div class="card kpi-card"><div class="kpi-label">${esc(tr.lookalikes.ipsumEntries)}</div><div class="kpi-val">${fmtNum(rp.ipsum_entries || 0)}</div><div class="kpi-foot">${esc(rp.ipsum_updated || "—")}</div></div>
          <div class="card kpi-card"><div class="kpi-label">${esc(tr.lookalikes.phishDomains)}</div><div class="kpi-val">${fmtNum(rp.phishing_domains_entries || 0)}</div></div>
          <div class="card kpi-card"><div class="kpi-label">${esc(tr.lookalikes.phishIps)}</div><div class="kpi-val">${fmtNum(rp.phishing_ips_entries || 0)}</div></div>
          <div class="card kpi-card"><div class="kpi-label">${esc(tr.lookalikes.flaggedIps)}</div><div class="kpi-val">${fmtNum((rp.flagged_ips || []).length || rp.flagged_ip_count || 0)}</div></div>
          <div class="card kpi-card"><div class="kpi-label">${esc(tr.lookalikes.phishHits)}</div><div class="kpi-val">${fmtNum(((rp.phishing_domain_hits || []).length) + ((rp.phishing_lookalike_hits || []).length))}</div></div>
        </div>
        ${(rp.ips_checked || []).length ? `
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>${esc(tr.lookalikes.colIp)}</th>
                  <th>${esc(tr.lookalikes.colOwner)}</th>
                  <th>${esc(tr.lookalikes.colRole)}</th>
                  <th>${esc(tr.lookalikes.colScore)}</th>
                  <th>${esc(tr.lookalikes.colPhish)}</th>
                </tr>
              </thead>
              <tbody>
                ${rp.ips_checked.map((r) => `
                  <tr>
                    <td class="mono">${esc(r.ip)}</td>
                    <td class="mono">${esc(r.owner)}</td>
                    <td>${esc(r.role)}</td>
                    <td><span class="pill ${Number(r.ipsum_score || 0) > 0 ? "pill-bad" : "pill-ok"} num">${fmtNum(r.ipsum_score || 0)}</span></td>
                    <td><span class="pill ${r.phishing_ip ? "pill-bad" : "pill-ok"}">${esc(r.phishing_ip ? tr.yes : tr.no)}</span></td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        ` : ""}
      </section>
    `;
  }

  function renderThreats() {
    const tr = t();
    const d = state.digest;
    const poc = d.pocindex || {};
    const rw = d.ransomware || {};
    const ext = d.extensions || {};
    const adv = ext.advisories || {};
    const ghp = ext.github_posture || {};
    const tgp = ext.telegram_preview || {};
    const ss = ext.shadowserver || {};
    const sv = ext.ssvc || {};
    const advRows = [...(adv.stack_matches || []), ...(adv.recent || []).filter((r) => !(adv.stack_matches || []).some((m) => m.link === r.link))];

    return `
      <section class="section">
        <div class="section-header">
          <h2 class="section-title">${esc(tr.threats.stackCves)}</h2>
          <span class="section-sub">${esc(tr.threats.ssvc)}: ${Object.entries(sv.decision_counts || {}).map(([k, v]) => `${k}: ${v}`).join(" · ") || "—"}</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>${esc(tr.threats.colCve)}</th>
                <th>${esc(tr.threats.colPub)}</th>
                <th>${esc(tr.threats.colStack)}</th>
                <th>${esc(tr.threats.colKev)}</th>
                <th>${esc(tr.threats.colEpss)}</th>
                <th>${esc(tr.threats.colTitle)}</th>
              </tr>
            </thead>
            <tbody>
              ${(poc.stack_matches || []).length ? poc.stack_matches.map((i) => `
                <tr>
                  <td class="mono">${safeUrl(i.page) ? `<a href="${esc(safeUrl(i.page))}" target="_blank" rel="noopener noreferrer">${esc(i.cve)}</a>` : esc(i.cve)}</td>
                  <td class="mono">${esc(i.published || "")}</td>
                  <td>${(Array.isArray(i.stack) ? i.stack : [i.stack]).filter(Boolean).map((s) => `<span class="pill pill-primary">${esc(s)}</span>`).join(" ")}</td>
                  <td>${i.kev ? `<span class="pill pill-bad">KEV</span>` : "—"}</td>
                  <td class="num">${fmtPct(i.epss)}</td>
                  <td>${esc(i.title || "")}</td>
                </tr>
              `).join("") : `<tr><td colspan="6" class="section-sub">${esc(tr.surface.noneFound)}</td></tr>`}
            </tbody>
          </table>
        </div>
      </section>

      <div class="two-col">
        <section class="section">
          <div class="section-header">
            <h2 class="section-title">${esc(tr.threats.kevRecent)}</h2>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>${esc(tr.threats.colCve)}</th>
                  <th>${esc(tr.threats.colVendor)}</th>
                  <th>${esc(tr.threats.colPoc)}</th>
                  <th>${esc(tr.threats.colEpss)}</th>
                </tr>
              </thead>
              <tbody>
                ${(poc.kev_recent || []).slice(0, 12).map((i) => `
                  <tr>
                    <td class="mono">${esc(i.cve)}</td>
                    <td>${esc(i.vendor || "")} / ${esc(i.product || "")}</td>
                    <td><span class="pill ${i.has_public_poc ? "pill-warn" : "pill-unknown"}">${esc(i.has_public_poc ? tr.yes : tr.no)}</span></td>
                    <td class="num">${fmtPct(i.epss)}</td>
                  </tr>
                `).join("") || `<tr><td colspan="4" class="section-sub">${esc(tr.surface.noneFound)}</td></tr>`}
              </tbody>
            </table>
          </div>
        </section>

        <section class="section">
          <div class="section-header">
            <h2 class="section-title">${esc(tr.threats.advisories)}</h2>
            <span class="section-sub">${fmtNum((adv.counts || {}).stack_matches || 0)} ${esc(tr.threats.stackMatches)} · ${fmtNum((adv.counts || {}).recent || 0)} ${esc(tr.threats.recentItems)}</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr><th>${esc(tr.findings.colSource)}</th><th>${esc(tr.threats.colPub)}</th><th>${esc(tr.threats.colStack)}</th><th>${esc(tr.threats.colTitle)}</th></tr>
              </thead>
              <tbody>
                ${advRows.slice(0, 12).map((i) => `
                  <tr>
                    <td><span class="pill ${(i.stack || []).length ? "pill-bad" : "pill-unknown"}">${esc(i.source || "")}${(i.also_reported_by || []).length ? ` +${esc(i.also_reported_by.join(", "))}` : ""}</span></td>
                    <td class="mono">${esc(i.published || "")}</td>
                    <td>${(i.stack || []).map((s) => `<span class="pill pill-primary">${esc(s)}</span>`).join(" ") || "—"}</td>
                    <td>${safeUrl(i.link) ? `<a href="${esc(safeUrl(i.link))}" target="_blank" rel="noopener noreferrer">${esc(i.title || i.link)}</a>` : esc(i.title || "")}</td>
                  </tr>
                `).join("") || `<tr><td colspan="4" class="section-sub">${esc(tr.surface.noneFound)}</td></tr>`}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      ${(() => {
        const fm = ((ext.nordic_dk_intel || {}).fm_incidents) || {};
        const fmRows = fm.recent || [];
        const fmCounts = fm.counts_by_country || {};
        const fmHits = fm.watchlist_hits || [];
        if (!fm.status || fm.status === "skipped") return "";
        return `
      <section class="section">
        <div class="section-header">
          <h2 class="section-title">${esc(tr.threats.fmTitle)}</h2>
          <span class="section-sub">DK: ${fmtNum(fmCounts.DK || 0)} · NO: ${fmtNum(fmCounts.NO || 0)} · SE: ${fmtNum(fmCounts.SE || 0)} · ${esc(tr.threats.wlHits)}: ${fmtNum(fmHits.length)}</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>${esc(tr.threats.fmColDate)}</th><th>${esc(tr.threats.fmColCountry)}</th><th>${esc(tr.threats.fmColEvent)}</th></tr></thead>
            <tbody>
              ${fmRows.slice(0, 8).map((row) => `
                <tr>
                  <td class="mono">${esc(row.date || "")}</td>
                  <td><span class="pill ${(row.countries || []).includes("DK") ? "pill-warn" : "pill-unknown"}">${esc((row.countries || []).join(", ") || "—")}</span></td>
                  <td>${safeUrl(row.source_url) ? `<a href="${esc(safeUrl(row.source_url))}" target="_blank" rel="noopener noreferrer">${esc(row.title || "")}</a>` : esc(row.title || "")}</td>
                </tr>
              `).join("") || `<tr><td colspan="3" class="section-sub">${esc(tr.surface.noneFound)}</td></tr>`}
            </tbody>
          </table>
        </div>
      </section>`;
      })()}

      <section class="section">
        <div class="section-header">
          <h2 class="section-title">${esc(tr.threats.githubTitle)}</h2>
          <span class="section-sub">${esc(ghp.status || "—")}</span>
        </div>
        <div class="kpi-grid">
          <div class="card kpi-card"><div class="kpi-label">${esc(tr.threats.publicRepos)}</div><div class="kpi-val">${fmtNum(ghp.public_repo_count || 0)}</div></div>
          <div class="card kpi-card"><div class="kpi-label">${esc(tr.threats.gitleaksScanned)}</div><div class="kpi-val">${fmtNum(ghp.repos_scanned_gitleaks || 0)}</div></div>
          <div class="card kpi-card"><div class="kpi-label">${esc(tr.threats.secretLeaks)}</div><div class="kpi-val">${fmtNum((ghp.secret_leaks || []).length)}</div></div>
          <div class="card kpi-card"><div class="kpi-label">${esc(tr.threats.unpinned)}</div><div class="kpi-val">${fmtNum((ghp.unpinned_actions || []).length)}</div></div>
          <div class="card kpi-card"><div class="kpi-label">${esc(tr.threats.noSecScan)}</div><div class="kpi-val">${fmtNum((ghp.secret_scanning_disabled || []).length)}</div></div>
          <div class="card kpi-card"><div class="kpi-label">${esc(tr.threats.unprotected)}</div><div class="kpi-val">${fmtNum((ghp.unprotected_branches || []).length)}</div></div>
        </div>
        ${(ghp.repos || []).length ? `
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>${esc(tr.threats.colRepo)}</th>
                  <th>${esc(tr.threats.colSize)}</th>
                  <th>${esc(tr.threats.colSecScan)}</th>
                  <th>${esc(tr.threats.colBranchProt)}</th>
                  <th>${esc(tr.threats.unpinned)}</th>
                  <th>${esc(tr.threats.colGitleaks)}</th>
                </tr>
              </thead>
              <tbody>
                ${ghp.repos.map((r) => `
                  <tr>
                    <td class="mono">${esc(r.repo)}</td>
                    <td class="num">${fmtNum(r.disk_kb || 0)}</td>
                    <td><span class="pill ${r.secret_scanning === "enabled" ? "pill-ok" : r.secret_scanning === "disabled" ? "pill-warn" : "pill-unknown"}">${esc(r.secret_scanning || "—")}</span></td>
                    <td><span class="pill ${r.branch_protected ? "pill-ok" : "pill-unknown"}">${esc(r.branch_protected ? tr.yes : tr.no)}</span></td>
                    <td class="num">${fmtNum(r.unpinned_actions_count || 0)}</td>
                    <td><span class="pill ${r.gitleaks_status === "leaks" ? "pill-bad" : r.gitleaks_status === "clean" ? "pill-ok" : "pill-unknown"}">${esc(r.gitleaks_status || "—")}</span></td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        ` : ""}
      </section>

      <div class="two-col">
        <section class="card">
          <div class="section-header"><h2 class="section-title">${esc(tr.threats.ransomTitle)}</h2></div>
          <div class="kv-list" style="margin-bottom:8px">
            <span class="pill pill-unknown">${esc(tr.threats.victims)}: ${fmtNum((rw.counts || {}).victims_in_window || 0)}</span>
            <span class="pill pill-unknown">${esc(tr.threats.groups)}: ${fmtNum((rw.counts || {}).groups_in_window || 0)}</span>
            <span class="pill ${((rw.counts || {}).hits || 0) > 0 ? "pill-crit" : "pill-ok"}">${esc(tr.threats.wlHits)}: ${fmtNum((rw.counts || {}).hits || 0)}</span>
          </div>
          <div class="section-sub"><strong>${esc(tr.threats.topGroups)}:</strong> ${esc((rw.top_groups || []).map((g) => `${g[0]} (${g[1]})`).join(", ") || "—")}</div>
          <div class="section-sub"><strong>${esc(tr.threats.topCountries)}:</strong> ${esc((rw.top_countries || []).map((g) => `${g[0]} (${g[1]})`).join(", ") || "—")}</div>
          <div class="section-sub"><strong>${esc(tr.threats.topSectors)}:</strong> ${esc((rw.top_sectors || []).map((g) => `${g[0]} (${g[1]})`).join(", ") || "—")}</div>
        </section>

        <section class="card">
          <div class="section-header"><h2 class="section-title">${esc(tr.threats.shadowTitle)}</h2></div>
          <div class="kv-list">
            <span class="pill ${ss.api_key_present ? "pill-ok" : "pill-unknown"}">${esc(ss.status || "—")}</span>
            <span class="pill pill-unknown">${esc(tr.threats.reportsParsed)}: ${fmtNum(ss.reports_parsed || 0)}</span>
            <span class="pill ${(ss.findings_count || 0) > 0 ? "pill-bad" : "pill-ok"}">${esc(tr.threats.findingsCount)}: ${fmtNum(ss.findings_count || 0)}</span>
          </div>
        </section>
      </div>

      <section class="section">
        <div class="section-header">
          <h2 class="section-title">${esc(tr.threats.tgTitle)}</h2>
          <span class="section-sub">${esc(tr.threats.seedPublic)}: ${fmtNum(tgp.seed_public_channels || 0)} · ${esc(tr.threats.scannedRun)}: ${fmtNum(tgp.channels_scanned_run || 0)} · ${esc(tr.threats.tracked)}: ${fmtNum(tgp.channels_tracked || 0)} · ${esc(tr.threats.newMatches)}: ${fmtNum(tgp.new_matches || 0)}</span>
        </div>
        <div class="kv-list" style="margin-bottom:10px">
          ${Object.entries(tgp.counts_by_category || {}).map(([k, v]) => `<span class="pill ${Number(v) > 0 && (k === "watchlist" || k === "phone" || k === "artex") ? "pill-bad" : "pill-unknown"}">${esc(k)}: ${fmtNum(v)}</span>`).join("")}
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>${esc(tr.threats.colChannel)}</th>
                <th>${esc(tr.threats.colCategory)}</th>
                <th>${esc(tr.findings.colSeverity)}</th>
                <th>${esc(tr.threats.colPub)}</th>
                <th>${esc(tr.threats.colExcerpt)}</th>
              </tr>
            </thead>
            <tbody>
              ${(tgp.recent_matches || []).slice(0, 20).map((m) => `
                <tr>
                  <td class="mono">@${esc(m.channel)}</td>
                  <td><span class="pill pill-unknown">${esc(m.category)}</span></td>
                  <td>${sevPill(m.severity)}</td>
                  <td class="mono">${esc((m.timestamp || "").slice(0, 16))}</td>
                  <td>${esc(m.excerpt || "")}</td>
                </tr>
              `).join("") || `<tr><td colspan="5" class="section-sub">${esc(tr.surface.noneFound)}</td></tr>`}
            </tbody>
          </table>
        </div>
      </section>
    `;
  }

  function renderIdentity() {
    const tr = t();
    const d = state.digest;
    const br = d.breaches || {};
    const eb = (d.surface || {}).email_breaches || {};
    const ext = d.extensions || {};
    const xd = ext.xon_domain || {};
    const hb = ext.hibp || {};
    const hr = ext.hudsonrock || {};
    const fp = ext.footprint || {};
    const idi = ext.identity_intel || {};
    const ghId = idi.github_identity || {};

    // Collect full breach details across ALL watchlist emails (fallback to surface.email_breaches)
    const emailBreachRows = [];
    const seenEB = new Set();
    for (const em of (br.emails || [])) {
      for (const b of (em.breaches_detail || [])) {
        const k = `${em.email}|${b.name}`;
        if (!seenEB.has(k)) {
          seenEB.add(k);
          emailBreachRows.push({ email: em.email, ...b });
        }
      }
    }
    if (!emailBreachRows.length && (eb.breaches || []).length) {
      for (const b of eb.breaches) {
        emailBreachRows.push({ email: eb.email || "", ...b });
      }
    }

    // Multi-handle maigret footprint
    const handlesList = Array.isArray(fp.handles) && fp.handles.length
      ? fp.handles
      : (fp.username ? [{ username: fp.username, claimed_count: fp.claimed_count || 0, top_sites: fp.top_sites || 0, claimed: fp.claimed || [] }] : []);
    const activeHandle = state.fHandle === "all" || handlesList.some((h) => h.username === state.fHandle) ? state.fHandle : "all";
    const fpRows = [];
    for (const h of handlesList) {
      if (activeHandle !== "all" && h.username !== activeHandle) continue;
      for (const c of (h.claimed || [])) {
        fpRows.push({ handle: h.username, site: c.site, url: c.url });
      }
    }

    return `
      ${(idi.domains || []).length ? `
        <section class="section">
          <div class="section-header">
            <h2 class="section-title">${esc(tr.identity.idpTitle)}</h2>
            <span class="section-sub">${esc(idi.status || "")}</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>${esc(tr.identity.colDomain)}</th>
                  <th>${esc(tr.identity.colEntra)}</th>
                  <th>${esc(tr.identity.colNamespace)}</th>
                  <th>${esc(tr.identity.colBrandRegion)}</th>
                  <th>${esc(tr.identity.colSaas)}</th>
                  <th>${esc(tr.identity.colXonDns)}</th>
                </tr>
              </thead>
              <tbody>
                ${idi.domains.map((x) => `
                  <tr>
                    <td class="mono"><strong>${esc(x.domain)}</strong></td>
                    <td><span class="pill ${x.entra_detected ? "pill-primary" : "pill-unknown"}">${esc(x.entra_detected ? tr.yes : tr.no)}</span></td>
                    <td class="mono">${esc(x.namespace_type || "—")}</td>
                    <td>${esc([x.brand_name, x.tenant_region].filter(Boolean).join(" · ") || "—")}</td>
                    <td><div class="tag-row">${(x.saas_providers || []).length ? x.saas_providers.map((p) => `<span class="pill pill-unknown">${esc(p)}</span>`).join("") : "—"}</div></td>
                    <td><span class="pill ${x.xon_dns_verified ? "pill-ok" : "pill-unknown"}">${esc(x.xon_dns_verified ? "✓" : "—")}</span></td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        </section>
      ` : ""}

      <div class="two-col">
        <section class="section">
          <div class="section-header">
            <h2 class="section-title">${esc(tr.identity.xonTitle)}</h2>
            ${eb.status ? `<span class="pill ${eb.breach_count > 0 ? "pill-warn" : "pill-ok"}">${esc(tr.identity.riskScore)}: ${esc(eb.risk_label || "—")} (${fmtNum(eb.risk_score || 0)})</span>` : ""}
          </div>
          <div class="table-wrap" style="margin-bottom:12px">
            <table>
              <thead><tr><th>${esc(tr.identity.colDomain)}</th><th>${esc(tr.identity.colStatus)}</th><th>${esc(tr.identity.colBreaches)}</th><th>${esc(tr.identity.colExposed)}</th><th>${esc(tr.identity.colLastSeen)}</th></tr></thead>
              <tbody>
                ${(br.domains || []).map((x) => `
                  <tr>
                    <td class="mono">${esc(x.domain)}</td>
                    <td><span class="pill ${x.status === "ok" ? "pill-ok" : "pill-warn"}">${esc(x.status)}</span></td>
                    <td class="num">${fmtNum(x.breach_count || 0)}</td>
                    <td class="num">${fmtNum(x.breach_emails || 0)}</td>
                    <td class="mono">${esc(x.last_seen || "—")}</td>
                  </tr>
                `).join("") || `<tr><td colspan="5" class="section-sub">—</td></tr>`}
              </tbody>
            </table>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>${esc(tr.identity.colEmail)}</th><th>${esc(tr.identity.colStatus)}</th><th>${esc(tr.identity.riskScore)}</th><th>${esc(tr.identity.colPastes)}</th><th>${esc(tr.identity.colBreaches)}</th></tr></thead>
              <tbody>
                ${(br.emails || []).map((e) => `
                  <tr>
                    <td class="mono">${esc(e.email)}</td>
                    <td><span class="pill ${e.status === "exposed" ? "pill-warn" : e.status === "clean" ? "pill-ok" : "pill-unknown"}">${esc(e.status)}</span></td>
                    <td class="num">${e.risk_score != null ? `${esc(e.risk_label || "")} (${fmtNum(e.risk_score)})` : "—"}</td>
                    <td class="num">${fmtNum(e.paste_count || 0)}</td>
                    <td>${esc((e.breaches || []).join(", ") || "—")}</td>
                  </tr>
                `).join("") || `<tr><td colspan="5" class="section-sub">—</td></tr>`}
              </tbody>
            </table>
          </div>
          ${emailBreachRows.length ? `
            <div class="table-wrap" style="margin-top:12px">
              <table>
                <thead><tr><th>${esc(tr.identity.colEmail)}</th><th>Breach</th><th>${esc(tr.identity.colYear)}</th><th>${esc(tr.identity.colIndustry)}</th><th>${esc(tr.identity.colData)}</th></tr></thead>
                <tbody>
                  ${emailBreachRows.map((b) => `
                    <tr><td class="mono">${esc(b.email || "—")}</td><td><strong>${esc(b.name)}</strong></td><td class="num">${esc(b.year || "")}</td><td>${esc(b.industry || "")}</td><td>${esc((b.data_classes || []).join(", "))}</td></tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : ""}
        </section>

        <section class="section">
          <div class="section-header">
            <h2 class="section-title">${esc(tr.identity.xonVerifiedTitle)}</h2>
            <span class="pill ${xd.api_key_present ? "pill-ok" : "pill-unknown"}">${esc(xd.api_key_present ? tr.identity.configured : tr.identity.awaitingKey)}</span>
          </div>
          <div class="table-wrap" style="margin-bottom:16px">
            <table>
              <thead><tr><th>${esc(tr.identity.colDomain)}</th><th>${esc(tr.identity.colRecords)}</th><th>${esc(tr.identity.colAddresses)}</th><th>${esc(tr.identity.colBreaches)}</th><th>${esc(tr.identity.colMasked)}</th></tr></thead>
              <tbody>
                ${(xd.domains || []).map((x) => `
                  <tr>
                    <td class="mono">${esc(x.domain)}</td>
                    <td class="num">${fmtNum(x.exposed_records || 0)}</td>
                    <td class="num">${fmtNum(x.exposed_addresses || 0)}</td>
                    <td>${esc((x.breaches || []).join(", ") || "—")}</td>
                    <td class="mono">${esc((x.masked_addresses || []).join(", ") || "—")}</td>
                  </tr>
                `).join("") || `<tr><td colspan="5" class="section-sub">${esc(tr.identity.noBreaches)}</td></tr>`}
              </tbody>
            </table>
          </div>

          ${(idi.emails || []).length ? `
            <div class="section-header">
              <h2 class="section-title">${esc(tr.identity.tracesTitle)}</h2>
            </div>
            <div class="table-wrap" style="margin-bottom:16px">
              <table>
                <thead><tr><th>${esc(tr.identity.colEmail)}</th><th>${esc(tr.identity.colGravatar)}</th><th>${esc(tr.identity.colOpenpgp)}</th></tr></thead>
                <tbody>
                  ${idi.emails.map((e) => `
                    <tr>
                      <td class="mono">${esc(e.email)}</td>
                      <td>${e.gravatar_found ? `<span class="pill pill-warn">${esc(e.gravatar_display_name || tr.yes)}</span>` : `<span class="pill pill-unknown">${esc(tr.no)}</span>`}</td>
                      <td><span class="pill ${e.openpgp_found ? "pill-primary" : "pill-unknown"}">${esc(e.openpgp_found ? tr.yes : tr.no)}</span></td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : ""}

          <div class="section-header">
            <h2 class="section-title">${esc(tr.identity.hibpTitle)}</h2>
            <span class="pill ${hb.api_key_present ? "pill-ok" : "pill-unknown"}">${esc(hb.api_key_present ? tr.identity.configured : tr.identity.awaitingKey)}</span>
          </div>
          <div class="card" style="margin-bottom:12px">
            <div class="section-sub">${esc(tr.identity.catalog)}: <strong>${fmtNum(hb.catalog_count || 0)}</strong> · ${esc(tr.identity.latest)}: <strong>${esc((hb.latest_breach || {}).title || "—")}</strong></div>
            ${(hb.recent_breaches || []).length ? `<ul class="list-compact">${hb.recent_breaches.slice(0, 5).map((b) => `<li><strong>${esc(b.title)}</strong> (${esc(b.domain || "—")}) — ${fmtNum(b.pwn_count || 0)} · ${esc(b.added || "")}</li>`).join("")}</ul>` : ""}
          </div>
        </section>
      </div>

      <div class="two-col">
        <section class="section">
          <div class="section-header">
            <h2 class="section-title">${esc(tr.identity.hudsonTitle)}</h2>
            <span class="pill ${(hr.hits || 0) > 0 ? "pill-bad" : "pill-ok"}">hits: ${fmtNum(hr.hits || 0)}</span>
          </div>
          <div class="table-wrap" style="margin-bottom:12px">
            <table>
              <thead><tr><th>${esc(tr.identity.colDomain)}</th><th>${esc(tr.identity.colExposed)}</th><th>Total</th><th>${esc(tr.identity.colEmployees)}</th><th>${esc(tr.identity.colUsers)}</th><th>${esc(tr.identity.colThirdParty)}</th></tr></thead>
              <tbody>
                ${(hr.domains || []).map((x) => `
                  <tr>
                    <td class="mono">${esc(x.domain)}</td>
                    <td><span class="pill ${x.exposed ? "pill-bad" : "pill-ok"}">${esc(x.exposed ? tr.yes : tr.no)}</span></td>
                    <td class="num">${fmtNum(x.total || 0)}</td>
                    <td class="num">${fmtNum(x.employees || 0)}</td>
                    <td class="num">${fmtNum(x.users || 0)}</td>
                    <td class="num">${fmtNum(x.third_parties || 0)}</td>
                  </tr>
                `).join("") || `<tr><td colspan="6" class="section-sub">—</td></tr>`}
              </tbody>
            </table>
          </div>
          ${(hr.emails || []).length ? `
            <div class="table-wrap">
              <table>
                <thead><tr><th>${esc(tr.identity.colEmail)}</th><th>${esc(tr.identity.colExposed)}</th><th>${esc(tr.identity.hrStealers)}</th><th>${esc(tr.identity.hrCorp)}</th><th>${esc(tr.identity.hrUser)}</th><th>${esc(tr.identity.colLastSeen)}</th></tr></thead>
                <tbody>
                  ${hr.emails.map((e) => `
                    <tr>
                      <td class="mono">${esc(e.email)}</td>
                      <td><span class="pill ${e.exposed ? "pill-bad" : "pill-ok"}">${esc(e.exposed ? tr.yes : tr.no)}</span></td>
                      <td class="num">${fmtNum(e.stealer_count || 0)}</td>
                      <td class="num">${fmtNum(e.corporate_services || 0)}</td>
                      <td class="num">${fmtNum(e.user_services || 0)}</td>
                      <td class="mono">${esc(e.last_compromised || "—")}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : ""}
        </section>

        <section class="section">
          <div class="section-header">
            <h2 class="section-title">${esc(tr.identity.ghIdTitle)}</h2>
            <span class="pill ${ghId.status === "ok" ? "pill-primary" : "pill-unknown"}">${esc(ghId.user || ghId.status || "—")}</span>
          </div>
          <div class="kv-list" style="margin-bottom:10px">
            <span class="pill pill-unknown">${esc(tr.identity.ghSsh)}: ${fmtNum(ghId.ssh_keys_count || 0)}</span>
            <span class="pill pill-unknown">${esc(tr.identity.ghGpg)}: ${fmtNum(ghId.gpg_keys_count || 0)}</span>
            <span class="pill pill-unknown">${esc(tr.identity.ghReposChecked)}: ${fmtNum(ghId.repos_checked || 0)}</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>${esc(tr.identity.colMasked)}</th><th>${esc(tr.identity.colScope)}</th><th>${esc(tr.identity.colRepos)}</th></tr></thead>
              <tbody>
                ${(ghId.exposed_emails || []).map((em) => `
                  <tr>
                    <td class="mono">${esc(em.masked_email)}</td>
                    <td><span class="pill ${em.scope === "external_personal" ? "pill-warn" : "pill-unknown"}">${esc(em.scope === "external_personal" ? tr.identity.scopeExternal : tr.identity.scopeWatchlist)}</span></td>
                    <td class="mono">${esc((em.repos || []).join(", "))}</td>
                  </tr>
                `).join("") || `<tr><td colspan="3" class="section-sub">${esc(tr.identity.ghNoExposed)}</td></tr>`}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      ${(() => {
        const cvr = ((ext.nordic_dk_intel || {}).cvr) || {};
        const lookups = cvr.lookups || [];
        if (!lookups.length) return "";
        return `
      <section class="section">
        <div class="section-header">
          <h2 class="section-title">${esc(tr.threats.cvrTitle)}</h2>
          <span class="section-sub">${esc(tr.threats.cvrSub)}</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>${esc(tr.threats.cvrColEntity)}</th><th>${esc(tr.threats.cvrColCvr)}</th><th>${esc(tr.threats.cvrColStatus)}</th><th>${esc(tr.threats.cvrColMatch)}</th></tr></thead>
            <tbody>
              ${lookups.map((lk) => {
                const c0 = (lk.candidates || [])[0] || {};
                const cvrNum = lk.cvr || c0.cvr || "—";
                const official = lk.official_name || c0.official_name || "";
                const stTxt = [lk.company_status || c0.company_status, lk.legal_form || c0.legal_form].filter(Boolean).join(" · ") || "—";
                return `
                <tr>
                  <td><strong>${esc(lk.label || lk.entity_id)}</strong>${official ? ` <span class="section-sub">→ ${esc(official)}</span>` : ""}</td>
                  <td class="mono">${esc(cvrNum)}</td>
                  <td>${esc(stTxt)}</td>
                  <td><span class="pill ${lk.match_confidence === "exact_cvr" ? "pill-ok" : "pill-warn"}">${esc(lk.match_confidence || lk.status || "—")}</span></td>
                </tr>`;
              }).join("")}
            </tbody>
          </table>
        </div>
      </section>`;
      })()}

      <section class="section">
        <div class="section-header">
          <h2 class="section-title">${esc(tr.identity.maigretTitle)}</h2>
          <span class="section-sub">${fmtNum(fp.total_claimed_across_handles != null ? fp.total_claimed_across_handles : (fp.claimed_count || 0))} ${esc(tr.identity.profilesFound)} ${fmtNum(fp.top_sites || 0)} ${esc(tr.identity.sites)}</span>
        </div>
        ${handlesList.length > 1 ? `
          <div class="filter-bar">
            <button type="button" class="chip ${activeHandle === "all" ? "active" : ""}" data-handle="all">${esc(tr.identity.allHandles)} (${fmtNum(handlesList.reduce((a, h) => a + (h.claimed_count || 0), 0))})</button>
            ${handlesList.map((h) => `
              <button type="button" class="chip ${activeHandle === h.username ? "active" : ""}" data-handle="${esc(h.username)}">
                <span class="mono">${esc(h.username)}</span> (${fmtNum(h.claimed_count || 0)})
              </button>
            `).join("")}
          </div>
        ` : ""}
        <div class="table-wrap">
          <table>
            <thead><tr>${handlesList.length > 1 ? `<th>Handle</th>` : ""}<th>${esc(tr.identity.colSite)}</th><th>${esc(tr.identity.colUrl)}</th></tr></thead>
            <tbody>
              ${fpRows.map((c) => `
                <tr>
                  ${handlesList.length > 1 ? `<td class="mono">${esc(c.handle)}</td>` : ""}
                  <td><strong>${esc(c.site)}</strong></td>
                  <td class="mono">${safeUrl(c.url) ? `<a href="${esc(safeUrl(c.url))}" target="_blank" rel="noopener noreferrer">${esc(c.url)}</a>` : esc(c.url)}</td>
                </tr>
              `).join("") || `<tr><td colspan="${handlesList.length > 1 ? 3 : 2}" class="section-sub">—</td></tr>`}
            </tbody>
          </table>
        </div>
      </section>
    `;
  }

  function renderInfected() {
    const tr = t();
    const infTr = tr.infected;
    const ext = (state.digest || {}).extensions || {};
    const inf = ext.infected_machines || {};
    const sm = inf.summary || {};
    const hr = ext.hudsonrock || {};
    const ep = inf.endpoint_posture || {};
    const dw = inf.darkweb_stealer_signals || {};
    const fc = inf.feed_counts || {};
    const stealersTotal = Number(sm.infected_domains || 0) + Number(sm.infected_emails || 0) + Number(sm.infected_ips || 0);
    const c2Total = Number(sm.c2_ip_hits || 0) + Number(sm.flagged_outbound_connections || 0);
    const dwTotal = Number(dw.telegram_stealer || 0) + Number(dw.telegram_creds || 0) + Number(dw.hibp_stealer_hits || 0) + Number(dw.shadowserver_findings || 0);
    const epCtrlText = ep.supported ? `${fmtNum(ep.controls_passed || 0)}/${fmtNum(ep.controls_total || 0)}` : "—";

    const ipRows = inf.network_ips_checked || [];
    const hrDomRows = hr.domains || [];
    const hrMailRows = hr.emails || [];
    const ctrls = ep.controls || {};
    const susp = ep.suspicious_persistence || [];
    const flaggedConn = ep.flagged_connections || [];

    return `
      <div class="kpi-grid kpi-grid-4">
        <div class="kpi-card ${stealersTotal > 0 ? "sev-critical" : "sev-ok"}">
          <div class="kpi-label">${esc(infTr.kpiStealers)}</div>
          <div class="kpi-value">${fmtNum(stealersTotal)}</div>
          <div class="kpi-sub">${esc(infTr.kpiStealersSub)}</div>
        </div>
        <div class="kpi-card ${c2Total > 0 ? "sev-critical" : "sev-ok"}">
          <div class="kpi-label">${esc(infTr.kpiC2)}</div>
          <div class="kpi-value">${fmtNum(c2Total)}</div>
          <div class="kpi-sub">${esc(infTr.kpiC2Sub)}</div>
        </div>
        <div class="kpi-card ${Number(sm.suspicious_persistence || 0) > 0 ? "sev-high" : (Number(sm.hardening_gaps || 0) > 0 ? "sev-medium" : "sev-ok")}">
          <div class="kpi-label">${esc(infTr.kpiEndpoint)}</div>
          <div class="kpi-value">${esc(epCtrlText)}</div>
          <div class="kpi-sub">${esc(infTr.kpiEndpointSub)}</div>
        </div>
        <div class="kpi-card ${dwTotal > 0 ? "sev-medium" : "sev-info"}">
          <div class="kpi-label">${esc(infTr.kpiDarkweb)}</div>
          <div class="kpi-value">${fmtNum(dwTotal)}</div>
          <div class="kpi-sub">${esc(infTr.kpiDarkwebSub)}</div>
        </div>
      </div>

      <section class="section">
        <div class="section-header">
          <h2 class="section-title">${esc(infTr.ipBridgeTitle)}</h2>
          <span class="section-sub">${esc(infTr.ipBridgeSub)}</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr>
              <th>${esc(infTr.colIp)}</th>
              <th>${esc(infTr.colRole)}</th>
              <th>${esc(infTr.colExposed)}</th>
              <th>${esc(infTr.colFamilies)}</th>
              <th>${esc(infTr.colLastSeen)}</th>
              <th>${esc(infTr.colC2Feeds)}</th>
            </tr></thead>
            <tbody>
              ${ipRows.length ? ipRows.map((r) => `
                <tr>
                  <td class="mono"><strong>${esc(r.ip)}</strong></td>
                  <td>${esc(r.label || r.role || "network")}</td>
                  <td><span class="pill ${r.hudsonrock_exposed ? "pill-fail" : "pill-pass"}">${esc(r.hudsonrock_exposed ? `${infTr.exposed} (${r.stealer_count || 0})` : infTr.clean)}</span></td>
                  <td class="mono">${esc((r.stealer_families || []).join(", ") || "—")}</td>
                  <td class="mono">${esc(r.last_compromised || "—")}</td>
                  <td>${(r.c2_feeds || []).length ? (r.c2_feeds || []).map((f) => `<span class="pill pill-fail">${esc(f)}</span>`).join(" ") : `<span class="pill pill-pass">${esc(infTr.clean)}</span>`}</td>
                </tr>
              `).join("") : `<tr><td colspan="6" class="section-sub">${esc(infTr.noNetworkIps)}</td></tr>`}
            </tbody>
          </table>
        </div>
      </section>

      <div class="grid-2">
        <section class="section">
          <div class="section-header">
            <h2 class="section-title">${esc(infTr.hrMatrixTitle)}</h2>
            <span class="section-sub">${esc(hr.status || "—")}</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr>
                <th>${esc(infTr.colTarget)}</th>
                <th>${esc(infTr.colExposed)}</th>
                <th>${esc(infTr.colEmployees)}</th>
                <th>${esc(infTr.colUsers)}</th>
                <th>${esc(infTr.colThirdParty)}</th>
              </tr></thead>
              <tbody>
                ${hrDomRows.map((d) => `
                  <tr>
                    <td class="mono">${esc(d.domain)}</td>
                    <td><span class="pill ${d.exposed ? "pill-fail" : "pill-pass"}">${esc(d.exposed ? infTr.exposed : infTr.clean)}</span></td>
                    <td class="mono">${fmtNum(d.employees || 0)}</td>
                    <td class="mono">${fmtNum(d.users || 0)}</td>
                    <td class="mono">${fmtNum(d.third_parties || 0)}</td>
                  </tr>
                `).join("")}
                ${hrMailRows.map((m) => `
                  <tr>
                    <td class="mono">${esc(m.email)}</td>
                    <td><span class="pill ${m.exposed ? "pill-fail" : "pill-pass"}">${esc(m.exposed ? `${infTr.exposed} (${m.stealer_count || 0})` : infTr.clean)}</span></td>
                    <td class="mono" colspan="3">${esc(infTr.colStealers)}: ${fmtNum(m.stealer_count || 0)} · ${esc(m.last_compromised || "—")}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        </section>

        <section class="section">
          <div class="section-header">
            <h2 class="section-title">${esc(infTr.darkwebTitle)}</h2>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>${esc(infTr.colFeed)}</th><th>${esc(infTr.colCount)}</th></tr></thead>
              <tbody>
                <tr><td>abuse.ch Feodo Tracker (Botnet C2)</td><td class="mono">${fmtNum(fc.feodo || 0)} IPs</td></tr>
                <tr><td>Spamhaus DROP (CIDR)</td><td class="mono">${fmtNum(fc.spamhaus_drop || 0)} nets</td></tr>
                <tr><td>Emerging Threats Compromised IPs</td><td class="mono">${fmtNum(fc.emerging_threats || 0)} IPs</td></tr>
                <tr><td>CINS Army Bad Guys</td><td class="mono">${fmtNum(fc.cins_army || 0)} IPs</td></tr>
                <tr><td>Shadowserver (botnet/sinkhole)</td><td class="mono">${esc(dw.shadowserver_status || "—")} · ${fmtNum(dw.shadowserver_findings || 0)}</td></tr>
                <tr><td>Telegram t.me/s/ (stealer / creds)</td><td class="mono">${fmtNum(dw.telegram_stealer || 0)} / ${fmtNum(dw.telegram_creds || 0)}</td></tr>
                <tr><td>HIBP Stealer Logs</td><td class="mono">${esc(dw.hibp_status || "—")} · ${fmtNum(dw.hibp_stealer_hits || 0)}</td></tr>
              </tbody>
            </table>
          </div>
        </section>
      </div>

      <section class="section">
        <div class="section-header">
          <h2 class="section-title">${esc(infTr.endpointTitle)}</h2>
          <span class="section-sub">${ep.supported ? `macOS ${esc(ep.os_version || "")} · ${esc(infTr.xprotectLabel)} ${esc(ep.xprotect_version || "—")}` : esc(infTr.endpointUnsupported)}</span>
        </div>
        ${ep.supported ? `
          <div class="table-wrap">
            <table>
              <tbody>
                <tr><td>${esc(infTr.ctrlFilevault)}</td><td><span class="pill ${ctrls.filevault ? "pill-pass" : "pill-warn"}">${esc(ctrls.filevault ? tr.yes : tr.no)}</span></td></tr>
                <tr><td>${esc(infTr.ctrlFirewall)}</td><td><span class="pill ${ctrls.firewall ? "pill-pass" : "pill-warn"}">${esc(ctrls.firewall ? tr.yes : tr.no)}</span></td></tr>
                <tr><td>${esc(infTr.ctrlGatekeeper)}</td><td><span class="pill ${ctrls.gatekeeper ? "pill-pass" : "pill-warn"}">${esc(ctrls.gatekeeper ? tr.yes : tr.no)}</span></td></tr>
                <tr><td>${esc(infTr.ctrlSip)}</td><td><span class="pill ${ctrls.sip ? "pill-pass" : "pill-warn"}">${esc(ctrls.sip ? tr.yes : tr.no)}</span></td></tr>
                <tr><td>${esc(infTr.launchAgentsLabel)}</td><td class="mono">${fmtNum(ep.launch_agents_checked || 0)} · ${esc(infTr.suspiciousLabel)}: ${fmtNum(susp.length)}</td></tr>
                <tr><td>${esc(infTr.outboundLabel)}</td><td class="mono">${fmtNum(ep.outbound_ips_checked || 0)} · ${esc(infTr.flaggedLabel)}: ${fmtNum(flaggedConn.length)}</td></tr>
              </tbody>
            </table>
          </div>
          ${susp.length ? `<div class="notice notice-warn">${susp.map((s) => `<div class="mono">${esc(s.label)} — ${esc(s.reason)} (${esc(s.basename)})</div>`).join("")}</div>` : `<p class="section-sub" style="margin-top:10px">${esc(infTr.cleanPersistence)}</p>`}
          ${flaggedConn.length ? `<div class="notice notice-warn">${flaggedConn.map((c) => `<div class="mono">${esc(c.process)} → ${esc(c.ip)} [${esc((c.feeds || []).join(", "))}]</div>`).join("")}</div>` : `<p class="section-sub" style="margin-top:4px">${esc(infTr.cleanSockets)}</p>`}
        ` : `<p class="section-sub">${esc(infTr.endpointUnsupported)}</p>`}
      </section>
    `;
  }

  function renderScorecard() {
    const tr = t();
    const scTr = tr.scorecard;
    const isDa = state.lang === "da";
    const ext = (state.digest || {}).extensions || {};
    const sc = ext.smb_scorecard || {};
    const sbom = ext.sbom_audit || {};
    const cnts = sc.counts || {};
    const controls = sc.controls || [];
    const vulns = sbom.vulnerabilities || [];
    const passed = Number(cnts.pass || 0);
    const totalApp = passed + Number(cnts.warn || 0) + Number(cnts.fail || 0);
    const ciReady = Boolean(sc.cyber_insurance_ready);
    const pdfHref = state.mode === "server"
      ? `/api/scorecard.html?profile=${encodeURIComponent(state.profileId || "default")}&lang=${encodeURIComponent(state.lang)}`
      : "";
    const stLabel = (s) => s === "pass" ? scTr.stPass : s === "warn" ? scTr.stWarn : s === "fail" ? scTr.stFail : scTr.stNa;
    const stClass = (s) => s === "pass" ? "pill-pass" : s === "warn" ? "pill-warn" : s === "fail" ? "pill-fail" : "pill-unknown";

    return `
      <div class="kpi-grid kpi-grid-4">
        <div class="kpi-card ${Number(sc.score || 0) >= 70 ? "sev-ok" : (Number(sc.score || 0) >= 50 ? "sev-medium" : "sev-critical")}">
          <div class="kpi-label">${esc(scTr.kpiScore)}</div>
          <div class="kpi-value">${fmtNum(sc.score || 0)}<span style="font-size:15px;opacity:.7"> · ${esc(sc.grade || "-")}</span></div>
          <div class="kpi-sub">CIS Controls IG1</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">${esc(scTr.kpiPassed)}</div>
          <div class="kpi-value">${fmtNum(passed)}/${fmtNum(totalApp)}</div>
          <div class="kpi-sub">${fmtNum(cnts.warn || 0)} warn · ${fmtNum(cnts.fail || 0)} fail</div>
        </div>
        <div class="kpi-card sev-info">
          <div class="kpi-label">${esc(scTr.kpiNis2)}</div>
          <div class="kpi-value">${fmtNum(sc.nis2_readiness_pct || 0)}%</div>
          <div class="kpi-sub">EU NIS2</div>
        </div>
        <div class="kpi-card ${ciReady ? "sev-ok" : "sev-high"}">
          <div class="kpi-label">${esc(scTr.kpiInsurance)}</div>
          <div class="kpi-value">${esc(ciReady ? scTr.ready : `${(sc.cyber_insurance_gaps || []).length} ${scTr.gaps}`)}</div>
          <div class="kpi-sub">${pdfHref ? `<a href="${esc(pdfHref)}" target="_blank" rel="noopener noreferrer">${esc(scTr.printBtn)}</a>` : esc(tr.modeStandalone)}</div>
        </div>
      </div>

      <section class="section">
        <div class="section-header">
          <h2 class="section-title">${esc(scTr.matrixTitle)}</h2>
          ${pdfHref ? `<a class="btn btn-sm" href="${esc(pdfHref)}" target="_blank" rel="noopener noreferrer">${esc(scTr.printBtn)}</a>` : ""}
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr>
              <th>${esc(scTr.colControl)}</th>
              <th>${esc(scTr.colFramework)}</th>
              <th>${esc(scTr.colStatus)}</th>
              <th>${esc(scTr.colEvidence)}</th>
              <th>${esc(scTr.colAction)}</th>
            </tr></thead>
            <tbody>
              ${controls.map((c) => `
                <tr>
                  <td><strong>${esc(isDa ? c.title_da : c.title_en)}</strong></td>
                  <td class="mono">${esc(c.cis_id)} · ${esc(c.nis2_ref)}${c.cyber_insurance ? " · CI" : ""}</td>
                  <td><span class="pill ${stClass(c.status)}">${esc(stLabel(c.status))}</span></td>
                  <td>${esc(isDa ? c.summary_da : c.summary_en)}</td>
                  <td>${esc(isDa ? c.action_da : c.action_en)}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      </section>

      <section class="section">
        <div class="section-header">
          <h2 class="section-title">${esc(scTr.sbomTitle)}</h2>
          <span class="section-sub">${fmtNum(sbom.repos_scanned || 0)} ${esc(scTr.reposScanned)} · ${fmtNum(sbom.packages_checked || 0)} ${esc(scTr.pkgsChecked)} · ${esc(scTr.sbomSub)}</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr>
              <th>${esc(tr.findings.colSeverity)}</th>
              <th>${esc(scTr.colId)}</th>
              <th>${esc(scTr.colPkg)}</th>
              <th>${esc(scTr.colRepo)}</th>
              <th>${esc(scTr.colFixed)}</th>
            </tr></thead>
            <tbody>
              ${vulns.length ? vulns.slice(0, 30).map((v) => `
                <tr class="sev-row-${esc(v.severity || "medium")}">
                  <td><span class="sev-badge sev-${esc(v.severity || "medium")}">${esc(tr.sev[v.severity] || v.severity)}</span></td>
                  <td class="mono">${safeUrl(v.url) ? `<a href="${esc(safeUrl(v.url))}" target="_blank" rel="noopener noreferrer">${esc(v.cve || v.id)}</a>` : esc(v.cve || v.id)}</td>
                  <td class="mono"><strong>${esc(v.package)}</strong>@${esc(v.version)}</td>
                  <td class="mono">${esc((v.lockfiles || v.repos || []).join(", "))}</td>
                  <td class="mono">${esc(v.fixed_version || "—")}</td>
                </tr>
              `).join("") : `<tr><td colspan="5" class="section-sub">${esc(scTr.noSbom)}</td></tr>`}
            </tbody>
          </table>
        </div>
      </section>
      ${(() => {
        const resList = ((ext.nordic_dk_intel || {}).resources) || [];
        if (!resList.length) return "";
        return `
      <section class="section">
        <div class="section-header">
          <h2 class="section-title">${esc(tr.threats.dkResTitle)}</h2>
        </div>
        <div class="tag-row" style="flex-wrap:wrap;gap:8px">
          ${resList.map((r) => safeUrl(r.url) ? `<a class="btn btn-sm" href="${esc(safeUrl(r.url))}" target="_blank" rel="noopener noreferrer">${esc(isDa ? r.title_da : r.title_en)} ↗</a>` : "").join("")}
        </div>
      </section>`;
      })()}
    `;
  }

  function defaultReviewDate() {
    const dt = new Date(Date.now() + 180 * 86400 * 1000);
    return dt.toISOString().slice(0, 10);
  }

  async function submitSuppression(finding, reason, reviewAfter) {
    state.suppressError = "";
    const mxMatch = String(finding.detail || "").match(/\bMX:\s*([^·]+)/i);
    const payload = {
      profile: state.profileId,
      finding_id: finding.finding_id,
      kind: finding.kind,
      entity_id: finding.entity_id,
      reason,
      review_after: reviewAfter,
      baseline_mx: finding.kind === "lookalike_registered" && mxMatch ? mxMatch[1].trim() : "",
    };
    try {
      const res = await fetch("/api/suppressions", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        state.suppressError = body.error || `HTTP ${res.status}`;
        renderModal();
        return;
      }
      state.suppressTarget = null;
      if (body.digest) state.digest = body.digest;
      if (body.suppressions) state.suppressions = body.suppressions;
      toast(t().findings.suppressedToast);
      render();
    } catch (err) {
      state.suppressError = String(err.message || err);
      renderModal();
    }
  }

  async function restoreSuppression(ruleId) {
    try {
      const res = await fetch("/api/suppressions/remove", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ profile: state.profileId, id: ruleId }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        toast(body.error || `HTTP ${res.status}`);
        return;
      }
      if (body.digest) state.digest = body.digest;
      if (body.suppressions) state.suppressions = body.suppressions;
      toast(t().findings.restoredToast);
      render();
    } catch (err) {
      toast(String(err.message || err));
    }
  }

  function renderModal() {
    const root = document.getElementById("modal-root");
    if (!root) return;
    const tr = t();
    if (state.suppressTarget) {
      const f = state.suppressTarget;
      root.innerHTML = `
        <div class="modal-backdrop" id="modal-backdrop">
          <div class="modal" role="dialog" aria-modal="true" aria-labelledby="supp-title">
            <h3 id="supp-title">${esc(tr.findings.suppressModalTitle)}</h3>
            <p>${esc(tr.findings.suppressModalDesc)}</p>
            <div class="card" style="margin-bottom:12px;padding:9px 11px">
              <div style="font-size:12.5px;font-weight:650">${esc(f.title)}</div>
              <div class="section-sub mono">${esc(f.kind)} · ${esc(f.entity_id)}</div>
            </div>
            ${state.suppressError ? `<div class="form-error">${esc(state.suppressError)}</div>` : ""}
            <form id="suppress-form">
              <div class="form-field">
                <label for="sp-reason">${esc(tr.findings.suppressReason)}</label>
                <input class="input" id="sp-reason" required placeholder="${esc(tr.findings.suppressReasonPh)}">
              </div>
              <div class="form-field">
                <label for="sp-review">${esc(tr.findings.suppressReview)}</label>
                <input class="input mono" id="sp-review" value="${esc(defaultReviewDate())}" placeholder="2027-06-30">
              </div>
              <div class="modal-actions">
                <button type="button" class="btn" id="modal-cancel">${esc(tr.cancel)}</button>
                <button type="submit" class="btn btn-primary">${esc(tr.findings.suppressSave)}</button>
              </div>
            </form>
          </div>
        </div>
      `;
      const close = () => { state.suppressTarget = null; state.suppressError = ""; renderModal(); };
      document.getElementById("modal-cancel")?.addEventListener("click", close);
      document.getElementById("modal-backdrop")?.addEventListener("click", (e) => {
        if (e.target.id === "modal-backdrop") close();
      });
      document.getElementById("suppress-form")?.addEventListener("submit", (e) => {
        e.preventDefault();
        const reason = document.getElementById("sp-reason").value.trim();
        const review = document.getElementById("sp-review").value.trim();
        submitSuppression(f, reason, review);
      });
      return;
    }
    if (!state.modalOpen) {
      root.innerHTML = "";
      return;
    }
    root.innerHTML = `
      <div class="modal-backdrop" id="modal-backdrop">
        <div class="modal" role="dialog" aria-modal="true" aria-labelledby="modal-title">
          <h3 id="modal-title">${esc(tr.quickScanTitle)}</h3>
          <p>${esc(tr.quickScanDesc)}</p>
          ${state.modalError ? `<div class="form-error">${esc(state.modalError)}</div>` : ""}
          <form id="adhoc-form">
            <div class="form-field">
              <label for="ah-company">${esc(tr.companyName)}</label>
              <input class="input" id="ah-company" name="company" required placeholder="Example Company ApS">
            </div>
            <div class="form-field">
              <label for="ah-domain">${esc(tr.primaryDomain)}</label>
              <input class="input mono" id="ah-domain" name="domain" required placeholder="example.dk">
            </div>
            <div class="form-field">
              <label for="ah-stack">${esc(tr.techStackOpt)}</label>
              <input class="input" id="ah-stack" name="stack" placeholder="nextjs, postgresql, vercel">
            </div>
            <div class="form-field">
              <label for="ah-extra">${esc(tr.extraHostsOpt)}</label>
              <input class="input mono" id="ah-extra" name="extra_hosts" placeholder="app.example.dk">
            </div>
            <div class="modal-actions">
              <button type="button" class="btn" id="modal-cancel">${esc(tr.cancel)}</button>
              <button type="button" class="btn" id="modal-create-only">${esc(tr.createOnly)}</button>
              <button type="submit" class="btn btn-primary">${esc(tr.createAndScan)}</button>
            </div>
          </form>
        </div>
      </div>
    `;
    const close = () => { state.modalOpen = false; state.modalError = ""; renderModal(); };
    document.getElementById("modal-cancel")?.addEventListener("click", close);
    document.getElementById("modal-backdrop")?.addEventListener("click", (e) => {
      if (e.target.id === "modal-backdrop") close();
    });
    const collectVals = () => ({
      company: document.getElementById("ah-company").value.trim(),
      domain: document.getElementById("ah-domain").value.trim(),
      stack: document.getElementById("ah-stack").value,
      extra: document.getElementById("ah-extra").value,
    });
    document.getElementById("modal-create-only")?.addEventListener("click", () => {
      const v = collectVals();
      if (!v.company || !v.domain) return;
      submitAdhoc(v.company, v.domain, v.stack, v.extra, false);
    });
    document.getElementById("adhoc-form")?.addEventListener("submit", (e) => {
      e.preventDefault();
      const v = collectVals();
      submitAdhoc(v.company, v.domain, v.stack, v.extra, true);
    });
  }

  function render() {
    applyThemeAndLang();
    const root = document.getElementById("app-root");
    if (!root) return;
    const tr = t();

    let body = "";
    if (state.loading) {
      body = `<div class="empty-state"><span class="spinner"></span></div>`;
    } else if (state.error) {
      body = `<div class="empty-state"><h3>${esc(state.error)}</h3></div>`;
    } else if (!state.digest) {
      body = `
        <div class="empty-state">
          <h2>${esc(tr.noDigestTitle)}</h2>
          <p>${esc(tr.noDigestDesc)}</p>
          ${state.mode === "server" ? `<button type="button" class="btn btn-primary" id="btn-empty-scan" ${state.scanRunning ? "disabled" : ""}>${state.scanRunning ? `<span class="spinner"></span> ${esc(tr.scanning)}` : esc(tr.scanNow)}</button>` : ""}
        </div>
      `;
    } else {
      body = renderTabs();
      if (state.activeTab === "overview") body += renderOverview();
      else if (state.activeTab === "findings") body += renderFindings();
      else if (state.activeTab === "infected") body += renderInfected();
      else if (state.activeTab === "surface") body += renderSurface();
      else if (state.activeTab === "lookalikes") body += renderLookalikes();
      else if (state.activeTab === "threats") body += renderThreats();
      else if (state.activeTab === "identity") body += renderIdentity();
      else if (state.activeTab === "scorecard") body += renderScorecard();
    }

    root.innerHTML = `<div class="soc-shell">${renderSidebar()}<div class="soc-main">${renderTopbar()}<main class="soc-content">${body}</main></div></div>`;
    bindEvents();
    renderModal();
  }

  function bindEvents() {
    document.querySelectorAll("[data-lang]").forEach((btn) => {
      btn.addEventListener("click", () => setLang(btn.getAttribute("data-lang")));
    });
    document.getElementById("btn-theme")?.addEventListener("click", toggleTheme);
    document.getElementById("btn-scan")?.addEventListener("click", () => triggerScan(state.profileId));
    document.getElementById("btn-empty-scan")?.addEventListener("click", () => triggerScan(state.profileId));
    document.getElementById("btn-quick-scan")?.addEventListener("click", () => {
      state.modalOpen = true;
      state.modalError = "";
      renderModal();
    });
    document.getElementById("profile-select")?.addEventListener("change", (e) => {
      loadDigest(e.target.value).catch((err) => {
        state.error = String(err.message || err);
        render();
      });
    });
    document.querySelectorAll("[data-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.activeTab = btn.getAttribute("data-tab");
        render();
      });
    });
    document.querySelectorAll("[data-entity-jump]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.fEntity = btn.getAttribute("data-entity-jump");
        state.fStatus = "active";
        state.activeTab = "findings";
        render();
      });
    });
    document.querySelectorAll("[data-copy-idx]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.getAttribute("data-copy-idx");
        const pre = document.getElementById("fix-" + id);
        if (!pre) return;
        try {
          await navigator.clipboard.writeText(pre.textContent || "");
          toast(t().copied);
        } catch (_) {}
      });
    });
    document.getElementById("f-search")?.addEventListener("input", (e) => {
      state.fSearch = e.target.value;
      const pos = e.target.selectionStart;
      render();
      const next = document.getElementById("f-search");
      if (next) {
        next.focus();
        try { next.setSelectionRange(pos, pos); } catch (_) {}
      }
    });
    document.getElementById("f-status")?.addEventListener("change", (e) => {
      state.fStatus = e.target.value;
      render();
    });
    document.getElementById("f-entity")?.addEventListener("change", (e) => {
      state.fEntity = e.target.value;
      render();
    });
    document.getElementById("f-toggle-info")?.addEventListener("click", () => {
      state.fShowInfo = !state.fShowInfo;
      render();
    });
    document.getElementById("f-reset")?.addEventListener("click", () => {
      state.fSearch = "";
      state.fSeverity = "all";
      state.fStatus = "active";
      state.fCategory = "all";
      state.fShowInfo = false;
      state.fEntity = "all";
      state.fMitre = "";
      render();
    });
    document.querySelectorAll("[data-cat]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.fCategory = btn.getAttribute("data-cat");
        render();
      });
    });
    document.querySelectorAll("[data-suppress-fid]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        const fid = btn.getAttribute("data-suppress-fid");
        const found = ((state.digest?.correlation?.findings) || []).find((x) => x.finding_id === fid);
        if (!found) return;
        state.suppressTarget = found;
        state.suppressError = "";
        renderModal();
      });
    });
    document.querySelectorAll("[data-restore-id]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        restoreSuppression(btn.getAttribute("data-restore-id"));
      });
    });
    document.querySelectorAll("[data-sev]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.fSeverity = btn.getAttribute("data-sev");
        render();
      });
    });
    document.querySelectorAll("[data-mitre]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const code = btn.getAttribute("data-mitre");
        state.fMitre = state.fMitre === code ? "" : code;
        render();
      });
    });
    document.querySelectorAll("[data-finding]").forEach((row) => {
      row.addEventListener("click", () => {
        const id = row.getAttribute("data-finding");
        if (state.expandedFindings.has(id)) state.expandedFindings.delete(id);
        else state.expandedFindings.add(id);
        render();
      });
    });
    document.querySelectorAll("[data-copy-text]").forEach((btn) => {
      btn.addEventListener("click", async (e) => {
        e.stopPropagation();
        const txt = btn.getAttribute("data-copy-text") || "";
        if (!txt) return;
        try {
          await navigator.clipboard.writeText(txt);
          toast(t().copied);
        } catch (_) {}
      });
    });
    document.querySelectorAll("[data-domain-jump]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        const dom = btn.getAttribute("data-domain-jump");
        if (dom) state.expandedDomains.add(dom.toLowerCase());
        state.activeTab = "surface";
        render();
      });
    });
    document.querySelectorAll("[data-host]").forEach((row) => {
      row.addEventListener("click", () => {
        const hk = row.getAttribute("data-host");
        if (state.expandedHosts.has(hk)) state.expandedHosts.delete(hk);
        else state.expandedHosts.add(hk);
        render();
      });
    });
    document.querySelectorAll("[data-domain]").forEach((row) => {
      row.addEventListener("click", () => {
        const dom = row.getAttribute("data-domain");
        if (state.expandedDomains.has(dom)) state.expandedDomains.delete(dom);
        else state.expandedDomains.add(dom);
        render();
      });
    });
    document.querySelectorAll("[data-deep-run]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        const tgt = btn.getAttribute("data-deep-run");
        const mode = btn.getAttribute("data-deep-mode") || "auto";
        triggerDeepScan(tgt, mode);
      });
    });
    document.querySelectorAll("[data-deep-open]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        openDeepReport(btn.getAttribute("data-deep-open"));
      });
    });
    document.querySelectorAll("[data-deep-finding]").forEach((row) => {
      row.addEventListener("click", () => {
        const fk = row.getAttribute("data-deep-finding");
        if (state.expandedDeepFindings.has(fk)) state.expandedDeepFindings.delete(fk);
        else state.expandedDeepFindings.add(fk);
        render();
      });
    });
    document.getElementById("deep-close")?.addEventListener("click", () => {
      state.activeDeepTarget = "";
      state.activeDeepReport = null;
      render();
    });
    document.querySelectorAll("[data-look]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.lookFilter = btn.getAttribute("data-look");
        render();
      });
    });
    document.querySelectorAll("[data-handle]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.fHandle = btn.getAttribute("data-handle");
        render();
      });
    });
  }

  applyThemeAndLang();
  if (state.mode === "server") {
    loadServerInitial();
  } else {
    if (state.deepScans.length > 0 && !state.activeDeepTarget) {
      const firstTgt = state.deepScans[0].target;
      state.activeDeepTarget = firstTgt;
      state.activeDeepReport = state.deepReports[firstTgt] || null;
    }
    render();
  }
})();
