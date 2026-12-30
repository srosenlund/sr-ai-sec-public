"""RFC-grade mail/domain security audit with domainaware/checkdmarc.

checkdmarc validates SPF (syntax, DNS lookup count <= 10, void lookups), DMARC (policy,
subdomain/non-existent subdomain policy, alignment, rua), MTA-STS, SMTP TLS reporting
(TLS-RPT), BIMI and DNSSEC.

checkdmarc uses dnspython against the system resolver, which on this host is a
synthetic resolver (198.18.0.53) that returns empty answers. We therefore hand it a
dnspython resolver that speaks DNS-over-HTTPS to Cloudflare.
"""

from __future__ import annotations

import warnings

DOH_URL = "https://cloudflare-dns.com/dns-query"


def _resolver():
    import dns.resolver

    r = dns.resolver.Resolver(configure=False)
    r.nameservers = [DOH_URL]
    r.lifetime = 8
    return r


def _warns(section: dict | None) -> list[str]:
    if not isinstance(section, dict):
        return []
    out = [str(w) for w in section.get("warnings", []) or []]
    if section.get("error"):
        out.append(str(section["error"]))
    return out


def summarize(res: dict) -> dict:
    spf = res.get("spf") or {}
    dmarc = res.get("dmarc") or {}
    tags = dmarc.get("tags") or {}

    def tag(name: str) -> str:
        v = tags.get(name)
        if isinstance(v, dict):
            v = v.get("value")
        return "" if v is None else str(v)

    mta = res.get("mta_sts") or {}
    tlsrpt = res.get("smtp_tls_reporting") or {}
    bimi = res.get("bimi") or {}
    mx = res.get("mx") or {}
    rua = []
    rua_tag = tags.get("rua")
    if isinstance(rua_tag, dict):
        for x in rua_tag.get("value") or []:
            if isinstance(x, dict) and x.get("address"):
                rua.append(str(x["address"]))
    spf_all = ""
    parsed = spf.get("parsed")
    if isinstance(parsed, dict) and parsed.get("all"):
        spf_all = str(parsed["all"])
    policy_txt = ""
    if mta.get("valid") and isinstance(mta.get("policy"), dict):
        policy_txt = str(mta["policy"].get("mode") or "")
    spf_lookups = int(spf.get("dns_lookups") or 0)
    spf_err_lower = str(spf.get("error") or "").lower()
    spf_permerror = bool(spf_lookups > 10 or "permerror" in spf_err_lower or "exceeded" in spf_err_lower)
    dmarc_valid = bool(dmarc.get("valid"))
    dmarc_policy = tag("p") if dmarc_valid else "missing"
    dmarc_sp = tag("sp") if dmarc_valid else ""
    dmarc_aspf = (tag("aspf") or "r") if dmarc_valid else ""
    dmarc_adkim = (tag("adkim") or "r") if dmarc_valid else ""
    mx_hosts = [str(h.get("hostname", "")) for h in (mx.get("hosts") or []) if isinstance(h, dict)]

    findings: list[str] = []
    if spf_permerror:
        findings.append("SPF permerror (>10 DNS lookups)")
    elif not spf.get("valid"):
        findings.append("SPF mangler eller er ugyldig")
    if not dmarc_valid:
        findings.append("DMARC mangler eller er ugyldig")
    elif dmarc_policy == "none":
        findings.append("DMARC p=none håndhæver ikke")
    elif dmarc_policy == "quarantine":
        findings.append("DMARC p=quarantine (kan strammes til reject)")
    if dmarc_policy in ("quarantine", "reject"):
        if dmarc_sp == "none":
            findings.append("DMARC sp=none tillader subdomæne-spoofing")
        elif not dmarc_sp:
            findings.append("DMARC mangler eksplicit sp= for subdomæner")
        if dmarc_aspf != "s" and mx_hosts:
            findings.append("DMARC bruger relaxed SPF-alignment (aspf=r)")
    if not mta.get("valid"):
        findings.append("MTA-STS mangler")
    if not tlsrpt.get("valid"):
        findings.append("TLS-RPT mangler")
    if not bimi.get("valid"):
        findings.append("BIMI mangler")
    if not mx_hosts:
        findings.append("Ingen MX-records")
    return {
        "domain": res.get("domain", ""),
        "status": "ok" if "error" not in res else "error",
        "spf_valid": bool(spf.get("valid")),
        "spf_record": str(spf.get("record") or ""),
        "spf_lookups": spf_lookups,
        "spf_permerror": spf_permerror,
        "spf_all": spf_all,
        "dmarc_valid": dmarc_valid,
        "dmarc_policy": dmarc_policy,
        "dmarc_subdomain_policy": dmarc_sp,
        "dmarc_aspf": dmarc_aspf,
        "dmarc_adkim": dmarc_adkim,
        "dmarc_pct": tag("pct") if dmarc_valid else "",
        "dmarc_rua": rua,
        "mta_sts": bool(mta.get("valid")),
        "mta_sts_mode": policy_txt,
        "tls_rpt": bool(tlsrpt.get("valid")),
        "bimi": bool(bimi.get("valid")),
        "dnssec": bool(res.get("dnssec")),
        "mx_hosts": mx_hosts,
        "ns": [str(n) for n in ((res.get("ns") or {}).get("hostnames") or [])],
        "warnings": (_warns(spf) + _warns(dmarc) + _warns(mta) + _warns(tlsrpt))[:8],
        "findings": findings,
    }


def audit(domains: list[str]) -> dict:
    try:
        import checkdmarc
    except ImportError as e:
        return {"status": "error", "error": f"checkdmarc not installed: {e}", "domains": []}
    version = getattr(checkdmarc, "__version__", "")
    rows = []
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            resolver = _resolver()
            results = checkdmarc.check_domains(list(domains), resolver=resolver, timeout=6.0)
        except Exception as e:  # noqa: BLE001
            return {"status": "error", "error": f"{type(e).__name__}: {e}", "domains": []}
    if isinstance(results, dict):
        results = [results]
    for res in results:
        try:
            rows.append(summarize(res))
        except Exception as e:  # noqa: BLE001
            rows.append({"domain": res.get("domain", ""), "status": "error", "findings": [f"{type(e).__name__}: {e}"]})
    return {
        "status": "ok",
        "engine": f"checkdmarc {version}".strip(),
        "resolver": "Cloudflare DoH via dnspython",
        "domains": rows,
    }
