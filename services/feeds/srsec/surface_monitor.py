"""Personal and domain attack-surface monitor (live, stdlib only).

Checks, per watchlist:
- XposedOrNot: /v1/check-email, /v1/breach-analytics (breach list, risk, pastes),
  /v1/domain-breach-summary for each domain.
- DNS + mail auth via Cloudflare DoH: A, MX, NS, TXT (SPF), _dmarc TXT (DMARC), CAA, DNSSEC (AD flag).
- HTTPS: TLS certificate (CN/SAN, issuer, expiry) and HTTP security headers.
- Certificate Transparency via crt.sh (subdomains, certs issued last 30 days).
- .dk registration via Punktum dk RDAP (https://rdap.dk-hostmaster.dk), falling back to
  Punktum dk WHOIS (whois.punktum.dk:43) when RDAP is unreachable.
- Lookalike / typosquat variants resolved via Cloudflare DoH.

Every network call is timeout-guarded; a failing endpoint yields a status field, never an exception.
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from .watchlist import Watchlist
from .matching import real_mx_hosts

USER_AGENT = "sr-ai-sec-public/1.0 (+https://github.com/srosenlund/sr-ai-sec-public)"
DOH = "https://cloudflare-dns.com/dns-query"
XON = "https://api.xposedornot.com/v1"
RDAP_DK = "https://rdap.dk-hostmaster.dk/domain/{domain}"
WHOIS_DK = "whois.punktum.dk"
CRTSH = "https://crt.sh/?q=%25.{domain}&output=json"

KNOWN_OWNED_LOOKALIKES: set[str] = set()
LOOKALIKE_TLDS = ["com", "net", "org", "io", "eu", "co"]
HYPHENATED: dict[str, str] = {}


def _get(url: str, *, timeout: float = 15, headers: dict | None = None, retries: int = 1) -> tuple[int | None, bytes, dict, str | None]:
    """GET that never raises. Returns (status, body, headers, error)."""
    h = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    h.update(headers or {})
    err = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, headers=h)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, resp.read(), {k.lower(): v for k, v in resp.headers.items()}, None
        except urllib.error.HTTPError as e:
            body = b""
            try:
                body = e.read()
            except Exception:
                pass
            if e.code in (429, 500, 502, 503, 504) and attempt < retries:
                time.sleep(2 + attempt * 2)
                continue
            return e.code, body, {k.lower(): v for k, v in (e.headers or {}).items()}, f"HTTP {e.code}"
        except Exception as e:  # URLError, timeout, ssl errors
            err = f"{type(e).__name__}: {e}"[:160]
            if attempt < retries:
                time.sleep(1.5)
                continue
    return None, b"", {}, err


def _json(body: bytes):
    try:
        return json.loads(body)
    except Exception:
        return None


# ---------------------------------------------------------------- XposedOrNot

def parse_breach_analytics(status: int | None, body: bytes) -> dict:
    if status == 429:
        return {"status": "rate_limited", "breaches": []}
    if status == 404:
        return {"status": "clean", "breaches": [], "breach_count": 0, "paste_count": 0}
    doc = _json(body) if status == 200 else None
    if not isinstance(doc, dict):
        return {"status": f"error_{status or 'network'}", "breaches": []}
    exposed = doc.get("ExposedBreaches")
    details = (exposed or {}).get("breaches_details") if isinstance(exposed, dict) else None
    breaches = []
    for b in details or []:
        breaches.append({
            "name": str(b.get("breach") or ""),
            "year": str(b.get("xposed_date") or ""),
            "domain": str(b.get("domain") or ""),
            "industry": str(b.get("industry") or ""),
            "data_classes": [s.strip() for s in str(b.get("xposed_data") or "").split(";") if s.strip()],
            "risk": str(b.get("password_risk") or ""),
            "records": b.get("xposed_records"),
            "verified": str(b.get("verified") or ""),
        })
    metrics = doc.get("BreachMetrics") or {}
    risk = (metrics.get("risk") or [{}])[0] if isinstance(metrics, dict) else {}
    pastes = doc.get("PastesSummary") or {}
    paste_count = 0
    if isinstance(pastes, dict):
        try:
            paste_count = int(pastes.get("cnt") or 0)
        except (TypeError, ValueError):
            paste_count = 0
    if isinstance(doc.get("ExposedPastes"), list):
        paste_count = max(paste_count, len(doc["ExposedPastes"]))
    if not breaches and not exposed:
        return {"status": "clean", "breaches": [], "breach_count": 0, "paste_count": paste_count,
                "risk_score": None, "risk_label": None}
    return {
        "status": "exposed" if breaches else "clean",
        "risk_score": risk.get("risk_score") if isinstance(risk, dict) else None,
        "risk_label": risk.get("risk_label") if isinstance(risk, dict) else None,
        "breach_count": len(breaches),
        "paste_count": paste_count,
        "breaches": breaches,
    }


def parse_check_email(status: int | None, body: bytes) -> dict:
    if status == 429:
        return {"status": "rate_limited", "breaches": []}
    if status == 404:
        return {"status": "clean", "breaches": []}
    doc = _json(body) if status == 200 else None
    if not isinstance(doc, dict):
        return {"status": f"error_{status or 'network'}", "breaches": []}
    if doc.get("Error") or doc.get("status") == "failed":
        return {"status": "clean", "breaches": []}
    names: list[str] = []
    for g in doc.get("breaches") or []:
        names += [str(n) for n in (g if isinstance(g, list) else [g])]
    return {"status": "exposed" if names else "clean", "breaches": names}


def email_breaches(email: str) -> dict:
    s1, b1, _, _ = _get(f"{XON}/check-email/{urllib.parse.quote(email)}", timeout=20)
    chk = parse_check_email(s1, b1)
    time.sleep(0.7)
    s2, b2, _, _ = _get(f"{XON}/breach-analytics?email={urllib.parse.quote(email)}", timeout=25)
    an = parse_breach_analytics(s2, b2)
    names = {b["name"].lower() for b in an.get("breaches", [])}
    for n in chk.get("breaches", []):
        if n.lower() not in names:
            an.setdefault("breaches", []).append({"name": n, "year": "", "domain": "", "industry": "",
                                                  "data_classes": [], "risk": "", "records": None, "verified": ""})
    an["breach_count"] = len(an.get("breaches", []))
    if an["breach_count"]:
        an["status"] = "exposed"
    elif an.get("status", "").startswith(("error", "rate")) and chk["status"] in ("clean", "exposed"):
        an["status"] = chk["status"]
    an["check_email_status"] = chk["status"]
    an.setdefault("risk_score", None)
    an.setdefault("risk_label", None)
    an.setdefault("paste_count", 0)
    an["email"] = email
    return an


def domain_breach_summary(domain: str) -> dict:
    s, b, _, err = _get(f"{XON}/domain-breach-summary?d={urllib.parse.quote(domain)}", timeout=20)
    if s == 429:
        return {"status": "rate_limited"}
    doc = _json(b) if s == 200 else None
    rows = ((doc or {}).get("sendDomains") or {}).get("breaches_details") or [] if isinstance(doc, dict) else []
    if not rows:
        return {"status": "no_data" if s == 200 else f"error_{s or 'network'}"}
    r = rows[0]
    return {"status": "ok", "breach_count": r.get("breach_count", 0), "breach_emails": r.get("breach_emails", 0),
            "breach_pastes": r.get("breach_pastes", 0), "last_seen": r.get("breach_last_seen")}


# ---------------------------------------------------------------- DNS

def doh(name: str, rtype: str) -> dict:
    url = f"{DOH}?name={urllib.parse.quote(name)}&type={rtype}&do=1"
    s, b, _, err = _get(url, timeout=8, headers={"Accept": "application/dns-json"}, retries=1)
    doc = _json(b) if s == 200 else None
    if not isinstance(doc, dict):
        return {"ok": False, "error": err or f"HTTP {s}", "answers": [], "ad": False, "rcode": None}
    answers = [a for a in doc.get("Answer") or [] if isinstance(a, dict)]
    return {"ok": True, "answers": answers, "ad": bool(doc.get("AD")), "rcode": doc.get("Status")}


_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "CAA": 257}


def _records(res: dict, rtype: str) -> list[str]:
    t = _TYPES.get(rtype)
    out = []
    for a in res.get("answers", []):
        if a.get("type") == t:
            out.append(str(a.get("data", "")))
    return out


def _txt_join(v: str) -> str:
    # DoH returns TXT as quoted strings, possibly split: '"a" "b"'
    parts = []
    cur, inq, esc = "", False, False
    for ch in v:
        if esc:
            cur += ch
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == '"':
            if inq:
                parts.append(cur)
                cur = ""
            inq = not inq
        elif inq:
            cur += ch
    if not parts:
        return v.strip('"')
    return "".join(parts)


def spf_status(spf: str | None) -> str:
    if not spf:
        return "missing"
    toks = spf.lower().split()
    for t in toks:
        if t.endswith("all") and t in ("-all", "~all", "?all", "+all", "all"):
            return {"-all": "strict", "~all": "softfail", "?all": "neutral", "+all": "pass_all", "all": "pass_all"}[t]
    return "no_all"


def dmarc_policy(dmarc: str | None) -> tuple[str, str | None]:
    if not dmarc:
        return "missing", None
    policy, rua = "none", None
    tags = {}
    for part in dmarc.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    policy = tags.get("p", "none").lower()
    rua = tags.get("rua")
    return policy, rua


def dns_posture(domain: str) -> dict:
    with ThreadPoolExecutor(max_workers=6) as ex:
        fa = ex.submit(doh, domain, "A")
        fmx = ex.submit(doh, domain, "MX")
        fns = ex.submit(doh, domain, "NS")
        ftxt = ex.submit(doh, domain, "TXT")
        fdmarc = ex.submit(doh, f"_dmarc.{domain}", "TXT")
        fcaa = ex.submit(doh, domain, "CAA")
        a, mx, ns, txt, dm, caa = fa.result(), fmx.result(), fns.result(), ftxt.result(), fdmarc.result(), fcaa.result()
    txts = [_txt_join(v) for v in _records(txt, "TXT")]
    spf_all = [t for t in txts if t.lower().startswith("v=spf1")]
    spf = spf_all[0] if spf_all else None
    dtxts = [_txt_join(v) for v in _records(dm, "TXT")]
    dmarc = next((t for t in dtxts if t.lower().startswith("v=dmarc1")), None)
    policy, rua = dmarc_policy(dmarc)
    caa_recs = _records(caa, "CAA")
    ok = all(r["ok"] for r in (a, mx, ns, txt, dm, caa))
    return {
        "dns_ok": ok,
        "dns_a": _records(a, "A")[:4],
        "mx": real_mx_hosts(m.split(" ", 1)[-1] for m in _records(mx, "MX"))[:4],
        "ns": [n.rstrip(".") for n in _records(ns, "NS")][:4],
        "spf": spf,
        "spf_count": len(spf_all),
        "spf_status": spf_status(spf) if txt["ok"] else "unknown",
        "dmarc": dmarc,
        "dmarc_policy": policy if dm["ok"] else "unknown",
        "dmarc_rua": rua,
        "caa": caa_recs[:4],
        "caa_present": bool(caa_recs),
        "dnssec": bool(a["ad"] or txt["ad"] or ns["ad"]),
    }


# ---------------------------------------------------------------- TLS / HTTP

def tls_check(host: str, timeout: float = 8) -> dict:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
                proto = ss.version()
    except ssl.SSLCertVerificationError as e:
        return {"ok": False, "error": f"cert verify failed: {e.verify_message}"[:120]}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"[:120]}
    subj = dict(x[0] for x in cert.get("subject", ()))
    iss = dict(x[0] for x in cert.get("issuer", ()))
    sans = sorted({v for k, v in cert.get("subjectAltName", ()) if k == "DNS"})
    not_after = cert.get("notAfter")
    days = None
    expiry = None
    if not_after:
        dt = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=timezone.utc)
        expiry = dt.strftime("%Y-%m-%d")
        days = (dt - datetime.now(timezone.utc)).days
    return {"ok": True, "cn": subj.get("commonName"), "san": sans[:12], "issuer": iss.get("organizationName") or iss.get("commonName"),
            "issuer_cn": iss.get("commonName"), "expiry": expiry, "days_left": days, "protocol": proto}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _host_of(url: str) -> str:
    return (urllib.parse.urlparse(url).hostname or "").lower()


def _in_domain(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def http_check(domain: str, timeout: float = 10) -> dict:
    """Follow redirects while they stay on <domain>/www.<domain>.

    When the site redirects off-domain (e.g. to LinkedIn), stop there and report the
    domain's own response and headers, since the target's headers say nothing about the domain.
    """
    last = None
    for host in (domain, f"www.{domain}"):
        url = f"https://{host}/"
        chain: list[dict] = []
        first: dict | None = None
        for _ in range(6):
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            opener = urllib.request.build_opener(_NoRedirect)
            try:
                resp = opener.open(req, timeout=timeout)
                status, hdrs = resp.status, resp.headers
            except urllib.error.HTTPError as e:
                status, hdrs = e.code, e.headers
            except Exception as e:
                last = f"{type(e).__name__}: {e}"[:120]
                break
            h = {k.lower(): v for k, v in (hdrs or {}).items()}
            cur = {
                "http_status": status,
                "hsts": h.get("strict-transport-security"),
                "csp": h.get("content-security-policy"),
                "xfo": h.get("x-frame-options"),
                "xcto": h.get("x-content-type-options"),
                "server": h.get("server"),
            }
            if first is None:
                first = cur
            loc = h.get("location")
            if status in (301, 302, 303, 307, 308) and loc:
                nxt = urllib.parse.urljoin(url, loc)
                chain.append({"url": url, "status": status, "hsts": "strict-transport-security" in h})
                if not nxt.startswith("http"):
                    break
                if not _in_domain(_host_of(nxt), domain):
                    return {"ok": True, "host": host, **cur, "final_url": url, "redirects": chain,
                            "external_redirect": nxt,
                            "hsts_any": bool(cur["hsts"]) or any(c["hsts"] for c in chain)}
                url = nxt
                continue
            base = cur
            # Prefer security headers from the domain's own first response when the final hop lacks them.
            for k in ("hsts", "csp", "xfo", "xcto"):
                if not base.get(k) and first and first.get(k):
                    base[k] = first[k]
            return {"ok": True, "host": host, **base, "final_url": url, "redirects": chain,
                    "external_redirect": None,
                    "hsts_any": bool(base.get("hsts")) or any(c["hsts"] for c in chain)}
        if first is not None:
            return {"ok": True, "host": host, **first, "final_url": url, "redirects": chain,
                    "external_redirect": None, "hsts_any": bool(first.get("hsts"))}
    return {"ok": False, "error": last or "no response"}


# ---------------------------------------------------------------- crt.sh

def parse_crtsh(rows: list, domain: str, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=30)
    names: set[str] = set()
    recent = 0
    wild = set()
    for r in rows or []:
        if not isinstance(r, dict):
            continue
        for n in str(r.get("name_value") or "").split("\n") + [str(r.get("common_name") or "")]:
            n = n.strip().lower().rstrip(".")
            if not n:
                continue
            if n.startswith("*."):
                wild.add(n)
                n2 = n[2:]
            else:
                n2 = n
            if n2 == domain or n2.endswith("." + domain):
                names.add(n)
        nb = r.get("not_before")
        if nb:
            try:
                dt = datetime.fromisoformat(str(nb).replace("Z", ""))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                if dt >= cutoff:
                    recent += 1
            except ValueError:
                pass
    subs = sorted(n for n in names if n not in (domain, f"www.{domain}"))
    return {"status": "ok", "certs_total": len(rows or []), "subdomains_count": len(subs),
            "subdomains": subs, "wildcards": sorted(wild), "recent_certs_30d": recent}


def _crt_cache_path(domain: str) -> Path:
    base = Path(os.environ.get("SRSEC_CACHE", ".cache")) / "surface"
    return base / f"crtsh_{domain}.json"


def crtsh(domain: str, timeout: float = 40) -> dict:
    """crt.sh wildcard search with retries; falls back to the last good cached result."""
    s, b, _, err = _get(CRTSH.format(domain=domain), timeout=timeout, retries=2)
    rows = _json(b) if s == 200 else None
    cp = _crt_cache_path(domain)
    if isinstance(rows, list):
        res = parse_crtsh(rows, domain)
        try:
            cp.parent.mkdir(parents=True, exist_ok=True)
            cp.write_text(json.dumps({"ts": time.time(), "result": res}), encoding="utf-8")
        except OSError:
            pass
        return res
    try:
        cached = json.loads(cp.read_text(encoding="utf-8"))
        res = dict(cached["result"])
        age_h = (time.time() - float(cached["ts"])) / 3600
        res["status"] = f"cached_{age_h:.0f}h (crt.sh {s or 'network'})"
        return res
    except (OSError, ValueError, KeyError):
        pass
    # fallback: identity search (no subdomain wildcard) is sometimes served when %. is failing
    s2, b2, _, _ = _get(f"https://crt.sh/?q={domain}&output=json", timeout=timeout, retries=1)
    rows = _json(b2) if s2 == 200 else None
    if not isinstance(rows, list):
        return {"status": f"unavailable_{s or 'network'}", "subdomains_count": None, "subdomains": [], "recent_certs_30d": None}
    res = parse_crtsh(rows, domain)
    res["status"] = "partial_identity_only"
    return res


# ---------------------------------------------------------------- RDAP / WHOIS

def parse_rdap(doc: dict) -> dict:
    status = doc.get("status") or []
    events = {e.get("eventAction"): e.get("eventDate") for e in doc.get("events") or [] if isinstance(e, dict)}
    ns = [str(n.get("ldhName", "")).lower() for n in doc.get("nameservers") or [] if isinstance(n, dict)]
    return {"source": "rdap", "status": ", ".join(status) or "unknown",
            "registered": (events.get("registration") or "")[:10] or None,
            "expires": (events.get("expiration") or "")[:10] or None,
            "changed": (events.get("last changed") or "")[:10] or None,
            "nameservers": ns}


def parse_dk_whois(text: str) -> dict:
    out: dict = {"source": "whois.punktum.dk", "nameservers": []}
    keys = {"Domain": "domain", "Registered": "registered", "Expires": "expires", "Status": "status",
            "DNSSEC": "dnssec", "Registrar": "registrar"}
    for line in text.splitlines():
        if ":" not in line or line.startswith("#"):
            continue
        k, v = line.split(":", 1)
        k, v = k.strip(), v.strip()
        if k in keys:
            out[keys[k]] = v
        elif k == "Hostname":
            out["nameservers"].append(v.lower())
    if "domain" not in out:
        if "No entries found" in text or "not found" in text.lower():
            out["status"] = "not registered"
        else:
            out["status"] = "unknown"
    return out


def registration(domain: str) -> dict:
    rdap_err = None
    if domain.endswith(".dk"):
        s, b, _, err = _get(RDAP_DK.format(domain=domain), timeout=10, headers={"Accept": "application/rdap+json"}, retries=0)
        doc = _json(b) if s == 200 else None
        if isinstance(doc, dict) and doc.get("objectClassName") == "domain":
            return parse_rdap(doc)
        rdap_err = err or f"HTTP {s}"
        try:
            with socket.create_connection((WHOIS_DK, 43), timeout=10) as so:
                so.sendall((domain + "\r\n").encode())
                buf = b""
                so.settimeout(10)
                while True:
                    c = so.recv(4096)
                    if not c:
                        break
                    buf += c
            res = parse_dk_whois(buf.decode("utf-8", "replace"))
            res["rdap_error"] = (rdap_err or "")[:80]
            return res
        except Exception as e:
            return {"source": None, "status": "unavailable", "rdap_error": (rdap_err or "")[:80],
                    "whois_error": f"{type(e).__name__}"[:40]}
    s, b, _, err = _get(f"https://rdap.org/domain/{domain}", timeout=10, retries=0)
    doc = _json(b) if s == 200 else None
    if isinstance(doc, dict):
        return parse_rdap(doc)
    return {"source": None, "status": "unavailable"}


# ---------------------------------------------------------------- lookalikes

def lookalike_candidates(domains: list[str]) -> list[tuple[str, str]]:
    out = []
    owned = set(domains)
    for d in domains:
        brand = d.split(".")[0]
        cands = [f"{brand}.{t}" for t in LOOKALIKE_TLDS] + [f"{brand}-dk.com"]
        hy = HYPHENATED.get(brand)
        if hy:
            cands.append(f"{hy}.dk")
            cands.append(f"{hy}.com")
        for c in cands:
            if c not in owned and c not in [x[0] for x in out]:
                out.append((c, brand))
    return out


def check_lookalike(cand: tuple[str, str]) -> dict:
    dom, brand = cand
    with ThreadPoolExecutor(max_workers=3) as ex:
        a, mx, ns = ex.submit(doh, dom, "A").result(), ex.submit(doh, dom, "MX").result(), ex.submit(doh, dom, "NS").result()
    has_a = bool(_records(a, "A"))
    # real_mx_hosts drops RFC 7505 null MX ("0 .") so a no-mail domain is not "aktiv MX".
    mx_recs = real_mx_hosts(m.split(" ", 1)[-1] for m in _records(mx, "MX"))
    has_mx = bool(mx_recs)
    has_ns = bool(_records(ns, "NS"))
    registered = has_ns or has_a or has_mx or (ns.get("rcode") == 0 and a.get("rcode") == 0 and not has_ns)
    active = has_a or has_mx or has_ns
    owned = dom in KNOWN_OWNED_LOOKALIKES
    return {"domain": dom, "brand": brand, "has_a": has_a, "has_mx": has_mx, "has_ns": has_ns,
            "a": _records(a, "A")[:2], "mx": [m for m in mx_recs if m][:2],
            "active": active, "owned": owned,
            "note": "Kendt ejet" if owned else ("Aktiv / tjek ejerskab" if active else "Ikke registreret/ingen DNS")}


# ---------------------------------------------------------------- findings

def hsts_enabled(v: str | None) -> bool:
    if not v:
        return False
    for part in str(v).split(";"):
        k, _, val = part.strip().partition("=")
        if k.lower() == "max-age":
            try:
                return int(val.strip().strip('"')) > 0
            except ValueError:
                return False
    return True


def domain_findings(d: dict) -> list[str]:
    f: list[str] = []
    ss = d.get("spf_status")
    if ss == "missing":
        f.append("SPF mangler")
    elif ss == "softfail":
        f.append("SPF bruger ~all (softfail)")
    elif ss in ("neutral", "pass_all", "no_all"):
        f.append(f"SPF svag ({ss})")
    if (d.get("spf_count") or 0) > 1:
        f.append("Flere SPF-records (ugyldigt)")
    dp = d.get("dmarc_policy")
    if dp == "missing":
        f.append("DMARC mangler")
    elif dp == "none":
        f.append("DMARC p=none (kun monitorering)")
    elif dp == "quarantine":
        f.append("DMARC p=quarantine (kan strammes til reject)")
    if d.get("dmarc") and not d.get("dmarc_rua"):
        f.append("DMARC uden rua-rapportering")
    if not d.get("mx") and d.get("dns_ok"):
        f.append("Ingen MX-records")
    if d.get("dns_ok") and not d.get("caa_present"):
        f.append("CAA mangler")
    if d.get("dns_ok") and not d.get("dnssec"):
        f.append("DNSSEC ikke valideret")
    tls = d.get("_tls") or {}
    if not tls.get("ok"):
        f.append(f"TLS-fejl: {tls.get('error', 'ingen forbindelse')}")
    else:
        dl = tls.get("days_left")
        if dl is not None and dl < 0:
            f.append("TLS-certifikat udløbet")
        elif dl is not None and dl < 21:
            f.append(f"TLS-certifikat udløber om {dl} dage")
    h = d.get("_http") or {}
    if not h.get("ok"):
        f.append("HTTPS svarer ikke")
    else:
        if not hsts_enabled(h.get("hsts")) and not any(c.get("hsts") for c in h.get("redirects") or []):
            f.append("HSTS mangler" if not h.get("hsts") else "HSTS slået fra (max-age=0)")
        if h.get("external_redirect"):
            f.append(f"Viderestiller eksternt til {_host_of(h['external_redirect'])}")
        if not h.get("csp"):
            f.append("CSP mangler")
        if not h.get("xfo") and "frame-ancestors" not in (h.get("csp") or ""):
            f.append("X-Frame-Options mangler")
        if not h.get("xcto"):
            f.append("X-Content-Type-Options mangler")
    return f


def _domain_report(domain: str) -> dict:
    with ThreadPoolExecutor(max_workers=5) as ex:
        fdns = ex.submit(dns_posture, domain)
        ftls = ex.submit(tls_check, domain)
        fhttp = ex.submit(http_check, domain)
        fcrt = ex.submit(crtsh, domain)
        freg = ex.submit(registration, domain)
        fxon = ex.submit(domain_breach_summary, domain)
        dns, tls, http, crt, reg, xon = fdns.result(), ftls.result(), fhttp.result(), fcrt.result(), freg.result(), fxon.result()
    tls_host = domain
    if not tls.get("ok"):
        t2 = tls_check(f"www.{domain}")
        if t2.get("ok"):
            tls, tls_host = t2, f"www.{domain}"
    d = {"domain": domain, **dns, "_tls": tls, "_http": http}
    findings = domain_findings(d)
    reg_status = reg.get("status") or "unknown"
    rdap_status = reg_status
    if reg.get("expires"):
        rdap_status = f"{reg_status} · udløber {reg['expires']}"
    if reg.get("source") == "whois.punktum.dk":
        rdap_status += " (WHOIS-fallback)"
    return {
        "domain": domain,
        "dns_a": dns["dns_a"],
        "mx": dns["mx"],
        "ns": dns["ns"],
        "spf": dns["spf"],
        "spf_status": dns["spf_status"],
        "dmarc": dns["dmarc"],
        "dmarc_policy": dns["dmarc_policy"],
        "dmarc_rua": dns["dmarc_rua"],
        "caa": dns["caa"],
        "caa_present": dns["caa_present"],
        "dnssec": dns["dnssec"],
        "tls_ok": bool(tls.get("ok")),
        "tls_host": tls_host,
        "tls_cn": tls.get("cn"),
        "tls_san": tls.get("san", []),
        "tls_issuer": tls.get("issuer"),
        "tls_expiry": tls.get("expiry"),
        "tls_days_left": tls.get("days_left"),
        "tls_error": tls.get("error"),
        "http_ok": bool(http.get("ok")),
        "http_status": http.get("http_status"),
        "final_url": http.get("final_url"),
        "hsts": http.get("hsts"),
        "csp": http.get("csp"),
        "xfo": http.get("xfo"),
        "xcto": http.get("xcto"),
        "server": http.get("server"),
        "external_redirect": http.get("external_redirect"),
        "registration_source": reg.get("source"),
        "registration_status": reg_status,
        "registration_expires": reg.get("expires"),
        "registration_registered": reg.get("registered"),
        "registration_nameservers": reg.get("nameservers", []),
        "rdap_status": rdap_status,
        "crtsh_status": crt.get("status"),
        "subdomains_count": crt.get("subdomains_count"),
        "subdomains": crt.get("subdomains", []),
        "recent_certs_30d": crt.get("recent_certs_30d"),
        "certs_total": crt.get("certs_total"),
        "xon": xon,
        "findings": findings,
    }


def collect(wl: Watchlist, person: str | None = None) -> dict:
    domains = list(wl.domains)
    email = wl.emails[0] if wl.emails else None
    person = person or getattr(wl, "person", None) or "Owner"
    with ThreadPoolExecutor(max_workers=4) as ex:
        femail = ex.submit(email_breaches, email) if email else None
        fdoms = [ex.submit(_domain_report, d) for d in domains]
        cands = lookalike_candidates(domains)
        flocks = [ex.submit(check_lookalike, c) for c in cands]
        eb = femail.result() if femail else {"status": "skipped", "breaches": [], "breach_count": 0, "paste_count": 0}
        doms = []
        for fd in fdoms:
            try:
                doms.append(fd.result())
            except Exception as e:
                doms.append({"domain": "?", "findings": [f"fejl: {type(e).__name__}"]})
        looks = []
        for fl in flocks:
            try:
                looks.append(fl.result())
            except Exception:
                pass
    active = [l for l in looks if l["active"]]
    return {
        "person": person,
        "email": email,
        "emails_checked": list(wl.emails),
        "email_breaches": eb,
        "domains": doms,
        "lookalikes": active,
        "lookalikes_checked": len(looks),
        "lookalikes_inactive": [l["domain"] for l in looks if not l["active"]],
        "summary": {
            "domains_checked": len(doms),
            "findings_total": sum(len(d.get("findings", [])) for d in doms),
            "email_breach_count": eb.get("breach_count", 0) or 0,
            "subdomains_total": sum(d.get("subdomains_count") or 0 for d in doms),
            "active_lookalikes": len(active),
            "active_lookalikes_unowned": len([l for l in active if not l["owned"]]),
        },
    }


def render_markdown(s: dict) -> list[str]:
    out = ["## 4. Personlig og domæne-angrebsflade", ""]
    eb = s.get("email_breaches", {})
    out.append(f"**{s.get('person')}** · {s.get('email')}: {eb.get('status')} · "
               f"{eb.get('breach_count', 0)} breaches · risiko {eb.get('risk_label') or '-'} ({eb.get('risk_score') if eb.get('risk_score') is not None else '-'}) · "
               f"pastes {eb.get('paste_count', 0)}")
    out.append("")
    if eb.get("breaches"):
        out += ["| Breach | År | Domæne | Industri | Eksponerede data |", "|---|---|---|---|---|"]
        for b in eb["breaches"]:
            out.append(f"| {b['name']} | {b.get('year') or '-'} | {b.get('domain') or '-'} | {b.get('industry') or '-'} | {', '.join(b.get('data_classes') or []) or '-'} |")
        out.append("")
    out += ["| Domæne | SPF | DMARC | CAA | DNSSEC | TLS dage | HSTS | CSP | Registrering | Subdomæner | Fund |",
            "|---|---|---|---|---|---|---|---|---|---|---|"]
    for d in s.get("domains", []):
        out.append(f"| {d.get('domain')} | {d.get('spf_status')} | {d.get('dmarc_policy')} | {'ja' if d.get('caa_present') else 'nej'} | "
                   f"{'ja' if d.get('dnssec') else 'nej'} | {d.get('tls_days_left') if d.get('tls_days_left') is not None else '-'} | "
                   f"{'ja' if hsts_enabled(d.get('hsts')) else 'nej'} | {'ja' if d.get('csp') else 'nej'} | {d.get('rdap_status') or '-'} | "
                   f"{d.get('subdomains_count') if d.get('subdomains_count') is not None else '-'} | {'; '.join(d.get('findings', [])) or '-'} |")
    out.append("")
    if s.get("lookalikes"):
        out += [f"Aktive lookalikes ({len(s['lookalikes'])} af {s.get('lookalikes_checked')} tjekket):", "",
                "| Domæne | Brand | A | MX | NS | Note |", "|---|---|---|---|---|---|"]
        for l in s["lookalikes"]:
            out.append(f"| {l['domain']} | {l['brand']} | {'ja' if l['has_a'] else 'nej'} | {'ja' if l['has_mx'] else 'nej'} | {'ja' if l['has_ns'] else 'nej'} | {l['note']} |")
        out.append("")
    return out
