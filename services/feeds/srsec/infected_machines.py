"""Darkweb -> Network 'Infected Machines' bridge & local endpoint posture (zero-auth).

Combines verified live free CTI feeds (all HTTP 200 verified 2026-12-28):
- Hudson Rock Cavalier search-by-ip (infostealer hits on office/home/VPN/WAN IPs)
- abuse.ch Feodo Tracker recommended botnet C2 IP blocklist
- Spamhaus DROP (Don't Route Or Peer) hijacked/botnet CIDR blocks
- Emerging Threats compromised-ips.txt
- CINS Army ci-badguys.txt
- api.ipify.org (optional local outbound WAN IP auto-detection; never committed)

Plus read-only local macOS endpoint hygiene (no sudo, never reads env vars or credentials):
- FileVault, Application Firewall, Gatekeeper, SIP, XProtect version, OS version
- ~/Library/LaunchAgents + /Library/LaunchAgents persistence audit (metadata only)
- Active outbound established TCP sockets matched against C2/botnet/ipsum feeds
"""

from __future__ import annotations

import ipaddress
import json
import os
import plistlib
import re
import subprocess
import sys
from pathlib import Path
from typing import Callable

from . import hudsonrock
from .http import FetchError, fetch_bytes
from .watchlist import Watchlist

FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"
SPAMHAUS_DROP_URL = "https://www.spamhaus.org/drop/drop.txt"
EMERGING_THREATS_URL = "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
CINS_ARMY_URL = "https://cinsscore.com/list/ci-badguys.txt"
IPIFY_URL = "https://api.ipify.org?format=json"

FEED_MAX_AGE = 12 * 3600
IPIFY_MAX_AGE = 300

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SUSPICIOUS_CMD_PATTERNS: tuple[tuple[str, str], ...] = (
    ("tmp_path", "/tmp/"),
    ("var_tmp_path", "/var/tmp/"),
    ("curl_exec", "curl "),
    ("wget_exec", "wget "),
    ("base64_decode", "base64 "),
    ("osascript_inline", "osascript -e"),
    ("bash_inline", "bash -c"),
    ("sh_inline", "sh -c"),
)


def _is_public_ipv4(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip_str or "").strip())
        return isinstance(addr, ipaddress.IPv4Address) and addr.is_global
    except ValueError:
        return False


def parse_ip_lines(text: str) -> set[str]:
    """Parse plain-text IPv4 blocklists ignoring comments and blank lines."""
    out: set[str] = set()
    for line in (text or "").splitlines():
        raw = line.strip()
        if not raw or raw.startswith(("#", ";")):
            continue
        token = raw.split()[0].split(",")[0].strip()
        try:
            addr = ipaddress.ip_address(token)
            if isinstance(addr, ipaddress.IPv4Address):
                out.add(str(addr))
        except ValueError:
            continue
    return out


def parse_spamhaus_drop(text: str) -> list[ipaddress.IPv4Network]:
    """Parse Spamhaus DROP CIDR entries ('1.2.3.0/24 ; SBL12345')."""
    nets: list[ipaddress.IPv4Network] = []
    for line in (text or "").splitlines():
        raw = line.strip()
        if not raw or raw.startswith((";", "#")):
            continue
        cidr = raw.split(";", 1)[0].strip().split()[0]
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            if isinstance(net, ipaddress.IPv4Network):
                nets.append(net)
        except ValueError:
            continue
    return nets


def ip_in_drop(ip_str: str, networks: list[ipaddress.IPv4Network]) -> bool:
    """Return True if ip_str falls inside any Spamhaus DROP network."""
    try:
        addr = ipaddress.ip_address(str(ip_str or "").strip())
    except ValueError:
        return False
    if not isinstance(addr, ipaddress.IPv4Address):
        return False
    return any(addr in net for net in networks)


def _default_fetch(url: str, *, timeout: int = 20, max_age: int = FEED_MAX_AGE) -> tuple[int, str, str]:
    try:
        status, body, _ = fetch_bytes(url, timeout=timeout, max_age=max_age)
        if status != 200:
            return status, "", f"HTTP {status}"
        return status, body.decode("utf-8", "replace"), ""
    except FetchError as exc:
        return int(exc.status or 0), "", f"HTTP {exc.status}" if exc.status else str(exc)
    except Exception as exc:  # noqa: BLE001
        return 0, "", type(exc).__name__


def _default_run(args: list[str], timeout: int = 4) -> tuple[int, str]:
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
        return int(proc.returncode), (proc.stdout or "") + (proc.stderr or "")
    except (OSError, subprocess.SubprocessError):
        return 1, ""


def _read_xprotect_version() -> str:
    plist_path = Path("/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist")
    if not plist_path.is_file():
        return ""
    try:
        with plist_path.open("rb") as fh:
            doc = plistlib.load(fh)
        return str(doc.get("CFBundleShortVersionString") or doc.get("CFBundleVersion") or "")[:32]
    except Exception:  # noqa: BLE001
        return ""


def _audit_launch_agents(dirs: list[Path] | None = None) -> tuple[int, list[dict]]:
    """Inspect LaunchAgent plists metadata ONLY (never reads EnvironmentVariables or user paths)."""
    scan_dirs = dirs if dirs is not None else [
        Path.home() / "Library" / "LaunchAgents",
        Path("/Library/LaunchAgents"),
    ]
    checked = 0
    suspicious: list[dict] = []
    for d in scan_dirs:
        if not d.is_dir():
            continue
        try:
            entries = sorted(p for p in d.iterdir() if p.is_file() and p.suffix.lower() == ".plist")
        except OSError:
            continue
        for plist_file in entries[:150]:
            checked += 1
            try:
                with plist_file.open("rb") as fh:
                    doc = plistlib.load(fh)
            except Exception:  # noqa: BLE001
                continue
            if not isinstance(doc, dict):
                continue
            label = str(doc.get("Label") or plist_file.stem)[:80]
            prog = str(doc.get("Program") or "")
            args = doc.get("ProgramArguments") or []
            arg_list = [str(a) for a in args if isinstance(a, (str, int, float))] if isinstance(args, list) else []
            cmd_text = " ".join([prog, *arg_list]).strip()
            cmd_low = cmd_text.lower()
            exe = arg_list[0] if arg_list else prog
            exe_base = os.path.basename(exe)[:60] if exe else plist_file.name[:60]

            reasons: list[str] = []
            for code, needle in _SUSPICIOUS_CMD_PATTERNS:
                if needle in cmd_low:
                    reasons.append(code)
            if exe_base.startswith(".") and len(exe_base) > 1:
                reasons.append("hidden_executable")
            if reasons:
                suspicious.append({
                    "label": label,
                    "reason": ",".join(reasons[:3]),
                    "basename": exe_base,
                })
    return checked, suspicious[:20]


def _parse_outbound_connections(text: str, *, mode: str = "lsof") -> list[tuple[str, str]]:
    """Extract unique (public_ip, process_name) pairs from lsof or netstat output."""
    seen: set[str] = set()
    out: list[tuple[str, str]] = []
    for line in (text or "").splitlines():
        if not line.strip() or line.startswith(("COMMAND", "Active", "Proto")):
            continue
        if mode == "lsof":
            parts = line.split()
            if len(parts) < 9:
                continue
            proc = parts[0][:40]
            name_field = parts[8]
            if "->" not in name_field:
                continue
            remote = name_field.split("->", 1)[1].split(":", 1)[0].strip()
        else:
            if "ESTABLISHED" not in line:
                continue
            ips = _IPV4_RE.findall(line)
            if len(ips) < 2:
                continue
            proc = "socket"
            remote = ips[1]
        if not _is_public_ipv4(remote) or remote in seen:
            continue
        seen.add(remote)
        out.append((remote, proc))
    return out


def _match_c2_feeds(
    ip_str: str,
    *,
    feodo: set[str],
    drop_nets: list[ipaddress.IPv4Network],
    emerging: set[str],
    cins: set[str],
    ipsum_scores: dict[str, int] | None = None,
) -> list[str]:
    hits: list[str] = []
    if ip_str in feodo:
        hits.append("feodo_c2")
    if drop_nets and ip_in_drop(ip_str, drop_nets):
        hits.append("spamhaus_drop")
    if ip_str in emerging:
        hits.append("emerging_threats")
    if ip_str in cins:
        hits.append("cins_army")
    if ipsum_scores and int(ipsum_scores.get(ip_str) or 0) >= 3:
        hits.append(f"ipsum:{int(ipsum_scores[ip_str])}")
    return hits


def collect_endpoint_posture(
    *,
    feodo: set[str] | None = None,
    drop_nets: list[ipaddress.IPv4Network] | None = None,
    emerging: set[str] | None = None,
    cins: set[str] | None = None,
    ipsum_scores: dict[str, int] | None = None,
    platform_name: str | None = None,
    run_fn: Callable[[list[str]], tuple[int, str]] | None = None,
    launch_agent_dirs: list[Path] | None = None,
    xprotect_version: str | None = None,
) -> dict:
    """Read-only local endpoint security posture & outbound C2 socket check."""
    plat = (platform_name or sys.platform).lower()
    if plat != "darwin":
        return {
            "supported": False,
            "platform": plat,
            "os_version": "",
            "xprotect_version": "",
            "controls": {},
            "controls_passed": 0,
            "controls_total": 0,
            "hardening_gaps": [],
            "launch_agents_checked": 0,
            "suspicious_persistence": [],
            "outbound_ips_checked": 0,
            "flagged_connections": [],
        }

    run = run_fn or _default_run
    rc_os, out_os = run(["sw_vers", "-productVersion"])
    os_ver = out_os.strip()[:32] if rc_os == 0 else ""

    rc_fv, out_fv = run(["fdesetup", "status"])
    fv_on = rc_fv == 0 and "filevault is on" in out_fv.lower()

    rc_fw, out_fw = run(["defaults", "read", "/Library/Preferences/com.apple.alf", "globalstate"])
    if rc_fw == 0 and out_fw.strip() in ("0", "1", "2"):
        fw_on = out_fw.strip() in ("1", "2")
    else:
        rc_fw2, out_fw2 = run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
        fw_on = rc_fw2 == 0 and "enabled" in out_fw2.lower()

    rc_gk, out_gk = run(["spctl", "--status"])
    gk_on = rc_gk == 0 and "assessments enabled" in out_gk.lower()

    rc_sip, out_sip = run(["csrutil", "status"])
    sip_on = rc_sip == 0 and "enabled" in out_sip.lower()

    controls = {
        "filevault": fv_on,
        "firewall": fw_on,
        "gatekeeper": gk_on,
        "sip": sip_on,
    }
    gaps = [k for k, v in controls.items() if not v]

    xp_ver = xprotect_version if xprotect_version is not None else _read_xprotect_version()
    la_checked, la_suspicious = _audit_launch_agents(dirs=launch_agent_dirs)

    rc_lsof, out_lsof = run(["lsof", "-i4", "-n", "-P", "-sTCP:ESTABLISHED"])
    if rc_lsof == 0 and out_lsof.strip():
        conns = _parse_outbound_connections(out_lsof, mode="lsof")
    else:
        rc_ns, out_ns = run(["netstat", "-an", "-p", "tcp"])
        conns = _parse_outbound_connections(out_ns, mode="netstat") if rc_ns == 0 else []

    feodo_s = feodo or set()
    drop_l = drop_nets or []
    em_s = emerging or set()
    cins_s = cins or set()
    flagged: list[dict] = []
    for ip_str, proc in conns:
        feeds = _match_c2_feeds(
            ip_str,
            feodo=feodo_s,
            drop_nets=drop_l,
            emerging=em_s,
            cins=cins_s,
            ipsum_scores=ipsum_scores,
        )
        if feeds:
            flagged.append({"ip": ip_str, "process": proc, "feeds": feeds})

    return {
        "supported": True,
        "platform": "darwin",
        "os_version": os_ver,
        "xprotect_version": xp_ver,
        "controls": controls,
        "controls_passed": sum(1 for v in controls.values() if v),
        "controls_total": len(controls),
        "hardening_gaps": gaps,
        "launch_agents_checked": la_checked,
        "suspicious_persistence": la_suspicious,
        "outbound_ips_checked": len(conns),
        "flagged_connections": flagged[:20],
    }


def _detect_wan_ip(fetcher: Callable[..., tuple[int, str, str]]) -> str:
    st, txt, err = fetcher(IPIFY_URL, timeout=4, max_age=IPIFY_MAX_AGE)
    if err or st != 200 or not txt:
        return ""
    try:
        doc = json.loads(txt)
        cand = str(doc.get("ip") or "").strip() if isinstance(doc, dict) else ""
    except ValueError:
        cand = txt.strip()
    return cand if _is_public_ipv4(cand) else ""


def collect(
    wl: Watchlist,
    *,
    domain_ips: dict[str, list[str]] | None = None,
    hudsonrock_data: dict | None = None,
    shadowserver_data: dict | None = None,
    telegram_data: dict | None = None,
    hibp_data: dict | None = None,
    ipsum_scores: dict[str, int] | None = None,
    detect_wan_ip: bool | None = None,
    include_endpoint: bool = True,
    fetcher: Callable[..., tuple[int, str, str]] | None = None,
    hr_ip_checker: Callable[[str], dict] | None = None,
    run_fn: Callable[[list[str]], tuple[int, str]] | None = None,
    platform_name: str | None = None,
    launch_agent_dirs: list[Path] | None = None,
) -> dict:
    """Build unified Darkweb -> Network Infected Machines & Endpoint Posture summary."""
    fetch = fetcher or _default_fetch
    check_hr_ip = hr_ip_checker or hudsonrock.check_ip
    errors: list[str] = []

    feodo_txt, err_f = "", ""
    st_f, feodo_txt, err_f = fetch(FEODO_URL, timeout=20, max_age=FEED_MAX_AGE)
    if err_f or st_f != 200:
        errors.append(f"feodo:{err_f or st_f}")
    feodo_ips = parse_ip_lines(feodo_txt)

    st_d, drop_txt, err_d = fetch(SPAMHAUS_DROP_URL, timeout=20, max_age=FEED_MAX_AGE)
    if err_d or st_d != 200:
        errors.append(f"spamhaus_drop:{err_d or st_d}")
    drop_nets = parse_spamhaus_drop(drop_txt)

    st_e, em_txt, err_e = fetch(EMERGING_THREATS_URL, timeout=20, max_age=FEED_MAX_AGE)
    if err_e or st_e != 200:
        errors.append(f"emerging_threats:{err_e or st_e}")
    em_ips = parse_ip_lines(em_txt)

    st_c, cins_txt, err_c = fetch(CINS_ARMY_URL, timeout=20, max_age=FEED_MAX_AGE)
    if err_c or st_c != 200:
        errors.append(f"cins_army:{err_c or st_c}")
    cins_ips = parse_ip_lines(cins_txt)

    # Assemble network IPs (explicit watchlist network_ips + optional local WAN IP)
    want_wan = wl.detect_wan_ip if detect_wan_ip is None else bool(detect_wan_ip)
    wan_ip = _detect_wan_ip(fetch) if want_wan else ""
    candidates: list[tuple[str, str, str]] = []
    seen_ip: set[str] = set()
    for raw in getattr(wl, "network_ips", None) or []:
        ip_s = str(raw or "").strip()
        if _is_public_ipv4(ip_s) and ip_s not in seen_ip:
            seen_ip.add(ip_s)
            candidates.append((ip_s, "watchlist_network", "network"))
    if wan_ip and wan_ip not in seen_ip:
        seen_ip.add(wan_ip)
        candidates.append((wan_ip, "local_wan", "network"))

    # Pre-indexed Hudson Rock IP rows (if already fetched by caller)
    hr = hudsonrock_data or {}
    hr_ip_map = {
        str(r.get("ip") or "").strip(): r
        for r in (hr.get("ips") or [])
        if isinstance(r, dict) and r.get("ip")
    }

    network_ip_rows: list[dict] = []
    c2_hits: list[dict] = []
    for ip_s, label, role in candidates:
        hr_row = hr_ip_map.get(ip_s)
        if hr_row is None:
            hr_row = check_hr_ip(ip_s)
        c2_feeds = _match_c2_feeds(
            ip_s,
            feodo=feodo_ips,
            drop_nets=drop_nets,
            emerging=em_ips,
            cins=cins_ips,
            ipsum_scores=ipsum_scores,
        )
        if c2_feeds:
            c2_hits.append({"ip": ip_s, "label": label, "role": role, "feeds": c2_feeds})
        network_ip_rows.append({
            "ip": ip_s,
            "label": label,
            "role": role,
            "hudsonrock_status": str(hr_row.get("status") or "ok"),
            "hudsonrock_exposed": bool(hr_row.get("exposed")),
            "stealer_count": int(hr_row.get("stealer_count") or 0),
            "stealer_families": list(hr_row.get("stealer_families") or [])[:5],
            "os_list": list(hr_row.get("os_list") or [])[:5],
            "last_compromised": str(hr_row.get("last_compromised") or ""),
            "c2_feeds": c2_feeds,
        })

    # Also cross-check watched domain A records against C2/DROP/ET/CINS (no Hudson Rock IP check on shared CDN IPs)
    for dom, ips in sorted((domain_ips or {}).items()):
        for ip_s in ips or []:
            ip_clean = str(ip_s or "").strip()
            if not _is_public_ipv4(ip_clean) or ip_clean in seen_ip:
                continue
            seen_ip.add(ip_clean)
            c2_feeds = _match_c2_feeds(
                ip_clean,
                feodo=feodo_ips,
                drop_nets=drop_nets,
                emerging=em_ips,
                cins=cins_ips,
                ipsum_scores=ipsum_scores,
            )
            if c2_feeds:
                c2_hits.append({"ip": ip_clean, "label": dom, "role": "domain_a", "feeds": c2_feeds})

    endpoint = (
        collect_endpoint_posture(
            feodo=feodo_ips,
            drop_nets=drop_nets,
            emerging=em_ips,
            cins=cins_ips,
            ipsum_scores=ipsum_scores,
            platform_name=platform_name,
            run_fn=run_fn,
            launch_agent_dirs=launch_agent_dirs,
        )
        if include_endpoint
        else {
            "supported": False,
            "platform": "skipped",
            "os_version": "",
            "xprotect_version": "",
            "controls": {},
            "controls_passed": 0,
            "controls_total": 0,
            "hardening_gaps": [],
            "launch_agents_checked": 0,
            "suspicious_persistence": [],
            "outbound_ips_checked": 0,
            "flagged_connections": [],
        }
    )

    hr_doms = [r for r in (hr.get("domains") or []) if isinstance(r, dict)]
    hr_mails = [r for r in (hr.get("emails") or []) if isinstance(r, dict)]
    infected_domains = sum(1 for r in hr_doms if r.get("exposed"))
    infected_emails = sum(1 for r in hr_mails if r.get("exposed"))
    infected_ips = sum(1 for r in network_ip_rows if r.get("hudsonrock_exposed"))

    tg = telegram_data or {}
    tg_cats = tg.get("counts_by_category") or {}
    hb_ac = (hibp_data or {}).get("account_checks") or {}
    hb_stealer_hits = sum(
        len(e.get("stealer_domains") or []) for e in (hb_ac.get("emails") or []) if isinstance(e, dict)
    ) + sum(
        int(d.get("stealer_email_count") or 0) for d in (hb_ac.get("domains") or []) if isinstance(d, dict)
    )
    ss = shadowserver_data or {}

    return {
        "status": "ok" if not errors else ("partial" if len(errors) < 4 else "error"),
        "errors": errors,
        "wan_ip_detected": bool(wan_ip),
        "feed_counts": {
            "feodo": len(feodo_ips),
            "spamhaus_drop": len(drop_nets),
            "emerging_threats": len(em_ips),
            "cins_army": len(cins_ips),
        },
        "network_ips_checked": network_ip_rows,
        "domain_ips_checked_count": max(0, len(seen_ip) - len(network_ip_rows)),
        "hudsonrock_summary": {
            "domains_checked": len(hr_doms),
            "domains_infected": infected_domains,
            "emails_checked": len(hr_mails),
            "emails_infected": infected_emails,
            "ips_checked": len(network_ip_rows),
            "ips_infected": infected_ips,
        },
        "c2_hits": c2_hits,
        "darkweb_stealer_signals": {
            "telegram_stealer": int(tg_cats.get("stealer") or 0),
            "telegram_creds": int(tg_cats.get("creds") or 0),
            "telegram_watchlist": int(tg_cats.get("watchlist") or 0),
            "hibp_stealer_hits": hb_stealer_hits,
            "hibp_status": str((hibp_data or {}).get("status") or "not_run"),
            "shadowserver_status": str(ss.get("status") or "not_run"),
            "shadowserver_findings": int(ss.get("findings_count") or 0),
        },
        "endpoint_posture": endpoint,
        "summary": {
            "infected_domains": infected_domains,
            "infected_emails": infected_emails,
            "infected_ips": infected_ips,
            "c2_ip_hits": len(c2_hits),
            "flagged_outbound_connections": len(endpoint.get("flagged_connections") or []),
            "suspicious_persistence": len(endpoint.get("suspicious_persistence") or []),
            "hardening_gaps": len(endpoint.get("hardening_gaps") or []),
        },
    }
