"""Backend helpers and standalone HTML bundler for the local sr-ai-sec-public web UI.

Pure Python stdlib plus PyYAML (already required by sr-ai-sec-public).
Never returns or embeds secret environment variable values — only booleans
indicating whether optional API keys are configured.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

from . import correlate as correlate_mod
from . import deep_scan as deep_scan_mod
from . import suppressions as suppressions_mod
from .watchlist import load_watchlist

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
HOST_RE = DOMAIN_RE
ALLOWED_SKIP_FEEDS = frozenset({
    "pocindex", "ransomware", "breaches", "surface", "extensions",
    "dnstwist", "mail_audit", "ssvc", "footprint", "hibp",
    "hudsonrock", "xon_domain", "advisories", "telegram_preview",
    "surface_deep", "deep_scan", "github_posture", "shadowserver", "identity_intel",
})
SCRIPT_CLOSING_RE = re.compile(r"</", re.IGNORECASE)


def slugify(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", str(text or "").strip().lower()).strip("-")
    return s or "profile"


def normalize_hostname(raw: str) -> str:
    s = str(raw or "").strip().lower()
    s = s.removeprefix("https://").removeprefix("http://")
    s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    s = s.rstrip(".")
    return s


def validate_domain(raw: str) -> str:
    dom = normalize_hostname(raw)
    if not dom or not DOMAIN_RE.match(dom):
        raise ValueError(f"Invalid domain: {raw!r}")
    return dom


def build_adhoc_watchlist(
    company: str,
    domain: str,
    *,
    stack: list[str] | None = None,
    extra_hosts: list[str] | None = None,
) -> dict:
    """Build a minimal multi-tenant watchlist dict from a company name and domain."""
    dom = validate_domain(domain)
    comp = str(company or "").strip() or dom
    comp = comp[:120]
    slug = slugify(comp)
    brand_compact = re.sub(r"[^a-z0-9]", "", comp.lower())
    keywords = [k for k in dict.fromkeys([comp.lower(), brand_compact, dom.split(".", 1)[0]]) if k]
    tech_list = [str(t).strip().lower()[:40] for t in (stack or []) if str(t).strip()][:30]
    eh_list: list[str] = []
    for raw_h in extra_hosts or []:
        if not str(raw_h or "").strip():
            continue
        eh = normalize_hostname(str(raw_h))
        if not HOST_RE.match(eh):
            raise ValueError(f"Invalid extra host: {raw_h!r}")
        if eh not in eh_list:
            eh_list.append(eh)
    comp_id = f"company:{slug}"
    dom_id = f"domain:{dom}"
    return {
        "person": comp,
        "domains": [dom],
        "extra_hosts": eh_list[:25],
        "emails": [],
        "keywords": keywords,
        "threat_keywords": ["artex"],
        "tech_stack": tech_list,
        "entities": [
            {
                "id": comp_id,
                "type": "company",
                "label": comp,
                "aliases": [brand_compact] if brand_compact and brand_compact != comp.lower() else [],
                "tech_stack": tech_list,
                "links": [dom_id],
            },
            {
                "id": dom_id,
                "type": "domain",
                "label": dom,
                "value": dom,
                "links": [comp_id],
            },
        ],
    }


def _safe_yaml_meta(wl_path: Path) -> tuple[str, list[str]]:
    try:
        raw = yaml.safe_load(wl_path.read_text(encoding="utf-8")) or {}
        if not isinstance(raw, dict):
            return wl_path.stem, []
        label = str(raw.get("person") or wl_path.stem).strip() or wl_path.stem
        domains = [str(d).strip().lower() for d in (raw.get("domains") or []) if str(d).strip()]
        return label, domains
    except (OSError, yaml.YAMLError):
        return wl_path.stem, []


def _digest_timestamp(history_dir: Path) -> tuple[bool, str]:
    for name in ("latest_digest.json", "digest.json"):
        p = history_dir / name
        if p.exists() and p.is_file():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                gen = str(data.get("generated") or "") if isinstance(data, dict) else ""
                return True, gen
            except (OSError, json.JSONDecodeError):
                return True, ""
    return False, ""


def _rel_str(path: Path, root: Path) -> str:
    try:
        return str(path.resolve().relative_to(root.resolve()))
    except ValueError:
        return str(path)


def discover_profiles(root: Path) -> list[dict]:
    """Return available profiles: default, saved watchlists/*.yaml, and ad-hoc out/profiles/*/."""
    root = Path(root).resolve()
    profiles: list[dict] = []
    covered_slugs: set[str] = set()

    # 1. Default profile
    default_wl = root / "config" / "watchlist.yaml"
    if not default_wl.exists():
        default_wl = root / "config" / "watchlist.example.yaml"
    default_hist = root / "out"
    d_label, d_domains = _safe_yaml_meta(default_wl) if default_wl.exists() else ("Default", [])
    has_d, gen_d = _digest_timestamp(default_hist)
    profiles.append({
        "id": "default",
        "slug": "default",
        "label": d_label,
        "source": "default",
        "watchlist_path": _rel_str(default_wl, root),
        "history_dir": _rel_str(default_hist, root),
        "domains": d_domains,
        "has_digest": has_d,
        "generated": gen_d,
        "is_example": default_wl.name == "watchlist.example.yaml",
    })

    # 2. Saved multi-tenant profiles in watchlists/*.yaml
    wl_dir = root / "watchlists"
    if wl_dir.is_dir():
        for wl_path in sorted(wl_dir.glob("*.yaml")):
            if not wl_path.is_file():
                continue
            stem = wl_path.stem
            slug = slugify(stem)
            covered_slugs.add(slug)
            hist_dir = root / "out" / "profiles" / slug
            label, domains = _safe_yaml_meta(wl_path)
            has_d, gen_d = _digest_timestamp(hist_dir)
            profiles.append({
                "id": f"watchlist:{stem}",
                "slug": slug,
                "label": label,
                "source": "watchlist",
                "watchlist_path": _rel_str(wl_path, root),
                "history_dir": _rel_str(hist_dir, root),
                "domains": domains,
                "has_digest": has_d,
                "generated": gen_d,
                "is_example": stem.startswith("example"),
            })

    # 3. Ad-hoc profiles stored in out/profiles/<slug>/watchlist.yaml
    adhoc_root = root / "out" / "profiles"
    if adhoc_root.is_dir():
        for folder in sorted(adhoc_root.iterdir()):
            if not folder.is_dir():
                continue
            wl_path = folder / "watchlist.yaml"
            if not wl_path.is_file():
                continue
            slug = slugify(folder.name)
            if slug in covered_slugs:
                continue
            covered_slugs.add(slug)
            label, domains = _safe_yaml_meta(wl_path)
            has_d, gen_d = _digest_timestamp(folder)
            profiles.append({
                "id": f"adhoc:{folder.name}",
                "slug": slug,
                "label": label,
                "source": "adhoc",
                "watchlist_path": _rel_str(wl_path, root),
                "history_dir": _rel_str(folder, root),
                "domains": domains,
                "has_digest": has_d,
                "generated": gen_d,
                "is_example": False,
            })

    return profiles


def resolve_profile(root: Path, profile_id: str) -> dict:
    """Resolve a profile strictly against the discover_profiles allowlist."""
    pid = str(profile_id or "default").strip() or "default"
    for p in discover_profiles(root):
        if p["id"] == pid:
            return p
    raise KeyError(f"Unknown profile: {pid!r}")


def load_latest_digest(history_dir: Path) -> dict | None:
    """Load cached latest_digest.json (or digest.json fallback from run_profile.py)."""
    history_dir = Path(history_dir)
    for name in ("latest_digest.json", "digest.json"):
        p = history_dir / name
        if p.exists() and p.is_file():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                return data if isinstance(data, dict) else None
            except (OSError, json.JSONDecodeError):
                return None
    return None


def key_presence_flags() -> dict[str, bool]:
    """Return boolean presence flags for optional API keys. Never exposes values."""
    return {
        "xon": bool(os.environ.get("XPOSEDORNOT_API_KEY", "").strip()),
        "hibp": bool(os.environ.get("HIBP_API_KEY", "").strip()),
        "shadowserver": bool(
            os.environ.get("SHADOWSERVER_API_KEY", "").strip()
            and os.environ.get("SHADOWSERVER_API_SECRET", "").strip()
        ),
    }


def create_adhoc_profile(
    root: Path,
    company: str,
    domain: str,
    *,
    stack: list[str] | None = None,
    extra_hosts: list[str] | None = None,
) -> dict:
    """Validate and save an ad-hoc company watchlist under out/profiles/<slug>/."""
    root = Path(root).resolve()
    wl_data = build_adhoc_watchlist(company, domain, stack=stack, extra_hosts=extra_hosts)
    slug = slugify(wl_data["person"])
    hist_dir = root / "out" / "profiles" / slug
    hist_dir.mkdir(parents=True, exist_ok=True)
    wl_path = hist_dir / "watchlist.yaml"
    wl_path.write_text(yaml.safe_dump(wl_data, sort_keys=False, allow_unicode=True), encoding="utf-8")
    # If a saved watchlist shares the same slug, resolve via exact match or adhoc fallback.
    for p in discover_profiles(root):
        if p["watchlist_path"] == _rel_str(wl_path, root):
            return p
    return {
        "id": f"adhoc:{slug}",
        "slug": slug,
        "label": wl_data["person"],
        "source": "adhoc",
        "watchlist_path": _rel_str(wl_path, root),
        "history_dir": _rel_str(hist_dir, root),
        "domains": wl_data["domains"],
        "has_digest": False,
        "generated": "",
        "is_example": False,
    }


def run_profile_scan(
    root: Path,
    profile: dict,
    *,
    days: int = 7,
    skip: list[str] | None = None,
) -> tuple[int, str]:
    """Run services/feeds/run_all.py for the given profile descriptor.

    Returns (returncode, stderr_tail). Never logs environment variables.
    """
    root = Path(root).resolve()
    wl_path = (root / profile["watchlist_path"]).resolve()
    hist_dir = (root / profile["history_dir"]).resolve()
    hist_dir.mkdir(parents=True, exist_ok=True)
    out_file = hist_dir / "latest_digest.json"
    safe_days = max(1, min(int(days or 7), 90))
    cmd = [
        sys.executable,
        str(root / "services" / "feeds" / "run_all.py"),
        "--watchlist", str(wl_path),
        "--history-dir", str(hist_dir),
        "--format", "json",
        "--days", str(safe_days),
        "--out", str(out_file),
    ]
    for s in skip or []:
        feed = str(s or "").strip()
        if feed in ALLOWED_SKIP_FEEDS:
            cmd.extend(["--skip", feed])

    proc = subprocess.run(cmd, cwd=root, capture_output=True, text=True, check=False)
    stderr_tail = (proc.stderr or "").strip()[-2000:]
    if proc.returncode == 0:
        try:
            digest = load_latest_digest(hist_dir)
            if digest is not None:
                html = render_standalone_html(root, digest, profile_id=profile["id"])
                (hist_dir / "report.html").write_text(html, encoding="utf-8")
        except OSError:
            pass
    return proc.returncode, stderr_tail


def profile_needs_refresh(
    root: Path,
    profile: dict,
    *,
    max_age_hours: float = 6.0,
    now_ts: float | None = None,
) -> tuple[bool, str]:
    """Return (True, reason) when profile digest is missing/stale or lacks deep_scans."""
    root = Path(root).resolve()
    hist_dir = (root / profile["history_dir"]).resolve()
    latest = hist_dir / "latest_digest.json"
    if not latest.is_file():
        return True, "missing_digest"
    cur_ts = now_ts if now_ts is not None else datetime.now(timezone.utc).timestamp()
    age_s = cur_ts - latest.stat().st_mtime
    if age_s > max(0.05, float(max_age_hours)) * 3600.0:
        return True, f"stale_digest_{round(age_s / 3600.0, 1)}h"
    ds_dir = hist_dir / "deep_scans"
    for dom in profile.get("domains") or []:
        clean = normalize_hostname(dom)
        if clean and not (ds_dir / f"{clean}.json").is_file():
            return True, f"missing_deep_scan:{clean}"
    return False, "fresh"


def safe_json_for_script(obj: object) -> str:
    """Serialize JSON safely for inline embedding inside a <script> tag."""
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    raw = SCRIPT_CLOSING_RE.sub(r"<\\/", raw)
    raw = raw.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    return raw


def public_profile_view(profile: dict) -> dict:
    """Strip filesystem path details that the browser does not need, keeping safe labels."""
    return {
        "id": profile["id"],
        "slug": profile["slug"],
        "label": profile["label"],
        "source": profile["source"],
        "domains": list(profile.get("domains") or []),
        "has_digest": bool(profile.get("has_digest")),
        "generated": str(profile.get("generated") or ""),
        "is_example": bool(profile.get("is_example")),
    }


def list_profile_suppressions(root: Path, profile: dict) -> list[dict]:
    """Return merged versioned (config/suppressions.yaml) and local profile suppressions."""
    root = Path(root).resolve()
    cfg_path = root / "config" / "suppressions.yaml"
    local_path = (root / profile["history_dir"]) / "suppressions.local.yaml"
    return suppressions_mod.load_suppressions(cfg_path, local_path)


def recorrelate_cached_digest(root: Path, profile: dict) -> dict | None:
    """Re-run correlation in-memory on latest_digest.json with current suppression rules."""
    root = Path(root).resolve()
    hist_dir = (root / profile["history_dir"]).resolve()
    digest = load_latest_digest(hist_dir)
    if digest is None:
        return None
    wl_path = (root / profile["watchlist_path"]).resolve()
    wl = load_watchlist(wl_path)
    rules = list_profile_suppressions(root, profile)
    digest["correlation"] = correlate_mod.correlate(
        digest,
        wl,
        history_path=hist_dir / "findings_history.json",
        trends_path=hist_dir / "daily_trends.json",
        suppressions=rules,
    )
    (hist_dir / "latest_digest.json").write_text(
        json.dumps(digest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return digest


def add_profile_suppression(
    root: Path,
    profile: dict,
    *,
    kind: str = "",
    entity_id: str = "",
    finding_id: str = "",
    match: str = "",
    reason: str,
    review_after: str = "",
    baseline_mx: str = "",
) -> tuple[dict, dict | None]:
    """Add a local suppression rule for profile and re-correlate its cached digest."""
    root = Path(root).resolve()
    local_path = (root / profile["history_dir"]) / "suppressions.local.yaml"
    rule = suppressions_mod.add_suppression(
        local_path,
        kind=kind,
        entity_id=entity_id,
        finding_id=finding_id,
        match=match,
        reason=reason,
        review_after=review_after,
        baseline_mx=baseline_mx,
    )
    digest = recorrelate_cached_digest(root, profile)
    return rule, digest


def remove_profile_suppression(root: Path, profile: dict, rule_id: str) -> tuple[bool, dict | None]:
    """Remove a local suppression rule by id and re-correlate cached digest."""
    root = Path(root).resolve()
    local_path = (root / profile["history_dir"]) / "suppressions.local.yaml"
    removed = suppressions_mod.remove_suppression(local_path, rule_id)
    digest = recorrelate_cached_digest(root, profile) if removed else load_latest_digest(root / profile["history_dir"])
    return removed, digest


def deep_scans_dir(root: Path, profile: dict) -> Path:
    """Return directory holding saved on-demand deep scan JSON reports for profile."""
    return (Path(root).resolve() / profile["history_dir"] / "deep_scans").resolve()


def allowed_deep_targets(root: Path, profile: dict) -> tuple[set[str], list[str]]:
    """Return (allowed_exact_hosts, allowed_owner_domains) strictly from profile watchlist & digest."""
    root = Path(root).resolve()
    owner_domains: list[str] = []
    allowed: set[str] = set()
    wl_path = (root / profile["watchlist_path"]).resolve()
    if wl_path.exists():
        try:
            wl = load_watchlist(wl_path)
            for d in wl.domains:
                clean = normalize_hostname(d)
                if clean and DOMAIN_RE.match(clean):
                    allowed.add(clean)
                    if clean not in owner_domains:
                        owner_domains.append(clean)
            for eh in getattr(wl, "extra_hosts", None) or []:
                clean = normalize_hostname(eh)
                if clean and HOST_RE.match(clean):
                    allowed.add(clean)
        except Exception:
            pass
    for d in profile.get("domains") or []:
        clean = normalize_hostname(d)
        if clean and DOMAIN_RE.match(clean):
            allowed.add(clean)
            if clean not in owner_domains:
                owner_domains.append(clean)
    digest = load_latest_digest(root / profile["history_dir"]) or {}
    sdeep = ((digest.get("extensions") or {}).get("surface_deep") or {})
    for rs in sdeep.get("resolved_subdomains") or []:
        h = normalize_hostname(rs.get("host") or "")
        if h and HOST_RE.match(h):
            allowed.add(h)
    for hs in sdeep.get("host_summaries") or []:
        h = normalize_hostname(hs.get("host") or "")
        if h and HOST_RE.match(h):
            allowed.add(h)
    return allowed, owner_domains


def validate_deep_target(root: Path, profile: dict, raw_target: str) -> tuple[str, str]:
    """Validate raw_target against profile allowlist. Returns (clean_target, owner_domain)."""
    clean = normalize_hostname(raw_target)
    if not clean or not HOST_RE.match(clean):
        raise ValueError(f"Invalid target hostname: {raw_target!r}")
    allowed, owner_domains = allowed_deep_targets(root, profile)
    if clean in allowed:
        owner = next((d for d in owner_domains if clean == d or clean.endswith("." + d)), clean)
        return clean, owner
    owner = next((d for d in owner_domains if clean.endswith("." + d)), "")
    if owner:
        return clean, owner
    raise ValueError(f"Target not in profile watchlist scope: {clean}")


def _safe_deep_report_path(root: Path, profile: dict, target: str) -> Path:
    base = deep_scans_dir(root, profile)
    clean = normalize_hostname(target)
    if not clean or not HOST_RE.match(clean):
        raise ValueError(f"Invalid target: {target!r}")
    p = (base / f"{clean}.json").resolve()
    if p.parent != base:
        raise ValueError("Invalid report path")
    return p


def load_deep_scan(root: Path, profile: dict, target: str) -> dict | None:
    """Load saved deep scan JSON report for target, or None if missing."""
    try:
        p = _safe_deep_report_path(root, profile, target)
    except ValueError:
        return None
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def list_deep_scans(root: Path, profile: dict) -> list[dict]:
    """Return metadata summaries for saved deep scans sorted newest-first."""
    base = deep_scans_dir(root, profile)
    if not base.is_dir():
        return []
    items: list[dict] = []
    for p in base.glob("*.json"):
        if not p.is_file():
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        items.append({
            "target": str(data.get("target") or p.stem),
            "domain": str(data.get("domain") or ""),
            "mode": str(data.get("mode") or "domain"),
            "scanned_at": str(data.get("scanned_at") or ""),
            "duration_s": float(data.get("duration_s") or 0.0),
            "summary": dict(data.get("summary") or {}),
        })
    items.sort(key=lambda r: r.get("scanned_at") or "", reverse=True)
    return items


def load_all_deep_reports(root: Path, profile: dict) -> dict[str, dict]:
    """Load full deep scan report dict keyed by target (used by standalone HTML export)."""
    out: dict[str, dict] = {}
    for meta in list_deep_scans(root, profile):
        rep = load_deep_scan(root, profile, meta["target"])
        if rep is not None:
            out[meta["target"]] = rep
    return out


def run_deep_scan_target(
    root: Path,
    profile: dict,
    raw_target: str,
    *,
    mode: str = "auto",
) -> dict:
    """Execute on-demand deep scan for a validated target and persist JSON atomically."""
    clean_target, owner_dom = validate_deep_target(root, profile, raw_target)
    use_domain_mode = mode == "domain" or (mode != "host" and clean_target == owner_dom)
    if use_domain_mode:
        report = deep_scan_mod.scan_domain(clean_target)
    else:
        report = deep_scan_mod.scan_host(clean_target, owner_dom)
    out_path = _safe_deep_report_path(root, profile, clean_target)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp_path.replace(out_path)
    return report


def render_standalone_html(
    root: Path,
    digest: dict | None,
    *,
    profile_id: str = "default",
    profiles: list[dict] | None = None,
) -> str:
    """Bundle ui/index.html, ui/styles.css, and ui/app.js into a single offline HTML file."""
    root = Path(root).resolve()
    ui_dir = root / "ui"
    html = (ui_dir / "index.html").read_text(encoding="utf-8")
    css = (ui_dir / "styles.css").read_text(encoding="utf-8")
    js = (ui_dir / "app.js").read_text(encoding="utf-8")

    # Escape closing style/script tags inside assets defensively.
    css_safe = re.sub(r"</style", r"<\\/style", css, flags=re.IGNORECASE)
    js_safe = re.sub(r"</script", r"<\\/script", js, flags=re.IGNORECASE)

    all_profs = profiles if profiles is not None else discover_profiles(root)
    prof_list = [public_profile_view(p) for p in all_profs]
    deep_reports: dict[str, dict] = {}
    matched = next((p for p in all_profs if p["id"] == profile_id), None)
    if matched:
        deep_reports = load_all_deep_reports(root, matched)
    bootstrap = {
        "mode": "standalone",
        "profileId": profile_id,
        "profiles": prof_list,
        "digest": digest,
        "keys": key_presence_flags(),
        "deepReports": deep_reports,
    }
    bootstrap_script = f"<script>window.__SRSEC_BOOTSTRAP__={safe_json_for_script(bootstrap)};</script>"

    html = html.replace(
        '<link rel="stylesheet" href="/styles.css">',
        f"<style>\n{css_safe}\n</style>",
    )
    html = html.replace(
        '<script src="/app.js"></script>',
        f"{bootstrap_script}\n<script>\n{js_safe}\n</script>",
    )
    return html
