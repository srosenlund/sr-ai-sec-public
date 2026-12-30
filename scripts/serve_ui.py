#!/usr/bin/env python3
"""Local web UI server for sr-ai-sec-public (127.0.0.1 only, zero extra dependencies).

Usage:
  uv run python scripts/serve_ui.py
  XPOSEDORNOT_API_KEY=<key> uv run python scripts/serve_ui.py
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import webbrowser
from datetime import datetime, timedelta, timezone
from functools import partial
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "services" / "feeds"))

from srsec import env_loader, smb_scorecard, ui_render  # noqa: E402

CSP_HEADER = (
    "default-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "script-src 'self' 'unsafe-inline'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)
MAX_BODY_BYTES = 64 * 1024


class ScanManager:
    """Tracks background on-demand scans (max one concurrent scan per profile)."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root).resolve()
        self._lock = threading.Lock()
        self._status: dict[str, dict] = {}

    def get_status(self, profile_id: str) -> dict:
        with self._lock:
            st = self._status.get(profile_id)
            return dict(st) if st else {"running": False, "returncode": None, "stderr": "", "started": "", "finished": ""}

    def start(self, profile: dict, *, days: int = 7, skip: list[str] | None = None) -> bool:
        pid = profile["id"]
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        with self._lock:
            cur = self._status.get(pid)
            if cur and cur.get("running"):
                return False
            self._status[pid] = {
                "running": True,
                "returncode": None,
                "stderr": "",
                "started": now,
                "finished": "",
            }

        def _worker() -> None:
            try:
                rc, err = ui_render.run_profile_scan(self.root, profile, days=days, skip=skip)
            except Exception as exc:  # noqa: BLE001
                rc, err = 1, f"{type(exc).__name__}: {exc}"
            done = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            with self._lock:
                self._status[pid] = {
                    "running": False,
                    "returncode": rc,
                    "stderr": err,
                    "started": now,
                    "finished": done,
                }

        t = threading.Thread(target=_worker, daemon=True, name=f"srsec-scan-{profile['slug']}")
        t.start()
        return True


class DeepScanManager:
    """Tracks background on-demand deep scans (max one concurrent scan per profile+target)."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root).resolve()
        self._lock = threading.Lock()
        self._status: dict[tuple[str, str], dict] = {}

    def get_status(self, profile_id: str, target: str) -> dict:
        with self._lock:
            st = self._status.get((profile_id, target))
            return dict(st) if st else {"running": False, "error": "", "started": "", "finished": ""}

    def list_statuses(self, profile_id: str) -> dict[str, dict]:
        with self._lock:
            return {
                tgt: dict(st)
                for (pid, tgt), st in self._status.items()
                if pid == profile_id
            }

    def start(self, profile: dict, target: str, *, mode: str = "auto") -> bool:
        pid = profile["id"]
        key = (pid, target)
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        with self._lock:
            cur = self._status.get(key)
            if cur and cur.get("running"):
                return False
            self._status[key] = {"running": True, "error": "", "started": now, "finished": ""}

        def _worker() -> None:
            err = ""
            try:
                ui_render.run_deep_scan_target(self.root, profile, target, mode=mode)
            except Exception as exc:  # noqa: BLE001
                err = f"{type(exc).__name__}: {exc}"
            done = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            with self._lock:
                self._status[key] = {"running": False, "error": err, "started": now, "finished": done}

        t = threading.Thread(target=_worker, daemon=True, name=f"srsec-deep-{target[:20]}")
        t.start()
        return True


class AutoScheduler:
    """Periodically triggers full autonomous scans (incl. deep_scan) for stale profiles."""

    def __init__(
        self,
        root: Path,
        scanner: ScanManager,
        default_profile: str,
        *,
        interval_hours: float = 0.0,
        check_every_s: float = 60.0,
        initial_delay_s: float = 2.0,
    ) -> None:
        self.root = Path(root).resolve()
        self.scanner = scanner
        self.default_profile = default_profile
        self.interval_hours = max(0.0, float(interval_hours or 0.0))
        self.check_every_s = max(1.0, float(check_every_s))
        self.initial_delay_s = max(0.0, float(initial_delay_s))
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._next_check_utc = ""
        self._next_run_utc = ""
        self._last_auto_run_utc = ""
        self._last_reason = ""

    @property
    def enabled(self) -> bool:
        return self.interval_hours > 0.0

    def get_status(self) -> dict:
        with self._lock:
            return {
                "enabled": self.enabled,
                "interval_hours": self.interval_hours,
                "next_check_utc": self._next_check_utc,
                "next_run_utc": self._next_run_utc,
                "last_auto_run_utc": self._last_auto_run_utc,
                "last_reason": self._last_reason,
            }

    def start(self) -> None:
        if not self.enabled or self._thread is not None:
            return
        self._thread = threading.Thread(target=self._loop, daemon=True, name="srsec-auto-scheduler")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def _compute_next_run(self, root: Path, profs: list[dict]) -> str:
        oldest_mtime: float | None = None
        for p in profs:
            latest = (root / p["history_dir"] / "latest_digest.json")
            if latest.is_file():
                mt = latest.stat().st_mtime
                oldest_mtime = mt if oldest_mtime is None else min(oldest_mtime, mt)
        if oldest_mtime is None:
            return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        dt = datetime.fromtimestamp(oldest_mtime, tz=timezone.utc) + timedelta(hours=self.interval_hours)
        return dt.strftime("%Y-%m-%d %H:%M UTC")

    def _tick(self) -> None:
        now = datetime.now(timezone.utc)
        next_chk = (now + timedelta(seconds=self.check_every_s)).strftime("%Y-%m-%d %H:%M UTC")
        profs = [p for p in ui_render.discover_profiles(self.root) if not p.get("is_example")]
        if not profs:
            with self._lock:
                self._next_check_utc = next_chk
            return
        # Prioritize default_profile first
        profs.sort(key=lambda p: (0 if p["id"] == self.default_profile else 1, p["id"]))
        for p in profs:
            if self._stop.is_set():
                return
            needs, reason = ui_render.profile_needs_refresh(self.root, p, max_age_hours=self.interval_hours)
            if not needs:
                continue
            started = self.scanner.start(p, days=7)
            if started:
                now_str = now.strftime("%Y-%m-%d %H:%M UTC")
                print(f"[sr-sec-auto] Triggered autonomous scan for {p['id']} ({reason})")
                with self._lock:
                    self._last_auto_run_utc = now_str
                    self._last_reason = f"{p['id']}:{reason}"
        next_run = self._compute_next_run(self.root, profs)
        with self._lock:
            self._next_check_utc = next_chk
            self._next_run_utc = next_run

    def _loop(self) -> None:
        if self._stop.wait(self.initial_delay_s):
            return
        while not self._stop.is_set():
            try:
                self._tick()
            except Exception as exc:  # noqa: BLE001
                sys.stderr.write(f"[sr-sec-auto] Error: {type(exc).__name__}: {exc}\n")
            if self._stop.wait(self.check_every_s):
                break


def _make_handler(
    root: Path,
    scanner: ScanManager,
    deep_scanner: DeepScanManager,
    auto_sched: AutoScheduler,
    default_profile: str,
):
    ui_dir = root / "ui"

    class Handler(BaseHTTPRequestHandler):
        server_version = "sr-ai-sec-public-ui/1.0"

        def log_message(self, fmt: str, *args) -> None:  # noqa: A002
            sys.stderr.write(f"[sr-sec-ui] {self.address_string()} {fmt % args}\n")

        def _security_headers(self, *, no_store: bool = False) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", CSP_HEADER)
            if no_store:
                self.send_header("Cache-Control", "no-store")

        def _send_bytes(
            self,
            status: int,
            body: bytes,
            content_type: str,
            *,
            no_store: bool = False,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self._security_headers(no_store=no_store)
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, status: int, payload: dict) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send_bytes(status, body, "application/json; charset=utf-8", no_store=True)

        def _read_json_body(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                return {}
            if length > MAX_BODY_BYTES:
                raise ValueError("Request body too large")
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("JSON object required")
            return data

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/" or path == "/index.html":
                body = (ui_dir / "index.html").read_bytes()
                self._send_bytes(HTTPStatus.OK, body, "text/html; charset=utf-8", no_store=True)
                return
            if path == "/styles.css":
                body = (ui_dir / "styles.css").read_bytes()
                self._send_bytes(HTTPStatus.OK, body, "text/css; charset=utf-8")
                return
            if path == "/app.js":
                body = (ui_dir / "app.js").read_bytes()
                self._send_bytes(HTTPStatus.OK, body, "application/javascript; charset=utf-8")
                return
            if path == "/api/profiles":
                profs = ui_render.discover_profiles(root)
                self._send_json(HTTPStatus.OK, {
                    "defaultProfile": default_profile,
                    "profiles": [ui_render.public_profile_view(p) for p in profs],
                    "keys": ui_render.key_presence_flags(),
                    "autoSchedule": auto_sched.get_status(),
                })
                return
            if path == "/api/digest":
                pid = (qs.get("profile") or [default_profile])[0]
                try:
                    profile = ui_render.resolve_profile(root, pid)
                except KeyError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown profile"})
                    return
                digest = ui_render.load_latest_digest(root / profile["history_dir"])
                self._send_json(HTTPStatus.OK, {
                    "profile": ui_render.public_profile_view(profile),
                    "digest": digest,
                    "keys": ui_render.key_presence_flags(),
                    "scanStatus": scanner.get_status(profile["id"]),
                    "autoSchedule": auto_sched.get_status(),
                })
                return
            if path == "/api/scan/status":
                pid = (qs.get("profile") or [default_profile])[0]
                try:
                    profile = ui_render.resolve_profile(root, pid)
                except KeyError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown profile"})
                    return
                self._send_json(HTTPStatus.OK, scanner.get_status(profile["id"]))
                return
            if path == "/api/suppressions":
                pid = (qs.get("profile") or [default_profile])[0]
                try:
                    profile = ui_render.resolve_profile(root, pid)
                except KeyError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown profile"})
                    return
                rules = ui_render.list_profile_suppressions(root, profile)
                self._send_json(HTTPStatus.OK, {"profile": profile["id"], "suppressions": rules})
                return
            if path == "/api/deep-scan":
                pid = (qs.get("profile") or [default_profile])[0]
                raw_target = (qs.get("target") or [""])[0].strip()
                try:
                    profile = ui_render.resolve_profile(root, pid)
                except KeyError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown profile"})
                    return
                if raw_target:
                    clean = ui_render.normalize_hostname(raw_target)
                    report = ui_render.load_deep_scan(root, profile, clean)
                    status = deep_scanner.get_status(profile["id"], clean)
                    self._send_json(HTTPStatus.OK, {
                        "profile": profile["id"],
                        "target": clean,
                        "status": status,
                        "report": report,
                    })
                    return
                self._send_json(HTTPStatus.OK, {
                    "profile": profile["id"],
                    "scans": ui_render.list_deep_scans(root, profile),
                    "statuses": deep_scanner.list_statuses(profile["id"]),
                })
                return
            if path == "/api/scorecard.html":
                pid = (qs.get("profile") or [default_profile])[0]
                lang = (qs.get("lang") or ["da"])[0]
                try:
                    profile = ui_render.resolve_profile(root, pid)
                except KeyError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown profile"})
                    return
                digest = ui_render.load_latest_digest(root / profile["history_dir"]) or {}
                html = smb_scorecard.render_scorecard_html(digest, lang=lang)
                self._send_bytes(HTTPStatus.OK, html.encode("utf-8"), "text/html; charset=utf-8", no_store=True)
                return
            if path == "/api/export.html":
                pid = (qs.get("profile") or [default_profile])[0]
                try:
                    profile = ui_render.resolve_profile(root, pid)
                except KeyError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown profile"})
                    return
                profs = ui_render.discover_profiles(root)
                digest = ui_render.load_latest_digest(root / profile["history_dir"])
                html = ui_render.render_standalone_html(root, digest, profile_id=profile["id"], profiles=profs)
                fname = f"sr-sec-report-{profile['slug']}.html"
                self._send_bytes(
                    HTTPStatus.OK,
                    html.encode("utf-8"),
                    "text/html; charset=utf-8",
                    no_store=True,
                    extra_headers={"Content-Disposition": f'attachment; filename="{fname}"'},
                )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/api/scan":
                try:
                    data = self._read_json_body()
                except (ValueError, json.JSONDecodeError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                pid = str(data.get("profile") or default_profile)
                try:
                    profile = ui_render.resolve_profile(root, pid)
                except KeyError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown profile"})
                    return
                days = data.get("days", 7)
                try:
                    days_int = int(days)
                except (TypeError, ValueError):
                    days_int = 7
                skip = data.get("skip") if isinstance(data.get("skip"), list) else []
                started = scanner.start(profile, days=days_int, skip=[str(x) for x in skip])
                self._send_json(HTTPStatus.ACCEPTED, {
                    "started": started,
                    "profile": profile["id"],
                    "scanStatus": scanner.get_status(profile["id"]),
                })
                return

            if path == "/api/adhoc":
                try:
                    data = self._read_json_body()
                except (ValueError, json.JSONDecodeError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                company = str(data.get("company") or "").strip()
                domain = str(data.get("domain") or "").strip()
                stack = data.get("stack") if isinstance(data.get("stack"), list) else []
                extra_hosts = data.get("extra_hosts") if isinstance(data.get("extra_hosts"), list) else []
                auto_scan = bool(data.get("scan"))
                try:
                    profile = ui_render.create_adhoc_profile(
                        root,
                        company,
                        domain,
                        stack=[str(x) for x in stack],
                        extra_hosts=[str(x) for x in extra_hosts],
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                started = scanner.start(profile, days=7) if auto_scan else False
                self._send_json(HTTPStatus.CREATED, {
                    "profile": ui_render.public_profile_view(profile),
                    "started": started,
                })
                return

            if path == "/api/deep-scan":
                try:
                    data = self._read_json_body()
                except (ValueError, json.JSONDecodeError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                pid = str(data.get("profile") or default_profile)
                raw_target = str(data.get("target") or "").strip()
                mode = str(data.get("mode") or "auto").strip().lower()
                if mode not in ("auto", "domain", "host"):
                    mode = "auto"
                try:
                    profile = ui_render.resolve_profile(root, pid)
                except KeyError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown profile"})
                    return
                try:
                    clean_target, owner_dom = ui_render.validate_deep_target(root, profile, raw_target)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                started = deep_scanner.start(profile, clean_target, mode=mode)
                self._send_json(HTTPStatus.ACCEPTED, {
                    "started": started,
                    "profile": profile["id"],
                    "target": clean_target,
                    "domain": owner_dom,
                    "status": deep_scanner.get_status(profile["id"], clean_target),
                })
                return

            if path == "/api/suppressions":
                try:
                    data = self._read_json_body()
                except (ValueError, json.JSONDecodeError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                pid = str(data.get("profile") or default_profile)
                try:
                    profile = ui_render.resolve_profile(root, pid)
                except KeyError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown profile"})
                    return
                try:
                    rule, digest = ui_render.add_profile_suppression(
                        root,
                        profile,
                        kind=str(data.get("kind") or ""),
                        entity_id=str(data.get("entity_id") or ""),
                        finding_id=str(data.get("finding_id") or ""),
                        match=str(data.get("match") or ""),
                        reason=str(data.get("reason") or ""),
                        review_after=str(data.get("review_after") or ""),
                        baseline_mx=str(data.get("baseline_mx") or ""),
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.CREATED, {
                    "rule": rule,
                    "digest": digest,
                    "suppressions": ui_render.list_profile_suppressions(root, profile),
                })
                return

            if path == "/api/suppressions/remove":
                try:
                    data = self._read_json_body()
                except (ValueError, json.JSONDecodeError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                pid = str(data.get("profile") or default_profile)
                rid = str(data.get("id") or "").strip()
                try:
                    profile = ui_render.resolve_profile(root, pid)
                except KeyError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown profile"})
                    return
                removed, digest = ui_render.remove_profile_suppression(root, profile, rid)
                self._send_json(HTTPStatus.OK if removed else HTTPStatus.NOT_FOUND, {
                    "removed": removed,
                    "digest": digest,
                    "suppressions": ui_render.list_profile_suppressions(root, profile),
                })
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_DELETE(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path != "/api/suppressions":
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return
            qs = parse_qs(parsed.query)
            pid = (qs.get("profile") or [default_profile])[0]
            rid = (qs.get("id") or [""])[0]
            try:
                profile = ui_render.resolve_profile(root, pid)
            except KeyError:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown profile"})
                return
            removed, digest = ui_render.remove_profile_suppression(root, profile, rid)
            self._send_json(HTTPStatus.OK if removed else HTTPStatus.NOT_FOUND, {
                "removed": removed,
                "digest": digest,
                "suppressions": ui_render.list_profile_suppressions(root, profile),
            })

    return Handler


def create_server(
    root: Path = ROOT,
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    default_profile: str = "default",
    auto_interval_hours: float = 0.0,
) -> tuple[ThreadingHTTPServer, ScanManager]:
    root = Path(root).resolve()
    scanner = ScanManager(root)
    deep_scanner = DeepScanManager(root)
    auto_sched = AutoScheduler(root, scanner, default_profile, interval_hours=auto_interval_hours)
    auto_sched.start()
    handler = _make_handler(root, scanner, deep_scanner, auto_sched, default_profile)
    httpd = ThreadingHTTPServer((host, port), handler)
    httpd._auto_sched = auto_sched  # type: ignore[attr-defined]
    return httpd, scanner


def main(argv: list[str] | None = None) -> int:
    env_loader.load_dotenv(ROOT / ".env")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="127.0.0.1", help="bind host (default 127.0.0.1)")
    ap.add_argument("--port", type=int, default=8787, help="bind port (default 8787)")
    ap.add_argument("--profile", default="default", help="initial profile id")
    ap.add_argument("--no-browser", action="store_true", help="do not open browser automatically")
    ap.add_argument("--scan-on-start", action="store_true", help="trigger a background scan on startup")
    ap.add_argument("--interval-hours", type=float, default=6.0, help="autonomous scan interval in hours (0 to disable)")
    args = ap.parse_args(argv)

    httpd, scanner = create_server(
        ROOT,
        host=args.host,
        port=args.port,
        default_profile=args.profile,
        auto_interval_hours=args.interval_hours,
    )
    url = f"http://{args.host}:{httpd.server_address[1]}/"
    print(f"sr-ai-sec-public UI listening on {url}")
    if args.interval_hours > 0:
        print(f"Autonomous scheduler active: every {args.interval_hours:g}h (incl. deep_scan)")

    if args.scan_on_start:
        try:
            prof = ui_render.resolve_profile(ROOT, args.profile)
            scanner.start(prof, days=7)
            print(f"Started background scan for profile: {prof['id']}")
        except KeyError:
            print(f"Warning: unknown profile {args.profile!r}, skipping scan-on-start")

    if not args.no_browser:
        threading.Timer(0.4, partial(webbrowser.open, url)).start()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
    finally:
        auto_sched = getattr(httpd, "_auto_sched", None)
        if auto_sched is not None:
            auto_sched.stop()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
