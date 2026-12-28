#!/usr/bin/env bash
# Live smoke test: unit tests + real calls to the public feeds.
set -euo pipefail
cd "$(dirname "$0")/.."

WL="config/watchlist.yaml"
[ -f "$WL" ] || WL="config/watchlist.example.yaml"
mkdir -p out

echo "== pytest (offline unit tests)"
uv run pytest

echo
echo "== run_all.py live (watchlist: $WL)"
uv run python services/feeds/run_all.py --watchlist "$WL" --days 7 --format markdown | tee out/digest.md
uv run python services/feeds/run_all.py --watchlist "$WL" --days 7 --format json --out out/digest.json

echo
echo "== deepdarkCTI sync live"
uv run python services/telegram-telescope/sync_deepdarkcti.py \
  --telescope-config out/telescope-config.draft.json

echo
echo "== live assertions"
uv run python - <<'PY'
import json, sys
d = json.load(open("out/digest.json"))
bad = []
p = d.get("pocindex", {})
if "error" in p or p.get("source", {}).get("pocindex_cves_with_poc", 0) < 1000:
    bad.append(f"pocindex: {p.get('error') or p.get('source')}")
else:
    print("pocindex OK:", json.dumps(p["counts"]), "catalog", p["source"])
r = d.get("ransomware", {})
if "error" in r or r.get("counts", {}).get("victims_in_window", 0) < 1:
    bad.append(f"ransomware: {r.get('error') or r.get('counts')}")
else:
    print("ransomware OK:", json.dumps(r["counts"]), "v2 probe HTTP", r["sources"]["ransomware.live_v2_recentvictims_status"])
b = d.get("breaches", {})
if "error" in b or not b.get("domains") or any(x["status"] != "ok" for x in b["domains"]):
    bad.append(f"breaches: {b}")
else:
    print("xposedornot OK:", json.dumps(b["domains"]), json.dumps(b["emails"]))
s = json.load(open("services/telegram-telescope/data/deepdarkcti_telegram_seed.json"))
x = d.get("extensions", {})
for name in ("dnstwist", "mail_audit", "reputation", "ssvc", "footprint"):
    st = (x.get(name) or {}).get("status")
    if st != "ok":
        bad.append(f"{name}: {st} {(x.get(name) or {}).get('error', '')}")
    else:
        print(f"{name} OK")
hb = (x.get("hibp") or {}).get("status")
if hb not in ("ok", "awaiting_api_key") or not (x.get("hibp") or {}).get("latest_breach"):
    bad.append(f"hibp: {hb}")
else:
    print("hibp OK:", hb, (x["hibp"].get("latest_breach") or {}).get("name"))
if s["totals"]["active"] < 10:
    bad.append(f"deepdarkcti: {s['totals']}")
else:
    print("deepdarkCTI OK:", json.dumps(s["totals"]))
if bad:
    print("SMOKE FAILED:", *bad, sep="\n  ")
    sys.exit(1)
print("SMOKE OK")
PY
