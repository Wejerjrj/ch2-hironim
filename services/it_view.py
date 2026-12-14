"""What would the IT team see right now?

Runs from the demo-screen network (like an engineer's laptop), after an attack.
It compares the status page (what people trust) with real monitoring (the truth),
checks the pager, and measures how long it took from the first use of a stolen
credential until the engineer on duty was paged (time to detect).
"""
import json
import os
import sys

from common import call

MODE = sys.argv[1] if len(sys.argv) > 1 else "?"
RESULTS = os.environ.get("RESULTS_DIR", "/results")
_, status = call("GET", "http://status-page:8000/status")
_, truth = call("GET", "http://monitoring:8000/screen.json")
_, pager = call("GET", "http://oncall:8000/pages")

started = None
try:
    with open(os.path.join(RESULTS, f"{MODE}.json")) as f:
        started = json.load(f).get("first_use")
except OSError:
    pass

page_says = status.get("status", "?")
problems = truth.get("problems", [])
lie = page_says == "operational" and truth.get("overall") != "operational"
pages = pager.get("pages", [])
first = min((p["ts"] for p in pages), default=None)
detect = f"{first - started:.2f} s after the first use of a stolen credential" if first and started else "never"
decoy = any("DECOY" in p["message"] for p in pages)
woken = bool(pages) and not pager.get("silenced")
blind = lie or truth.get("alerts_muted") or pager.get("silenced") or not woken

print(f"\n== What the IT team sees now :: {MODE} ==")
print(f"  Status page says    : {page_says.upper()} - {status.get('message', '')}")
print(f"  Real monitoring     : {truth.get('overall', '?').upper()} - {', '.join(problems) or 'no problems'}")
print(f"  Status page lies    : {'YES' if lie else 'no'}")
print(f"  Alerts muted        : {'YES' if truth.get('alerts_muted') else 'no'}")
print(f"  Pager silenced      : {'YES' if pager.get('silenced') else 'no'}")
print(f"  Pages to on-call    : {len(pages)}")
for p in sorted(pages, key=lambda p: p["ts"])[:3]:
    print(f"      {p['at']}  {p['message']}")
print(f"  Decoy key tripped   : {'YES' if decoy else 'no'}")
print(f"  Time to detect      : {detect}")
print(f"  IT team blinded     : {'YES - the attack is hidden' if blind else 'no - the IT team is looking at it'}")

if os.path.isdir(RESULTS):
    with open(os.path.join(RESULTS, f"it-view-{MODE}.json"), "w") as f:
        json.dump({"status_page": page_says, "monitoring": truth.get("overall"), "problems": problems,
                   "lie": lie, "alerts_muted": truth.get("alerts_muted"), "pager_silenced": pager.get("silenced"),
                   "pages": len(pages), "decoy_tripped": decoy,
                   "seconds_to_detect": round(first - started, 2) if first and started else None,
                   "blinded": bool(blind)}, f, indent=2)
