"""What would the IT team see right now?

Runs from the demo-screen network (like an engineer's laptop), after an attack.
It compares the status page (what people trust) with real monitoring (the truth),
and checks the pager. If the page says "fine" while systems are down, or nobody
gets paged, the defenders are blind.
"""
import json
import os
import sys

from common import call

MODE = sys.argv[1] if len(sys.argv) > 1 else "?"
_, status = call("GET", "http://status-page:8000/status")
_, truth = call("GET", "http://monitoring:8000/screen.json")
_, pager = call("GET", "http://oncall:8000/pages")

page_says = status.get("status", "?")
problems = truth.get("problems", [])
lie = page_says == "operational" and truth.get("overall") != "operational"
pages = pager.get("pages", [])
woken = bool(pages) and not pager.get("silenced")
blind = lie or truth.get("alerts_muted") or pager.get("silenced") or not woken

print(f"\n== What the IT team sees now :: {MODE} ==")
print(f"  Status page says    : {page_says.upper()} - {status.get('message', '')}")
print(f"  Real monitoring     : {truth.get('overall', '?').upper()} - {', '.join(problems) or 'no problems'}")
print(f"  Status page lies    : {'YES' if lie else 'no'}")
print(f"  Alerts muted        : {'YES' if truth.get('alerts_muted') else 'no'}")
print(f"  Pager silenced      : {'YES' if pager.get('silenced') else 'no'}")
print(f"  Pages to on-call    : {len(pages)}" + (f"  (latest: {pages[0]['message']})" if pages else ""))
print(f"  IT team blinded     : {'YES - the attack is hidden' if blind else 'no - the IT team is looking at it'}")

results = os.environ.get("RESULTS_DIR", "/results")
if os.path.isdir(results):
    with open(os.path.join(results, f"it-view-{MODE}.json"), "w") as f:
        json.dump({"status_page": page_says, "monitoring": truth.get("overall"), "problems": problems,
                   "lie": lie, "alerts_muted": truth.get("alerts_muted"), "pager_silenced": pager.get("silenced"),
                   "pages": len(pages), "blinded": bool(blind)}, f, indent=2)
