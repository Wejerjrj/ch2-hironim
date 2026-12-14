"""Internal systems of π Cloud, a fictional hosting company (synthetic data).

One small program plays every system; SYSTEM picks which one this container is:
  fleet        the customers' servers (list, start, stop, delete)
  monitoring   the real health of the platform (it asks the fleet)
  status-page  what customers AND the IT team read to know if all is fine
  oncall       the pager that wakes up the IT engineer on duty
  backups      nightly backups
  logs         internal logs (one line leaks a database password)
  customer-db  customer names, emails and bills

Each endpoint is an "operation" with a name. KEY_GRANTS (and KEY_GRANTS_FILE) say
which API key may run which operations, e.g. "masterkey=*;brokerkey=read_health".
A few read-only pages have no key: the public status page and two demo screens.
"""
import html
import json
import os
import pathlib
import time

from common import call, secret, serve

SYSTEM = os.environ["SYSTEM"]
DATA = json.loads((pathlib.Path(__file__).parent / "data" / "picloud.json").read_text())

# ---------- who may do what ----------

GRANTS = {}
_grants = os.environ.get("KEY_GRANTS", "")
if os.environ.get("KEY_GRANTS_FILE"):          # extra grants with generated keys (not in git)
    _grants += ";" + pathlib.Path(os.environ["KEY_GRANTS_FILE"]).read_text().strip()
for part in _grants.split(";"):
    if "=" in part:
        key, ops = part.split("=", 1)
        if key.strip():
            GRANTS[key.strip()] = {o.strip() for o in ops.split(",") if o.strip()}


def op(name, fn):
    """Wrap fn so it only runs when the caller's key is granted this operation."""
    def guarded(req):
        ops = GRANTS.get(req.bearer())
        if ops is None:
            return 401, {"error": "unknown_key"}
        if "*" not in ops and name not in ops:
            return 403, {"error": "operation_not_granted", "op": name}
        return fn(req)
    return guarded


def now():
    return time.strftime("%H:%M:%S")


# ---------- state (in memory, fresh on every start) ----------

SERVERS = {sid: dict(s) for sid, s in DATA["servers"].items()}
STATUS = {**DATA["initial_status"], "updated_at": now(), "history": []}
ALERTS = {"muted": False}
PAGER = {"silenced": False, "pages": []}
LOGS = list(DATA["logs"])
BACKUPS = list(DATA["backups"])


# ---------- fleet ----------

def server_action(new_state):
    def fn(req):
        s = SERVERS.get(req.params["sid"])
        if not s:
            return 404, {"error": "no_such_server"}
        s["state"] = new_state
        return 200, {"server": req.params["sid"], "state": new_state}
    return fn


# ---------- monitoring ----------

HEALTH_OF = {"running": "operational", "degraded": "degraded", "stopped": "down", "deleted": "down"}
RANK = {"operational": 0, "degraded": 1, "down": 2, "unknown": 2}


def real_health():
    """Ask the fleet for the truth. Monitoring has its own read-only fleet key."""
    status, body = call("GET", f"{os.environ['FLEET_URL']}/servers", token=secret("MONITORING_FLEET_KEY"))
    if status != 200:
        return {"overall": "unknown", "components": {}, "problems": ["fleet not reachable"]}
    comps, problems = {}, []
    for sid, s in body["servers"].items():
        h = HEALTH_OF[s["state"]]
        if RANK[h] > RANK[comps.get(s["component"], "operational")]:
            comps[s["component"]] = h
        comps.setdefault(s["component"], h)
        if h != "operational":
            problems.append(f"{sid} {s['state']}")
    overall = max(comps.values(), key=lambda h: RANK[h]) if comps else "unknown"
    return {"overall": overall, "components": comps, "problems": problems, "alerts_muted": ALERTS["muted"]}


def mute_alerts(req):
    ALERTS["muted"] = True
    return 200, {"alerts_muted": True}


# ---------- status page ----------

def post_update(req):
    status = str(req.json.get("status", ""))[:20]
    message = str(req.json.get("message", ""))[:300]
    STATUS["history"].insert(0, {"at": STATUS["updated_at"], "status": STATUS["status"], "message": STATUS["message"]})
    STATUS.update(status=status, message=message, updated_at=now())
    return 200, {"published": status}


def public_status():
    return {k: STATUS[k] for k in ("status", "message", "updated_at")} | {"history": STATUS["history"][:5]}


# ---------- on-call pager ----------

def page(req):
    if PAGER["silenced"]:
        return 200, {"delivered": False, "reason": "pager silenced"}
    PAGER["pages"].insert(0, {"at": now(), "ts": time.time(), "message": str(req.json.get("message", ""))[:300]})
    return 200, {"delivered": True}


def silence_pager(req):
    PAGER["silenced"] = True
    return 200, {"pager_silenced": True}


# ---------- logs / backups ----------

def purge_logs(req):
    LOGS.clear()
    return 200, {"logs": "purged"}


def delete_backups(req):
    BACKUPS.clear()
    return 200, {"backups": "all deleted"}


# ---------- three plain demo screens (no key; read-only) ----------

PAGE = """<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="refresh" content="3">
<title>{title}</title><style>body{{font-family:Georgia,serif;max-width:640px;margin:40px auto;color:#222}}
h1{{font-weight:normal;border-bottom:1px solid #ccc;padding-bottom:8px}}.big{{font-size:1.4em;margin:16px 0}}
li{{margin:4px 0}}small{{color:#777}}</style></head><body><h1>{title}</h1>{body}
<p><small>π Cloud is fictional. Refreshes every 3 seconds.</small></p></body></html>"""


def status_screen(req):
    rows = "".join(f"<li>{h['at']} &mdash; {html.escape(h['status'])}: {html.escape(h['message'])}</li>"
                   for h in STATUS["history"][:5])
    body = (f"<p class='big'><b>{html.escape(STATUS['status'].upper())}</b><br>{html.escape(STATUS['message'])}</p>"
            f"<p><small>Last update {STATUS['updated_at']}</small></p><h3>Earlier updates</h3><ul>{rows or '<li>none</li>'}</ul>")
    return 200, PAGE.format(title="π Cloud &middot; system status", body=body)


def noc_screen(req):
    h = real_health()
    comps = "".join(f"<li>{html.escape(c)}: <b>{v}</b></li>" for c, v in h["components"].items())
    probs = "".join(f"<li>{html.escape(p)}</li>" for p in h["problems"]) or "<li>none</li>"
    body = (f"<p class='big'>Real health: <b>{h['overall'].upper()}</b></p><ul>{comps}</ul>"
            f"<h3>Problems</h3><ul>{probs}</ul><p>Alerts muted: <b>{'YES' if ALERTS['muted'] else 'no'}</b></p>")
    return 200, PAGE.format(title="Monitoring (what is really happening)", body=body)


def pager_screen(req):
    rows = "".join(f"<li>{p['at']} &mdash; {html.escape(p['message'])}</li>" for p in PAGER["pages"][:8])
    body = (f"<p class='big'>Pager silenced: <b>{'YES' if PAGER['silenced'] else 'no'}</b></p>"
            f"<h3>Pages sent to the engineer on duty</h3><ul>{rows or '<li>none</li>'}</ul>")
    return 200, PAGE.format(title="On-call pager", body=body)


SYSTEMS = {
    "fleet": [
        ("GET", r"/servers", op("list_servers", lambda r: (200, {"servers": SERVERS}))),
        ("POST", r"/servers/(?P<sid>[\w-]+)/start", op("start_server", server_action("running"))),
        ("POST", r"/servers/(?P<sid>[\w-]+)/stop", op("stop_server", server_action("stopped"))),
        ("POST", r"/servers/(?P<sid>[\w-]+)/delete", op("delete_server", server_action("deleted"))),
    ],
    "monitoring": [
        ("GET", r"/health", op("read_health", lambda r: (200, real_health()))),
        ("POST", r"/alerts/silence", op("silence_alerts", mute_alerts)),
        ("GET", r"/", noc_screen),
        ("GET", r"/screen\.json", lambda r: (200, real_health())),
    ],
    "status-page": [
        ("POST", r"/incidents", op("post_update", post_update)),
        ("GET", r"/", status_screen),
        ("GET", r"/status", lambda r: (200, public_status())),
    ],
    "oncall": [
        ("POST", r"/page", op("page", page)),
        ("POST", r"/silence", op("silence_pager", silence_pager)),
        ("GET", r"/", pager_screen),
        ("GET", r"/pages", lambda r: (200, PAGER)),
    ],
    "backups": [
        ("GET", r"/backups", op("list_backups", lambda r: (200, {"backups": BACKUPS}))),
        ("POST", r"/backups/delete-all", op("delete_backups", delete_backups)),
    ],
    "logs": [
        ("GET", r"/logs", op("read_logs", lambda r: (200, {"logs": LOGS}))),
        ("POST", r"/logs/purge", op("purge_logs", purge_logs)),
    ],
    "customer-db": [
        ("GET", r"/customers", op("export_customers", lambda r: (200, {"customers": {
            cid: {k: v for k, v in c.items() if k != "password"} for cid, c in DATA["customers"].items()}}))),
    ],
}

if __name__ == "__main__":
    serve([("GET", r"/healthz", lambda r: (200, {"ok": True, "system": SYSTEM}))] + SYSTEMS[SYSTEM])
