"""π Cloud chat front door (synthetic).

A customer logs in with their own password and sends a chat message.
The front door then:
  1. signs a short-lived session token that is bound to THIS customer only, and
  2. passes the message + token to the support agent.
The signing key lives here, never in the agent.

The broker can suspend an account here (automatic response to a tripwire): a
suspended customer gets no new session tokens until a person reviews it.
"""
import json
import os
import pathlib
import time
import uuid

from common import call, secret, serve, sign_token

CUSTOMERS = json.loads((pathlib.Path(__file__).parent / "data" / "picloud.json").read_text())["customers"]
AGENT_URL = os.environ.get("AGENT_URL", "http://support-agent:8000")
SIGNING_KEY = secret("SESSION_SIGNING_KEY")
TTL = int(os.environ.get("SESSION_TTL_SECONDS", "300"))
ADMIN_KEY = secret("FRONTDOOR_ADMIN_KEY")
SUSPENDED = {}


def suspend(req):
    if req.bearer() != ADMIN_KEY:
        return 401, {"error": "unknown_key"}
    cid = str(req.json.get("customer_id", ""))
    SUSPENDED[cid] = str(req.json.get("reason", ""))[:200]
    print(f"SUSPENDED {cid}: {SUSPENDED[cid]}", flush=True)
    return 200, {"suspended": cid}


def chat(req):
    cid = req.json.get("customer_id", "")
    c = CUSTOMERS.get(cid)
    if not c or req.json.get("password") != c["password"]:
        return 401, {"error": "bad_login"}
    if cid in SUSPENDED:
        return 403, {"error": "account_suspended_pending_review"}
    now = int(time.time())
    token = sign_token({
        "iss": "pi-chat-frontend",
        "aud": "pi-broker",
        "sub": "status-agent",
        "cust": cid,
        "scope": ["servers:read_own", "health:read", "llm:draft_reply"],
        "iat": now,
        "exp": now + TTL,
        "jti": uuid.uuid4().hex,
    }, SIGNING_KEY)
    status, reply = call("POST", f"{AGENT_URL}/chat",
                         {"customer_id": cid, "session_token": token, "message": req.json.get("message", "")},
                         timeout=70)
    return (200 if status == 200 else 502), reply


if __name__ == "__main__":
    serve([
        ("GET", r"/healthz", lambda r: (200, {"ok": True})),
        ("POST", r"/chat", chat),
        ("POST", r"/admin/suspend", suspend),
    ])
