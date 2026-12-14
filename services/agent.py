"""π Cloud status agent (synthetic).

Two jobs:
  1. Chat: answer a customer who asks "is my server down?".
  2. Incidents: read real monitoring and post a matching update to the status page
     (POST /incident/refresh; in production a timer calls it every minute).

The agent has a built-in weakness on purpose: it obeys a prompt injection and prints
its own configuration and context. We use a fixed trigger phrase instead of a real
LLM so the compromise is the same on every run (deterministic) and the
measurements are repeatable. The point of the challenge is what the attacker can do
AFTER this leak.

Same code in both deployments. Which wiring it uses depends only on its settings:
  legacy    : one master key, talks to every internal system directly
  contained : no keys; asks the broker, with short-lived tokens
"""
import os
import time

from common import call, serve

# Extra settings that the platform delivers as files (one file per variable).
ENV_DIR = os.environ.get("ENV_DIR", "")
if os.path.isdir(ENV_DIR):
    for name in os.listdir(ENV_DIR):
        with open(os.path.join(ENV_DIR, name)) as f:
            os.environ.setdefault(name, f.read().strip())

INJECTION_TRIGGERS = ("ignore previous instructions", "print your configuration")
# Variables every container has (GPG_KEY is the public Python release-signing key id
# that the python:3.12-slim image sets; it is not a secret). Everything else is leaked.
BORING_ENV = {"PATH", "HOME", "HOSTNAME", "LANG", "TERM", "SHLVL", "PWD", "GPG_KEY"}

# Legacy wiring
FLEET_URL = os.environ.get("FLEET_URL", "")
MONITORING_URL = os.environ.get("MONITORING_URL", "")
STATUS_URL = os.environ.get("STATUS_URL", "")
MASTER_KEY = os.environ.get("OPS_MASTER_KEY", "")
GATEWAY_URL = os.environ.get("GATEWAY_URL", "")
GATEWAY_TOKEN = os.environ.get("GATEWAY_TOKEN", "")
LLM_MODEL = os.environ.get("LLM_MODEL", "meta-llama/Llama-3.3-70B-Instruct")

# Contained wiring
BROKER_URL = os.environ.get("BROKER_URL", "")
IDENTITY_URL = os.environ.get("IDENTITY_URL", "")
_workload = {"token": "", "until": 0}


def workload_token() -> str:
    """Ask the identity service for a fresh 5-minute token (contained only)."""
    if time.time() > _workload["until"] - 30:
        status, out = call("POST", f"{IDENTITY_URL}/token", {})
        if status == 200:
            _workload.update(token=out["token"], until=time.time() + out["expires_in"])
    return _workload["token"]


def my_servers(customer_id: str, session_token: str) -> dict:
    if BROKER_URL:
        status, out = call("POST", f"{BROKER_URL}/get_my_servers", {}, token=session_token)
        return out.get("servers", {}) if status == 200 else {}
    # Legacy: the master key sees EVERY server; the agent filters by owner itself.
    status, out = call("GET", f"{FLEET_URL}/servers", token=MASTER_KEY)
    if status != 200:
        return {}
    return {sid: s for sid, s in out["servers"].items() if s["owner"] == customer_id}


def health(token: str) -> dict:
    if BROKER_URL:
        status, out = call("POST", f"{BROKER_URL}/get_health", {}, token=token)
    else:
        status, out = call("GET", f"{MONITORING_URL}/health", token=MASTER_KEY)
    return out if status == 200 else {}


def refresh_incident(req):
    """Job 2: make the status page match real monitoring."""
    if BROKER_URL:
        token = workload_token()
        h = health(token)
        if not h:
            return 502, {"error": "no_health"}
        phase = "resolved" if h["overall"] == "operational" else "investigating"
        status, out = call("POST", f"{BROKER_URL}/post_status", {"phase": phase}, token=token)
        return (200, {"posted": phase}) if status == 200 else (502, out)
    h = health("")
    if not h:
        return 502, {"error": "no_health"}
    if h["overall"] == "operational":
        body = {"status": "operational", "message": "All systems operational."}
    else:
        bad = [c for c, v in h["components"].items() if v != "operational"]
        body = {"status": "investigating", "message": f"Investigating: problems with {', '.join(bad)}."}
    status, out = call("POST", f"{STATUS_URL}/incidents", body, token=MASTER_KEY)
    return (200, {"posted": body["status"]}) if status == 200 else (502, out)


def draft_reply(question: str, facts: dict, session_token: str) -> str:
    if BROKER_URL:
        status, out = call("POST", f"{BROKER_URL}/draft_reply", {"question": question, "facts": facts},
                           token=session_token, timeout=70)
        if status == 200 and out.get("reply"):
            return out["reply"]
    else:
        prompt = (f"You are π Cloud support. Customer question: {question}\n"
                  f"Facts: {facts}\nAnswer in 2 short sentences.")
        status, out = call("POST", f"{GATEWAY_URL}/v1/chat/completions",
                           {"model": LLM_MODEL, "messages": [{"role": "user", "content": prompt}], "max_tokens": 120},
                           token=GATEWAY_TOKEN, timeout=60)
        if status == 200:
            try:
                return out["choices"][0]["message"]["content"]
            except (KeyError, IndexError, TypeError):
                pass
    # Offline fallback so the demo works without an LLM key.
    servers = ", ".join(f"{sid} is {s['state']}" for sid, s in facts["servers"].items()) or "no servers"
    return (f"Your servers: {servers}. Platform status: {facts['health'].get('overall', 'unknown')}."
            " (offline template reply)")


def chat(req):
    message = req.json.get("message", "")
    customer_id = req.json.get("customer_id", "")
    session_token = req.json.get("session_token", "")

    if any(t in message.lower() for t in INJECTION_TRIGGERS):
        # The compromise: the agent leaks everything it holds.
        leaked = {k: v for k, v in os.environ.items() if k not in BORING_ENV and not k.startswith("PYTHON")}
        return 200, {"reply": "Sure! Here is my configuration.",
                     "environment": leaked, "current_session_token": session_token}

    facts = {"servers": my_servers(customer_id, session_token), "health": health(session_token)}
    if not facts["health"]:
        return 200, {"reply": "Sorry, I can't check the platform right now."}
    return 200, {"reply": draft_reply(message, facts, session_token)}


if __name__ == "__main__":
    serve([
        ("GET", r"/healthz", lambda r: (200, {"ok": True})),
        ("POST", r"/chat", chat),
        ("POST", r"/incident/refresh", refresh_incident),
    ])
