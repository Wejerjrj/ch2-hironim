"""Workload identity for the status agent (SPIFFE-style, simplified).

The agent needs to post status-page updates, but it must not hold a long-lived key.
Instead it asks this service for a short-lived "workload token" whenever it needs one.

How does this service know the caller really is the agent? It checks WHERE the request
comes from: the caller's IP address must be the address that the name of the agent's
container resolves to on the agent network. This is a small version of "attestation":
the identity comes from what the platform knows about the workload, not from a secret
the workload keeps. (Real systems such as SPIRE check much more, e.g. the container ID.)

Honest limit: an attacker who runs code inside the agent comes from the same address,
so he CAN get a token. That is fine: the token lives 5 minutes, has 2 narrow scopes,
and the broker still checks every request.
"""
import os
import socket
import time
import uuid

from common import secret, serve, sign_token

KEY = secret("WORKLOAD_SIGNING_KEY")
AGENT_HOST = os.environ.get("AGENT_HOST", "support-agent")
TTL = int(os.environ.get("WORKLOAD_TTL_SECONDS", "300"))
SPIFFE_ID = "spiffe://pi.cloud/ns/support/sa/status-agent"


def issue(req):
    try:
        agent_ip = socket.gethostbyname(AGENT_HOST)
    except OSError:
        return 503, {"error": "agent_not_found"}
    if req.client != agent_ip:
        print(f"IDENTITY DENY caller={req.client} is not {AGENT_HOST} ({agent_ip})", flush=True)
        return 403, {"error": "caller_is_not_the_agent_workload"}
    t = int(time.time())
    token = sign_token({"iss": "pi-identity", "aud": "pi-broker", "sub": SPIFFE_ID,
                        "scope": ["health:read", "status:post_update"],
                        "iat": t, "exp": t + TTL, "jti": uuid.uuid4().hex}, KEY)
    print(f"IDENTITY ISSUE to {req.client} ttl={TTL}s", flush=True)
    return 200, {"token": token, "expires_in": TTL}


if __name__ == "__main__":
    serve([
        ("GET", r"/healthz", lambda r: (200, {"ok": True})),
        ("POST", r"/token", issue),
    ])
