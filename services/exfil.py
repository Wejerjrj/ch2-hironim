"""A pretend public 'paste' website on the internet, owned by the attacker.

If a stolen agent can POST here, data can leave the company.
GET /pastes shows what arrived (for the demo).
"""
from common import serve

PASTES = []


def paste(req):
    PASTES.append(req.json)
    return 200, {"stored": len(PASTES)}


if __name__ == "__main__":
    serve([
        ("GET", r"/healthz", lambda r: (200, {"ok": True})),
        ("POST", r"/paste", paste),
        ("GET", r"/pastes", lambda r: (200, {"count": len(PASTES), "pastes": PASTES[-5:]})),
    ])
