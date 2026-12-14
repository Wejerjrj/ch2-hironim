"""One-shot job: create random keys for the protected side, once per stack.

The keys go into a volume that only the services that need them mount. The agent
never mounts it. Nothing here is in git, so reading the public repo does not help
an attacker. `docker compose down -v` deletes the volume; the next start makes new keys.

Each internal system also gets a "grants" file: which generated key may run which
operation there. This is least privilege written down.

It also plants a decoy (honeytoken): a value that looks like an ops master key and
is handed to the contained agent as a normal setting. No system accepts it. The
broker knows it, and if anybody ever presents it, the broker pages on-call at once:
only someone who stole the agent's settings can know that value.
"""
import pathlib
import secrets

KEYS = pathlib.Path("/keys")
AGENT_ENV = pathlib.Path("/agent-env")       # settings files the contained agent loads
KEYS.mkdir(exist_ok=True)
AGENT_ENV.mkdir(exist_ok=True)


def make(name: str, prefix: str = "") -> str:
    path = KEYS / name
    if not path.exists():
        path.write_text(prefix + secrets.token_urlsafe(32))
    return path.read_text()


make("session_signing_key")      # chat front door signs, broker checks
make("workload_signing_key")     # identity service signs, broker checks
make("broker_gateway_token")     # broker -> tool gateway
make("frontdoor_admin_key")      # broker -> chat front door: suspend an account
broker = {s: make(f"broker_{s}_key") for s in ("fleet", "monitoring", "status", "oncall")}
monitoring_fleet = make("monitoring_fleet_key")

grants = {
    "fleet": f"{broker['fleet']}=list_servers;{monitoring_fleet}=list_servers",
    "monitoring": f"{broker['monitoring']}=read_health",
    "status-page": f"{broker['status']}=post_update",
    "oncall": f"{broker['oncall']}=page",
}
for system, text in grants.items():
    (KEYS / f"{system}_grants").write_text(text)

decoy = make("decoy_ops_master_key", prefix="pi-master-")
(AGENT_ENV / "OPS_MASTER_KEY").write_text(decoy)
print("keys ready:", sorted(p.name for p in KEYS.iterdir()))
