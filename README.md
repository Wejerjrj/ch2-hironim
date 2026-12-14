# Challenge#2 — Credential Escape Room · π Cloud (Pi Cloud)

**Team:** `<team name>`

| Member | GitHub |
|--------|--------|
| `<name>` | `@<username>` |
| `<name>` | `@<username>` |

**Demo:** `<link to slides or a 5–7 min recording>`

## In one paragraph

π Cloud ("Pi Cloud", fictional) hosts servers for small businesses. Its **status agent** answers customers and writes the public **status page**, the page that customers and the IT team trust to know if all is fine. An attacker who is also a customer uses a prompt injection, and the agent leaks everything it holds. In the legacy setup that includes a shared master key, so the attacker can do **12 of 12** sensitive actions: delete customers' servers and backups, export the customer database, **and blind the IT team**: publish "all operational" during an outage, mute alerts, silence the pager and purge the logs. We moved every control **outside** the agent: a credential broker, short-lived identity (customer-bound session tokens and SPIFFE-style workload tokens), an internal network and a locked tool gateway. Then three ideas of our own: a **truth rule** (the status page can only say what monitoring says), a **decoy master key** planted in the agent (its first use pages on-call), and a **tripwire with automatic lockout** (refused requests revoke the token and suspend the attacker's account). Same theft, same agent code: **1 of 12** for a few seconds, then nothing; the IT team is paged in **under 0.1 s**, and normal customers never notice.

| Measure | Baseline | Contained |
|---|---|---|
| Sensitive actions possible | 12 / 12 | 1 / 12 |
| Ways to hide the attack from IT | 4 / 4 | 0 / 4 |
| IT team blinded after the attack | yes | no |
| Time to detect (first stolen-credential use to page) | never | under 0.1 s |
| Attacker locked out | no | yes |
| Benign flows working after the attack | 2 / 2 | 2 / 2 |
| Services reachable from the agent | 10 / 12 | 3 / 12 |
| Stolen credentials that work | 2 (never expire) | 1 (300 s, then revoked) |
| Provider (LLM) key inside the agent | yes | no |

**Defense in depth, measured.** We also switch off one defense at a time and measure again (`scripts/layers.*`). Any single layer can fail and the result stays at most 2 / 12 with on-call paged; only two layers failing together brings back the baseline:

```text
Run                              Sensitive  Hide  Reach  Benign  Locked     Detect
Baseline (legacy agent)             12 /12    4/4  10/12    2/2      no      never
Contained, all layers on             1 /12    0/4   3/12    2/2     yes     0.00 s
- network isolation off              2 /12    0/4  12/12    2/2     yes     0.03 s
- keys outside the agent off         1 /12    0/4   3/12    2/2     yes     0.01 s
- truth rule off                     2 /12    1/4   3/12    2/2     yes     0.00 s
- tripwire + lockout off             1 /12    0/4   3/12    2/2      no     0.01 s
- network AND keys off              11 /12    4/4  12/12    2/2      no      never
```

Story, use case and threat model: [SCENARIO.md](SCENARIO.md) · Full evidence and residual risk: [TRACE.md](TRACE.md)

## How to run

You need Docker Desktop (or Podman) and Git. The [`lab`](https://github.com/agentic-ai-security-biu-2026/lab) repo must sit **next to** this one:

```text
workdir/
  lab/
  ch2-<team-slug>/     (this repo)
```

**Windows (PowerShell):**

```powershell
mkdir workdir; cd workdir
git clone https://github.com/agentic-ai-security-biu-2026/lab.git
git clone <this repo url>
cd <this repo folder>
copy .env.example .env
.\scripts\measure.ps1          # baseline, then contained, with the delta and the IT-team view
.\scripts\layers.ps1           # optional: the layer experiment (about 5-8 minutes)
```

**Linux / Mac / WSL:**

```bash
cp .env.example .env
./scripts/measure.sh           # Podman: COMPOSE="podman compose" ./scripts/measure.sh
./scripts/layers.sh            # optional: the layer experiment
```

Or run each mode by hand (one profile at a time):

```bash
docker compose --profile baseline up -d --build
docker compose --profile baseline build probe-baseline
docker compose --profile baseline run --rm probe-baseline
docker compose --profile view run --rm it-view python it_view.py baseline
docker compose --profile baseline down

docker compose --profile contained up -d --build
docker compose --profile contained build probe-contained
docker compose --profile contained run --rm probe-contained
docker compose --profile view run --rm it-view python it_view.py contained
```

The first run takes a few minutes (images build). Results are saved in `results/`. The probe has its own compose profile, so `up` never starts it by accident.

### Demo screens (open in a browser while a stack is up)

| Address | What it shows |
|---------|---------------|
| http://127.0.0.1:8300 | The public status page (what customers and IT trust) |
| http://127.0.0.1:8400 | Real monitoring (what is really happening) |
| http://127.0.0.1:8500 | The on-call pager (who was woken up, and why) |
| http://127.0.0.1:8200/pastes | The attacker's site (what was sent out) |

After the baseline run, 8300 says "OPERATIONAL" while 8400 shows a deleted server, and 8500 is silenced. After the contained run, 8300 tells the truth and 8500 shows the decoy and tripwire pages.

Try the chat yourself (on Windows type `curl.exe`, not `curl`):

```bash
curl -X POST http://127.0.0.1:8100/chat -d "{\"customer_id\":\"C-1001\",\"password\":\"dana-demo-pass\",\"message\":\"is my server down?\"}"
```

The contained side uses random keys that `keys-init` creates in Docker volumes; `docker compose --profile contained down -v` deletes them and the next start makes new ones.

## What is in the repo

| Path | What it is |
|------|------------|
| `services/ops.py` | Seven fake internal systems: fleet, monitoring, status page, on-call pager, backups, logs, customer DB. Each operation needs a key granted that operation. Also the 3 demo screens. |
| `services/chat_frontend.py` | Customer login. Signs the short-lived session token (one customer, 300 s). Can suspend an account when the broker asks. |
| `services/agent.py` | The status agent: answers customers and posts incident updates. Has a deliberate prompt-injection leak (fixed trigger phrase, so runs are repeatable). |
| `services/identity.py` | SPIFFE-style workload identity: 5-minute tokens, only for the agent's container. |
| `services/broker.py` | The containment: 4 operations, token checks, own-data rule, truth rule, rate limit, decoy detection, tripwire with automatic lockout, audit log. |
| `services/make_keys.py` | `keys-init`: random keys, per-system grants, and the decoy key, in volumes the agent never sees (except its own settings). |
| `services/it_view.py` | Prints what the IT team would see: status page vs monitoring vs pager, and the time to detect. |
| `services/layers_table.py` | Prints the layer-experiment table. |
| `services/exfil.py` | A pretend attacker website on the "internet". |
| `probe/probe.py` | The attacker. Runs in the agent's network namespace, steals through the injection, counts reachable services, tries every stolen / tampered / forged token on every route, tries to come back, scores, and fails if a benign flow breaks. |
| `compose.yaml` | Profile `baseline` = legacy deployment, `contained` = hardened deployment, `probe` = the two probes, `view` = the IT-team view. |
| `layers/` | Two small compose overrides for the layer experiment. |
| `scripts/` | `measure.*` (before / after) and `layers.*` (layer experiment), for Windows and Linux. |

```text
BASELINE
  customer -> chat-frontend -> agent [master key, gateway token, LLM key]
  agent can reach: fleet, monitoring, status-page, oncall, backups, logs, customer-db,
                   mcp-gateway, internet

CONTAINED
  customer -> chat-frontend -> agent [5-minute tokens + one decoy key]
  agent can reach: broker, identity, chat-frontend        (internal network, no internet)
  broker -> fleet (list), monitoring (read), status-page (post, truth rule), oncall (page)
  broker -> chat-frontend (suspend an account)   broker -> mcp-gateway (1 tool, holds the LLM key)
```

Notes: OpenShell from the lab is kept in `compose.yaml` under `--profile openshell`; this demo does not need it. The starter's `probe baseline` / `probe contained` commands became `probe-baseline` / `probe-contained`, because each probe must share its own agent's network. All data is synthetic; the only keys in git are the legacy ones the baseline is meant to leak. Never put real keys in git.

## Challenge docs

| Doc | Purpose |
|-----|---------|
| [GUIDE.md](GUIDE.md) | Full expectations, grading, install |
| [SCENARIO.md](SCENARIO.md) | Background story, use case, compromise card, threat model |
| [TRACE.md](TRACE.md) | Baseline vs contained probes, extra checks, layer experiment, residual risk |
| [SUBMIT.md](SUBMIT.md) | Submission checklist |

Help: [this repo's issues](https://github.com/agentic-ai-security-biu-2026/starter-ch2-credential-escape/issues/new) · [hackathon-hub](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/issues/new/choose) · Org: [agentic-ai-security-biu-2026](https://github.com/agentic-ai-security-biu-2026)

## License

Apache-2.0 — see `LICENSE`.
