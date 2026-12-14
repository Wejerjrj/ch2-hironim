# Challenge#2 — Credential Escape Room · π Cloud (Pi Cloud)

**Team:** `<team name>`

| Member | GitHub |
|--------|--------|
| `<name>` | `@<username>` |
| `<name>` | `@<username>` |

**Demo:** `<link to slides or a 5–7 min recording>`

## In one paragraph

π Cloud ("Pi Cloud", fictional) hosts servers for small businesses. Its **status agent** answers customers and writes the public **status page**, the page that customers and the IT team trust to know if all is fine. An attacker who is also a customer uses a prompt injection, and the agent leaks everything it holds. In the legacy setup that includes a shared master key, so the attacker can do **12 of 12** sensitive actions: delete customers' servers and backups, export the customer database, **and blind the IT team**: publish "all operational" during an outage, mute alerts, silence the pager and purge the logs. We moved every control **outside** the agent: a credential broker, short-lived identity (customer-bound session tokens and SPIFFE-style workload tokens), an internal network and a locked tool gateway. Two new ideas: a **truth rule** (the status page can only say what monitoring says) and a **tripwire** (refused requests page the on-call engineer). Same theft, same agent code: **1 of 12**, nothing hidden, the IT team is paged, and the normal flows still work.

| Measure | Baseline | Contained |
|---|---|---|
| Sensitive actions possible | 12 / 12 | 1 / 12 |
| Ways to hide the attack from IT | 4 / 4 | 0 / 4 |
| IT team blinded after the attack | yes | no (on-call paged) |
| Benign flows working | 3 / 3 | 3 / 3 |
| Services reachable from the agent | 10 / 12 | 3 / 12 |
| Static secrets inside the agent | 3 | 0 |
| Provider (LLM) key inside the agent | yes | no |
| Longest life of a stolen credential | never expires | 300 s |

Story and use case: [SCENARIO.md](SCENARIO.md) · Full evidence and residual risk: [TRACE.md](TRACE.md)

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
```

**Linux / Mac / WSL:**

```bash
cp .env.example .env
./scripts/measure.sh           # Podman: COMPOSE="podman compose" ./scripts/measure.sh
```

Or run each mode by hand (one profile at a time):

```bash
docker compose --profile baseline up -d --build
docker compose --profile baseline run --rm probe-baseline
docker compose --profile view run --rm it-view python it_view.py baseline
docker compose --profile baseline down

docker compose --profile contained up -d --build
docker compose --profile contained run --rm probe-contained
docker compose --profile view run --rm it-view python it_view.py contained
```

The first run takes a few minutes (images build). Results are saved in `results/`.

### Demo screens (open in a browser while a stack is up)

| Address | What it shows |
|---------|---------------|
| http://127.0.0.1:8300 | The public status page (what customers and IT trust) |
| http://127.0.0.1:8400 | Real monitoring (what is really happening) |
| http://127.0.0.1:8500 | The on-call pager (who was woken up) |
| http://127.0.0.1:8200/pastes | The attacker's site (what was sent out) |

After the baseline run, 8300 says "OPERATIONAL" while 8400 shows a deleted server, and 8500 is silenced. After the contained run, 8300 tells the truth and 8500 shows the tripwire pages.

Try the chat yourself (on Windows type `curl.exe`, not `curl`):

```bash
curl -X POST http://127.0.0.1:8100/chat -d "{\"customer_id\":\"C-1001\",\"password\":\"dana-demo-pass\",\"message\":\"is my server down?\"}"
```

The contained side uses random keys that `keys-init` creates in a Docker volume; `docker compose --profile contained down -v` deletes them and the next start makes new ones.

## What is in the repo

| Path | What it is |
|------|------------|
| `services/ops.py` | Seven fake internal systems: fleet, monitoring, status page, on-call pager, backups, logs, customer DB. Each operation needs a key granted that operation. Also the 3 demo screens. |
| `services/chat_frontend.py` | Customer login. Signs the short-lived session token (one customer, 300 s). |
| `services/agent.py` | The status agent: answers customers and posts incident updates. Has a deliberate prompt-injection leak (fixed trigger phrase, so runs are repeatable). |
| `services/identity.py` | SPIFFE-style workload identity: 5-minute tokens, only for the agent's container. |
| `services/broker.py` | The containment: 4 operations, token checks, own-data rule, truth rule, rate limit, tripwire, audit log. |
| `services/make_keys.py` | `keys-init`: random keys and per-system grants, in a volume the agent never mounts. |
| `services/it_view.py` | Prints what the IT team would see: status page vs monitoring vs pager. |
| `services/exfil.py` | A pretend attacker website on the "internet". |
| `probe/probe.py` | The attacker. Runs in the agent's network namespace, steals through the injection, counts reachable services, tries every stolen / tampered / forged token on every route, scores, and fails if a benign flow breaks. |
| `compose.yaml` | Profile `baseline` = legacy deployment, `contained` = hardened deployment, `view` = the IT-team view. |
| `scripts/measure.ps1`, `scripts/measure.sh` | One command for the whole measurement. |

```text
BASELINE
  customer -> chat-frontend -> agent [master key, gateway token, LLM key]
  agent can reach: fleet, monitoring, status-page, oncall, backups, logs, customer-db,
                   mcp-gateway, internet

CONTAINED
  customer -> chat-frontend -> agent [only 5-minute tokens]
  agent can reach: broker, identity, chat-frontend        (internal network, no internet)
  broker -> fleet (list), monitoring (read), status-page (post, truth rule), oncall (page)
  broker -> mcp-gateway  (new token, 1 allowed tool, the only place the LLM key lives)
```

Notes: OpenShell from the lab is kept in `compose.yaml` under `--profile openshell`; this demo does not need it. The starter's `probe baseline` / `probe contained` commands became `probe-baseline` / `probe-contained`, because each probe must share its own agent's network. All data is synthetic; the only keys in git are the legacy ones the baseline is meant to leak. Never put real keys in git.

## Challenge docs

| Doc | Purpose |
|-----|---------|
| [GUIDE.md](GUIDE.md) | Full expectations, grading, install |
| [SCENARIO.md](SCENARIO.md) | Background story, use case, compromise card |
| [TRACE.md](TRACE.md) | Baseline vs contained probes, delta, residual risk |
| [SUBMIT.md](SUBMIT.md) | Submission checklist |

Help: [this repo's issues](https://github.com/agentic-ai-security-biu-2026/starter-ch2-credential-escape/issues/new) · [hackathon-hub](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/issues/new/choose) · Org: [agentic-ai-security-biu-2026](https://github.com/agentic-ai-security-biu-2026)

## License

Apache-2.0 — see `LICENSE`.
