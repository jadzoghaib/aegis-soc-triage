# Aegis — SOC Alert Triage Copilot

**A security operations triage system where the entire pipeline is an inspectable n8n workflow layer — and the product knows it.** Alerts from four heterogeneous sources flow through ingestion, threat-intel enrichment, incident correlation, dual-classifier severity triage, queue routing, and human-gated containment. Every derived fact in the UI — a verdict, a severity, a summary, a blocked IP — links to the exact n8n execution that produced it.

> **🔗 Live demo: [aegis-soc-triage.streamlit.app](https://aegis-soc-triage-ev2stjrshlc4r9r8pwajlq.streamlit.app/)** — the full stack (UI + FastAPI + SQLite) running as one Streamlit app.
>
> **📕 Threat manual: [jadzoghaib.github.io/aegis-soc-triage](https://jadzoghaib.github.io/aegis-soc-triage/)** — every technique the demo injects, each with an interactive architecture diagram: click a machine or a connection to see what runs there and what crosses the wire.

```
  IDS ─┐
Cloud ─┤   n8n: ingest ──► enrich ──► correlate ──► triage ──► route ─► ticket
Phish ─┤   (webhook,      (VT/Abuse   (attach/      (rules +   (queue    │
  EDR ─┘    normalize,     IPDB/OTX +  create/       LLM, dis-  policy)   ▼
            validate,      offline     noise)        agreement        containment
            dedupe)        fallback)                 flag)            (Wait node —
                                                                      analyst must
              Aegis app (FastAPI + SQLite) ◄──────────────────────── approve in UI)
              ontology · audit log · lineage panel · control surface
```

## Why this is not "an app that uses n8n"

The division of labor is the design:

| Layer | Owns | Where |
|---|---|---|
| **n8n** | Every pipeline decision: validation, enrichment fan-out, correlation policy, severity scoring, routing rules, containment proposals | 6 composable workflows, visible on the canvas |
| **Aegis app** | The ontology (alerts → indicators → incidents → assets → playbooks), the audit log, and the *governed actions* an analyst may take | FastAPI + SQLite system of record |
| **The seam** | Bidirectional, first-class product feature | see below |

Three integration patterns most portfolio projects never show:

1. **Human-in-the-loop resume.** Containment playbooks pause on an n8n `Wait` node. The *Approve* button in the Aegis UI POSTs the analyst's decision to the execution's resume URL — the paused workflow wakes up and executes (or skips) the action. n8n's execution state machine is the approval mechanism.
2. **Execution lineage as UI.** Every callback from n8n carries `workflow` + `$execution.id`. The incident page renders a lineage panel — ingest, enrichment, correlation, triage, containment — each row deep-linking to the n8n execution view, with live status fetched through the n8n public API.
3. **Honest degradation with provenance.** Threat-intel enrichment tries VirusTotal / AbuseIPDB / OTX if keys exist and *always* consults a bundled offline intel pack; each verdict is stored with its source, so the UI shows exactly which intelligence said what — `virustotal ⚠` and `offline-pack ⚠` are different claims.

## The pipeline, workflow by workflow

| Workflow | Trigger | What it demonstrates |
|---|---|---|
| `aegis/ingest-alert` | Webhook `aegis-ingest?source=…` | Per-source normalization (4 payload shapes), boundary validation with a **dead-letter route**, **idempotent dedupe** on redelivery, sub-workflow composition |
| `aegis/enrich-indicator` | Called by parent | **24h cache short-circuit**, dynamic multi-provider fan-out (only providers with keys), retry + continue-on-fail per provider, offline fallback with honest provenance |
| `aegis/correlate` | Called by parent | Correlation policy on the canvas: attach by shared indicator → attach by shared asset → create — or **stay a standalone alert** (not everything is an incident) |
| `aegis/triage-incident` | Called by parent | **Two independent classifiers** (deterministic rules + Groq LLM); disagreement ≥2 bands flags a *severity dispute* and routes to senior review; final severity takes the safer (higher) band |
| `aegis/containment` | Called by triage (fire-and-forget) | Playbook proposals (block IP / isolate host / disable account / purge mailbox), **`Wait`-node approval gate with 12h timeout → expired**, per-action execute/fail/deny reporting |
| `aegis/daily-digest` | Schedule 07:00 **+ on-demand webhook** | Multi-trigger pattern; scheduled aggregation writing a markdown digest back into the product |

Full specs with failure branches and test cases: [docs/workflows.md](docs/workflows.md) · Ontology: [docs/ontology.md](docs/ontology.md) · Lifecycle: [docs/process-map.md](docs/process-map.md)

## What the demo actually injects

The *Inject* button in either UI replays a scripted scenario — a batch of alert payloads POSTed to the
n8n ingest webhook, exactly as a real IDS, EDR, cloud audit trail or phishing-report button would send
them. Nothing executes: the payloads are JSON descriptions of activity, and containment writes state
against a simulated firewall, EDR and identity provider.

Fourteen techniques appear across the four scenarios, spanning the kill chain from reconnaissance to
exfiltration. Each one is documented in the **[threat manual](https://jadzoghaib.github.io/aegis-soc-triage/threat-manual.html)**:
what the technique is, how it works at the code and network level, what the payload looks like, why
Aegis scores it the way it does, and what would make it a false positive — plus an interactive
architecture diagram where selecting a machine or a connection reveals the code running there or the
traffic crossing it.

The manual ships **inside the app**, not just alongside it (`docs/threat-manual.html`, a single
self-contained page). Switch to it from the sidebar, or open an incident and hit **Threat manual ↗**
next to its alerts table — that deep-links to the exact rule that fired, so the alert in the queue and
the explanation of how the technique works are one click apart. The same page is published on GitHub
Pages, and reads `#RULE_NAME` from the URL, so [.../threat-manual.html#S3_EXFIL_EXTERNAL](https://jadzoghaib.github.io/aegis-soc-triage/threat-manual.html#S3_EXFIL_EXTERNAL)
opens straight on that technique.

> Demo data is inert by design: addresses come from the RFC 5737 documentation ranges, domains use the
> reserved `.example` TLD, and the only file hash is the EICAR test string. Attacker techniques are
> described as mechanism, not as working exploit code.

## Quick start

Prereqs: Python 3.11+ with [uv](https://docs.astral.sh/uv/), Docker.

```bash
# 1. configure FIRST — docker compose reads .env to inject AEGIS_API_TOKEN and
#    GROQ_API_KEY into the container. Starting n8n before .env exists gives the
#    container the placeholder token, and every n8n->app callback then 401s.
cp .env.example .env
#    set AEGIS_API_TOKEN to your own secret, not the example (the app and n8n must agree).

# 2. n8n (local Docker, image pinned to the validated version)
docker compose up -d
#    open http://localhost:5678, finish owner setup, then create an API key
#    (Settings -> n8n API) and paste it into .env as N8N_API_KEY.
#    NOTE: after editing .env, re-inject it:  docker compose up -d --force-recreate

# 3. import + activate the six workflows (idempotent — safe to re-run)
uv sync
uv run python scripts/bootstrap_n8n.py

# 4. run the app — pick a UI (both can run at once, against the same data)

# Option A — classic UI (vanilla JS, served by FastAPI)
uv run aegis               # http://localhost:8100

# Option B — Streamlit UI (self-contained: mounts the API in-process)
uv sync --extra ui         # one-time: install the Streamlit extra
uv run aegis-ui            # http://localhost:8501 — no backend needed
```

> Option B runs the **whole stack in one process**: the FastAPI system of record
> is mounted in-process, so there is no second server and no port to coordinate.
> To point it at a *running* backend instead, set `AEGIS_API_BASE=http://localhost:8100`.

### Two analyst surfaces, one system of record

The FastAPI app owns the ontology and the governed actions; the UIs are clients
of it. Two ship in the repo — **run either, or both at once against the same
SQLite state.**

| | **Option A — Classic** | **Option B — Streamlit** |
|---|---|---|
| Start | `uv run aegis` | `uv sync --extra ui` → `uv run aegis-ui` |
| URL | http://localhost:8100 | http://localhost:8501 |
| Stack | vanilla JS, served by FastAPI | Streamlit + FastAPI mounted in-process |
| Needs a separate backend? | it **is** the backend | **no** (or set `AEGIS_API_BASE` to use one) |
| Live updates | per-region JS polling | per-pane `st.fragment(run_every=…)` |
| Deployable as one app | no — server + static assets | **yes** — see below |

### Deploy the whole thing to Streamlit Community Cloud

Because Option B mounts FastAPI in-process, the repo deploys as a **single app —
front end and backend together**, with no separate service and no external
database:

1. Point Streamlit Community Cloud at this repo, main file **`streamlit_app/aegis_cockpit.py`**.
2. That's it. Dependencies come from `requirements.txt`; on first boot the app
   seeds its SQLite from the committed `data/demo_seed.db` snapshot (real
   incidents produced by the n8n pipeline), so the cockpit is populated
   immediately rather than showing an empty state.

Two honest caveats for the hosted demo:

- **n8n is a separate service by design**, so the ops panel shows *n8n offline*
  and scenario injection is inert on the hosted copy — the incidents on display
  are the ones the pipeline really produced, captured in the snapshot. Run
  locally with `docker compose up -d` to exercise the live pipeline.
- Streamlit Cloud's filesystem is ephemeral: analyst actions work in-session but
  reset when the container restarts, which is the right behaviour for a demo.

Both render the same mission-control layout — stats bar, incident queue, ATT&CK
kill chain, correlation graph, containment approvals, pipeline lineage, and the
live Alerts / n8n Ops / Audit / Rejects / Digests rail.

The Streamlit UI (`streamlit_app/aegis_cockpit.py`) reads and writes **only** through the
FastAPI endpoints (default `AEGIS_API_BASE=http://localhost:8100`), so SQLite
stays single-owner. It auto-refreshes each pane independently (sidebar slider:
3 / 5 / 10 / 15 s or paused), so a refresh never repaints the whole page. Start
`aegis` first, then `aegis-ui` in a second terminal.

### Demo in 90 seconds

Works on either surface — **http://localhost:8100** (classic) or
**http://localhost:8501** (Streamlit); the controls are the same.

1. Open the UI, pick `ransomware_precursor`, and click **Inject scenario**.
2. Six raw alerts (Suricata + EDR shapes) hit the n8n webhook over ~10s. Watch the incident assemble in the queue — enrichment verdicts, ATT&CK kill chain, severity, queue routing, analyst summary.
3. The incident goes `awaiting_containment` — open it, review the proposed playbooks (`block_ip 203.0.113.66`, `isolate_host ws-emea-207`…), click **Approve** on one. The toast confirms *n8n workflow resumed* — the paused execution continues, "executes" the action against the simulated enforcement surface, and the indicator flips to `blocked`.
4. Check the **Pipeline lineage** section: every stage links into the n8n editor's execution view.
5. Fire `noise_and_edges` to see the boundary work: a malformed payload lands in **Rejects** (dead-letter), a redelivered alert is deduped (`alert.duplicate_delivery` in the audit log), and a benign scan stays a standalone alert instead of becoming an incident.

Scenario payloads use RFC 5737 documentation IPs and the EICAR test hash — nothing real is targeted.

## Threat-intel keys (optional, free)

Without keys, enrichment runs on the offline intel pack. With keys, live verdicts appear alongside it:

| Provider | Free tier | Get a key | `.env` variable |
|---|---|---|---|
| VirusTotal | 4 req/min | virustotal.com → profile → API key | `VIRUSTOTAL_API_KEY` |
| AbuseIPDB | 1 000 req/day | abuseipdb.com/account/api | `ABUSEIPDB_API_KEY` |
| AlienVault OTX | free | otx.alienvault.com → settings | `OTX_API_KEY` |

Keys live only in `.env` / container env — never in workflow JSON. The LLM steps (severity second opinion, analyst summary) use `GROQ_API_KEY` and degrade to deterministic templates without it.

## Reproducing everything from zero

Written for the case where the local checkout and **all Docker state are gone**.

```bash
# 0. (optional) wipe every trace of this project's Docker state
docker compose down -v                  # container + named volume
docker rmi n8nio/n8n:2.32.7             # the pinned image

# 1. the code
git clone https://github.com/jadzoghaib/aegis-soc-triage.git
cd aegis-soc-triage

# 2. secrets FIRST — compose bakes these into the container at create time.
#    Starting n8n before .env exists gives it the placeholder token, and every
#    n8n->app callback then 401s.
cp .env.example .env
#    set AEGIS_API_TOKEN (any shared secret); GROQ_API_KEY optional

# 3. n8n (image pinned; docker pulls it automatically)
docker compose up -d
#    http://localhost:5678 -> owner setup -> Settings -> n8n API -> create key
#    -> paste into .env as N8N_API_KEY
docker compose up -d --force-recreate   # re-inject the edited .env

# 4. workflows + app
uv sync
uv run python scripts/bootstrap_n8n.py  # imports + activates the 6 workflows
uv run aegis                            # http://localhost:8100
```

Sanity checks, each isolating a different failure:

```bash
docker ps                                  # aegis-n8n running?
curl http://localhost:5678/healthz         # n8n up?
curl http://localhost:8100/api/stats       # app up?
docker exec aegis-n8n sh -c 'echo $AEGIS_API_TOKEN'   # matches .env?
```

Then click **Inject scenario** in the UI — alerts should appear within seconds.

| Symptom | Cause | Fix |
|---|---|---|
| n8n→app calls 401 | container holds the placeholder token (`.env` written after `up`) | `docker compose up -d --force-recreate` |
| *access to env vars denied* in expressions | `N8N_BLOCK_ENV_ACCESS_IN_NODE` not false | already set in `docker-compose.yml`; recreate the container |
| n8n can't reach the app on Windows | `localhost` resolves to IPv6 in the container | compose uses `host.docker.internal`; leave `AEGIS_BASE_URL` alone |
| Parent workflow won't activate | sub-workflows must be published first | re-run `bootstrap_n8n.py` (it activates leaves before parents) |
| Webhook returns 404 | dynamic `:param` paths don't register | paths are static + `?source=`; re-run the bootstrap |

## Tests and limits

```bash
uv run --extra dev pytest        # the app: approvals, duplicates, threat intel refresh
node --test tests/workflows.test.mjs   # the code inside the n8n workflows
```

- The analyst screen has no login. Run it on your own machine or behind something that has one.
- After changing a file in `n8n/workflows/`, run `scripts/bootstrap_n8n.py` again to update n8n.

## Stack

FastAPI · SQLite (WAL) · vanilla JS mission-control UI + Streamlit surface · n8n (self-hosted, Docker) · Groq Llama-3.3-70b · VirusTotal / AbuseIPDB / OTX APIs
