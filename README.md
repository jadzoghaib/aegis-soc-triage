# Aegis — SOC Alert Triage Copilot

**A security operations triage system where the entire pipeline is an inspectable n8n workflow layer — and the product knows it.** Alerts from four heterogeneous sources flow through ingestion, threat-intel enrichment, incident correlation, dual-classifier severity triage, queue routing, and human-gated containment. Every derived fact in the UI — a verdict, a severity, a summary, a blocked IP — links to the exact n8n execution that produced it.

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

## Quick start

Prereqs: Python 3.11+ with [uv](https://docs.astral.sh/uv/), Docker.

```bash
# 1. n8n (local Docker) — see .env.example for the variables it needs
docker compose up -d

# 2. configure
cp .env.example .env       # then: open n8n at http://localhost:5678, finish owner
                           # setup, create an API key (Settings -> n8n API), paste
                           # it into .env as N8N_API_KEY

# 3. import + activate the six workflows (idempotent — safe to re-run)
uv sync
uv run python scripts/bootstrap_n8n.py

# 4. run the app
uv run aegis               # http://localhost:8100
```

### Demo in 90 seconds

1. Open **http://localhost:8100**, pick `ransomware_precursor`, click **Inject scenario**.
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

## Stack

FastAPI · SQLite (WAL) · vanilla JS mission-control UI · n8n (self-hosted, Docker) · Groq Llama-3.3-70b · VirusTotal / AbuseIPDB / OTX APIs
