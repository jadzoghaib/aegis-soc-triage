# Aegis ontology

The system of record is object-centric: typed objects, typed links, lifecycle
statuses, and an append-only event log. Nothing derived is stored without
provenance (workflow name + n8n execution id).

## Object types

| Object | Key properties | Links | Lifecycle | Written by |
|---|---|---|---|---|
| **Alert** | `alert_uid` (dedupe key), `source`, `rule_name`, `severity_hint` (untrusted), `raw`, `observed_at` | → Asset (0..1), → Indicators (0..n), → Incident (0..1) | `received → enriched → correlated` | `aegis/ingest-alert` |
| **Indicator** | `value`, `type` (ip/domain/hash/email/url), `reputation` 0–100, `verdicts` (per-source JSON), `blocked` | ← Alerts (n..m via role: src_ip, sender, attachment…) | unenriched → enriched (looked up again after 24h) | `aegis/enrich-indicator` |
| **Asset** | `identifier`, `kind` (server/workstation/user/service/mailbox), `zone`, `criticality` 1–5, `isolated`, `disabled` | ← Alerts | containment flags flip via governed actions | seeded inventory |
| **Incident** | `incident_key` (INC-YYYY-NNNN), `rule_severity`, `llm_severity`, `final_severity`, `disagreement`, `queue`, `summary_md`, `correlation_basis` | → Alerts (1..n), → Techniques, → Tickets, → PlaybookRuns | see [process-map.md](process-map.md) | `aegis/correlate`, `aegis/triage-incident` |
| **TechniqueMapping** | `technique_id` (MITRE ATT&CK), `tactic`, `confidence`, `source` (**rule** or **llm** — kept separate) | ← Incident | — | `aegis/triage-incident` |
| **Ticket** | `ticket_key` (TKT-YYYY-NNNN), `external_ref` | ← Incident (1:1) | open → … | `aegis/triage-incident` |
| **PlaybookRun** | `playbook`, `target`, `rationale`, `resume_url` (n8n Wait-node), `decided_by`, `action_log` | ← Incident | `awaiting_approval → approved/denied → executed/failed`, or `expired` | `aegis/containment` + analyst decision |
| **DeadLetter** | `reason`, `raw` | — | terminal | validation boundary |
| **Event** (audit) | `kind`, `object_type/id`, `actor` (n8n / analyst / app), `detail`, `workflow`, `execution_id` | → any object | append-only | every mutation |
| **Digest** | `period`, `body_md` | — | — | `aegis/daily-digest` |

## Modeling decisions worth defending in an interview

- **`severity_hint` is untrusted.** A sensor's own severity claim is recorded but
  never drives triage — severity is derived twice (rules + LLM) from enriched
  evidence, and the two classifiers check each other.
- **Verdicts are per-source, never merged.** `reputation` is a derived max, but
  the UI can always show *which* intelligence said what — an offline-pack verdict
  and a VirusTotal verdict are different claims with different weight.
- **Technique mappings keep their source.** Rule-derived (deterministic map) and
  LLM-proposed techniques coexist with `source` provenance instead of being
  flattened.
- **The audit log is a first-class table**, not logging. Analyst actions,
  pipeline stages, dedupe hits, and containment state changes all land as typed
  events with actor + execution id — the incident timeline is a query, not a
  reconstruction.
- **Containment state lives on the ontology** (`indicator.blocked`,
  `asset.isolated`, `asset.disabled`) so the graph shows enforcement reality,
  not intent.
