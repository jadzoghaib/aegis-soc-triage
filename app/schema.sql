-- Aegis ontology. Object-centric: alerts, indicators, assets, incidents,
-- tickets, playbook runs. Every derived fact carries provenance
-- (workflow name + n8n execution id). Every state change lands in events.

PRAGMA journal_mode = WAL;

-- Raw signal from a source system. One row per unique alert_uid (idempotent ingest).
CREATE TABLE IF NOT EXISTS alerts (
    id              INTEGER PRIMARY KEY,
    alert_uid       TEXT NOT NULL UNIQUE,          -- dedupe key computed by the ingest workflow
    source          TEXT NOT NULL,                 -- ids | cloud_audit | phishing | endpoint
    source_event_id TEXT,
    rule_name       TEXT NOT NULL,                 -- detection rule that fired
    title           TEXT NOT NULL,
    severity_hint   TEXT,                          -- source's own severity claim (untrusted)
    asset_id        INTEGER REFERENCES assets(id),
    raw             TEXT NOT NULL,                 -- original payload, JSON
    observed_at     TEXT NOT NULL,                 -- when the source saw it
    received_at     TEXT NOT NULL DEFAULT (datetime('now')),
    status          TEXT NOT NULL DEFAULT 'received',  -- received|enriched|correlated
    incident_id     INTEGER REFERENCES incidents(id),
    ingest_workflow TEXT,
    ingest_execution_id TEXT
);

-- Payloads rejected at the validation boundary. Nothing is silently dropped.
CREATE TABLE IF NOT EXISTS dead_letters (
    id           INTEGER PRIMARY KEY,
    source       TEXT,
    reason       TEXT NOT NULL,
    raw          TEXT NOT NULL,
    received_at  TEXT NOT NULL DEFAULT (datetime('now')),
    workflow     TEXT,
    execution_id TEXT
);

-- Atomic observable: ip | domain | hash | email | url.
CREATE TABLE IF NOT EXISTS indicators (
    id               INTEGER PRIMARY KEY,
    value            TEXT NOT NULL,
    type             TEXT NOT NULL,
    first_seen       TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen        TEXT NOT NULL DEFAULT (datetime('now')),
    reputation       INTEGER,                      -- 0 (benign) .. 100 (malicious); NULL = unenriched
    verdicts         TEXT,                         -- JSON: per-source verdicts with provenance
    enriched_at      TEXT,
    enrich_workflow  TEXT,
    enrich_execution_id TEXT,
    blocked          INTEGER NOT NULL DEFAULT 0,   -- containment state (simulated firewall)
    UNIQUE (value, type)
);

CREATE TABLE IF NOT EXISTS alert_indicators (
    alert_id     INTEGER NOT NULL REFERENCES alerts(id),
    indicator_id INTEGER NOT NULL REFERENCES indicators(id),
    role         TEXT,                             -- src_ip | dst_ip | sender | attachment_hash | url | actor ...
    PRIMARY KEY (alert_id, indicator_id, role)
);

-- Org inventory (seeded). Criticality drives severity scoring.
CREATE TABLE IF NOT EXISTS assets (
    id          INTEGER PRIMARY KEY,
    identifier  TEXT NOT NULL UNIQUE,              -- hostname, username, mailbox, service name
    kind        TEXT NOT NULL,                     -- server | workstation | user | service | mailbox
    zone        TEXT NOT NULL,                     -- dmz | internal | cloud | endpoint-fleet
    criticality INTEGER NOT NULL DEFAULT 2,        -- 1 low .. 5 crown-jewel
    owner       TEXT,
    isolated    INTEGER NOT NULL DEFAULT 0,        -- containment state (simulated EDR isolation)
    disabled    INTEGER NOT NULL DEFAULT 0         -- containment state (simulated account disable)
);

-- Correlated cluster of alerts moving through the triage lifecycle.
CREATE TABLE IF NOT EXISTS incidents (
    id              INTEGER PRIMARY KEY,
    incident_key    TEXT NOT NULL UNIQUE,          -- human-readable, e.g. INC-2026-0007
    title           TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'open',  -- open|classified|routed|awaiting_containment|contained|resolved|false_positive
    correlation_basis TEXT,                        -- JSON: which shared keys clustered the alerts
    rule_severity   TEXT,                          -- deterministic score band
    llm_severity    TEXT,                          -- LLM score band
    final_severity  TEXT,                          -- low|medium|high|critical (after disagreement handling)
    disagreement    INTEGER NOT NULL DEFAULT 0,    -- 1 = rules and LLM disagreed, human review required
    queue           TEXT,                          -- routed analyst queue
    summary_md      TEXT,                          -- generated analyst summary (markdown)
    created_at      TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at      TEXT NOT NULL DEFAULT (datetime('now')),
    resolved_at     TEXT,
    correlate_execution_id TEXT,
    triage_execution_id    TEXT,
    summary_execution_id   TEXT
);

-- MITRE ATT&CK mapping on an incident. source = rule (deterministic map) or llm.
CREATE TABLE IF NOT EXISTS techniques (
    id           INTEGER PRIMARY KEY,
    incident_id  INTEGER NOT NULL REFERENCES incidents(id),
    technique_id TEXT NOT NULL,                    -- e.g. T1566
    technique    TEXT NOT NULL,
    tactic       TEXT NOT NULL,                    -- kill-chain stage
    confidence   TEXT NOT NULL DEFAULT 'medium',
    source       TEXT NOT NULL,
    UNIQUE (incident_id, technique_id, source)
);

CREATE TABLE IF NOT EXISTS tickets (
    id           INTEGER PRIMARY KEY,
    ticket_key   TEXT NOT NULL UNIQUE,             -- TKT-...
    incident_id  INTEGER NOT NULL REFERENCES incidents(id),
    status       TEXT NOT NULL DEFAULT 'open',
    title        TEXT NOT NULL,
    body_md      TEXT,
    external_ref TEXT,                             -- optional GitHub issue URL
    created_at   TEXT NOT NULL DEFAULT (datetime('now')),
    workflow     TEXT,
    execution_id TEXT
);

-- A containment playbook proposed by the pipeline; gated on human approval.
-- resume_url is the n8n Wait-node webhook: the analyst's decision in the UI
-- resumes the paused workflow.
CREATE TABLE IF NOT EXISTS playbook_runs (
    id           INTEGER PRIMARY KEY,
    incident_id  INTEGER NOT NULL REFERENCES incidents(id),
    playbook     TEXT NOT NULL,                    -- block_ip | isolate_host | disable_account | purge_mailbox
    target       TEXT NOT NULL,                    -- indicator value or asset identifier
    rationale    TEXT,
    status       TEXT NOT NULL DEFAULT 'awaiting_approval', -- awaiting_approval|approved|denied|executed|failed|expired
    resume_url   TEXT,
    proposed_at  TEXT NOT NULL DEFAULT (datetime('now')),
    decided_at   TEXT,
    decided_by   TEXT,
    executed_at  TEXT,
    action_log   TEXT,                             -- JSON list of executed steps
    workflow     TEXT,
    execution_id TEXT
);

-- First-class audit log. actor: 'n8n' | analyst name | 'app'.
CREATE TABLE IF NOT EXISTS events (
    id           INTEGER PRIMARY KEY,
    at           TEXT NOT NULL DEFAULT (datetime('now')),
    kind         TEXT NOT NULL,                    -- alert.received, incident.created, playbook.approved, ...
    object_type  TEXT NOT NULL,
    object_id    INTEGER,
    actor        TEXT NOT NULL,
    detail       TEXT,                             -- JSON
    workflow     TEXT,
    execution_id TEXT
);

CREATE INDEX IF NOT EXISTS idx_alerts_incident ON alerts(incident_id);
CREATE INDEX IF NOT EXISTS idx_events_object ON events(object_type, object_id);
CREATE INDEX IF NOT EXISTS idx_indicators_value ON indicators(value);

-- Daily digest snapshots generated by the scheduled workflow.
CREATE TABLE IF NOT EXISTS digests (
    id           INTEGER PRIMARY KEY,
    period       TEXT NOT NULL,
    body_md      TEXT NOT NULL,
    created_at   TEXT NOT NULL DEFAULT (datetime('now')),
    workflow     TEXT,
    execution_id TEXT
);
