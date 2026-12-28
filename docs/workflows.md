# Workflow specs

Format per the discipline: trigger contract, happy path, validation branches,
failure branches, human gates, credentials, idempotency, test cases.

---

## aegis/ingest-alert

- **Trigger** — `POST /webhook/aegis-ingest?source=<source>`, source ∈ {ids, cloud_audit, phishing, endpoint} (static path — n8n's production router does not match `:param` segments). Responds 200 immediately (`onReceived`); processing is async.
- **Happy path** — Normalize + validate by source → Register alert in Aegis → dedupe check → fan out new indicators → `aegis/enrich-indicator` (waits) → `aegis/correlate`.
- **Validation branch** — missing required fields per source shape, or unknown `:source` → **Dead-letter the reject** (`POST /api/dead-letters` with reason). Nothing is dropped silently.
- **Failure branches** — app callbacks retry 3× with 2s spacing; if the app is down after retries the execution fails visibly in n8n (the sensor's redelivery is the retry contract, and redelivery is safe — see idempotency).
- **Credentials** — shared secret `X-Aegis-Token` from container env; no credentials in workflow JSON.
- **Idempotency** — `alert_uid = source:source_event_id` (fallback: content hash). Redelivery returns `duplicate=true` → *Skip duplicate* branch.
- **Test cases** — malformed payload → dead letter; duplicate delivery → dedupe; private-range IPs excluded from indicators; unknown source → dead letter.

## aegis/enrich-indicator (sub-workflow)

- **Input** — items `{value, type, alert_id}`.
- **Happy path** — loop one indicator at a time → cache check (`fresh` = verdicts <24h) → build provider plan (only providers with keys; offline pack always appended) → generic HTTP call per provider → parse per-provider verdicts → store with provenance.
- **Failure branches** — each provider call: retry 2× then `continueRegularOutput` — a dead provider contributes no verdict; the offline pack keeps enrichment non-empty. Store retries 3×.
- **Idempotency** — enrichment upserts on (value, type); cache short-circuit makes re-runs cheap.
- **Test cases** — zero API keys (offline-only verdicts); VT rate-limited (429 → retry → skip); cache hit skips all calls; URL indicator (VT base64url id).

## aegis/correlate (sub-workflow)

- **Input** — `{alert_id}`.
- **Policy (in one Code node, on the canvas)** — attach to open incident sharing an indicator → attach on same asset → else create — but only if the alert *warrants* an incident (indicator reputation ≥50, high-signal rule, or source-claimed high severity). Else: standalone alert, explicitly.
- **Failure branches** — context fetch / attach / create retry 3×.
- **Idempotency** — candidate window is open incidents <24h; re-running attaches to the same incident rather than duplicating.
- **Test cases** — shared-indicator attach; same-asset attach; benign scan → noise; second scenario run within 24h attaches instead of creating.

## aegis/triage-incident (sub-workflow)

- **Input** — `{incident_id}`. Re-runs on every attached alert (re-triage with new evidence).
- **Happy path** — fetch triage context → deterministic severity (weighted: intel reputation ×0.35, asset criticality, breadth, tactic weights) → LLM second opinion (Groq, JSON-mode) → reconcile (disagreement ≥2 bands → flag + senior-review; final = higher band) → store classification → routing policy → summary (LLM, template fallback) → high/critical: ticket + fire `aegis/containment` (no wait — it may pause for hours on approval).
- **Failure branches** — Groq calls retry 2× then `continueRegularOutput` → rules-only triage / template summary. All app callbacks retry 3×.
- **Human gate** — severity disputes route to `senior-review` (visible flag, non-blocking).
- **Test cases** — no Groq key (deterministic only, `llm_severity=null`); LLM returns invalid JSON (caught, rules-only); disagreement flag on bands ≥2 apart; ticket only on high/critical; re-triage after attach updates severity.

## aegis/containment (sub-workflow)

- **Input** — `{incident_id}`.
- **Happy path** — fetch incident graph → propose actions (hot IPs → block_ip; compromised endpoints → isolate_host; phished mailboxes → purge_mailbox; credential-attacked users → disable_account), skipping already-proposed pairs → per action: create PlaybookRun with `$execution.resumeUrl` → **Wait (webhook resume, 12h limit)** → decision: approve → execute against enforcement endpoint → report `executed`; deny → recorded by app; timeout → report `expired`.
- **Human gate** — every action individually; analyst handle recorded; UI button POSTs to the resume URL.
- **Failure branches** — execute endpoint: retry 2× then error output → report `failed` (run never stays limbo).
- **Idempotency** — re-invocation proposes only actions not already awaiting/approved/executed/denied.
- **Test cases** — approve → asset/indicator state flips; deny → no execution; 12h timeout → expired; duplicate containment run → zero new proposals.

## aegis/daily-digest

- **Trigger** — schedule, daily 07:00.
- **Happy path** — stats + incident list → compose markdown → store digest.
- **Failure branches** — all calls retry 3×; failed run visible in n8n executions.
- **Test cases** — empty queue ("Queue is clear"); dead letters > 0 adds attention line.
