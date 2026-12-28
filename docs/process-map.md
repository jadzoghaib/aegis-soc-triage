# Incident lifecycle

```
             alert-level                        incident-level
 ┌──────────┐   ┌──────────┐   ┌────────────┐   ┌────────────┐   ┌─────────┐
 │ received │──►│ enriched │──►│ correlated │──►│ classified │──►│ routed  │
 └──────────┘   └──────────┘   └─────┬──────┘   └────────────┘   └────┬────┘
      │              │               │ (noise: alert stays            │
      ▼              ▼               │  standalone, no incident)      ▼
 [dead-letter]  [cache hit:          │                    ┌──────────────────────┐
 (malformed —    skip intel]         │                    │ high/critical only:  │
  never silent)                      │                    │ ticket + containment │
                                     │                    └──────────┬───────────┘
                                     │                               ▼
                                     │                  ╔═══════════════════════╗
                                     │                  ║ HUMAN GATE            ║
                                     │                  ║ awaiting_containment  ║
                                     │                  ║ analyst approves /    ║
                                     │                  ║ denies each playbook  ║
                                     │                  ║ (12h timeout→expired) ║
                                     │                  ╚═══════════╤═══════════╝
                                     │                              ▼
                                     │                        ┌───────────┐   ┌──────────┐
                                     └───────────────────────►│ contained │──►│ resolved │
                                                              └───────────┘   └──────────┘
                                                    (analyst may mark false_positive at any point)
```

## Human gates

| Gate | Who | Sees | On timeout |
|---|---|---|---|
| **Containment approval** | Any analyst (handle recorded in audit log) | Playbook, target, rationale, incident evidence, intel provenance | 12h → run marked `expired`, workflow continues to next action |
| **Severity dispute** | `senior-review` queue | Both classifications (`rules=X llm=Y`) flagged on the incident | — (queue-based, not blocking) |
| **False-positive / resolve** | Any analyst | Full incident graph + audit trail | — |

## State transition rules

- Alerts are **idempotent on `alert_uid`** — a redelivered webhook logs
  `alert.duplicate_delivery` and changes nothing.
- An incident reaches `contained` only when **no playbook runs remain open**
  (awaiting approval or approved-but-unexecuted) and at least one was executed.
  If all of them were denied, failed or expired, it goes back to `routed`.
- Containment only runs for a target an analyst has approved.
- `resolved` and `false_positive` are terminal and analyst-only — the pipeline
  never closes an incident by itself, and never reopens one.
- Every transition is an audit event with actor and (for pipeline transitions)
  n8n execution id.
