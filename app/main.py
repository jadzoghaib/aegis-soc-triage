"""Aegis — system of record + control surface.

Division of labor is deliberate:
  * n8n owns the pipeline (ingest → enrich → correlate → triage → route →
    ticket → containment). Every stage is a visible, inspectable workflow.
  * This app owns the ontology (alerts, indicators, incidents, assets,
    playbooks, audit events) and the governed actions an analyst may take.
Every mutating callback from n8n carries `workflow` + `execution_id`, stored on
the object and in the audit log — that is what the UI's lineage panel renders.
"""
import json
import logging
import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import db, n8n_client, sim

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"

INTEL_PACK = json.loads((DATA / "intel_pack.json").read_text(encoding="utf-8"))
ATTACK_MAP = json.loads((DATA / "attack_map.json").read_text(encoding="utf-8"))

EXAMPLE_TOKEN = "change-me-shared-secret"
AEGIS_API_TOKEN = os.getenv("AEGIS_API_TOKEN") or EXAMPLE_TOKEN
if AEGIS_API_TOKEN == EXAMPLE_TOKEN:
    logging.getLogger("uvicorn.error").warning(
        "AEGIS_API_TOKEN is not set or still the public example. Set your own in .env.")

SEVERITY_ORDER = ["low", "medium", "high", "critical"]

app = FastAPI(title="Aegis SOC Triage", version="0.1.0")
app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")


def require_token(x_aegis_token: str = Header(default="")) -> None:
    """Shared-secret gate for pipeline callbacks (n8n -> app)."""
    if not secrets.compare_digest(x_aegis_token.encode(), AEGIS_API_TOKEN.encode()):
        raise HTTPException(401, "bad or missing X-Aegis-Token")


def prov(body: dict) -> tuple[str | None, str | None]:
    return body.get("workflow"), body.get("execution_id")


def need_incident(incident_id: int) -> dict:
    incident = db.query_one("SELECT * FROM incidents WHERE id = ?", (incident_id,))
    if not incident:
        raise HTTPException(404, "unknown incident")
    return incident


def settle_incident(incident_id: int) -> None:
    """Once no containment decision or action is open any more, the incident is contained
    if something was carried out, and back in its queue if not. An incident that an analyst
    has closed stays closed."""
    db.execute(
        """
        UPDATE incidents SET updated_at = datetime('now'), status = CASE WHEN EXISTS (
            SELECT 1 FROM playbook_runs WHERE incident_id = incidents.id AND status = 'executed')
            THEN 'contained' ELSE 'routed' END
        WHERE id = ? AND status = 'awaiting_containment' AND NOT EXISTS (
            SELECT 1 FROM playbook_runs WHERE incident_id = incidents.id
            AND status IN ('awaiting_approval', 'approved'))
        """, (incident_id,))


@app.get("/")
def index():
    return FileResponse(ROOT / "static" / "index.html",
                        headers={"Cache-Control": "no-store"})


# ---------------------------------------------------------------------------
# Pipeline callbacks (n8n -> app). All token-gated, all idempotent-friendly.
# ---------------------------------------------------------------------------

def is_fresh(indicator_id: int) -> bool:
    """Were the threat intel verdicts fetched in the last 24 hours?"""
    return db.query_one(
        "SELECT id FROM indicators WHERE id = ? AND enriched_at > datetime('now', '-24 hours')",
        (indicator_id,)) is not None


@app.post("/api/alerts", dependencies=[Depends(require_token)])
@db.locked
def register_alert(body: dict):
    """Register a normalized alert. Idempotent on alert_uid: a redelivered
    webhook returns the existing row with duplicate=true and creates nothing."""
    required = ["alert_uid", "source", "rule_name", "title", "observed_at", "raw"]
    missing = [f for f in required if not body.get(f)]
    if missing:
        raise HTTPException(422, f"missing fields: {missing}")

    workflow, execution_id = prov(body)
    existing = db.query_one("SELECT * FROM alerts WHERE alert_uid = ?", (body["alert_uid"],))
    if existing:
        db.log_event("alert.duplicate_delivery", "alert", existing["id"], "n8n",
                     {"alert_uid": body["alert_uid"]}, workflow, execution_id)
        return {"alert": existing, "duplicate": True, "indicators": [], "needs_enrichment": []}

    asset = None
    if body.get("asset"):
        asset = db.query_one("SELECT * FROM assets WHERE identifier = ?", (body["asset"],))

    alert_id = db.execute(
        "INSERT INTO alerts (alert_uid, source, source_event_id, rule_name, title, severity_hint, "
        "asset_id, raw, observed_at, ingest_workflow, ingest_execution_id) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (body["alert_uid"], body["source"], body.get("source_event_id"), body["rule_name"],
         body["title"], body.get("severity_hint"), asset["id"] if asset else None,
         json.dumps(body["raw"], ensure_ascii=False), body["observed_at"], workflow, execution_id),
    )

    indicators_out, needs_enrichment = [], []
    for ind in body.get("indicators", []):
        if not ind.get("value") or not ind.get("type"):
            continue
        row = db.query_one("SELECT * FROM indicators WHERE value = ? AND type = ?",
                           (ind["value"], ind["type"]))
        if row:
            db.execute("UPDATE indicators SET last_seen = datetime('now') WHERE id = ?", (row["id"],))
            ind_id = row["id"]
        else:
            ind_id = db.execute("INSERT INTO indicators (value, type) VALUES (?, ?)",
                                (ind["value"], ind["type"]))
            row = db.query_one("SELECT * FROM indicators WHERE id = ?", (ind_id,))
        db.execute("INSERT OR IGNORE INTO alert_indicators (alert_id, indicator_id, role) VALUES (?, ?, ?)",
                   (alert_id, ind_id, ind.get("role", "observable")))
        indicators_out.append(row)
        if not is_fresh(row["id"]):
            needs_enrichment.append({"id": ind_id, "value": row["value"], "type": row["type"]})

    db.log_event("alert.received", "alert", alert_id, "n8n",
                 {"rule": body["rule_name"], "source": body["source"]}, workflow, execution_id)
    alert = db.query_one("SELECT * FROM alerts WHERE id = ?", (alert_id,))
    return {"alert": alert, "duplicate": False,
            "indicators": indicators_out, "needs_enrichment": needs_enrichment}


@app.post("/api/dead-letters", dependencies=[Depends(require_token)])
def dead_letter(body: dict):
    """Validation rejects land here — nothing is silently dropped."""
    workflow, execution_id = prov(body)
    dl_id = db.execute(
        "INSERT INTO dead_letters (source, reason, raw, workflow, execution_id) VALUES (?, ?, ?, ?, ?)",
        (body.get("source"), body.get("reason", "unspecified"),
         json.dumps(body.get("raw"), ensure_ascii=False), workflow, execution_id),
    )
    db.log_event("alert.rejected", "dead_letter", dl_id, "n8n",
                 {"reason": body.get("reason")}, workflow, execution_id)
    return {"id": dl_id, "status": "recorded"}


@app.get("/api/indicators/lookup", dependencies=[Depends(require_token)])
def indicator_lookup(value: str, type: str):
    """Enrichment cache check: workflow skips intel calls if verdicts are fresh (<24h)."""
    row = db.query_one("SELECT * FROM indicators WHERE value = ? AND type = ?", (value, type))
    if not row:
        raise HTTPException(404, "unknown indicator")
    return {"indicator": row, "fresh": is_fresh(row["id"])}


@app.get("/api/intel/offline", dependencies=[Depends(require_token)])
def intel_offline(type: str, value: str):
    """Offline intel pack lookup — the fallback when live APIs are unavailable."""
    entry = INTEL_PACK.get(type, {}).get(value)
    if entry is None:
        return {"found": False, "verdict": {"source": "offline-pack", "malicious": False,
                                            "score": 0, "tags": ["unknown"]}}
    return {"found": True, "verdict": {"source": "offline-pack", **entry}}


@app.post("/api/indicators/verdicts", dependencies=[Depends(require_token)])
def store_verdicts(body: dict):
    """Attach per-source verdicts to an indicator; reputation = max source score."""
    row = db.query_one("SELECT * FROM indicators WHERE value = ? AND type = ?",
                       (body.get("value"), body.get("type")))
    if not row:
        raise HTTPException(404, "unknown indicator")
    verdicts = body.get("verdicts", [])
    reputation = max((int(v.get("score", 0)) for v in verdicts), default=0)
    workflow, execution_id = prov(body)
    db.execute(
        "UPDATE indicators SET verdicts = ?, reputation = ?, enriched_at = datetime('now'), "
        "enrich_workflow = ?, enrich_execution_id = ? WHERE id = ?",
        (json.dumps(verdicts, ensure_ascii=False), reputation, workflow, execution_id, row["id"]),
    )
    db.log_event("indicator.enriched", "indicator", row["id"], "n8n",
                 {"value": row["value"], "reputation": reputation,
                  "sources": [v.get("source") for v in verdicts]}, workflow, execution_id)
    return {"id": row["id"], "reputation": reputation, "verdict_count": len(verdicts)}


@app.get("/api/correlation/context", dependencies=[Depends(require_token)])
def correlation_context(alert_id: int):
    """Everything the correlation Code node needs to decide attach-vs-create:
    the alert, its indicators (with reputation), its asset, and open incidents
    from the last 24h that share an indicator, asset, or rule."""
    alert = db.query_one("SELECT * FROM alerts WHERE id = ?", (alert_id,))
    if not alert:
        raise HTTPException(404, "unknown alert")
    indicators = db.query(
        "SELECT i.*, ai.role FROM indicators i JOIN alert_indicators ai ON ai.indicator_id = i.id "
        "WHERE ai.alert_id = ?", (alert_id,))
    asset = db.query_one("SELECT * FROM assets WHERE id = ?", (alert["asset_id"],)) \
        if alert["asset_id"] else None

    candidates = db.query(
        """
        SELECT DISTINCT inc.* FROM incidents inc
        JOIN alerts a ON a.incident_id = inc.id
        LEFT JOIN alert_indicators ai ON ai.alert_id = a.id
        WHERE inc.status NOT IN ('resolved', 'false_positive')
          AND inc.created_at > datetime('now', '-24 hours')
          AND (
            ai.indicator_id IN (SELECT indicator_id FROM alert_indicators WHERE alert_id = ?)
            OR (a.asset_id IS NOT NULL AND a.asset_id = ?)
            OR a.rule_name = ?
          )
        """,
        (alert_id, alert["asset_id"] or -1, alert["rule_name"]),
    )
    for c in candidates:
        overlap = db.query(
            """
            SELECT DISTINCT i.value, i.type FROM indicators i
            JOIN alert_indicators ai ON ai.indicator_id = i.id
            JOIN alerts a ON a.id = ai.alert_id
            WHERE a.incident_id = ? AND ai.indicator_id IN
              (SELECT indicator_id FROM alert_indicators WHERE alert_id = ?)
            """, (c["id"], alert_id))
        c["shared_indicators"] = overlap
        c["same_asset"] = bool(alert["asset_id"]) and db.query_one(
            "SELECT 1 AS x FROM alerts WHERE incident_id = ? AND asset_id = ?",
            (c["id"], alert["asset_id"])) is not None

    return {"alert": alert, "indicators": indicators, "asset": asset, "candidates": candidates}


@app.post("/api/incidents", dependencies=[Depends(require_token)])
@db.locked
def create_incident(body: dict):
    workflow, execution_id = prov(body)
    key = db.next_key("INC", "incidents", "incident_key")
    incident_id = db.execute(
        "INSERT INTO incidents (incident_key, title, correlation_basis, correlate_execution_id) "
        "VALUES (?, ?, ?, ?)",
        (key, body.get("title", "Untitled incident"),
         json.dumps(body.get("basis"), ensure_ascii=False), execution_id),
    )
    for aid in body.get("alert_ids", []):
        db.execute("UPDATE alerts SET incident_id = ?, status = 'correlated' WHERE id = ?",
                   (incident_id, aid))
    db.log_event("incident.created", "incident", incident_id, "n8n",
                 {"key": key, "alerts": body.get("alert_ids")}, workflow, execution_id)
    return db.query_one("SELECT * FROM incidents WHERE id = ?", (incident_id,))


@app.post("/api/incidents/{incident_id}/attach", dependencies=[Depends(require_token)])
def attach_alert(incident_id: int, body: dict):
    workflow, execution_id = prov(body)
    need_incident(incident_id)
    db.execute("UPDATE alerts SET incident_id = ?, status = 'correlated' WHERE id = ?",
               (incident_id, body["alert_id"]))
    db.execute("UPDATE incidents SET updated_at = datetime('now') WHERE id = ?", (incident_id,))
    db.log_event("incident.alert_added", "incident", incident_id, "n8n",
                 {"alert_id": body["alert_id"], "shared": body.get("basis")}, workflow, execution_id)
    return {"incident_id": incident_id, "alert_id": body["alert_id"], "attached": True}


@app.get("/api/incidents/{incident_id}/triage-context", dependencies=[Depends(require_token)])
def triage_context(incident_id: int):
    """Raw material for the triage workflow: alerts, enriched indicators, asset
    criticality, and the deterministic rule->ATT&CK map for the rules involved."""
    incident = need_incident(incident_id)
    alerts = db.query("SELECT * FROM alerts WHERE incident_id = ?", (incident_id,))
    alert_ids = [a["id"] for a in alerts] or [-1]
    qmarks = ",".join("?" * len(alert_ids))
    indicators = db.query(
        f"SELECT DISTINCT i.* FROM indicators i JOIN alert_indicators ai ON ai.indicator_id = i.id "
        f"WHERE ai.alert_id IN ({qmarks})", tuple(alert_ids))
    assets = db.query(
        f"SELECT DISTINCT s.* FROM assets s JOIN alerts a ON a.asset_id = s.id "
        f"WHERE a.id IN ({qmarks})", tuple(alert_ids))
    rule_map = {a["rule_name"]: ATTACK_MAP["rules"].get(a["rule_name"], []) for a in alerts}
    for ind in indicators:
        ind["verdicts"] = json.loads(ind["verdicts"]) if ind["verdicts"] else []
    return {"incident": incident, "alerts": alerts, "indicators": indicators,
            "assets": assets, "rule_attack_map": rule_map,
            "tactic_order": ATTACK_MAP["_meta"]["tactic_order"],
            "severity_order": SEVERITY_ORDER}


@app.post("/api/incidents/{incident_id}/classification", dependencies=[Depends(require_token)])
def store_classification(incident_id: int, body: dict):
    workflow, execution_id = prov(body)
    need_incident(incident_id)
    db.execute(
        "UPDATE incidents SET rule_severity = ?, llm_severity = ?, final_severity = ?, "
        "disagreement = ?, updated_at = datetime('now'), status = CASE "
        "WHEN status IN ('resolved', 'false_positive') THEN status ELSE 'classified' END, "
        "triage_execution_id = ? WHERE id = ?",
        (body.get("rule_severity"), body.get("llm_severity"), body.get("final_severity"),
         1 if body.get("disagreement") else 0, execution_id, incident_id),
    )
    for t in body.get("techniques", []):
        db.execute(
            "INSERT OR IGNORE INTO techniques (incident_id, technique_id, technique, tactic, confidence, source) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (incident_id, t["technique_id"], t["technique"], t["tactic"],
             t.get("confidence", "medium"), t.get("source", "rule")),
        )
    db.log_event("incident.classified", "incident", incident_id, "n8n",
                 {"rule": body.get("rule_severity"), "llm": body.get("llm_severity"),
                  "final": body.get("final_severity"),
                  "disagreement": bool(body.get("disagreement"))}, workflow, execution_id)
    return db.query_one("SELECT * FROM incidents WHERE id = ?", (incident_id,))


@app.post("/api/incidents/{incident_id}/route", dependencies=[Depends(require_token)])
def route_incident(incident_id: int, body: dict):
    workflow, execution_id = prov(body)
    need_incident(incident_id)
    db.execute(
        """
        UPDATE incidents SET queue = ?, updated_at = datetime('now'), status = CASE
            WHEN status IN ('resolved', 'false_positive') THEN status
            WHEN EXISTS (SELECT 1 FROM playbook_runs WHERE incident_id = incidents.id
                         AND status IN ('awaiting_approval', 'approved')) THEN 'awaiting_containment'
            ELSE 'routed' END
        WHERE id = ?
        """, (body.get("queue", "soc-l1"), incident_id))
    db.log_event("incident.routed", "incident", incident_id, "n8n",
                 {"queue": body.get("queue"), "reason": body.get("reason")}, workflow, execution_id)
    return {"incident_id": incident_id, "queue": body.get("queue")}


@app.post("/api/incidents/{incident_id}/summary", dependencies=[Depends(require_token)])
def store_summary(incident_id: int, body: dict):
    workflow, execution_id = prov(body)
    need_incident(incident_id)
    db.execute("UPDATE incidents SET summary_md = ?, summary_execution_id = ?, "
               "updated_at = datetime('now') WHERE id = ?",
               (body.get("summary_md", ""), execution_id, incident_id))
    db.log_event("incident.summary_generated", "incident", incident_id, "n8n",
                 {"model": body.get("model")}, workflow, execution_id)
    return {"incident_id": incident_id, "stored": True}


@app.post("/api/tickets", dependencies=[Depends(require_token)])
@db.locked
def open_ticket(body: dict):
    workflow, execution_id = prov(body)
    need_incident(body["incident_id"])
    existing = db.query_one("SELECT * FROM tickets WHERE incident_id = ?", (body["incident_id"],))
    if existing:
        return {**existing, "duplicate": True}
    key = db.next_key("TKT", "tickets", "ticket_key")
    ticket_id = db.execute(
        "INSERT INTO tickets (ticket_key, incident_id, title, body_md, external_ref, workflow, execution_id) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (key, body["incident_id"], body.get("title", key), body.get("body_md"),
         body.get("external_ref"), workflow, execution_id),
    )
    db.log_event("ticket.opened", "ticket", ticket_id, "n8n",
                 {"key": key, "incident_id": body["incident_id"]}, workflow, execution_id)
    return db.query_one("SELECT * FROM tickets WHERE id = ?", (ticket_id,))


@app.post("/api/playbook-runs", dependencies=[Depends(require_token)])
def propose_playbook(body: dict):
    """A containment proposal from the pipeline. Stays awaiting_approval until an
    analyst decides in the UI; the decision resumes the paused n8n execution."""
    workflow, execution_id = prov(body)
    need_incident(body["incident_id"])
    run_id = db.execute(
        "INSERT INTO playbook_runs (incident_id, playbook, target, rationale, resume_url, workflow, execution_id) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (body["incident_id"], body["playbook"], body["target"], body.get("rationale"),
         body.get("resume_url"), workflow, execution_id),
    )
    db.execute("UPDATE incidents SET status = 'awaiting_containment', updated_at = datetime('now') "
               "WHERE id = ? AND status NOT IN ('resolved','false_positive')", (body["incident_id"],))
    db.log_event("playbook.proposed", "playbook_run", run_id, "n8n",
                 {"playbook": body["playbook"], "target": body["target"],
                  "incident_id": body["incident_id"]}, workflow, execution_id)
    return db.query_one("SELECT * FROM playbook_runs WHERE id = ?", (run_id,))


@app.post("/api/playbook-runs/{run_id}/result", dependencies=[Depends(require_token)])
@db.locked
def playbook_result(run_id: int, body: dict):
    workflow, execution_id = prov(body)
    status = body.get("status", "executed")
    if status not in ("executed", "failed", "expired"):
        raise HTTPException(422, "status must be executed|failed|expired")
    run = db.query_one("SELECT * FROM playbook_runs WHERE id = ?", (run_id,))
    if not run:
        raise HTTPException(404, "unknown playbook run")
    if status == "expired" and run["status"] not in ("awaiting_approval", "approved"):
        # The approval window ran out in n8n after the decision was already recorded here
        return {"id": run_id, "status": run["status"], "ignored": True}
    if status != "expired" and run["status"] != "approved":
        raise HTTPException(409, f"run is {run['status']}, not approved")
    db.execute("UPDATE playbook_runs SET status = ?, action_log = ?, "
               "executed_at = CASE WHEN ? = 'executed' THEN datetime('now') END WHERE id = ?",
               (status, json.dumps(body.get("action_log"), ensure_ascii=False), status, run_id))
    settle_incident(run["incident_id"])
    db.log_event(f"playbook.{status}", "playbook_run", run_id, "n8n",
                 {"action_log": body.get("action_log")}, workflow, execution_id)
    return {"id": run_id, "status": status}


@app.post("/api/execute/{action}", dependencies=[Depends(require_token)])
def execute_containment(action: str, body: dict):
    """Simulated enforcement surface (stand-ins for firewall/EDR/IdP APIs).
    State flips are visible in the UI: blocked indicators, isolated hosts,
    disabled accounts. Only runs what an analyst has approved for this target."""
    workflow, execution_id = prov(body)
    target = body.get("target", "")
    if action not in ("block_ip", "isolate_host", "disable_account", "purge_mailbox"):
        raise HTTPException(422, f"unknown containment action {action}")
    if not db.query_one("SELECT id FROM playbook_runs WHERE playbook = ? AND target = ? "
                        "AND status = 'approved'", (action, target)):
        raise HTTPException(409, f"no approved {action} for {target}")
    if action == "block_ip":
        row = db.query_one("SELECT * FROM indicators WHERE value = ? AND type = 'ip'", (target,))
        if not row:
            raise HTTPException(404, f"unknown ip indicator {target}")
        db.execute("UPDATE indicators SET blocked = 1 WHERE id = ?", (row["id"],))
        detail = {"system": "sim-firewall", "action": "deny-all", "ip": target}
    else:
        row = db.query_one("SELECT * FROM assets WHERE identifier = ?", (target,))
        if not row:
            raise HTTPException(404, f"unknown asset {target}")
        col = {"isolate_host": "isolated", "disable_account": "disabled"}.get(action)
        if col:    # purging a mailbox removes the message, the mailbox itself stays in use
            db.execute(f"UPDATE assets SET {col} = 1 WHERE id = ?", (row["id"],))
        detail = {"system": {"isolate_host": "sim-edr", "disable_account": "sim-idp",
                             "purge_mailbox": "sim-mail"}[action], "target": target}
    db.log_event(f"containment.{action}", "containment", None, "n8n",
                 {**detail}, workflow, execution_id)
    return {"action": action, "target": target, "result": "applied", "detail": detail}


@app.post("/api/digests", dependencies=[Depends(require_token)])
def store_digest(body: dict):
    workflow, execution_id = prov(body)
    digest_id = db.execute(
        "INSERT INTO digests (period, body_md, workflow, execution_id) VALUES (?, ?, ?, ?)",
        (body.get("period", "daily"), body.get("body_md", ""), workflow, execution_id))
    db.log_event("digest.generated", "digest", digest_id, "n8n", None, workflow, execution_id)
    return {"id": digest_id}


# ---------------------------------------------------------------------------
# Analyst surface (UI -> app). Governed actions log the human actor.
# ---------------------------------------------------------------------------

@app.get("/api/incidents")
def list_incidents(status: str | None = None, severity: str | None = None,
                   queue: str | None = None):
    sql = ("SELECT inc.*, COUNT(a.id) AS alert_count FROM incidents inc "
           "LEFT JOIN alerts a ON a.incident_id = inc.id WHERE 1=1")
    params: list = []
    if status:
        sql += " AND inc.status = ?"; params.append(status)
    if severity:
        sql += " AND inc.final_severity = ?"; params.append(severity)
    if queue:
        sql += " AND inc.queue = ?"; params.append(queue)
    sql += " GROUP BY inc.id ORDER BY inc.created_at DESC LIMIT 200"
    return db.query(sql, tuple(params))


@app.get("/api/incidents/{incident_id}")
def incident_detail(incident_id: int):
    incident = need_incident(incident_id)
    alerts = db.query("SELECT a.*, s.identifier AS asset_identifier, s.criticality AS asset_criticality, "
                      "s.kind AS asset_kind "
                      "FROM alerts a LEFT JOIN assets s ON s.id = a.asset_id "
                      "WHERE a.incident_id = ? ORDER BY a.observed_at", (incident_id,))
    alert_ids = [a["id"] for a in alerts] or [-1]
    qmarks = ",".join("?" * len(alert_ids))
    indicators = db.query(
        f"SELECT DISTINCT i.* FROM indicators i JOIN alert_indicators ai ON ai.indicator_id = i.id "
        f"WHERE ai.alert_id IN ({qmarks})", tuple(alert_ids))
    for ind in indicators:
        ind["verdicts"] = json.loads(ind["verdicts"]) if ind["verdicts"] else []
    links = db.query(
        f"SELECT ai.alert_id, ai.indicator_id, ai.role FROM alert_indicators ai "
        f"WHERE ai.alert_id IN ({qmarks})", tuple(alert_ids))
    techniques = db.query("SELECT * FROM techniques WHERE incident_id = ?", (incident_id,))
    tickets = db.query("SELECT * FROM tickets WHERE incident_id = ?", (incident_id,))
    playbook_runs = db.query("SELECT * FROM playbook_runs WHERE incident_id = ? ORDER BY proposed_at",
                             (incident_id,))
    run_ids = [r["id"] for r in playbook_runs] or [-1]
    rmarks = ",".join("?" * len(run_ids))
    events = db.query(
        f"""SELECT * FROM events WHERE
              (object_type = 'incident' AND object_id = ?)
              OR (object_type = 'alert' AND object_id IN ({qmarks}))
              OR (object_type = 'playbook_run' AND object_id IN ({rmarks}))
            ORDER BY at, id""",
        (incident_id, *alert_ids, *run_ids))
    for e in events:
        e["detail"] = json.loads(e["detail"]) if e["detail"] else None
    return {"incident": incident, "alerts": alerts, "indicators": indicators,
            "links": links, "techniques": techniques, "tickets": tickets,
            "playbook_runs": playbook_runs, "events": events,
            "tactic_order": ATTACK_MAP["_meta"]["tactic_order"]}


@app.get("/api/alerts/feed")
def alert_feed(limit: int = 50):
    return db.query(
        "SELECT a.*, s.identifier AS asset_identifier, i.incident_key "
        "FROM alerts a LEFT JOIN assets s ON s.id = a.asset_id "
        "LEFT JOIN incidents i ON i.id = a.incident_id "
        "ORDER BY a.received_at DESC LIMIT ?", (max(1, min(limit, 200)),))


@app.get("/api/assets")
def list_assets():
    return db.query("SELECT * FROM assets ORDER BY criticality DESC, identifier")


@app.get("/api/dead-letters")
def list_dead_letters():
    return db.query("SELECT * FROM dead_letters ORDER BY received_at DESC LIMIT 100")


@app.get("/api/digests")
def list_digests():
    return db.query("SELECT * FROM digests ORDER BY created_at DESC LIMIT 30")


@app.get("/api/events")
def list_events(limit: int = 150):
    events = db.query("SELECT * FROM events ORDER BY at DESC, id DESC LIMIT ?", (max(1, min(limit, 500)),))
    for e in events:
        e["detail"] = json.loads(e["detail"]) if e["detail"] else None
    return events


@app.get("/api/stats")
def stats():
    by_sev = {r["final_severity"] or "unclassified": r["n"] for r in db.query(
        "SELECT final_severity, COUNT(*) AS n FROM incidents "
        "WHERE status NOT IN ('resolved','false_positive') GROUP BY final_severity")}
    return {
        "open_incidents": db.query_one(
            "SELECT COUNT(*) AS n FROM incidents WHERE status NOT IN ('resolved','false_positive')")["n"],
        "by_severity": by_sev,
        "alerts_24h": db.query_one(
            "SELECT COUNT(*) AS n FROM alerts WHERE received_at > datetime('now','-24 hours')")["n"],
        "awaiting_approval": db.query_one(
            "SELECT COUNT(*) AS n FROM playbook_runs WHERE status = 'awaiting_approval'")["n"],
        "dead_letters": db.query_one("SELECT COUNT(*) AS n FROM dead_letters")["n"],
        "disagreements": db.query_one(
            "SELECT COUNT(*) AS n FROM incidents WHERE disagreement = 1 "
            "AND status NOT IN ('resolved','false_positive')")["n"],
    }


@db.locked
def record_decision(run_id: int, new_status: str, actor: str) -> dict:
    run = db.query_one("SELECT * FROM playbook_runs WHERE id = ?", (run_id,))
    if not run:
        raise HTTPException(404, "unknown playbook run")
    if run["status"] != "awaiting_approval":
        raise HTTPException(409, f"run is {run['status']}, not awaiting_approval")
    db.execute("UPDATE playbook_runs SET status = ?, decided_at = datetime('now'), decided_by = ? WHERE id = ?",
               (new_status, actor, run_id))
    db.log_event(f"playbook.{new_status}", "playbook_run", run_id, actor,
                 {"playbook": run["playbook"], "target": run["target"]})
    settle_incident(run["incident_id"])
    return run


@app.post("/api/playbook-runs/{run_id}/decision")
def decide_playbook(run_id: int, body: dict):
    """Analyst approves/denies containment. The decision is POSTed to the n8n
    Wait-node resume URL — the paused pipeline continues with the verdict."""
    decision = body.get("decision")
    if decision not in ("approve", "deny"):
        raise HTTPException(422, "decision must be approve|deny")
    actor = body.get("decided_by") or "analyst"
    new_status = "approved" if decision == "approve" else "denied"
    run = record_decision(run_id, new_status, actor)

    resumed, detail = (False, "no resume_url stored")
    if run["resume_url"]:
        resumed, detail = n8n_client.resume_wait(run["resume_url"], {
            "playbook_run_id": run_id, "decision": decision, "decided_by": actor,
            "playbook": run["playbook"], "target": run["target"],
            "incident_id": run["incident_id"],
        })
    if not resumed:
        db.log_event("playbook.resume_failed", "playbook_run", run_id, "app", {"detail": detail})
    return {"id": run_id, "status": new_status, "n8n_resumed": resumed, "n8n_detail": detail}


@app.post("/api/incidents/{incident_id}/status")
def set_incident_status(incident_id: int, body: dict):
    """Analyst lifecycle actions: resolve or mark false positive."""
    new_status = body.get("status")
    if new_status not in ("resolved", "false_positive"):
        raise HTTPException(422, "status must be resolved|false_positive")
    actor = body.get("actor") or "analyst"
    need_incident(incident_id)
    db.execute("UPDATE incidents SET status = ?, resolved_at = datetime('now'), "
               "updated_at = datetime('now') WHERE id = ?", (new_status, incident_id))
    db.log_event(f"incident.{new_status}", "incident", incident_id, actor,
                 {"note": body.get("note")})
    return {"incident_id": incident_id, "status": new_status}


# ---------------------------------------------------------------------------
# Ops / lineage — the n8n layer made visible in the product.
# ---------------------------------------------------------------------------

@app.get("/api/ops/workflows")
def ops_workflows():
    try:
        return {"n8n": "up", "workflows": n8n_client.list_workflows()}
    except Exception as exc:
        return {"n8n": "down", "error": str(exc), "workflows": []}


@app.get("/api/ops/executions")
def ops_executions(workflow_id: str | None = None, limit: int = 30):
    try:
        return {"n8n": "up", "executions": n8n_client.list_executions(workflow_id, limit)}
    except Exception as exc:
        return {"n8n": "down", "error": str(exc), "executions": []}


@app.get("/api/ops/executions/{execution_id}")
def ops_execution(execution_id: str):
    try:
        e = n8n_client.get_execution(execution_id)
        if not e:
            raise HTTPException(404, "unknown execution")
        return e
    except HTTPException:
        raise
    except Exception as exc:
        return {"n8n": "down", "error": str(exc)}


@app.post("/api/ops/run-digest")
def run_digest_now():
    """Fire the digest workflow's on-demand webhook trigger (demo-friendly
    companion to its daily schedule)."""
    import httpx
    try:
        with httpx.Client(timeout=15) as c:
            r = c.post(f"{n8n_client.N8N_BASE_URL}/webhook/aegis-digest-now", json={})
        return {"triggered": r.status_code < 300, "status": r.status_code}
    except httpx.HTTPError as exc:
        return {"triggered": False, "error": str(exc)}


@app.post("/api/simulate/{scenario}")
def simulate(scenario: str):
    result = sim.fire_scenario(scenario)
    if "error" in result:
        raise HTTPException(422, result["error"])
    db.log_event("simulation.fired", "scenario", None, "analyst", {"scenario": scenario})
    return result


@app.get("/api/scenarios")
def scenarios():
    return {name: {"title": s["title"], "steps": len(s["steps"])}
            for name, s in sim.load_scenarios().items()}
