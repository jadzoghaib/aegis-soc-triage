import os
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

os.environ["AEGIS_DB"] = str(Path(tempfile.mkdtemp()) / "test.db")
os.environ["AEGIS_API_TOKEN"] = "test-token"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from app import db  # noqa: E402
from app.main import app  # noqa: E402

n8n = TestClient(app, headers={"X-Aegis-Token": "test-token"})
analyst = TestClient(app)
IP = "203.0.113.66"


def alert(uid, ip=IP):
    r = n8n.post("/api/alerts", json={
        "alert_uid": uid, "source": "ids", "rule_name": "C2_BEACON_DETECTED", "title": uid,
        "observed_at": "2026-01-01T00:00:00Z", "raw": {"id": uid},
        "indicators": [{"value": ip, "type": "ip", "role": "dst_ip"}]})
    assert r.status_code == 200, r.text
    return r.json()


def incident():
    return n8n.post("/api/incidents", json={"title": "Test"}).json()["id"]


def propose(inc, playbook="block_ip", target=IP):
    return n8n.post("/api/playbook-runs", json={"incident_id": inc, "playbook": playbook, "target": target}).json()["id"]


def decide(run, decision):
    return analyst.post(f"/api/playbook-runs/{run}/decision", json={"decision": decision})


def result(run, status):
    return n8n.post(f"/api/playbook-runs/{run}/result", json={"status": status})


def status(inc):
    return analyst.get(f"/api/incidents/{inc}").json()["incident"]["status"]


def test_token_is_needed():
    assert analyst.post("/api/incidents", json={}).status_code == 401
    assert analyst.post("/api/incidents", json={}, headers={"X-Aegis-Token": "wröng".encode()}).status_code == 401


def test_threat_intel_is_looked_up_again_after_a_day():
    assert len(alert("intel-1")["needs_enrichment"]) == 1
    n8n.post("/api/indicators/verdicts", json={"value": IP, "type": "ip", "verdicts": [{"source": "x", "score": 90}]})
    assert alert("intel-2")["needs_enrichment"] == []
    db.execute("UPDATE indicators SET enriched_at = datetime('now', '-25 hours') WHERE value = ?", (IP,))
    assert len(alert("intel-3")["needs_enrichment"]) == 1


def test_denied_actions_send_the_incident_back_to_its_queue():
    inc = incident()
    first, second = propose(inc), propose(inc, "isolate_host", "ws-fin-031")
    decide(first, "deny")
    assert status(inc) == "awaiting_containment"
    decide(second, "deny")
    assert status(inc) == "routed"


def test_executed_action_contains_the_incident():
    alert("contain-1")
    inc = incident()
    run = propose(inc)
    body = {"target": IP}
    assert n8n.post("/api/execute/block_ip", json=body).status_code == 409      # not approved yet
    assert result(run, "executed").status_code == 409
    assert decide(run, "approve").json()["status"] == "approved"
    assert decide(run, "deny").status_code == 409                                # one decision only
    assert n8n.post("/api/execute/block_ip", json=body).status_code == 200
    assert result(run, "executed").status_code == 200
    assert status(inc) == "contained"


def test_denied_action_cannot_be_executed():
    inc = incident()
    run = propose(inc, target="198.51.100.77")
    decide(run, "deny")
    assert result(run, "executed").status_code == 409
    assert result(run, "expired").json() == {"id": run, "status": "denied", "ignored": True}
    assert n8n.post("/api/execute/block_ip", json={"target": "198.51.100.77"}).status_code == 409


def test_a_closed_incident_stays_closed():
    inc = incident()
    run = propose(inc)
    decide(run, "approve")
    analyst.post(f"/api/incidents/{inc}/status", json={"status": "resolved"})
    result(run, "executed")
    n8n.post(f"/api/incidents/{inc}/classification", json={"final_severity": "high"})
    n8n.post(f"/api/incidents/{inc}/route", json={"queue": "soc-l2"})
    assert status(inc) == "resolved"


def test_new_triage_keeps_open_approvals_visible():
    inc = incident()
    propose(inc)
    n8n.post(f"/api/incidents/{inc}/classification", json={"final_severity": "high"})
    n8n.post(f"/api/incidents/{inc}/route", json={"queue": "soc-l2"})
    assert status(inc) == "awaiting_containment"


def test_unknown_incident():
    assert analyst.post("/api/incidents/9999/status", json={"status": "resolved"}).status_code == 404
    assert n8n.post("/api/incidents/9999/route", json={}).status_code == 404
    assert n8n.post("/api/tickets", json={"incident_id": 9999}).status_code == 404


def test_requests_at_the_same_time():
    with ThreadPoolExecutor(24) as pool:
        created = [r.json()["incident_key"] for r in pool.map(
            lambda _: n8n.post("/api/incidents", json={"title": "Same time"}), range(24))]
        assert len(set(created)) == 24
        inc = incident()
        tickets = {r.json()["ticket_key"] for r in pool.map(
            lambda _: n8n.post("/api/tickets", json={"incident_id": inc}), range(8))}
        assert len(tickets) == 1
        assert sorted(a["duplicate"] for a in pool.map(lambda _: alert("same-uid"), range(8))) == [False] + [True] * 7


def test_limits():
    for path, most in (("/api/events", 500), ("/api/alerts/feed", 200)):
        assert len(analyst.get(path, params={"limit": -1}).json()) == 1
        assert len(analyst.get(path, params={"limit": 10 ** 6}).json()) <= most
