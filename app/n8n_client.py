"""Thin client for the local n8n instance.

Used for two things:
1. The lineage panel — reading execution metadata via n8n's public API so every
   derived fact in the UI can link to the exact workflow run that produced it.
2. Resuming Wait nodes — analyst decisions in the UI POST to the resume URL of
   a paused containment workflow.
"""
import os

import httpx

N8N_BASE_URL = os.getenv("N8N_BASE_URL", "http://localhost:5678").rstrip("/")
N8N_API_KEY = os.getenv("N8N_API_KEY", "")


def _client() -> httpx.Client:
    return httpx.Client(
        base_url=f"{N8N_BASE_URL}/api/v1",
        headers={"X-N8N-API-KEY": N8N_API_KEY},
        timeout=15,
    )


def list_workflows() -> list[dict]:
    with _client() as c:
        r = c.get("/workflows", params={"limit": 100})
        r.raise_for_status()
        return [
            {"id": w["id"], "name": w["name"], "active": w["active"]}
            for w in r.json().get("data", [])
        ]


def list_executions(workflow_id: str | None = None, limit: int = 30) -> list[dict]:
    # n8n's /executions list omits the workflow name, so resolve it from /workflows.
    names = {w["id"]: w["name"] for w in list_workflows()}
    params: dict = {"limit": max(1, min(limit, 100))}
    if workflow_id:
        params["workflowId"] = workflow_id
    with _client() as c:
        r = c.get("/executions", params=params)
        r.raise_for_status()
        out = []
        for e in r.json().get("data", []):
            wid = e.get("workflowId")
            out.append({
                "id": e["id"],
                "workflow_id": wid,
                "workflow_name": e.get("workflowData", {}).get("name") or names.get(wid, wid),
                "status": e.get("status"),
                "mode": e.get("mode"),
                "started_at": e.get("startedAt"),
                "stopped_at": e.get("stoppedAt"),
                "url": f"{N8N_BASE_URL}/workflow/{wid}/executions/{e['id']}",
            })
        return out


def get_execution(execution_id: str) -> dict | None:
    with _client() as c:
        r = c.get(f"/executions/{execution_id}")
        if r.status_code == 404:
            return None
        r.raise_for_status()
        e = r.json()
        return {
            "id": e["id"],
            "workflow_id": e.get("workflowId"),
            "status": e.get("status"),
            "started_at": e.get("startedAt"),
            "stopped_at": e.get("stoppedAt"),
            "url": f"{N8N_BASE_URL}/workflow/{e.get('workflowId')}/executions/{e['id']}",
        }


def resume_wait(resume_url: str, payload: dict) -> tuple[bool, str]:
    """POST an analyst decision to a paused Wait node. Returns (ok, detail)."""
    try:
        with httpx.Client(timeout=20) as c:
            r = c.post(resume_url, json=payload)
            return r.status_code < 300, f"HTTP {r.status_code}"
    except httpx.HTTPError as exc:
        return False, str(exc)
