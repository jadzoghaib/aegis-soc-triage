"""Provision the Aegis workflows into an n8n instance — idempotently.

Imports in dependency order, substituting each sub-workflow's real id into the
Execute Workflow placeholders of its parents:

    aegis/enrich-indicator   (leaf)          -> __WF_ENRICH__
    aegis/containment        (leaf)          -> __WF_CONTAINMENT__
    aegis/triage-incident    (calls containment) -> __WF_TRIAGE__
    aegis/correlate          (calls triage)      -> __WF_CORRELATE__
    aegis/ingest-alert       (calls enrich + correlate)
    aegis/daily-digest       (standalone schedule)

Re-running updates existing workflows in place (matched by name) instead of
duplicating them. Only trigger-bearing workflows (webhook/schedule) are
activated; sub-workflows are callable without activation.

Usage:  uv run python scripts/bootstrap_n8n.py
Env:    N8N_BASE_URL (default http://localhost:5678), N8N_API_KEY (required)
"""
import json
import os
import sys
from pathlib import Path

import httpx
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
WF_DIR = ROOT / "n8n" / "workflows"

# (file, placeholder this workflow's id fills)
# Order is dependency order (leaves first). In n8n 2.x every workflow — including
# Execute Workflow sub-workflows — must be *activated* to be published, or a
# parent that references it cannot itself be published. So we activate all of
# them, leaves before parents.
ORDER = [
    ("aegis-enrich-indicator.json", "__WF_ENRICH__"),
    ("aegis-containment.json", "__WF_CONTAINMENT__"),
    ("aegis-triage-incident.json", "__WF_TRIAGE__"),
    ("aegis-correlate.json", "__WF_CORRELATE__"),
    ("aegis-ingest-alert.json", None),
    ("aegis-daily-digest.json", None),
]


def main() -> int:
    load_dotenv(ROOT / ".env")
    base = os.getenv("N8N_BASE_URL", "http://localhost:5678").rstrip("/")
    key = os.getenv("N8N_API_KEY", "")
    if not key:
        print("N8N_API_KEY missing — create one in n8n (Settings -> n8n API) and put it in .env")
        return 1

    client = httpx.Client(base_url=f"{base}/api/v1", headers={"X-N8N-API-KEY": key}, timeout=30)

    existing = {}
    cursor = None
    while True:
        params = {"limit": 100}
        if cursor:
            params["cursor"] = cursor
        r = client.get("/workflows", params=params)
        r.raise_for_status()
        payload = r.json()
        for w in payload.get("data", []):
            existing[w["name"]] = w["id"]
        cursor = payload.get("nextCursor")
        if not cursor:
            break

    ids: dict[str, str] = {}
    created_ids: list[str] = []
    for fname, placeholder in ORDER:
        raw = (WF_DIR / fname).read_text(encoding="utf-8")
        for ph, wid in ids.items():
            raw = raw.replace(ph, wid)
        spec = json.loads(raw)
        body = {"name": spec["name"], "nodes": spec["nodes"],
                "connections": spec["connections"], "settings": spec.get("settings", {})}

        if spec["name"] in existing:
            wid = existing[spec["name"]]
            r = client.put(f"/workflows/{wid}", json=body)
            action = "updated"
        else:
            r = client.post("/workflows", json=body)
            action = "created"
        if r.status_code >= 300:
            print(f"FAILED {action} {spec['name']}: HTTP {r.status_code} {r.text[:400]}")
            return 1
        wid = r.json()["id"]
        created_ids.append(wid)
        if placeholder:
            ids[placeholder] = wid
        print(f"{action:8s} {spec['name']:28s} id={wid}")

    # Activate (= publish) every workflow, leaves first so parents can reference them.
    print()
    for wid in created_ids:
        ra = client.post(f"/workflows/{wid}/activate")
        print(f"activate {wid}: {'ok' if ra.status_code < 300 else 'FAILED ' + ra.text[:160]}")

    print(f"\nIngest webhook: {base}/webhook/aegis-ingest?source=<source>")
    print("Sources: ids | cloud_audit | phishing | endpoint")
    return 0


if __name__ == "__main__":
    sys.exit(main())
