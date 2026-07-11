"""Scenario injector.

Fires raw, source-shaped alert payloads at the n8n ingest webhook on a timed
schedule — the same way real sensors would. The app never shortcuts the
pipeline: every simulated alert enters through n8n like production traffic.
"""
import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

SCENARIOS_PATH = Path(__file__).resolve().parent.parent / "data" / "scenarios.json"
N8N_BASE_URL = os.getenv("N8N_BASE_URL", "http://localhost:5678").rstrip("/")
# Static webhook path; source travels as a query param so the raw sensor payload
# stays untouched (n8n's production router matches static paths, not :params).
INGEST_PATH = "/webhook/aegis-ingest"


def load_scenarios() -> dict:
    data = json.loads(SCENARIOS_PATH.read_text(encoding="utf-8"))
    data.pop("_meta", None)
    return data


def _fill_now(payload: dict) -> dict:
    now = datetime.now(timezone.utc).isoformat()
    return {k: (now if v == "@now" else v) for k, v in payload.items()}


def _run(scenario_name: str, steps: list[dict], results: list[dict]) -> None:
    start = time.monotonic()
    with httpx.Client(timeout=30) as client:
        for step in steps:
            wait = step["delay_s"] - (time.monotonic() - start)
            if wait > 0:
                time.sleep(wait)
            url = f"{N8N_BASE_URL}{INGEST_PATH}?source={step['source']}"
            try:
                r = client.post(url, json=_fill_now(step["payload"]))
                results.append({"source": step["source"], "status": r.status_code})
            except httpx.HTTPError as exc:
                results.append({"source": step["source"], "error": str(exc)})


def fire_scenario(scenario_name: str) -> dict:
    scenarios = load_scenarios()
    if scenario_name not in scenarios:
        return {"error": f"unknown scenario '{scenario_name}'", "available": list(scenarios)}
    steps = scenarios[scenario_name]["steps"]
    results: list[dict] = []
    t = threading.Thread(target=_run, args=(scenario_name, steps, results), daemon=True)
    t.start()
    return {
        "scenario": scenario_name,
        "title": scenarios[scenario_name]["title"],
        "steps": len(steps),
        "note": "firing asynchronously at the n8n ingest webhook",
        "target": f"{N8N_BASE_URL}{INGEST_PATH}?source=<source>",
    }
