"""In-process Aegis API for the Streamlit cockpit.

Returns a synchronous client bound to the real FastAPI system of record without
a network socket or a second process. This is what lets
streamlit_app/aegis_cockpit.py deploy as a single Streamlit app with its
backend included.

Two things here are load-bearing and were both found by running the app against
a clean, Cloud-like environment:

1. The repo root is forced onto sys.path. Streamlit puts the *script's*
   directory first, so a script named app.py shadows this `app` package and
   `from app.main import app` dies with "'app' is not a package". The cockpit
   is named aegis_cockpit.py for the same reason; this is belt and braces.
2. The bridge is Starlette's TestClient, not httpx.ASGITransport — the latter
   is async-only, so a synchronous client raises "'ASGITransport' object has no
   attribute 'handle_request'". Streamlit's script model is synchronous.
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _ensure_importable() -> None:
    root = str(ROOT)
    if root not in sys.path:
        sys.path.insert(0, root)


def seed_if_empty() -> bool:
    """Copy the committed demo snapshot into place on a fresh deploy.

    app.db creates data/aegis.db at import time, so this must run before
    app.main is imported. Returns True if seeding happened.
    """
    db = ROOT / "data" / "aegis.db"
    seed = ROOT / "data" / "demo_seed.db"
    if db.exists() or not seed.exists():
        return False
    db.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(seed, db)
    return True


def build_client():
    """A synchronous client bound to the Aegis API, in-process."""
    _ensure_importable()
    seed_if_empty()

    from fastapi.testclient import TestClient

    from app.main import app as fastapi_app

    return TestClient(fastapi_app)
