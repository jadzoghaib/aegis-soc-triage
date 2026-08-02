"""Console entry point for the Streamlit analyst surface.

`aegis-ui` boots Streamlit on the app in streamlit_app/aegis_cockpit.py. The Streamlit UI
is a *client* of the FastAPI system of record (default http://localhost:8100) —
start `aegis` first (or point AEGIS_API_BASE elsewhere).
"""
import os
import sys
from pathlib import Path

from dotenv import load_dotenv


def main() -> None:
    load_dotenv()
    root = Path(__file__).resolve().parent.parent
    target = root / "streamlit_app" / "aegis_cockpit.py"
    port = os.getenv("AEGIS_UI_PORT", "8501")

    from streamlit.web import cli as stcli

    sys.argv = [
        "streamlit", "run", str(target),
        "--server.port", port,
        "--server.headless", "true",
        "--browser.gatherUsageStats", "false",
    ]
    sys.exit(stcli.main())


if __name__ == "__main__":
    main()
