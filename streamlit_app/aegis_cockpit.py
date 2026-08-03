"""Aegis — SOC Triage, Streamlit surface.

An alternative analyst UI to static/index.html. Same design contract: it renders
the ontology as linked views and issues governed actions against the FastAPI
system of record, while n8n owns the pipeline. Every derived fact still traces
to the n8n execution that produced it.

Two transports, same API surface:

  EMBEDDED (default) — the FastAPI app is mounted in-process via Starlette's
      TestClient. No HTTP server, no second process, no port. This is what makes
      the whole thing deployable to Streamlit Community Cloud as one app:
      `streamlit run streamlit_app/aegis_cockpit.py` is the entire stack.
  REMOTE — set AEGIS_API_BASE to a running backend (e.g. http://localhost:8100)
      and every call goes over HTTP instead. Use this to point the UI at the
      same backend the classic static/ UI is served from.

Run locally: `aegis-ui` (embedded), or `aegis` + AEGIS_API_BASE for remote.
"""
from __future__ import annotations

import html
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import streamlit as st

try:
    from streamlit_autorefresh import st_autorefresh
except ImportError:  # optional; UI degrades to manual refresh
    st_autorefresh = None

API = (os.getenv("AEGIS_API_BASE") or "").rstrip("/")
EMBEDDED = not API
SEV_ORDER = ["low", "medium", "high", "critical"]
STAGES = ["open", "classified", "routed", "awaiting_containment", "contained", "resolved"]

st.set_page_config(page_title="Aegis — SOC Triage", page_icon="🛡️", layout="wide",
                   initial_sidebar_state="collapsed")

# --------------------------------------------------------------------------- #
# Transport — embedded FastAPI (default) or remote HTTP.
# --------------------------------------------------------------------------- #

ROOT = Path(__file__).resolve().parent.parent


@st.cache_resource(show_spinner=False)
def _embedded_client():
    """Client bound to the Aegis API running inside this process.

    Construction lives in app/embedded.py, not here: it has to put the repo
    root on sys.path before importing the `app` package (Streamlit puts the
    script's own directory first), and keeping the FastAPI instance out of a
    Streamlit script stops app-detecting tooling from trying to boot it with
    uvicorn.
    """
    import sys
    from pathlib import Path as _Path

    root = str(_Path(__file__).resolve().parent.parent)
    if root not in sys.path:
        sys.path.insert(0, root)

    from app.embedded import build_client

    return build_client()


def _client():
    if EMBEDDED:
        return _embedded_client()
    import httpx
    return httpx.Client(base_url=API, timeout=15)


def api_get(path: str, params: dict | None = None):
    try:
        r = _client().get(path, params=params)
        r.raise_for_status()
        return r.json()
    except Exception as exc:  # noqa: BLE001 — surface, don't crash the surface
        st.session_state["_api_err"] = f"GET {path}: {exc}"
        return None


def api_post(path: str, body: dict | None = None):
    try:
        r = _client().post(path, json=body or {})
        r.raise_for_status()
        return r.json()
    except Exception as exc:  # noqa: BLE001
        return {"_error": str(exc)}


# --------------------------------------------------------------------------- #
# Formatting helpers.
# --------------------------------------------------------------------------- #

def esc(v) -> str:
    return html.escape(str(v if v is not None else ""))


def ts(iso: str | None) -> str:
    if not iso:
        return "—"
    try:
        s = iso if ("Z" in iso or "+" in iso) else iso + "+00:00"
        return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone().strftime("%H:%M:%S")
    except Exception:  # noqa: BLE001
        return iso


def chip(text, cls="") -> str:
    return f'<span class="chip {cls}">{esc(text)}</span>'


def sev_chip(sev) -> str:
    return chip(sev, f"sev-{sev}") if sev else chip("triaging…")


def rep_color(rep) -> str:
    rep = rep or 0
    return "var(--critical)" if rep >= 70 else "var(--medium)" if rep >= 40 else "var(--low)"


CSS = """
<style>
:root{--bg:#0b0f14;--panel:#11161d;--panel-2:#161d26;--line:#232c38;--text:#d5dde6;
--muted:#8494a7;--accent:#2dd4bf;--accent-dim:#14b8a622;--low:#64748b;--medium:#d97706;
--high:#ea580c;--critical:#ef4444;--ok:#34d399;--mono:"Cascadia Code","JetBrains Mono",Consolas,monospace;}
.block-container{padding-top:1rem;padding-bottom:1rem;max-width:100%;}
#MainMenu,footer,header[data-testid="stHeader"]{visibility:hidden;height:0;}
/* silence the per-rerun "running" spinner so background polling is invisible, like the classic UI */
[data-testid="stStatusWidget"],[data-testid="stToolbar"]{display:none!important;}
.stApp{background:var(--bg);}
.brand{font-family:var(--mono);font-size:17px;letter-spacing:3px;color:var(--accent);}
.brand small{color:var(--muted);letter-spacing:1px;margin-left:8px;font-size:10px;}
.statrow{display:flex;gap:10px;flex-wrap:wrap;align-items:center;}
.stat{display:flex;align-items:baseline;gap:6px;padding:3px 10px;border:1px solid var(--line);
border-radius:4px;background:var(--panel-2);font-family:var(--mono);font-size:12px;}
.stat b{font-size:16px;}.stat .lbl{color:var(--muted);font-size:10px;text-transform:uppercase;letter-spacing:1px;}
.stat.warn b{color:var(--medium);}.stat.crit b{color:var(--critical);}
.n8n-dot{width:9px;height:9px;border-radius:50%;background:var(--muted);display:inline-block;margin-right:5px;}
.n8n-dot.up{background:var(--ok);box-shadow:0 0 6px var(--ok);}.n8n-dot.down{background:var(--critical);}
.chip{font-family:var(--mono);font-size:10px;padding:1px 7px;border-radius:3px;border:1px solid var(--line);
color:var(--muted);text-transform:uppercase;letter-spacing:.5px;display:inline-block;margin:1px 0;}
.chip.sev-low{color:var(--low);border-color:var(--low);}
.chip.sev-medium{color:var(--medium);border-color:var(--medium);}
.chip.sev-high{color:var(--high);border-color:var(--high);}
.chip.sev-critical{color:var(--critical);border-color:var(--critical);background:#ef444418;}
.chip.q{color:var(--accent);border-color:var(--accent);}
.chip.flag{color:var(--critical);border-color:var(--critical);}
.chip.src{color:var(--text);}
.colhead{padding:7px 2px;font-size:11px;text-transform:uppercase;letter-spacing:2px;color:var(--muted);
border-bottom:1px solid var(--line);margin-bottom:6px;}
.inc .key{font-family:var(--mono);color:var(--muted);font-size:11px;}
.inc .title{margin:3px 0 5px;font-weight:600;font-size:13px;color:var(--text);}
.dkey{font-family:var(--mono);color:var(--accent);font-size:14px;}
.dtitle{font-size:18px;font-weight:600;color:var(--text);margin:4px 0;}
.sec-h{font-size:10px;text-transform:uppercase;letter-spacing:2px;color:var(--muted);margin:2px 0 8px;}
.stages{display:flex;flex-wrap:wrap;}
.stage{font-family:var(--mono);font-size:10px;text-transform:uppercase;letter-spacing:1px;padding:4px 12px;
border:1px solid var(--line);border-right:none;color:var(--muted);}
.stage:last-child{border-right:1px solid var(--line);}
.stage.done{color:var(--text);background:var(--panel-2);}
.stage.current{color:var(--accent);border-color:var(--accent);background:var(--accent-dim);border-right:1px solid var(--accent);}
.killchain{display:flex;gap:4px;flex-wrap:wrap;}
.kc-tactic{flex:1;min-width:74px;padding:6px 8px;text-align:center;border:1px solid var(--line);border-radius:3px;
font-family:var(--mono);font-size:9px;text-transform:uppercase;letter-spacing:.5px;color:#3d4a5c;}
.kc-tactic.hit{color:var(--critical);border-color:var(--critical);background:#ef444414;}
.kc-tactic .tid{display:block;margin-top:3px;font-size:10px;color:var(--text);}
table.aeg{width:100%;border-collapse:collapse;font-size:12px;}
table.aeg th{text-align:left;font-size:10px;text-transform:uppercase;letter-spacing:1px;color:var(--muted);
padding:4px 8px;border-bottom:1px solid var(--line);font-weight:500;}
table.aeg td{padding:5px 8px;border-bottom:1px solid #1a2230;vertical-align:top;color:var(--text);}
.mono{font-family:var(--mono);font-size:11.5px;}
.repbar{display:inline-block;width:60px;height:6px;background:#1a2230;border-radius:3px;vertical-align:middle;margin-right:6px;}
.repbar i{display:block;height:100%;border-radius:3px;}
.summary{background:var(--panel);border:1px solid var(--line);border-radius:4px;padding:12px 14px;font-size:12.5px;color:var(--text);}
.summary h1,.summary h2,.summary h3{font-size:13px;margin:8px 0 4px;color:var(--accent);}
.summary code{font-family:var(--mono);background:#0d1117;padding:0 4px;border-radius:3px;}
.pbrun{display:flex;align-items:center;gap:10px;padding:9px 10px;border:1px solid var(--line);border-radius:4px;
margin-bottom:6px;background:var(--panel);}
.pbrun.st-executed{border-color:var(--ok);}.pbrun.st-denied,.pbrun.st-failed{opacity:.6;}
.pbrun .pb-name{font-family:var(--mono);color:var(--accent);font-size:12px;}
.pbrun .pb-target{font-family:var(--mono);font-size:12px;}.pbrun .pb-rat{color:var(--muted);font-size:11.5px;flex:1;}
.lin-row{display:grid;grid-template-columns:150px 1fr 90px 60px;gap:8px;padding:6px 8px;
border-bottom:1px solid #1a2230;align-items:center;font-size:11.5px;color:var(--text);}
.lin-row .wf{font-family:var(--mono);color:var(--accent);}
.st-success{color:var(--ok);}.st-error{color:var(--critical);}.st-running,.st-waiting,.st-unknown{color:var(--medium);}
.evt{display:grid;grid-template-columns:90px 1fr;gap:10px;padding:4px 0;font-size:11.5px;border-bottom:1px solid #131a24;color:var(--text);}
.evt .t{color:var(--muted);font-family:var(--mono);font-size:10.5px;}
.evt .kind{font-family:var(--mono);color:var(--accent);}.evt .actor{color:var(--medium);}
.feed-item{padding:8px 10px;border-bottom:1px solid #131a24;font-size:11.5px;color:var(--text);}
.feed-item .t{color:var(--muted);font-family:var(--mono);font-size:10px;}
.empty{padding:24px;text-align:center;color:var(--muted);font-size:12px;}
div[data-testid="stVerticalBlockBorderWrapper"]{border-color:var(--line)!important;}
.stButton>button{background:var(--panel-2);color:var(--text);border:1px solid var(--line);border-radius:4px;
font-size:12px;padding:3px 10px;white-space:nowrap;}
.stButton>button:hover{border-color:var(--accent);color:var(--accent);}
/* pipeline markdown (summaries, digests) → compact accent headers, matched to static/.summary */
div[data-testid="stMarkdownContainer"] h1,div[data-testid="stMarkdownContainer"] h2,
div[data-testid="stMarkdownContainer"] h3{font-size:13px!important;margin:8px 0 4px!important;
color:var(--accent)!important;font-weight:600;}
div[data-testid="stMarkdownContainer"] p,div[data-testid="stMarkdownContainer"] li{font-size:12.5px;}
div[data-testid="stMarkdownContainer"] code{font-family:var(--mono);background:#0d1117;padding:0 4px;border-radius:3px;}
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)

# --------------------------------------------------------------------------- #
# Session state.
# --------------------------------------------------------------------------- #
st.session_state.setdefault("active_incident", None)
st.session_state.setdefault("analyst", "jad")
st.session_state.setdefault("queue_filter", "")


def tiny_md(src: str) -> str:
    """Render the pipeline's markdown summaries via Streamlit's own markdown."""
    return src or ""


# --------------------------------------------------------------------------- #
# Top bar — brand · stats · n8n status · scenario injector.
# --------------------------------------------------------------------------- #

def render_stats():
    """Live top-bar: brand · stats · n8n status. Refreshes on its own timer."""
    stats = api_get("/api/stats") or {}
    by_sev = stats.get("by_severity", {})
    ops = api_get("/api/ops/workflows") or {"n8n": "down", "workflows": []}
    up = ops.get("n8n") == "up"
    st.session_state["_n8n_up"] = up
    active_wf = len([w for w in ops.get("workflows", []) if w.get("active")])

    if True:
        statrow = "".join([
            f'<span class="stat"><b>{stats.get("open_incidents", 0)}</b><span class="lbl">open</span></span>',
            f'<span class="stat crit"><b>{by_sev.get("critical", 0)}</b><span class="lbl">critical</span></span>',
            f'<span class="stat warn"><b>{by_sev.get("high", 0)}</b><span class="lbl">high</span></span>',
            f'<span class="stat"><b>{stats.get("alerts_24h", 0)}</b><span class="lbl">alerts 24h</span></span>',
            f'<span class="stat warn"><b>{stats.get("awaiting_approval", 0)}</b><span class="lbl">await approval</span></span>',
            f'<span class="stat"><b>{stats.get("disagreements", 0)}</b><span class="lbl">sev disputes</span></span>',
            f'<span class="stat"><b>{stats.get("dead_letters", 0)}</b><span class="lbl">rejects</span></span>',
        ])
        dot = "up" if up else "down"
        label = f"n8n · {active_wf} active workflows" if up else "n8n offline"
        st.markdown(
            f'<div style="display:flex;align-items:center;gap:16px;flex-wrap:wrap">'
            f'<span class="brand">AEGIS<small>SOC TRIAGE · STREAMLIT</small></span>'
            f'<div class="statrow">{statrow}</div>'
            f'<span style="font-size:11px;color:var(--muted)"><span class="n8n-dot {dot}"></span>{esc(label)}</span>'
            f'</div>', unsafe_allow_html=True)
        if not stats:
            st.markdown('<span style="color:var(--critical);font-size:11px">backend unreachable — '
                        'start it with <code>aegis</code></span>', unsafe_allow_html=True)


def render_injector():
    """Static scenario injector — not on a refresh timer, so the dropdown stays put."""
    scen = api_get("/api/scenarios") or {}
    c1, c2 = st.columns([2, 1])
    with c1:
        names = list(scen.keys())
        pick = st.selectbox("scenario", names, label_visibility="collapsed",
                            format_func=lambda k: f"{k} ({scen[k]['steps']})" if scen else k,
                            key="scenario_pick") if names else None
    with c2:
        if st.button("Inject ▸", type="primary", use_container_width=True, disabled=not names):
            r = api_post(f"/api/simulate/{pick}")
            if r.get("_error"):
                st.toast(f"Failed: {r['_error']}", icon="⚠️")
            else:
                st.toast(f"Injected '{r.get('scenario', pick)}' — {r.get('steps', '?')} alerts → n8n ingest", icon="🛰️")


# --------------------------------------------------------------------------- #
# Threat manual — the reference for what the injector actually sends.
# --------------------------------------------------------------------------- #

MANUAL_PATH = ROOT / "docs" / "threat-manual.html"


def render_manual():
    """The threat manual, served inside the app rather than linked away from it.

    docs/threat-manual.html is a self-contained page — no network, no assets — so
    it drops straight into a component iframe. It reads `#RULE_NAME` on load,
    which is what lets the queue link a specific alert to its own page.
    """
    if not MANUAL_PATH.exists():
        st.warning("docs/threat-manual.html is missing from this checkout.")
        return
    import streamlit.components.v1 as components

    want = st.session_state.get("manual_threat") or ""
    doc = MANUAL_PATH.read_text(encoding="utf-8")
    if want:
        # The iframe has no address bar to carry a fragment, so seed it directly.
        doc = doc.replace("<script>",
                          f"<script>location.hash={json.dumps(want)};</script>\n<script>", 1)
    components.html(doc, height=1500, scrolling=True)


# --------------------------------------------------------------------------- #
# Column 1 — incident queue.
# --------------------------------------------------------------------------- #

def render_queue():
    st.markdown('<div class="colhead">Incident queue</div>', unsafe_allow_html=True)
    queues = ["", "soc-l1", "soc-l2", "cloud-sec", "identity", "senior-review"]
    st.selectbox("queue", queues, key="queue_filter",
                 format_func=lambda q: "all queues" if q == "" else q,
                 label_visibility="collapsed")
    qf = st.session_state["queue_filter"]
    incs = api_get("/api/incidents", {"queue": qf} if qf else None) or []
    if not incs:
        st.markdown('<div class="empty">No incidents yet — inject a scenario.</div>', unsafe_allow_html=True)
        return
    for i in incs:
        active = i["id"] == st.session_state["active_incident"]
        with st.container(border=True):
            meta = " ".join([
                chip(i["status"].replace("_", " ")),
                chip(i["queue"], "q") if i.get("queue") else "",
                chip(f'{i.get("alert_count", 0)} alerts'),
            ])
            flag = chip("sev dispute", "flag") if i.get("disagreement") else ""
            st.markdown(
                f'<div class="inc"><span class="key">{esc(i["incident_key"])}</span> '
                f'{sev_chip(i.get("final_severity"))} {flag}'
                f'<div class="title">{esc(i["title"])}</div>'
                f'<div>{meta}</div></div>', unsafe_allow_html=True)
            label = "● open" if active else "open ▸"
            if st.button(label, key=f"open_{i['id']}", use_container_width=True):
                st.session_state["active_incident"] = i["id"]
                st.rerun()


# --------------------------------------------------------------------------- #
# Column 2 — incident detail.
# --------------------------------------------------------------------------- #

def stage_rail(status: str) -> str:
    terminal = status == "false_positive"
    idx = STAGES.index(status) if status in STAGES else -1
    parts = []
    for k, s in enumerate(STAGES):
        cls = "" if terminal else "done" if k < idx else "current" if k == idx else ""
        parts.append(f'<span class="stage {cls}">{s.replace("_", " ")}</span>')
    if terminal:
        parts.append('<span class="stage current" style="border-color:var(--low);color:var(--low)">false positive</span>')
    return f'<div class="stages">{"".join(parts)}</div>'


def kill_chain(d: dict) -> str:
    by_tactic: dict[str, list] = {}
    for tc in d.get("techniques", []):
        by_tactic.setdefault(tc["tactic"], []).append(tc)
    cells = []
    for tac in d.get("tactic_order", []):
        hits = by_tactic.get(tac)
        tids = "".join(
            f'<span class="tid" title="{esc(h["technique"])} · {esc(h["source"])} · {esc(h["confidence"])}">{esc(h["technique_id"])}</span>'
            for h in hits) if hits else ""
        cells.append(f'<div class="kc-tactic {"hit" if hits else ""}">{tac.replace("-", " ")}{tids}</div>')
    return f'<div class="killchain">{"".join(cells)}</div>'


def correlation_dot(d: dict) -> str:
    """assets → alerts → indicators, colour-coded by criticality/reputation."""
    lines = ['digraph G{rankdir=LR;bgcolor="#11161d";node[shape=box,style="filled,rounded",'
             'fontname="Consolas",fontsize=10,fontcolor="#d5dde6",color="#232c38"];'
             'edge[color="#2b3648",arrowsize=.6];']
    assets = {a["asset_identifier"]: a for a in d["alerts"] if a.get("asset_identifier")}
    for ident, a in assets.items():
        lines.append(f'"as:{ident}"[label="{esc(ident)}\\ncrit {a.get("asset_criticality","?")}",'
                     f'fillcolor="#1a1533",color="#8b5cf6"];')
    for a in d["alerts"]:
        lines.append(f'"al:{a["id"]}"[label="{esc(a["rule_name"])}\\n{esc(a["source"])}",'
                     f'fillcolor="#0f2233",color="#38bdf8"];')
        if a.get("asset_identifier"):
            lines.append(f'"as:{a["asset_identifier"]}"->"al:{a["id"]}";')
    for i in d["indicators"]:
        rep = i.get("reputation") or 0
        col = "#ef4444" if rep >= 70 else "#d97706" if rep >= 40 else "#64748b"
        val = i["value"] if len(i["value"]) <= 26 else i["value"][:24] + "…"
        blocked = " · BLOCKED" if i.get("blocked") else ""
        lines.append(f'"in:{i["id"]}"[label="{esc(val)}\\n{esc(i["type"])} · rep {rep}{esc(blocked)}",'
                     f'fillcolor="#141b24",color="{col}"];')
    for l in d.get("links", []):
        lines.append(f'"al:{l["alert_id"]}"->"in:{l["indicator_id"]}";')
    lines.append("}")
    return "\n".join(lines)


def render_detail():
    aid = st.session_state["active_incident"]
    if not aid:
        st.markdown('<div class="empty">Select an incident, or inject a scenario to watch the pipeline build one.</div>',
                    unsafe_allow_html=True)
        return
    d = api_get(f"/api/incidents/{aid}")
    if not d:
        st.markdown('<div class="empty">Incident unavailable.</div>', unsafe_allow_html=True)
        return
    i = d["incident"]

    # header
    dispute = ""
    if i.get("disagreement"):
        dispute = chip(f'sev dispute: rules={i.get("rule_severity")} llm={i.get("llm_severity")}', "flag")
    elif i.get("rule_severity"):
        dispute = chip(f'rules={i.get("rule_severity")} llm={i.get("llm_severity") or "—"}')
    qchip = chip(i["queue"], "q") if i.get("queue") else ""
    st.markdown(
        f'<span class="dkey">{esc(i["incident_key"])}</span> {sev_chip(i.get("final_severity"))} {dispute} {qchip}'
        f'<div class="dtitle">{esc(i["title"])}</div>{stage_rail(i["status"])}',
        unsafe_allow_html=True)

    a1, a2, _ = st.columns([1.4, 1, 1.6])
    with a1:
        if st.button("Mark false positive", use_container_width=True):
            _set_status(aid, "false_positive")
    with a2:
        if st.button("Resolve", use_container_width=True):
            _set_status(aid, "resolved")

    # kill chain
    st.markdown('<div class="sec-h">ATT&CK kill chain</div>', unsafe_allow_html=True)
    st.markdown(kill_chain(d), unsafe_allow_html=True)

    # summary
    if i.get("summary_md"):
        st.markdown(f'<div class="sec-h">Analyst summary — generated by pipeline, exec '
                    f'<span class="mono">#{esc(i.get("summary_execution_id") or "?")}</span></div>',
                    unsafe_allow_html=True)
        with st.container(border=True):
            st.markdown(tiny_md(i["summary_md"]))

    # correlation graph
    st.markdown('<div class="sec-h">Correlation graph — assets · alerts · indicators</div>', unsafe_allow_html=True)
    if d["alerts"]:
        st.graphviz_chart(correlation_dot(d), use_container_width=True)

    # containment
    runs = d.get("playbook_runs", [])
    need = any(r["status"] == "awaiting_approval" for r in runs)
    st.markdown(f'<div class="sec-h">Containment playbooks {chip("approval required","flag") if need else ""}</div>',
                unsafe_allow_html=True)
    if not runs:
        st.markdown('<div class="empty">No containment proposed.</div>', unsafe_allow_html=True)
    for r in runs:
        decided = f' · {esc(r["decided_by"])}' if r.get("decided_by") else ""
        st.markdown(
            f'<div class="pbrun st-{r["status"]}"><span class="pb-name">{esc(r["playbook"])}</span>'
            f'<span class="pb-target">{esc(r["target"])}</span>'
            f'<span class="pb-rat">{esc(r.get("rationale") or "")}</span>'
            f'{chip(r["status"].replace("_"," ")+decided)}</div>', unsafe_allow_html=True)
        if r["status"] == "awaiting_approval":
            b1, b2, _ = st.columns([1, 1, 3])
            with b1:
                if st.button("Approve", key=f"appr_{r['id']}", use_container_width=True):
                    _decide(r["id"], "approve")
            with b2:
                if st.button("Deny", key=f"deny_{r['id']}", use_container_width=True):
                    _decide(r["id"], "deny")

    # alerts table
    st.markdown(f'<div class="sec-h">Alerts ({len(d["alerts"])})</div>', unsafe_allow_html=True)
    rows = "".join(
        f'<tr><td class="mono">{ts(a.get("observed_at"))}</td><td>{chip(a["source"],"src")}</td>'
        f'<td class="mono">{esc(a["rule_name"])}</td><td class="mono">{esc(a.get("asset_identifier") or "—")}</td>'
        f'<td>{esc(a["title"])}</td></tr>' for a in d["alerts"])
    st.markdown(f'<table class="aeg"><tr><th>observed</th><th>source</th><th>rule</th><th>asset</th><th>title</th></tr>{rows}</table>',
                unsafe_allow_html=True)

    # Every rule that fired here is documented — jump straight to its page.
    fired = sorted({a["rule_name"] for a in d["alerts"] if a.get("rule_name")})
    if fired:
        m1, m2 = st.columns([3, 1])
        with m1:
            rule = st.selectbox("rule", fired, label_visibility="collapsed",
                                key=f"manual_pick_{d['incident']['id']}")
        with m2:
            if st.button("Threat manual ↗", use_container_width=True,
                         key=f"manual_go_{d['incident']['id']}"):
                # This runs inside a fragment, and `view` is a widget key that has
                # already been instantiated this run — so record the intent and let
                # the next full run apply it before the radio is built.
                st.session_state["_goto_view"] = ("Threat manual", rule)
                st.rerun(scope="app")

    # indicators table
    st.markdown(f'<div class="sec-h">Indicators ({len(d["indicators"])})</div>', unsafe_allow_html=True)
    irows = []
    for x in d["indicators"]:
        rep = x.get("reputation")
        verdicts = " ".join(
            chip(f'{v.get("source")}{" ⚠" if v.get("malicious") else ""}') for v in x.get("verdicts", [])) or "—"
        bar = (f'<span class="repbar"><i style="width:{rep or 0}%;background:{rep_color(rep)}"></i></span>'
               f'<span class="mono">{rep if rep is not None else "—"}</span>')
        state = chip("blocked", "flag") if x.get("blocked") else "—"
        irows.append(f'<tr><td class="mono">{esc(x["value"])}</td><td>{esc(x["type"])}</td>'
                     f'<td>{bar}</td><td>{verdicts}</td><td>{state}</td></tr>')
    st.markdown('<table class="aeg"><tr><th>value</th><th>type</th><th>reputation</th>'
                f'<th>intel verdicts</th><th>state</th></tr>{"".join(irows)}</table>', unsafe_allow_html=True)

    # tickets
    if d.get("tickets"):
        st.markdown('<div class="sec-h">Tickets</div>', unsafe_allow_html=True)
        for tk in d["tickets"]:
            ext = f' <a href="{esc(tk["external_ref"])}" target="_blank">external ↗</a>' if tk.get("external_ref") else ""
            st.markdown(f'<div class="feed-item"><span class="mono" style="color:var(--accent)">{esc(tk["ticket_key"])}</span> '
                        f'{esc(tk["title"])} {chip(tk["status"])}{ext}</div>', unsafe_allow_html=True)

    # lineage
    st.markdown('<div class="sec-h">Pipeline lineage — every derived fact traces to its n8n execution</div>',
                unsafe_allow_html=True)
    st.markdown(render_lineage(d), unsafe_allow_html=True)

    # audit timeline
    st.markdown('<div class="sec-h">Audit timeline</div>', unsafe_allow_html=True)
    ev = "".join(
        f'<div class="evt"><span class="t">{ts(e.get("at"))}</span>'
        f'<span><span class="kind">{esc(e["kind"])}</span> <span class="actor">{esc(e["actor"])}</span> '
        f'<span style="color:var(--muted)">{esc(json.dumps(e["detail"]))[:140] if e.get("detail") else ""}</span></span></div>'
        for e in d.get("events", []))
    st.markdown(ev or '<div class="empty">No events.</div>', unsafe_allow_html=True)


def render_lineage(d: dict) -> str:
    rows = []
    for a in d["alerts"]:
        rows.append((f'ingest · {a["source"]}', a.get("ingest_workflow"), a.get("ingest_execution_id"),
                     (a.get("alert_uid") or "")[:10]))
    for i in d["indicators"]:
        if i.get("enrich_execution_id"):
            rows.append(("enrichment", i.get("enrich_workflow"), i["enrich_execution_id"], i["value"]))
    inc = d["incident"]
    if inc.get("correlate_execution_id"):
        rows.append(("correlation", "aegis/correlate", inc["correlate_execution_id"], ""))
    if inc.get("triage_execution_id"):
        rows.append(("triage + routing", "aegis/triage-incident", inc["triage_execution_id"], ""))
    if inc.get("summary_execution_id") and inc["summary_execution_id"] != inc.get("triage_execution_id"):
        rows.append(("analyst summary", "aegis/triage-incident", inc["summary_execution_id"], ""))
    for r in d.get("playbook_runs", []):
        rows.append((f'containment · {r["playbook"]}', r.get("workflow"), r.get("execution_id"), r["target"]))
    for tk in d.get("tickets", []):
        rows.append(("ticket", tk.get("workflow"), tk.get("execution_id"), tk.get("ticket_key")))

    seen, out = set(), []
    for stage, wf, exid, extra in rows:
        if not exid or (exid, stage) in seen:
            continue
        seen.add((exid, stage))
        e = api_get(f"/api/ops/executions/{exid}") if st.session_state.get("_n8n_up", True) else None
        status = (e or {}).get("status", "unknown") if e and not (e or {}).get("error") else "unknown"
        url = (e or {}).get("url") if e else None
        link = f'<a href="{esc(url)}" target="_blank">#{esc(exid)}</a>' if url else f'#{esc(exid)}'
        out.append(f'<div class="lin-row"><span>{esc(stage)}</span>'
                   f'<span class="wf">{esc(wf or "—")} <span style="color:var(--muted)">{esc(extra or "")}</span></span>'
                   f'<span class="st-{status}">{esc(status)}</span><span class="mono">{link}</span></div>')
    return "".join(out) or '<div class="empty">No executions recorded yet.</div>'


# --------------------------------------------------------------------------- #
# Governed actions.
# --------------------------------------------------------------------------- #

def _decide(run_id: int, decision: str):
    r = api_post(f"/api/playbook-runs/{run_id}/decision",
                 {"decision": decision, "decided_by": st.session_state["analyst"]})
    if r.get("_error"):
        st.toast(f"Failed: {r['_error']}", icon="⚠️")
    elif r.get("n8n_resumed"):
        st.toast(f"{'Approved' if decision == 'approve' else 'Denied'} — n8n resumed ({r.get('n8n_detail')})", icon="✅")
    else:
        st.toast(f"Recorded; n8n resume failed: {r.get('n8n_detail')}", icon="⚠️")
    st.rerun()


def _set_status(aid: int, status: str):
    r = api_post(f"/api/incidents/{aid}/status", {"status": status, "actor": st.session_state["analyst"]})
    if r.get("_error"):
        st.toast(f"Failed: {r['_error']}", icon="⚠️")
    else:
        st.toast(f"Incident marked {status.replace('_', ' ')}", icon="🗂️")
    st.rerun()


# --------------------------------------------------------------------------- #
# Column 3 — right rail tabs.
# --------------------------------------------------------------------------- #

def render_rail():
    st.markdown('<div class="colhead">Live streams</div>', unsafe_allow_html=True)
    t_feed, t_ops, t_audit, t_dead, t_dig = st.tabs(["Alerts", "n8n Ops", "Audit", "Rejects", "Digests"])

    with t_feed:
        feed = api_get("/api/alerts/feed", {"limit": 40}) or []
        html_ = "".join(
            f'<div class="feed-item"><span class="t">{ts(a.get("received_at"))}</span> {chip(a["source"],"src")} '
            f'<span class="mono">{esc(a["rule_name"])}</span><br>{esc(a["title"])} '
            f'{chip(a["incident_key"],"q") if a.get("incident_key") else chip("standalone")}</div>'
            for a in feed)
        st.markdown(html_ or '<div class="empty">No alerts.</div>', unsafe_allow_html=True)

    with t_ops:
        w = api_get("/api/ops/workflows") or {"n8n": "down", "workflows": []}
        st.session_state["_n8n_up"] = w.get("n8n") == "up"
        ex = api_get("/api/ops/executions", {"limit": 25}) or {"executions": []}
        head = ("n8n reachable" if w.get("n8n") == "up" else f'n8n OFFLINE — {esc(w.get("error", ""))}')
        parts = [f'<div class="feed-item" style="color:var(--muted)">{head}</div>']
        for x in w.get("workflows", []):
            parts.append(f'<div class="feed-item"><span class="mono" style="color:var(--accent)">{esc(x["name"])}</span> '
                         f'{chip("active" if x.get("active") else "inactive", "q" if x.get("active") else "")}</div>')
        parts.append('<div class="colhead" style="margin-top:6px">Recent executions</div>')
        for e in ex.get("executions", []):
            col = "var(--ok)" if e["status"] == "success" else "var(--critical)" if e["status"] == "error" else "var(--medium)"
            link = f'<a href="{esc(e["url"])}" target="_blank">open ↗</a>' if e.get("url") else ""
            parts.append(f'<div class="feed-item"><span class="t">{ts(e.get("started_at"))}</span> '
                         f'<span class="mono">{esc(e.get("workflow_name") or e.get("workflow_id"))}</span> '
                         f'<span class="chip" style="color:{col}">{esc(e["status"])}</span> {link}</div>')
        st.markdown("".join(parts), unsafe_allow_html=True)

    with t_audit:
        evts = api_get("/api/events", {"limit": 80}) or []
        st.markdown("".join(
            f'<div class="feed-item"><span class="t">{ts(e.get("at"))}</span> '
            f'<span class="mono" style="color:var(--accent)">{esc(e["kind"])}</span> '
            f'<span style="color:var(--medium)">{esc(e["actor"])}</span> '
            f'{chip(e["workflow"]) if e.get("workflow") else ""}</div>' for e in evts)
            or '<div class="empty">No events.</div>', unsafe_allow_html=True)

    with t_dead:
        dl = api_get("/api/dead-letters") or []
        st.markdown("".join(
            f'<div class="feed-item"><span class="t">{ts(x.get("received_at"))}</span> '
            f'{chip(x.get("reason"),"flag")} {chip(x.get("source") or "?","src")}<br>'
            f'<span class="mono" style="color:var(--muted)">{esc(x.get("raw"))[:160]}</span></div>' for x in dl)
            or '<div class="empty">Nothing rejected — the validation boundary is quiet.</div>',
            unsafe_allow_html=True)

    with t_dig:
        if st.button("Run digest now", use_container_width=True):
            r = api_post("/api/ops/run-digest")
            st.toast("Digest workflow triggered" if r.get("triggered") else f"Trigger failed: {r.get('error', r.get('status'))}",
                     icon="📰")
        st.caption("fires the workflow's on-demand trigger")
        dg = api_get("/api/digests") or []
        if not dg:
            st.markdown('<div class="empty">No digests yet — scheduled daily 07:00, or run it now.</div>',
                        unsafe_allow_html=True)
        for x in dg:
            st.markdown(f'<div class="feed-item"><span class="t">{ts(x.get("created_at"))}</span></div>',
                        unsafe_allow_html=True)
            with st.container(border=True):
                st.markdown(tiny_md(x.get("body_md", "")))


# --------------------------------------------------------------------------- #
# Sidebar controls.
# --------------------------------------------------------------------------- #
# Apply any pending view switch *before* the radio is instantiated — Streamlit
# refuses writes to a widget's key once that widget exists for the current run.
_goto = st.session_state.pop("_goto_view", None)
if _goto:
    st.session_state["view"], st.session_state["manual_threat"] = _goto

with st.sidebar:
    st.markdown("### Aegis surface")
    st.radio("View", ["Cockpit", "Threat manual"], key="view", horizontal=True,
             label_visibility="collapsed")
    st.caption("The manual documents every technique the injector can send.")
    st.divider()
    st.text_input("Analyst handle (audit log)", key="analyst")
    interval = st.select_slider("Live refresh", options=[0, 3, 5, 10, 15],
                                value=5, format_func=lambda s: "paused" if s == 0 else f"{s}s")
    st.caption("API: embedded (FastAPI in-process)" if EMBEDDED else f"API: {API}")
    if st.button("↻ Refresh now", use_container_width=True):
        st.rerun()
    if EMBEDDED:
        st.caption("Running the full stack in one process — the FastAPI system of "
                   "record is mounted here, no separate backend. Set "
                   "`AEGIS_API_BASE` to point at a running backend instead.")
    else:
        st.caption("Second analyst surface. The classic UI stays at "
                   f"[{API}]({API}).")

# Each pane polls on its own timer via st.fragment(run_every=…) — like the
# classic UI's per-region setInterval loops, so one pane refreshing never
# blanks or repaints the others. `None` pauses live updates.
REFRESH = interval if interval else None
stats_frag = st.fragment(run_every=REFRESH)(render_stats)
queue_frag = st.fragment(run_every=REFRESH)(render_queue)
detail_frag = st.fragment(run_every=REFRESH)(render_detail)
rail_frag = st.fragment(run_every=REFRESH)(render_rail)

# --------------------------------------------------------------------------- #
# Page.
# --------------------------------------------------------------------------- #
if st.session_state.get("view") == "Threat manual":
    head_l, head_r = st.columns([4, 1])
    with head_l:
        st.markdown('<div class="colhead">Threat manual — every technique the injector can send</div>',
                    unsafe_allow_html=True)
    with head_r:
        if st.button("← Back to cockpit", use_container_width=True):
            st.session_state["_goto_view"] = ("Cockpit", "")
            st.rerun()
    render_manual()
    st.stop()

top_l, top_r = st.columns([3, 1.35])
with top_l:
    stats_frag()
with top_r:
    render_injector()
st.markdown('<hr style="border-color:var(--line);margin:8px 0">', unsafe_allow_html=True)

col_q, col_d, col_r = st.columns([1.15, 2.3, 1.35], gap="small")
with col_q:
    with st.container(height=760, border=False):
        queue_frag()
with col_d:
    with st.container(height=760, border=False):
        detail_frag()
with col_r:
    with st.container(height=760, border=False):
        rail_frag()
