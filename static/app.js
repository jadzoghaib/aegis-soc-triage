/* Aegis UI — the ontology rendered as linked views.
   Poll-based; every derived fact links to the n8n execution that produced it. */

const $ = (sel, el = document) => el.querySelector(sel);
const $$ = (sel, el = document) => [...el.querySelectorAll(sel)];

let activeIncident = null;
let activeTab = "feed";
const execCache = new Map();   // execution_id -> {status, url, ...}
let n8nUp = false;

async function api(path, opts) {
  const r = await fetch(path, opts);
  if (!r.ok) throw new Error(`${path}: HTTP ${r.status} ${await r.text()}`);
  return r.json();
}
const esc = s => String(s ?? "").replace(/[&<>"']/g,
  c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const t = iso => iso ? new Date(iso.includes("Z") || iso.includes("+") ? iso : iso + "Z")
  .toLocaleTimeString([], {hour: "2-digit", minute: "2-digit", second: "2-digit"}) : "—";

function toast(msg, ms = 3500) {
  const el = document.createElement("div");
  el.className = "toast"; el.textContent = msg;
  document.body.appendChild(el);
  setTimeout(() => el.remove(), ms);
}

/* tiny markdown: headers, bold, bullets, code */
function md(src) {
  if (!src) return "";
  return esc(src)
    .replace(/^### (.*)$/gm, "<h3>$1</h3>")
    .replace(/^## (.*)$/gm, "<h2>$1</h2>")
    .replace(/^# (.*)$/gm, "<h1>$1</h1>")
    .replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>")
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/^[-*] (.*)$/gm, "<li>$1</li>")
    .replace(/(<li>.*<\/li>\n?)+/g, m => `<ul>${m}</ul>`)
    .replace(/\n{2,}/g, "</p><p>")
    .replace(/^(?!<[hup])(.+)$/gm, "$1<br>");
}

/* ---------------- top bar ---------------- */

async function refreshStats() {
  try {
    const s = await api("/api/stats");
    $("#stats").innerHTML = `
      <span class="stat"><b>${s.open_incidents}</b><span class="lbl">open</span></span>
      <span class="stat crit"><b>${s.by_severity.critical || 0}</b><span class="lbl">critical</span></span>
      <span class="stat warn"><b>${s.by_severity.high || 0}</b><span class="lbl">high</span></span>
      <span class="stat"><b>${s.alerts_24h}</b><span class="lbl">alerts 24h</span></span>
      <span class="stat warn"><b>${s.awaiting_approval}</b><span class="lbl">await approval</span></span>
      <span class="stat"><b>${s.disagreements}</b><span class="lbl">sev disputes</span></span>
      <span class="stat"><b>${s.dead_letters}</b><span class="lbl">rejects</span></span>`;
  } catch { /* app restarting */ }
}

async function refreshN8n() {
  try {
    const w = await api("/api/ops/workflows");
    n8nUp = w.n8n === "up";
    $("#n8n-dot").className = n8nUp ? "up" : "down";
    $("#n8n-label").textContent = n8nUp
      ? `n8n · ${w.workflows.filter(x => x.active).length} active workflows` : "n8n offline";
  } catch { n8nUp = false; $("#n8n-dot").className = "down"; }
}

async function loadScenarios() {
  const sc = await api("/api/scenarios");
  $("#scenario-select").innerHTML = Object.entries(sc)
    .map(([k, v]) => `<option value="${k}" title="${esc(v.title)}">${k} (${v.steps})</option>`).join("");
}

$("#fire-btn").onclick = async () => {
  const name = $("#scenario-select").value;
  $("#fire-btn").disabled = true;
  try {
    const r = await api(`/api/simulate/${name}`, {method: "POST"});
    toast(`Injecting "${r.scenario}" — ${r.steps} alerts → n8n ingest webhook`);
  } catch (e) { toast(`Failed: ${e.message}`); }
  setTimeout(() => $("#fire-btn").disabled = false, 1500);
};

/* ---------------- incident queue ---------------- */

async function refreshQueue() {
  const q = $("#queue-filter").value;
  const list = await api("/api/incidents" + (q ? `?queue=${q}` : ""));
  const el = $("#queue-list");
  if (!list.length) { el.innerHTML = `<div class="empty">No incidents yet — inject a scenario.</div>`; return; }
  el.innerHTML = list.map(i => `
    <div class="inc-card ${i.id === activeIncident ? "active" : ""}" data-id="${i.id}">
      <div class="row1">
        <span class="key">${i.incident_key}</span>
        ${i.final_severity ? `<span class="chip sev-${i.final_severity}">${i.final_severity}</span>` : `<span class="chip">triaging…</span>`}
        ${i.disagreement ? `<span class="chip flag">sev dispute</span>` : ""}
      </div>
      <div class="title">${esc(i.title)}</div>
      <div class="meta">
        <span class="chip">${i.status.replace("_", " ")}</span>
        ${i.queue ? `<span class="chip q">${i.queue}</span>` : ""}
        <span class="chip">${i.alert_count} alerts</span>
      </div>
    </div>`).join("");
  $$(".inc-card", el).forEach(c => c.onclick = () => { activeIncident = +c.dataset.id; renderDetail(); refreshQueue(); });
}
$("#queue-filter").onchange = refreshQueue;

/* ---------------- execution lineage ---------------- */

async function execStatus(id) {
  if (!id) return null;
  if (execCache.has(id)) return execCache.get(id);
  try {
    const e = await api(`/api/ops/executions/${id}`);
    if (e && !e.error) {
      if (["success", "error", "canceled"].includes(e.status)) execCache.set(id, e);
      return e;
    }
  } catch { }
  return null;
}

function linRow(stage, wf, execId, extra = "") {
  return {stage, wf, execId, extra};
}

async function renderLineage(d) {
  const rows = [];
  d.alerts.forEach(a => rows.push(linRow(`ingest · ${a.source}`, a.ingest_workflow, a.ingest_execution_id, a.alert_uid?.slice(0, 10))));
  d.indicators.filter(i => i.enrich_execution_id)
    .forEach(i => rows.push(linRow("enrichment", i.enrich_workflow, i.enrich_execution_id, i.value)));
  if (d.incident.correlate_execution_id) rows.push(linRow("correlation", "aegis/correlate", d.incident.correlate_execution_id));
  if (d.incident.triage_execution_id) rows.push(linRow("triage + routing", "aegis/triage-incident", d.incident.triage_execution_id));
  if (d.incident.summary_execution_id && d.incident.summary_execution_id !== d.incident.triage_execution_id)
    rows.push(linRow("analyst summary", "aegis/triage-incident", d.incident.summary_execution_id));
  d.playbook_runs.forEach(r => rows.push(linRow(`containment · ${r.playbook}`, r.workflow, r.execution_id, r.target)));
  d.tickets.forEach(tk => rows.push(linRow("ticket", tk.workflow, tk.execution_id, tk.ticket_key)));

  const seen = new Set();
  const uniq = rows.filter(r => r.execId && !seen.has(r.execId + r.stage) && seen.add(r.execId + r.stage));
  const html = await Promise.all(uniq.map(async r => {
    const e = await execStatus(r.execId);
    const st = e?.status || "unknown";
    const link = e?.url ? `<a href="${e.url}" target="_blank" title="open in n8n">#${r.execId}</a>` : `#${r.execId}`;
    return `<div class="lin-row">
      <span>${esc(r.stage)}</span>
      <span class="wf">${esc(r.wf || "—")} <span style="color:var(--muted)">${esc(r.extra || "")}</span></span>
      <span class="st-${st}">${st}</span><span class="mono">${link}</span>
    </div>`;
  }));
  return html.join("") || `<div class="empty">No executions recorded yet.</div>`;
}

/* ---------------- incident detail ---------------- */

const STAGES = ["open", "classified", "routed", "awaiting_containment", "contained", "resolved"];

function stageRail(status) {
  const terminal = status === "false_positive";
  const idx = STAGES.indexOf(status);
  return `<div class="stages">${STAGES.map((s, i) => {
    const cls = terminal ? "" : i < idx ? "done" : i === idx ? "current" : "";
    return `<span class="stage ${cls}">${s.replace("_", " ")}</span>`;
  }).join("")}${terminal ? `<span class="stage current" style="border-color:var(--low);color:var(--low)">false positive</span>` : ""}</div>`;
}

function killChain(d) {
  const byTactic = {};
  d.techniques.forEach(tc => (byTactic[tc.tactic] = byTactic[tc.tactic] || []).push(tc));
  return `<div class="killchain">${d.tactic_order.map(tac => {
    const hits = byTactic[tac];
    return `<div class="kc-tactic ${hits ? "hit" : ""}">${tac.replace("-", " ")}
      ${hits ? hits.map(h => `<span class="tid" title="${esc(h.technique)} · ${h.source} · ${h.confidence}">${h.technique_id}</span>`).join("") : ""}
    </div>`;
  }).join("")}</div>`;
}

function attackGraph(d) {
  const assets = [...new Map(d.alerts.filter(a => a.asset_identifier)
    .map(a => [a.asset_identifier, a])).values()];
  const cols = [
    assets.map(a => ({id: "as:" + a.asset_identifier, label: a.asset_identifier, sub: `crit ${a.asset_criticality}`, color: "#8b5cf6"})),
    d.alerts.map(a => ({id: "al:" + a.id, label: a.rule_name, sub: a.source, color: "#38bdf8"})),
    d.indicators.map(i => ({id: "in:" + i.id, label: i.value.length > 26 ? i.value.slice(0, 24) + "…" : i.value,
      sub: `${i.type} · rep ${i.reputation ?? "?"}${i.blocked ? " · BLOCKED" : ""}`,
      color: (i.reputation ?? 0) >= 70 ? "#ef4444" : (i.reputation ?? 0) >= 40 ? "#d97706" : "#64748b"})),
  ];
  const colX = [30, 300, 570], rowH = 44, W = 860;
  const pos = {};
  cols.forEach((col, c) => col.forEach((n, r) => pos[n.id] = {x: colX[c], y: 26 + r * rowH}));
  const H = Math.max(...cols.map(c => c.length), 1) * rowH + 30;

  const edges = [];
  d.alerts.forEach(a => { if (a.asset_identifier) edges.push(["as:" + a.asset_identifier, "al:" + a.id]); });
  d.links.forEach(l => edges.push(["al:" + l.alert_id, "in:" + l.indicator_id]));

  const edgeEls = edges.filter(([f, g]) => pos[f] && pos[g]).map(([f, g]) =>
    `<line class="gedge" stroke="#2b3648" x1="${pos[f].x + 210}" y1="${pos[f].y + 14}" x2="${pos[g].x}" y2="${pos[g].y + 14}"/>`);
  const nodeEls = cols.flat().map(n => `
    <g class="gnode" transform="translate(${pos[n.id].x},${pos[n.id].y})">
      <rect width="210" height="30" rx="3" fill="#141b24" stroke="${n.color}" stroke-width="1"/>
      <text x="8" y="13">${esc(n.label)}</text><text x="8" y="24" class="sub">${esc(n.sub)}</text>
    </g>`);
  return `<div id="graph-box"><svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}">
    ${edgeEls.join("")}${nodeEls.join("")}
    <text x="30" y="14" class="sub" fill="#8494a7" font-size="9">ASSETS</text>
    <text x="300" y="14" fill="#8494a7" font-size="9">ALERTS</text>
    <text x="570" y="14" fill="#8494a7" font-size="9">INDICATORS</text>
  </svg></div>`;
}

async function renderDetail() {
  if (!activeIncident) return;
  let d;
  try { d = await api(`/api/incidents/${activeIncident}`); }
  catch { return; }
  const i = d.incident;

  const verdictChips = ind => ind.verdicts.map(v =>
    `<span class="chip" title="score ${v.score} · ${(v.tags || []).join(", ")}">${v.source}${v.malicious ? " ⚠" : ""}</span>`).join(" ");

  $("#detail").innerHTML = `
  <div class="dsec" id="d-header">
    <div class="top">
      <span class="key">${i.incident_key}</span>
      ${i.final_severity ? `<span class="chip sev-${i.final_severity}">${i.final_severity}</span>` : ""}
      ${i.disagreement ? `<span class="chip flag" title="rules said ${i.rule_severity}, LLM said ${i.llm_severity}">sev dispute: rules=${i.rule_severity} llm=${i.llm_severity}</span>`
        : i.rule_severity ? `<span class="chip" title="rules and LLM agree">rules=${i.rule_severity} llm=${i.llm_severity ?? "—"}</span>` : ""}
      ${i.queue ? `<span class="chip q">${i.queue}</span>` : ""}
      <div class="actions">
        <button class="btn" id="act-fp">Mark false positive</button>
        <button class="btn ok" id="act-resolve">Resolve</button>
      </div>
    </div>
    <h2 style="margin-top:8px">${esc(i.title)}</h2>
    ${stageRail(i.status)}
  </div>

  <div class="dsec"><h3>ATT&CK kill chain</h3>${killChain(d)}</div>

  ${i.summary_md ? `<div class="dsec"><h3>Analyst summary <span style="letter-spacing:0;text-transform:none">— generated by pipeline, exec <span class="mono">#${i.summary_execution_id || "?"}</span></span></h3>
    <div class="summary"><p>${md(i.summary_md)}</p></div></div>` : ""}

  <div class="dsec"><h3>Correlation graph</h3>${attackGraph(d)}</div>

  <div class="dsec"><h3>Containment playbooks ${d.playbook_runs.some(r => r.status === "awaiting_approval") ? '<span class="chip flag">approval required</span>' : ""}</h3>
    ${d.playbook_runs.map(r => `
      <div class="pbrun st-${r.status}">
        <span class="pb-name">${r.playbook}</span>
        <span class="pb-target">${esc(r.target)}</span>
        <span class="pb-rat">${esc(r.rationale || "")}</span>
        <span class="chip">${r.status.replace("_", " ")}${r.decided_by ? " · " + esc(r.decided_by) : ""}</span>
        ${r.status === "awaiting_approval" ? `
          <button class="btn ok pb-approve" data-id="${r.id}">Approve</button>
          <button class="btn danger pb-deny" data-id="${r.id}">Deny</button>` : ""}
      </div>`).join("") || `<div class="empty">No containment proposed.</div>`}
  </div>

  <div class="dsec"><h3>Alerts (${d.alerts.length})</h3>
    <table><tr><th>observed</th><th>source</th><th>rule</th><th>asset</th><th>title</th></tr>
    ${d.alerts.map(a => `<tr><td class="mono">${t(a.observed_at)}</td><td><span class="chip src">${a.source}</span></td>
      <td class="mono">${a.rule_name}</td><td class="mono">${esc(a.asset_identifier || "—")}</td><td>${esc(a.title)}</td></tr>`).join("")}
    </table></div>

  <div class="dsec"><h3>Indicators (${d.indicators.length})</h3>
    <table><tr><th>value</th><th>type</th><th>reputation</th><th>intel verdicts</th><th>state</th></tr>
    ${d.indicators.map(x => `<tr>
      <td class="mono">${esc(x.value)}</td><td>${x.type}</td>
      <td><span class="repbar"><i style="width:${x.reputation ?? 0}%;background:${(x.reputation ?? 0) >= 70 ? "var(--critical)" : (x.reputation ?? 0) >= 40 ? "var(--medium)" : "var(--low)"}"></i></span><span class="mono">${x.reputation ?? "—"}</span></td>
      <td>${verdictChips(x) || "—"}</td>
      <td>${x.blocked ? '<span class="chip flag">blocked</span>' : "—"}</td></tr>`).join("")}
    </table></div>

  ${d.tickets.length ? `<div class="dsec"><h3>Tickets</h3>${d.tickets.map(tk =>
    `<div class="feed-item"><span class="mono" style="color:var(--accent)">${tk.ticket_key}</span> ${esc(tk.title)}
     <span class="chip">${tk.status}</span>${tk.external_ref ? ` <a href="${tk.external_ref}" target="_blank">external ↗</a>` : ""}</div>`).join("")}</div>` : ""}

  <div class="dsec"><h3>Pipeline lineage <span style="letter-spacing:0;text-transform:none">— every derived fact traces to its n8n execution</span></h3>
    <div id="lineage">loading…</div></div>

  <div class="dsec"><h3>Audit timeline</h3>
    ${d.events.map(e => `<div class="evt"><span class="t">${t(e.at)}</span>
      <span><span class="kind">${e.kind}</span> <span class="actor">${esc(e.actor)}</span>
      ${e.detail ? `<span style="color:var(--muted)"> ${esc(JSON.stringify(e.detail)).slice(0, 140)}</span>` : ""}</span></div>`).join("")}
  </div>`;

  $("#act-resolve").onclick = () => incidentStatus("resolved");
  $("#act-fp").onclick = () => incidentStatus("false_positive");
  $$(".pb-approve").forEach(b => b.onclick = () => decide(b.dataset.id, "approve"));
  $$(".pb-deny").forEach(b => b.onclick = () => decide(b.dataset.id, "deny"));

  renderLineage(d).then(html => { const el = $("#lineage"); if (el) el.innerHTML = html; });
}

async function incidentStatus(status) {
  const actor = localStorage.getItem("aegis_analyst") ||
    prompt("Your analyst handle (for the audit log):", "jad") || "analyst";
  localStorage.setItem("aegis_analyst", actor);
  await api(`/api/incidents/${activeIncident}/status`,
    {method: "POST", headers: {"Content-Type": "application/json"},
     body: JSON.stringify({status, actor})});
  toast(`Incident marked ${status}`); renderDetail(); refreshQueue();
}

async function decide(runId, decision) {
  const actor = localStorage.getItem("aegis_analyst") ||
    prompt("Your analyst handle (for the audit log):", "jad") || "analyst";
  localStorage.setItem("aegis_analyst", actor);
  try {
    const r = await api(`/api/playbook-runs/${runId}/decision`,
      {method: "POST", headers: {"Content-Type": "application/json"},
       body: JSON.stringify({decision, decided_by: actor})});
    toast(r.n8n_resumed
      ? `${decision === "approve" ? "Approved" : "Denied"} — n8n workflow resumed (${r.n8n_detail})`
      : `Recorded, but n8n resume failed: ${r.n8n_detail}`);
  } catch (e) { toast(`Failed: ${e.message}`); }
  setTimeout(() => { renderDetail(); refreshQueue(); }, 800);
}

/* ---------------- right rail ---------------- */

$$("#rail .tab").forEach(b => b.onclick = () => {
  activeTab = b.dataset.tab;
  $$("#rail .tab").forEach(x => x.classList.toggle("active", x === b));
  renderRail();
});

async function renderRail() {
  const el = $("#rail-body");
  try {
    if (activeTab === "feed") {
      const feed = await api("/api/alerts/feed?limit=40");
      el.innerHTML = feed.map(a => `<div class="feed-item">
        <span class="t">${t(a.received_at)}</span> <span class="chip src">${a.source}</span>
        <span class="mono">${a.rule_name}</span><br>${esc(a.title)}
        ${a.incident_key ? `<span class="chip q">${a.incident_key}</span>` : '<span class="chip">standalone</span>'}
      </div>`).join("") || `<div class="empty">No alerts.</div>`;
    } else if (activeTab === "ops") {
      const [w, ex] = await Promise.all([api("/api/ops/workflows"), api("/api/ops/executions?limit=25")]);
      el.innerHTML = `
        <div class="feed-item" style="color:var(--muted)">${w.n8n === "up" ? "n8n reachable" : "n8n OFFLINE — " + esc(w.error || "")}</div>
        ${w.workflows.map(x => `<div class="feed-item"><span class="mono" style="color:var(--accent)">${esc(x.name)}</span>
          <span class="chip ${x.active ? "q" : ""}">${x.active ? "active" : "inactive"}</span></div>`).join("")}
        <div class="col-head" style="position:static">Recent executions</div>
        ${(ex.executions || []).map(e => `<div class="feed-item">
          <span class="t">${t(e.started_at)}</span> <span class="mono">${esc(e.workflow_name || e.workflow_id)}</span>
          <span class="chip" style="color:${e.status === "success" ? "var(--ok)" : e.status === "error" ? "var(--critical)" : "var(--medium)"}">${e.status}</span>
          <a href="${e.url}" target="_blank">open ↗</a></div>`).join("")}`;
    } else if (activeTab === "audit") {
      const evts = await api("/api/events?limit=80");
      el.innerHTML = evts.map(e => `<div class="feed-item"><span class="t">${t(e.at)}</span>
        <span class="kind mono" style="color:var(--accent)">${e.kind}</span>
        <span class="actor" style="color:var(--medium)">${esc(e.actor)}</span>
        ${e.workflow ? `<span class="chip">${esc(e.workflow)}</span>` : ""}</div>`).join("");
    } else if (activeTab === "dead") {
      const dl = await api("/api/dead-letters");
      el.innerHTML = dl.map(x => `<div class="feed-item"><span class="t">${t(x.received_at)}</span>
        <span class="chip flag">${esc(x.reason)}</span> <span class="chip src">${esc(x.source || "?")}</span><br>
        <span class="mono" style="color:var(--muted)">${esc(x.raw).slice(0, 160)}</span></div>`).join("")
        || `<div class="empty">Nothing rejected — the validation boundary is quiet.</div>`;
    } else if (activeTab === "digests") {
      const dg = await api("/api/digests");
      el.innerHTML = `<div class="feed-item"><button class="btn primary" id="run-digest">Run digest now</button> <span style="color:var(--muted);font-size:11px">fires the workflow's on-demand trigger</span></div>` +
        (dg.map(x => `<div class="feed-item"><span class="t">${t(x.created_at)}</span>
        <div class="summary" style="margin-top:6px"><p>${md(x.body_md)}</p></div></div>`).join("")
        || `<div class="empty">No digests yet — scheduled daily 07:00, or run it now.</div>`);
      $("#run-digest").onclick = async () => { const r = await api("/api/ops/run-digest", {method: "POST"}); toast(r.triggered ? "Digest workflow triggered" : "Trigger failed: " + (r.error || r.status)); setTimeout(renderRail, 4000); };
    }
  } catch (e) { el.innerHTML = `<div class="empty">${esc(e.message)}</div>`; }
}

/* ---------------- boot ---------------- */

loadScenarios();
refreshStats(); refreshN8n(); refreshQueue(); renderRail();
setInterval(refreshStats, 5000);
setInterval(refreshN8n, 10000);
setInterval(refreshQueue, 4000);
setInterval(() => { if (activeIncident) renderDetail(); }, 5000);
setInterval(renderRail, 6000);
