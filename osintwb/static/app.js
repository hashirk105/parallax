"use strict";
/* Parallax front end — vanilla JS, no external requests. All server text is escaped before insertion. */

const $ = (sel, el = document) => el.querySelector(sel);
const $$ = (sel, el = document) => Array.from(el.querySelectorAll(sel));
const view = $("#view");

const QT_LABEL = { phone: "Phone number", username: "Username", email: "Email address", name: "Name", domain: "Domain or URL" };
const QT_HINT = {
  phone: "International (+44 20 7946 0958) or national format with a region",
  username: "Exact handle without @",
  email: "Single address",
  name: "Person or organisation name; searched in public web indexes and company registers",
  domain: "example.org or a full URL",
};
const STATUS_LABEL = { pending: "Queued", running: "Running", success: "Success", partial: "Partial result", no_result: "No result",
  api_key_required: "API key required", rate_limited: "Rate limited", timeout: "Timeout", unavailable: "Unavailable",
  unsupported: "Unsupported", error: "Error" };
const PROV_LABEL = { corroborated: "Corroborated", provider_reported: "Provider-reported", unverified: "Unverified",
  investigator: "Investigator", analytical: "Analytical" };

let META = null;
let PROVIDERS = null;
let pollTimer = null;
const ui = { qt: "phone", tab: "findings", selProvider: null, filters: { q: "", prov: "", conf: "", cat: "" }, showRaw: false };

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function safeUrl(u) {
  try { const x = new URL(u); return (x.protocol === "http:" || x.protocol === "https:") ? x.href : null; } catch { return null; }
}
function extLink(u, text) {
  const s = safeUrl(u);
  return s ? `<a href="${esc(s)}" target="_blank" rel="noopener noreferrer">${esc(text ?? u)}</a>` : esc(text ?? u ?? "");
}
function when(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return isNaN(d) ? esc(iso) : d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}
function st(status) { return `<span class="st ${esc(status)}">${esc(STATUS_LABEL[status] || status)}</span>`; }

async function api(method, path, body) {
  const opt = { method, headers: { "X-OSINT-Client": "1" } };
  if (body !== undefined) { opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(body); }
  const r = await fetch(path, opt);
  const data = r.headers.get("content-type")?.includes("json") ? await r.json() : null;
  if (!r.ok) {
    let msg = data?.detail ?? `Request failed (${r.status})`;
    if (Array.isArray(msg)) msg = msg.map(e => `${e.loc?.slice(-1)[0]}: ${e.msg}`).join("; ");
    throw new Error(msg);
  }
  return data;
}

let toastT;
function toast(msg, err = false) {
  const t = $("#toast");
  t.textContent = msg;
  t.className = "show" + (err ? " err" : "");
  clearTimeout(toastT);
  toastT = setTimeout(() => (t.className = ""), 3600);
}

async function loadProviders(force = false) {
  if (!PROVIDERS || force) PROVIDERS = await api("GET", "/api/providers");
  return PROVIDERS;
}
const pname = slug => (PROVIDERS?.find(p => p.slug === slug)?.name) || (slug === "analysis" ? "Analysis" : slug === "investigator" ? "Investigator" : slug);

/* ------------------------------------------------------------------ router */
async function route() {
  clearTimeout(pollTimer);
  const h = location.hash.replace(/^#/, "") || "/";
  const parts = h.split("/").filter(Boolean);
  $$(".rail nav a").forEach(a => a.classList.toggle("active",
    (parts[0] || "home") === a.dataset.nav || (parts[0] === "inv" && a.dataset.nav === "history")));
  try {
    if (!META) META = await api("GET", "/api/meta");
    $("#rail-foot").textContent = `Version ${META.version}. Keys stored in ${META.secrets_backend === "os-keyring" ? "OS keyring" : "local 0600 file"}`;
    await loadProviders();
    if (parts[0] === "inv" && parts[1]) return renderInvestigation(parts[1]);
    if (parts[0] === "history") return renderHistory();
    if (parts[0] === "sources") return renderSources();
    if (parts[0] === "settings") return renderSettings();
    return renderHome();
  } catch (e) {
    view.innerHTML = `<div class="empty">Could not load this page: ${esc(e.message)}</div>`;
  }
}
window.addEventListener("hashchange", route);

/* ------------------------------------------------------------------ home / new investigation */
async function renderHome() {
  const recent = (await api("GET", "/api/investigations")).slice(0, 6);
  const regions = META.regions.map(r => `<option value="${r.code}">${r.code} +${r.calling_code}</option>`).join("");
  view.innerHTML = `
    <div class="page-head"><div><h1>New investigation</h1>
      <p class="muted">Enter one identifier. Each selected source runs in parallel and its result is recorded with attribution.</p></div></div>
    <div class="cols">
      <form class="panel stack" id="newf" autocomplete="off">
        <div class="seg" role="group" aria-label="Query type">
          ${Object.entries(QT_LABEL).map(([k, v]) => `<button type="button" data-qt="${k}" aria-pressed="${k === ui.qt}">${v}</button>`).join("")}
        </div>
        <div>
          <label for="q" id="qlabel"></label>
          <div class="qrow" id="qrow">
            <input type="text" id="q" required maxlength="256" spellcheck="false">
            <select id="region" aria-label="Default region">${regions}</select>
          </div>
          <div class="preview" id="preview"></div>
        </div>
        <div class="grid2">
          <div><label for="title">Case title</label><input type="text" id="title" maxlength="200" placeholder="Optional"></div>
          <div><label for="scope">Scope and authorisation</label><input type="text" id="scope" maxlength="4000" placeholder="e.g. Ticket SEC-214, fraud triage of inbound number"></div>
        </div>
        <div>
          <div class="row" style="justify-content:space-between;margin-bottom:6px">
            <label style="margin:0">Sources for this query type</label>
            <span class="small"><a href="#" id="selall">Select all</a> · <a href="#" id="selnone">Clear</a></span>
          </div>
          <div class="plist" id="plist"></div>
        </div>
        <div class="row"><button class="btn primary" type="submit" id="runbtn">Run investigation</button>
          <span class="small muted" id="runhint"></span></div>
      </form>
      <section class="panel">
        <h2 style="margin-bottom:12px">Recent cases</h2>
        ${recent.length ? `<table class="tbl"><tbody>${recent.map(r => `
          <tr><td><a href="#/inv/${esc(r.id)}">${esc(r.title)}</a><div class="snip">${esc(QT_LABEL[r.query_type])} · ${when(r.created_at)}</div></td>
          <td class="small muted" style="text-align:right">${r.with_data}/${r.providers} sources<br>${r.findings} findings</td></tr>`).join("")}</tbody></table>`
          : `<div class="empty">No cases yet. Your first investigation will appear here.</div>`}
      </section>
    </div>`;
  $("#region").value = (await api("GET", "/api/settings")).default_region;
  const setType = qt => {
    ui.qt = qt;
    $$("[data-qt]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.qt === qt)));
    $("#qlabel").textContent = QT_LABEL[qt];
    $("#q").placeholder = QT_HINT[qt];
    $("#region").hidden = qt !== "phone";
    $("#qrow").style.gridTemplateColumns = qt === "phone" ? "" : "1fr";
    $("#preview").textContent = "";
    drawPicks();
  };
  const drawPicks = () => {
    const list = PROVIDERS.filter(p => p.query_types.includes(ui.qt));
    $("#plist").innerHTML = list.map(p => {
      const ready = p.enabled && p.configured;
      const hint = !p.enabled ? "Disabled in Sources" : !p.configured ? "Needs API key" : p.integration;
      return `<label class="pick ${ready ? "" : "off"}"><input type="checkbox" value="${esc(p.slug)}" ${ready ? "checked" : ""}>
        <span><span class="t">${esc(p.name)}</span><br><span class="h">${esc(hint)}</span></span></label>`;
    }).join("");
    updateHint();
  };
  const updateHint = () => {
    const n = $$("#plist input:checked").length;
    $("#runhint").textContent = n ? `${n} source${n > 1 ? "s" : ""} selected` : "Select at least one source";
    $("#runbtn").disabled = !n;
  };
  $("#plist").addEventListener("change", updateHint);
  $$("[data-qt]").forEach(b => b.addEventListener("click", () => setType(b.dataset.qt)));
  $("#selall").addEventListener("click", e => { e.preventDefault(); $$("#plist input").forEach(i => (i.checked = true)); updateHint(); });
  $("#selnone").addEventListener("click", e => { e.preventDefault(); $$("#plist input").forEach(i => (i.checked = false)); updateHint(); });
  let pt;
  const preview = () => {
    clearTimeout(pt);
    if (ui.qt !== "phone" || !$("#q").value.trim()) { $("#preview").textContent = ""; return; }
    pt = setTimeout(async () => {
      try {
        const p = await api("GET", `/api/phone/preview?number=${encodeURIComponent($("#q").value)}&region=${$("#region").value}`);
        $("#preview").className = "preview" + (p.is_valid ? "" : " bad");
        $("#preview").textContent = `${p.e164} · ${p.region || "unknown region"} · ${p.number_type.replace(/_/g, " ")} · ` +
          (p.is_valid ? "matches the numbering plan" : p.is_possible ? "possible length, but not a valid number for its region" : "not a possible number");
      } catch (e) { $("#preview").className = "preview bad"; $("#preview").textContent = e.message; }
    }, 250);
  };
  $("#q").addEventListener("input", preview);
  $("#region").addEventListener("change", preview);
  $("#newf").addEventListener("submit", async e => {
    e.preventDefault();
    $("#runbtn").disabled = true;
    try {
      const r = await api("POST", "/api/investigations", {
        query_type: ui.qt, query: $("#q").value, default_region: ui.qt === "phone" ? $("#region").value : null,
        title: $("#title").value, scope: $("#scope").value, providers: $$("#plist input:checked").map(i => i.value),
      });
      ui.tab = "findings"; ui.selProvider = null; ui.filters = { q: "", prov: "", conf: "", cat: "" };
      location.hash = `#/inv/${r.id}`;
    } catch (err) { toast(err.message, true); $("#runbtn").disabled = false; }
  });
  setType(ui.qt);
  $("#q").focus();
}

/* ------------------------------------------------------------------ investigation */
let INV = null;

async function renderInvestigation(id) {
  INV = await api("GET", `/api/investigations/${encodeURIComponent(id)}`);
  view.innerHTML = `
    <div class="page-head">
      <div><div class="case-id">${esc(INV.id)}</div><h1 id="inv-title"></h1>
        <div class="row small muted" style="margin-top:6px">
          <span>${esc(QT_LABEL[INV.query_type])}</span><span class="ident">${esc(INV.query)}</span>
          <span id="inv-status"></span><span>Opened ${when(INV.created_at)}</span></div></div>
      <div class="row">
        <button class="btn" id="cancel" hidden>Stop</button>
        <a class="btn" id="pdf" href="#">PDF report</a><a class="btn" id="xlsx" href="#">Excel workbook</a>
        <button class="btn danger ghost" id="del">Delete case</button>
      </div>
    </div>
    <div class="facts" id="facts"></div>
    <div class="board" id="board" aria-label="Source run status"></div>
    <div id="pdetail"></div>
    <div class="tabs" role="tablist" id="tabs"></div>
    <div id="tabbody"></div>`;
  $("#del").addEventListener("click", async () => {
    if (!confirm(`Delete ${INV.id} and all of its findings, evidence and notes? This cannot be undone.`)) return;
    await api("DELETE", `/api/investigations/${INV.id}`);
    toast("Case deleted"); location.hash = "#/history";
  });
  $("#cancel").addEventListener("click", async () => { await api("POST", `/api/investigations/${INV.id}/cancel`); toast("Stopping…"); });
  const exportLink = kind => e => { e.preventDefault(); ui.tab = "export"; drawTabs(); drawTab(); };
  $("#pdf").addEventListener("click", exportLink("pdf"));
  $("#xlsx").addEventListener("click", exportLink("xlsx"));
  $("#board").addEventListener("click", e => {
    const c = e.target.closest(".cell"); if (!c) return;
    ui.selProvider = ui.selProvider === c.dataset.slug ? null : c.dataset.slug;
    if (ui.tab !== "findings") ui.tab = "findings";
    drawLive(); drawTabs(); drawTab();
  });
  drawLive(); drawTabs(); drawTab();
  schedulePoll();
}

function schedulePoll() {
  clearTimeout(pollTimer);
  if (!INV?.running) return;
  pollTimer = setTimeout(async () => {
    if (!location.hash.startsWith(`#/inv/${INV.id}`)) return;
    try {
      INV = await api("GET", `/api/investigations/${INV.id}`);
      drawLive(); drawTabs();
      if (["findings", "analysis", "sources", "pivots"].includes(ui.tab)) drawTab(true);
    } catch { /* transient */ }
    schedulePoll();
  }, 1300);
}

const results = () => Object.values(INV.results);
function factualFindings() {
  return [...results().flatMap(r => r.findings), ...INV.investigator_findings].filter(f => f.category !== "search.pivot");
}

function drawLive() {
  $("#inv-title").textContent = INV.title;
  $("#inv-status").innerHTML = INV.running ? st("running") : `<span class="st ${INV.status === "completed" ? "success" : "error"}">${esc(INV.status)}</span>`;
  $("#cancel").hidden = !INV.running;
  const rs = results();
  const done = rs.filter(r => !["pending", "running"].includes(r.status)).length;
  const withData = rs.filter(r => ["success", "partial"].includes(r.status)).length;
  const f = factualFindings();
  const corr = f.filter(x => x.provenance === "corroborated").length;
  const conflicts = INV.analysis.filter(a => a.category === "analysis.conflict").length;
  $("#facts").innerHTML = `
    <div><b>${done}/${rs.length}</b><span>sources finished</span></div>
    <div><b>${withData}</b><span>returned data</span></div>
    <div><b>${f.length}</b><span>findings</span></div>
    <div><b>${corr}</b><span>independently corroborated</span></div>
    <div><b>${conflicts}</b><span>source conflicts</span></div>
    <div><b>${INV.evidence.length}</b><span>evidence items</span></div>`;
  $("#board").innerHTML = rs.map(r => `
    <button class="cell ${esc(r.status)} ${ui.selProvider === r.provider ? "sel" : ""}" data-slug="${esc(r.provider)}" title="${esc(r.summary || "")}">
      <div class="n">${esc(r.provider_name)}</div>
      <div class="s">${esc(STATUS_LABEL[r.status] || r.status)}${r.findings.length ? ` · ${r.findings.length}` : ""}${r.duration_ms != null ? ` · ${(r.duration_ms / 1000).toFixed(1)}s` : ""}</div>
    </button>`).join("");
  const sel = ui.selProvider && INV.results[ui.selProvider];
  $("#pdetail").innerHTML = sel ? `
    <div class="detail">
      <div class="row" style="justify-content:space-between"><h3>${esc(sel.provider_name)} ${st(sel.status)}</h3>
        <div class="row"><button class="btn sm" id="rerun" ${INV.running ? "disabled" : ""}>Run again</button>
        <button class="btn sm ghost" id="rawt">${ui.showRaw ? "Hide" : "Show"} raw response</button>
        <button class="btn sm ghost" id="pclose">Close</button></div></div>
      <p style="margin-top:6px">${esc(sel.summary || "—")}</p>
      ${sel.error && sel.error !== sel.summary ? `<p class="small" style="color:var(--bad);margin-top:4px">${esc(sel.error)}</p>` : ""}
      ${sel.status === "api_key_required" ? `<p class="small" style="margin-top:6px">Add the key under <a href="#/sources">Sources</a>, then run this source again.</p>` : ""}
      ${sel.limitations?.length ? `<ul>${sel.limitations.map(l => `<li>${esc(l)}</li>`).join("")}</ul>` : ""}
      ${ui.showRaw ? `<pre class="raw">${esc(JSON.stringify(sel.raw_data, null, 2) ?? "No raw data retained")}</pre>` : ""}
    </div>` : "";
  if (sel) {
    $("#pclose").addEventListener("click", () => { ui.selProvider = null; drawLive(); drawTab(); });
    $("#rawt").addEventListener("click", () => { ui.showRaw = !ui.showRaw; drawLive(); });
    $("#rerun").addEventListener("click", async () => {
      try {
        await api("POST", `/api/investigations/${INV.id}/rerun`, { providers: [sel.provider] });
        INV.running = true; INV.results[sel.provider].status = "pending"; drawLive(); schedulePoll();
      } catch (e) { toast(e.message, true); }
    });
  }
}

function drawTabs() {
  const pivots = results().flatMap(r => r.findings).filter(f => f.category === "search.pivot").length;
  const tabs = [["findings", "Findings", factualFindings().length], ["analysis", "Analysis", INV.analysis.length],
    ["sources", "Source URLs", null], ["pivots", "Search pivots", pivots], ["evidence", "Evidence", INV.evidence.length],
    ["notes", "Notes & conclusion", null], ["export", "Export", null]];
  $("#tabs").innerHTML = tabs.map(([k, l, n]) =>
    `<button role="tab" data-tab="${k}" aria-selected="${ui.tab === k}">${l}${n != null ? `<span class="count">${n}</span>` : ""}</button>`).join("");
  $$("#tabs button").forEach(b => b.addEventListener("click", () => { ui.tab = b.dataset.tab; drawTabs(); drawTab(); }));
}

function drawTab(refresh = false) {
  const body = $("#tabbody");
  if (ui.tab === "findings") return drawFindings(body, refresh);
  if (refresh && ["evidence", "notes", "export"].includes(ui.tab)) return;
  ({ analysis: drawAnalysis, sources: drawSources, pivots: drawPivots, evidence: drawEvidence, notes: drawNotes, export: drawExport })[ui.tab](body);
}

function drawFindings(body, refresh) {
  if (!refresh || !$("#ftable")) {
    const cats = [...new Set(factualFindings().map(f => f.category))].sort();
    body.innerHTML = `
      <div class="filters">
        <input type="text" id="fq" placeholder="Filter findings" value="${esc(ui.filters.q)}" aria-label="Filter findings">
        <select id="fprov" aria-label="Provenance"><option value="">All provenance</option>${Object.entries(PROV_LABEL).map(([k, v]) => `<option value="${k}">${v}</option>`).join("")}</select>
        <select id="fconf" aria-label="Confidence"><option value="">Any confidence</option><option>high</option><option>medium</option><option>low</option><option>n/a</option></select>
        <select id="fcat" aria-label="Category"><option value="">All categories</option>${cats.map(c => `<option>${esc(c)}</option>`).join("")}</select>
      </div><div id="ftable"></div>`;
    $("#fprov").value = ui.filters.prov; $("#fconf").value = ui.filters.conf; $("#fcat").value = ui.filters.cat;
    const upd = () => { ui.filters = { q: $("#fq").value, prov: $("#fprov").value, conf: $("#fconf").value, cat: $("#fcat").value }; drawFindingRows(); };
    $("#fq").addEventListener("input", upd);
    ["#fprov", "#fconf", "#fcat"].forEach(s => $(s).addEventListener("change", upd));
    $("#ftable").addEventListener("click", async e => {
      const b = e.target.closest("[data-ev]"); if (!b) return;
      const f = factualFindings().find(x => x.id === b.dataset.ev); if (!f) return;
      try {
        const ev = await api("POST", `/api/investigations/${INV.id}/evidence`,
          { title: `${f.label}: ${f.value}`.slice(0, 300), url: safeUrl(f.source_url) || null, note: `From ${pname(f.provider)}`, finding_id: f.id });
        INV.evidence.push(ev); drawLive(); drawTabs(); toast("Added to evidence");
      } catch (err) { toast(err.message, true); }
    });
  }
  drawFindingRows();
}

function drawFindingRows() {
  const fl = ui.filters, q = fl.q.toLowerCase();
  let rows = factualFindings();
  if (ui.selProvider) rows = rows.filter(f => f.provider === ui.selProvider);
  rows = rows.filter(f => (!fl.prov || f.provenance === fl.prov) && (!fl.conf || f.confidence === fl.conf) && (!fl.cat || f.category === fl.cat)
    && (!q || `${f.label} ${f.value} ${f.note || ""} ${f.attributes?.snippet || ""}`.toLowerCase().includes(q)));
  const order = { investigator: 0, corroborated: 1, provider_reported: 2, unverified: 3, analytical: 4 };
  rows.sort((a, b) => order[a.provenance] - order[b.provenance] || a.category.localeCompare(b.category));
  const evIds = new Set(INV.evidence.map(e => e.finding_id));
  const scope = ui.selProvider ? `<p class="small muted" style="margin-bottom:8px">Showing findings from ${esc(pname(ui.selProvider))} only. Click the source again to show all.</p>` : "";
  $("#ftable").innerHTML = scope + (rows.length ? `<table class="tbl"><thead><tr><th>Provenance</th><th>Finding</th><th>Value</th><th>Source</th><th>Confidence</th><th></th></tr></thead><tbody>
    ${rows.map(f => `<tr>
      <td><span class="prov ${f.provenance}">${PROV_LABEL[f.provenance]}</span></td>
      <td>${esc(f.label)}<div class="snip">${esc(f.category)}</div></td>
      <td class="val">${safeUrl(f.value) ? extLink(f.value) : esc(f.value)}
        ${f.source_url && f.source_url !== f.value ? `<div class="snip">${extLink(f.source_url, "Source")}</div>` : ""}
        ${f.attributes?.snippet ? `<div class="snip">${esc(f.attributes.snippet)}</div>` : ""}
        ${f.note ? `<div class="snip">${esc(f.note)}</div>` : ""}
        ${f.attributes?.corroborated_by ? `<div class="snip">Also reported by ${esc(f.attributes.corroborated_by.map(pname).join(", "))}</div>` : ""}</td>
      <td class="small">${esc(pname(f.provider))}</td>
      <td><span class="conf ${esc(f.confidence)}">${esc(f.confidence)}</span></td>
      <td>${evIds.has(f.id) ? `<span class="small muted">In evidence</span>` : `<button class="btn sm ghost" data-ev="${esc(f.id)}">Add to evidence</button>`}</td>
    </tr>`).join("")}</tbody></table>`
    : `<div class="empty">${INV.running ? "Waiting for sources to report…" : "No findings match these filters."}</div>`);
}

function drawAnalysis(body) {
  body.innerHTML = INV.analysis.length ? `<table class="tbl"><thead><tr><th>Observation</th><th>Detail</th><th>Basis</th></tr></thead><tbody>
    ${INV.analysis.map(a => `<tr><td><span class="prov ${a.provenance}">${esc(a.label)}</span></td><td class="val">${esc(a.value)}</td><td class="small muted">${esc(a.note || "")}</td></tr>`).join("")}
    </tbody></table><p class="small muted" style="margin-top:10px">Analysis runs when collection finishes. A value is corroborated only when two sources from different upstream data families agree.</p>`
    : `<div class="empty">${INV.running ? "Analysis runs when every source has finished." : "No cross-source observations for this case."}</div>`;
}

function drawSources(body) {
  const map = new Map();
  [...results().flatMap(r => r.findings), ...INV.investigator_findings].filter(f => f.source_url && f.category !== "search.pivot").forEach(f => {
    const e = map.get(f.source_url) || { url: f.source_url, provs: new Set(), n: 0 };
    e.provs.add(f.provider); e.n++; map.set(f.source_url, e);
  });
  const list = [...map.values()].sort((a, b) => b.provs.size - a.provs.size || b.n - a.n);
  body.innerHTML = list.length ? `<table class="tbl"><thead><tr><th>URL</th><th>Reported by</th><th>Findings</th></tr></thead><tbody>
    ${list.map(e => `<tr><td class="val">${extLink(e.url)}</td><td class="small">${esc([...e.provs].map(pname).join(", "))}</td><td>${e.n}</td></tr>`).join("")}</tbody></table>`
    : `<div class="empty">No source URLs recorded yet.</div>`;
}

function drawPivots(body) {
  const pv = results().flatMap(r => r.findings).filter(f => f.category === "search.pivot");
  body.innerHTML = pv.length ? `<p class="small muted" style="margin-bottom:10px">Pre-built searches for manual review. Opening a link sends the identifier to that search engine.</p>
    <table class="tbl"><thead><tr><th>Pivot</th><th>Query</th><th>Generated by</th></tr></thead><tbody>
    ${pv.map(f => `<tr><td>${extLink(f.source_url, f.label)}</td><td class="val small">${esc(f.value)}</td><td class="small muted">${esc(pname(f.provider))}</td></tr>`).join("")}</tbody></table>`
    : `<div class="empty">No pivots. Enable the search pivot builder under Sources.</div>`;
}

function drawEvidence(body) {
  body.innerHTML = `
    <div class="cols">
      <div>${INV.evidence.length ? `<table class="tbl"><thead><tr><th>Item</th><th>Recorded</th><th></th></tr></thead><tbody>
        ${INV.evidence.map(e => `<tr><td><b>${esc(e.title)}</b>${e.url ? `<div class="snip">${extLink(e.url)}</div>` : ""}${e.note ? `<div class="snip">${esc(e.note)}</div>` : ""}
          <div class="snip">${esc(e.id)}${e.finding_id ? ` · finding ${esc(e.finding_id)}` : ""}</div></td>
          <td class="small">${when(e.created_at)}</td><td><button class="btn sm ghost danger" data-del="${esc(e.id)}">Remove</button></td></tr>`).join("")}</tbody></table>`
        : `<div class="empty">No evidence yet. Use “Add to evidence” on a finding, or record an item here.</div>`}</div>
      <form class="panel stack" id="evf">
        <h2>Record evidence</h2>
        <div><label for="evt">Title</label><input type="text" id="evt" required maxlength="300"></div>
        <div><label for="evu">URL</label><input type="url" id="evu" maxlength="2000" placeholder="https://"></div>
        <div><label for="evn">Note</label><textarea id="evn" maxlength="5000" placeholder="What it shows, when it was captured, where the copy is stored"></textarea></div>
        <button class="btn primary" type="submit">Save evidence</button>
      </form>
    </div>`;
  $("#evf").addEventListener("submit", async e => {
    e.preventDefault();
    try {
      const ev = await api("POST", `/api/investigations/${INV.id}/evidence`, { title: $("#evt").value, url: $("#evu").value || null, note: $("#evn").value });
      INV.evidence.push(ev); drawLive(); drawTabs(); drawEvidence(body); toast("Evidence saved");
    } catch (err) { toast(err.message, true); }
  });
  $$("[data-del]", body).forEach(b => b.addEventListener("click", async () => {
    await api("DELETE", `/api/investigations/${INV.id}/evidence/${b.dataset.del}`);
    INV.evidence = INV.evidence.filter(x => x.id !== b.dataset.del); drawLive(); drawTabs(); drawEvidence(body);
  }));
}

function drawNotes(body) {
  body.innerHTML = `
    <div class="cols">
      <form class="panel stack" id="notesf">
        <div><label for="nt">Case title</label><input type="text" id="nt" maxlength="200" value="${esc(INV.title)}"></div>
        <div><label for="ns">Scope and authorisation</label><textarea id="ns" maxlength="4000">${esc(INV.scope)}</textarea></div>
        <div><label for="nn">Analyst notes</label><textarea id="nn" maxlength="50000" style="min-height:160px">${esc(INV.notes)}</textarea></div>
        <div><label for="nc">Conclusion (printed in the PDF report)</label><textarea id="nc" maxlength="20000">${esc(INV.conclusion)}</textarea></div>
        <button class="btn primary" type="submit">Save notes</button>
      </form>
      <div class="stack">
        <form class="panel stack" id="iff">
          <h2>Add an investigator finding</h2>
          <p class="small muted">For facts you established yourself. They are labelled as investigator-entered in every export.</p>
          <div><label for="ifl">Finding</label><input type="text" id="ifl" required maxlength="300"></div>
          <div><label for="ifv">Value</label><input type="text" id="ifv" required maxlength="5000"></div>
          <div class="grid2"><div><label for="ifu">Source URL</label><input type="url" id="ifu" maxlength="2000"></div>
            <div><label for="ifc">Confidence</label><select id="ifc"><option>medium</option><option>high</option><option>low</option></select></div></div>
          <div><label for="ifn">Note</label><input type="text" id="ifn" maxlength="5000"></div>
          <button class="btn" type="submit">Add finding</button>
        </form>
        ${INV.investigator_findings.length ? `<div class="panel"><table class="tbl"><tbody>${INV.investigator_findings.map(f =>
          `<tr><td>${esc(f.label)}<div class="snip">${esc(f.value)}</div></td><td><button class="btn sm ghost danger" data-fdel="${esc(f.id)}">Remove</button></td></tr>`).join("")}</tbody></table></div>` : ""}
      </div>
    </div>`;
  $("#notesf").addEventListener("submit", async e => {
    e.preventDefault();
    const patch = { title: $("#nt").value, scope: $("#ns").value, notes: $("#nn").value, conclusion: $("#nc").value };
    try { await api("PATCH", `/api/investigations/${INV.id}`, patch); Object.assign(INV, patch); drawLive(); toast("Notes saved"); }
    catch (err) { toast(err.message, true); }
  });
  $("#iff").addEventListener("submit", async e => {
    e.preventDefault();
    try {
      const f = await api("POST", `/api/investigations/${INV.id}/findings`, { label: $("#ifl").value, value: $("#ifv").value,
        source_url: $("#ifu").value || null, note: $("#ifn").value, confidence: $("#ifc").value });
      INV.investigator_findings.push(f); drawLive(); drawTabs(); drawNotes(body); toast("Finding added");
    } catch (err) { toast(err.message, true); }
  });
  $$("[data-fdel]", body).forEach(b => b.addEventListener("click", async () => {
    await api("DELETE", `/api/investigations/${INV.id}/findings/${b.dataset.fdel}`);
    INV.investigator_findings = INV.investigator_findings.filter(x => x.id !== b.dataset.fdel); drawLive(); drawTabs(); drawNotes(body);
  }));
}

async function drawExport(body) {
  const s = await api("GET", "/api/settings");
  body.innerHTML = `
    <form class="panel stack" id="exf" style="max-width:640px">
      <h2>Export this case</h2>
      ${INV.running ? `<p class="small" style="color:var(--warn)">Collection is still running; exports will only contain results received so far.</p>` : ""}
      <label class="row" style="color:var(--text);font-size:14px"><span class="switch"><input type="checkbox" id="exm" ${s.mask_identifiers_in_reports ? "checked" : ""}><span></span></span>
        Mask the investigated identifier</label>
      <p class="small muted" style="margin-top:-6px">Masking replaces the identifier in report text and omits search-pivot links. Source URLs are kept intact so findings stay verifiable.</p>
      <div class="grid2"><div><label for="exa">Analyst (PDF)</label><input type="text" id="exa" maxlength="120"></div>
        <div><label for="exo">Organisation (PDF)</label><input type="text" id="exo" maxlength="120"></div></div>
      <div><label for="exc">Classification banner (PDF)</label><input type="text" id="exc" maxlength="120" value="UNVERIFIED OSINT — AUTHORISED USE ONLY"></div>
      <div class="row"><a class="btn primary" id="expdf" href="#" download>Download PDF report</a><a class="btn" id="exx" href="#" download>Download Excel workbook</a></div>
    </form>`;
  const urls = () => {
    const m = $("#exm").checked ? 1 : 0;
    const qs = new URLSearchParams({ mask: m, analyst: $("#exa").value, organization: $("#exo").value, classification: $("#exc").value });
    $("#expdf").href = `/api/investigations/${INV.id}/report.pdf?${qs}`;
    $("#exx").href = `/api/investigations/${INV.id}/report.xlsx?mask=${m}`;
  };
  $("#exf").addEventListener("input", urls);
  urls();
}

/* ------------------------------------------------------------------ history */
async function renderHistory() {
  const list = await api("GET", "/api/investigations");
  view.innerHTML = `
    <div class="page-head"><div><h1>Case history</h1><p class="muted">${list.length} saved investigation${list.length === 1 ? "" : "s"}, stored locally.</p></div>
      ${list.length ? `<button class="btn danger" id="clear">Delete all cases</button>` : ""}</div>
    <div class="panel history">${list.length ? `<table class="tbl"><thead><tr><th>Case</th><th>Title</th><th>Type</th><th>Opened</th><th>Sources with data</th><th>Findings</th><th></th></tr></thead><tbody>
      ${list.map(r => `<tr><td>${esc(r.id)}</td><td><a href="#/inv/${esc(r.id)}">${esc(r.title)}</a></td><td>${esc(QT_LABEL[r.query_type])}</td>
        <td class="small">${when(r.created_at)}</td><td>${r.with_data}/${r.providers}</td><td>${r.findings}</td>
        <td><button class="btn sm ghost danger" data-del="${esc(r.id)}">Delete</button></td></tr>`).join("")}</tbody></table>`
      : `<div class="empty">No saved cases. <a href="#/">Start an investigation</a>.</div>`}</div>`;
  $("#clear")?.addEventListener("click", async () => {
    if (!confirm("Delete every saved case, including notes and evidence? This cannot be undone.")) return;
    const r = await api("DELETE", "/api/investigations"); toast(`Deleted ${r.deleted} case(s)`); renderHistory();
  });
  $$("[data-del]").forEach(b => b.addEventListener("click", async () => {
    if (!confirm(`Delete ${b.dataset.del}?`)) return;
    await api("DELETE", `/api/investigations/${b.dataset.del}`); renderHistory();
  }));
}

/* ------------------------------------------------------------------ sources */
async function renderSources() {
  await loadProviders(true);
  const groups = Object.entries(META.categories);
  view.innerHTML = `
    <div class="page-head"><div><h1>Sources</h1><p class="muted">${PROVIDERS.length} integrated sources. Keys are stored in ${META.secrets_backend === "os-keyring" ? "your operating system's keyring" : "a local file readable only by your user account"} and are never sent back to this page.</p></div></div>
    ${groups.map(([cat, label]) => {
      const ps = PROVIDERS.filter(p => p.category === cat);
      return ps.length ? `<section class="src-group"><h2>${esc(label)}</h2>${ps.map(srcCard).join("")}</section>` : "";
    }).join("")}`;
  $$(".src").forEach(bindSrc);
}

function srcCard(p) {
  const needs = p.keys.filter(k => !k.optional);
  const tag = !p.keys.length ? `<span class="tag ok">No key needed</span>` : p.configured ? `<span class="tag ok">Configured</span>` : `<span class="tag need">Needs key</span>`;
  return `<article class="src" data-slug="${esc(p.slug)}">
    <div class="src-head">
      <span class="switch"><input type="checkbox" data-en ${p.enabled ? "checked" : ""} aria-label="Enable ${esc(p.name)}"><span></span></span>
      <div class="grow"><div class="row"><h3>${esc(p.name)}</h3>${tag}<span class="small muted">${esc(p.query_types.map(q => QT_LABEL[q]).join(", "))}</span></div>
        <p class="small muted" style="margin-top:3px">${esc(p.description)}</p></div>
    </div>
    <div class="src-body">
      <dl class="kv">
        <dt>Integration</dt><dd>${esc(p.integration)}</dd>
        <dt>Free tier</dt><dd>${esc(p.free_tier || "—")}</dd>
        <dt>Rate limits</dt><dd>${esc(p.rate_limit || "—")}</dd>
        <dt>Output</dt><dd>${esc(p.output_format)}</dd>
        <dt>Links</dt><dd>${extLink(p.homepage, "Website")}${p.docs_url ? ` · ${extLink(p.docs_url, "Documentation")}` : ""}</dd>
        ${p.limitations.length ? `<dt>Limitations</dt><dd>${p.limitations.map(esc).join("<br>")}</dd>` : ""}
      </dl>
      <div>
        ${p.keys.map(k => `<div class="keyrow-wrap" style="margin-bottom:10px"><label>${esc(k.label)}${k.optional ? " (optional)" : ""}
          ${p.key_status[k.name] ? ` · saved in ${esc(p.key_status[k.name])}` : ""}</label>
          <div class="keyrow"><input type="password" data-key="${esc(k.name)}" placeholder="${p.key_status[k.name] ? "Replace saved key" : "Paste key"}" autocomplete="off">
          <button class="btn sm" data-save="${esc(k.name)}">Save</button>
          ${p.key_status[k.name] && p.key_status[k.name] !== "environment" ? `<button class="btn sm ghost danger" data-rm="${esc(k.name)}">Remove</button>` : ""}</div>
          ${k.help ? `<div class="snip small muted" style="margin-top:3px">${esc(k.help)}</div>` : ""}</div>`).join("")}
        ${p.options.map(o => `<div class="optrow"><label for="o-${esc(p.slug)}-${esc(o.name)}">${esc(o.label)}</label>
          ${o.choices ? `<select id="o-${esc(p.slug)}-${esc(o.name)}" data-opt="${esc(o.name)}">${o.choices.map(c => `<option ${String(p.option_values[o.name]) === c ? "selected" : ""}>${esc(c)}</option>`).join("")}</select>`
          : typeof o.default === "boolean" ? `<select id="o-${esc(p.slug)}-${esc(o.name)}" data-opt="${esc(o.name)}" data-bool><option value="true" ${p.option_values[o.name] ? "selected" : ""}>Yes</option><option value="false" ${!p.option_values[o.name] ? "selected" : ""}>No</option></select>`
          : `<input type="${typeof o.default === "number" ? "number" : "text"}" id="o-${esc(p.slug)}-${esc(o.name)}" data-opt="${esc(o.name)}" value="${esc(p.option_values[o.name])}">`}
          ${o.help ? `<div class="small muted" style="margin-top:3px">${esc(o.help)}</div>` : ""}</div>`).join("")}
        ${p.options.length ? `<button class="btn sm" data-saveopts style="margin-top:10px">Save options</button>` : ""}
        ${!p.keys.length && !p.options.length ? `<p class="small muted">Nothing to configure.</p>` : ""}
      </div>
    </div></article>`;
}

function bindSrc(card) {
  const slug = card.dataset.slug;
  const refresh = async () => { await loadProviders(true); const p = PROVIDERS.find(x => x.slug === slug); card.outerHTML = srcCard(p); bindSrc($(`.src[data-slug="${slug}"]`)); };
  $("[data-en]", card).addEventListener("change", async e => {
    try { await api("PUT", `/api/providers/${slug}`, { enabled: e.target.checked }); toast(`${e.target.checked ? "Enabled" : "Disabled"} ${pname(slug)}`); await loadProviders(true); }
    catch (err) { toast(err.message, true); }
  });
  $$("[data-save]", card).forEach(b => b.addEventListener("click", async () => {
    const inp = $(`[data-key="${b.dataset.save}"]`, card);
    if (!inp.value.trim()) return toast("Paste a key first", true);
    try { await api("PUT", `/api/secrets/${b.dataset.save}`, { value: inp.value }); toast("Key saved"); await refresh(); }
    catch (err) { toast(err.message, true); }
  }));
  $$("[data-rm]", card).forEach(b => b.addEventListener("click", async () => {
    try { await api("DELETE", `/api/secrets/${b.dataset.rm}`); toast("Key removed"); await refresh(); } catch (err) { toast(err.message, true); }
  }));
  $("[data-saveopts]", card)?.addEventListener("click", async () => {
    const options = {};
    $$("[data-opt]", card).forEach(i => { options[i.dataset.opt] = i.hasAttribute("data-bool") ? i.value === "true" : i.type === "number" ? Number(i.value) : i.value; });
    try { await api("PUT", `/api/providers/${slug}`, { options }); toast("Options saved"); await loadProviders(true); } catch (err) { toast(err.message, true); }
  });
}

/* ------------------------------------------------------------------ settings */
async function renderSettings() {
  const s = await api("GET", "/api/settings");
  view.innerHTML = `
    <div class="page-head"><div><h1>Settings</h1></div></div>
    <div class="cols">
      <form class="panel stack" id="sf">
        <h2>Collection</h2>
        <div class="grid2">
          <div><label for="s-mc">Sources running at once</label><input type="number" id="s-mc" min="1" max="32" value="${s.max_concurrency}"></div>
          <div><label for="s-to">Timeout per source (seconds)</label><input type="number" id="s-to" min="3" max="300" value="${s.default_timeout}"></div>
          <div><label for="s-rg">Default phone region</label><select id="s-rg">${META.regions.map(r => `<option ${r.code === s.default_region ? "selected" : ""}>${r.code}</option>`).join("")}</select></div>
        </div>
        <div><label for="s-ua">Browser user agent for username checks</label><input type="text" id="s-ua" value="${esc(s.user_agent)}"></div>
        <h2>Data handling</h2>
        <label class="row" style="color:var(--text);font-size:14px"><span class="switch"><input type="checkbox" id="s-raw" ${s.retain_raw_data ? "checked" : ""}><span></span></span>Keep raw source responses with saved cases</label>
        <div class="grid2">
          <div><label for="s-rb">Raw response size limit (bytes)</label><input type="number" id="s-rb" min="0" max="2000000" value="${s.raw_data_max_bytes}"></div>
          <div><label for="s-rd">Delete cases older than (days, 0 = never)</label><input type="number" id="s-rd" min="0" max="3650" value="${s.retention_days}"></div>
        </div>
        <label class="row" style="color:var(--text);font-size:14px"><span class="switch"><input type="checkbox" id="s-mask" ${s.mask_identifiers_in_reports ? "checked" : ""}><span></span></span>Mask identifiers in reports by default</label>
        <button class="btn primary" type="submit">Save settings</button>
      </form>
      <section class="panel stack">
        <h2>Stored data</h2>
        <p class="small muted">Cases, settings and the WhatsMyName dataset cache live in your user profile folder (<code>~/.osint-workbench</code>, or <code>OSINTWB_DATA_DIR</code>). Nothing is sent anywhere except to the sources you run.</p>
        <button class="btn danger" id="wipe">Delete all saved cases</button>
      </section>
    </div>`;
  $("#sf").addEventListener("submit", async e => {
    e.preventDefault();
    try {
      await api("PUT", "/api/settings", {
        max_concurrency: Number($("#s-mc").value), default_timeout: Number($("#s-to").value), default_region: $("#s-rg").value,
        user_agent: $("#s-ua").value, retain_raw_data: $("#s-raw").checked, raw_data_max_bytes: Number($("#s-rb").value),
        retention_days: Number($("#s-rd").value), mask_identifiers_in_reports: $("#s-mask").checked,
      });
      toast("Settings saved");
    } catch (err) { toast(err.message, true); }
  });
  $("#wipe").addEventListener("click", async () => {
    if (!confirm("Delete every saved case? This cannot be undone.")) return;
    const r = await api("DELETE", "/api/investigations"); toast(`Deleted ${r.deleted} case(s)`);
  });
}

route();
