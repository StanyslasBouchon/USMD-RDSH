// The Ephemeral mutations page (#/ephemeral): write or load a job, check it,
// sign it, run it here or deploy it batch by batch, and follow the results.
// Loaded before the page's main script; it calls its helpers (call, esc,
// pill, icon, toast, confirmDialog, pickFiles, bytesToB64, canWrite, fleet).
"use strict";

const EPH_TEMPLATE = `# Mutation éphémère : exécutée une fois par nœud, sans changer sa mutation.
name: exemple
packages: [tree]
# files: les fichiers joints sont écrits dans $USMD_FILES_DIR
run:
  - command: "tree -L 1 /etc | head -n 5"
    timeout: 120
check:
  - command: "command -v tree"
`;

const EPH_STATUS = {
  succeeded: ["réussi", "ok"], failed: ["échec", "bad"], running: ["en cours", "info"],
  waiting: ["en attente", ""], "not run": ["non exécuté", ""], timeout: ["délai dépassé", "bad"],
  error: ["erreur", "bad"], done: ["terminé", "ok"],
};
const ephPill = (s) => { const [t, c] = EPH_STATUS[s] || [s || "?", ""]; return pill(t, c, true); };

// ---- YAML colouring: a <pre> under the transparent textarea -------------
const EPH_TOP = /^(name|packages|files|run|check)$/;
const EPH_VARS = /(\$\{?[A-Za-z_]\w*\}?)/g;
const ephVars = (html) => html.replace(EPH_VARS, '<span class="hl-b">$1</span>');

function ephScalar(text) {
  const t = text.trim();
  if (!t) return esc(text);
  const lead = text.slice(0, text.indexOf(t)), tail = text.slice(text.indexOf(t) + t.length);
  let cls = "hl-v", inner = esc(t);
  if (/^["']/.test(t)) { cls = "hl-str"; inner = ephVars(inner); }
  else if (/^(true|false|yes|no|null|~)$/i.test(t)) cls = "hl-b";
  else if (/^-?\d+(\.\d+)?$/.test(t)) cls = "hl-n";
  else inner = ephVars(inner);
  return esc(lead) + `<span class="${cls}">${inner}</span>` + esc(tail);
}

function ephValue(text) {
  // The comment starts at a '#' preceded by a space, outside quotes.
  let quote = null, cut = -1;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) { if (c === quote) quote = null; continue; }
    if (c === '"' || c === "'") quote = c;
    else if (c === "#" && (i === 0 || /\s/.test(text[i - 1]))) { cut = i; break; }
  }
  const body = cut < 0 ? text : text.slice(0, cut), comment = cut < 0 ? "" : text.slice(cut);
  const html = /^\s*[[{]/.test(body)
    ? body.split(/([[\]{},])/).map(part => /^[[\]{},]$/.test(part) ? `<span class="hl-k">${part}</span>`
        : /:\s/.test(part) ? part.replace(/^(\s*)([^:]+)(:)(.*)$/, (_, a, k, c, v) => `${esc(a)}<span class="hl-a">${esc(k)}</span>${c}${ephScalar(v)}`)
        : ephScalar(part)).join("")
    : ephScalar(body);
  return html + (comment ? `<span class="hl-c">${esc(comment)}</span>` : "");
}

function ephYamlLine(line) {
  if (/^\s*#/.test(line)) return `<span class="hl-c">${esc(line)}</span>`;
  if (/^(---|\.\.\.)\s*$/.test(line)) return `<span class="hl-k">${esc(line)}</span>`;
  const m = /^(\s*)((?:-\s+)*)(?:([A-Za-z_][\w.-]*)(\s*:)(?=\s|$))?(.*)$/.exec(line);
  const [, indent, dashes, key, colon, rest] = m;
  let html = indent + (dashes ? `<span class="hl-k">${esc(dashes)}</span>` : "");
  if (key) html += `<span class="${!indent && !dashes && EPH_TOP.test(key) ? "hl-s" : "hl-a"}">${esc(key)}</span>${esc(colon)}`;
  return html + ephValue(rest);
}

function ephHighlight() {
  const text = $("eph-text").value;
  $("eph-hl").innerHTML = (ephSigned(text) ? `<span class="hl-v">${esc(text)}</span>`
    : text.split("\n").map(ephYamlLine).join("\n")) + "\n";
  ephSyncScroll();
}
function ephSyncScroll() {
  // The <pre> covers the textarea's visible area only (not its scrollbars),
  // so both scroll the same distance and stay aligned to the last line.
  const t = $("eph-text"), hl = $("eph-hl");
  hl.style.width = `${t.clientWidth + 2 * t.clientLeft}px`;
  hl.style.height = `${t.clientHeight + 2 * t.clientTop}px`;
  hl.scrollTop = t.scrollTop; hl.scrollLeft = t.scrollLeft;
}

const eph = {
  data: null, files: [], check: null, checkError: "", timer: null, checkTimer: null,
  openJob: null, openLog: null, openDeployNode: null, busy: false, built: false,
};

function ephBuild() {
  if (eph.built) return;
  eph.built = true;
  const text = $("eph-text");
  text.value = sessionStorage.getItem("usmd-eph-job") ?? EPH_TEMPLATE;
  text.addEventListener("scroll", ephSyncScroll);
  new ResizeObserver(ephSyncScroll).observe(text);
  text.addEventListener("input", () => {
    ephHighlight();
    try { sessionStorage.setItem("usmd-eph-job", text.value); } catch { /* full */ }
    ephScheduleCheck();
  });
  text.addEventListener("keydown", (e) => {
    if (e.key === "Tab") { e.preventDefault(); text.setRangeText("  ", text.selectionStart, text.selectionEnd, "end"); }
  });
  $("eph-template").onclick = () => { text.value = EPH_TEMPLATE; text.dispatchEvent(new Event("input")); };
  $("eph-open").onclick = async () => {
    const [file] = await pickFiles(".yaml,.yml,.signed,.txt", false);
    if (!file) return;
    text.value = await file.text(); text.dispatchEvent(new Event("input"));
  };
  $("eph-attach").onclick = async () => {
    for (const file of await pickFiles("", true)) {
      if (eph.files.some(f => f.name === file.name)) { toast(`Déjà joint : ${file.name}`, "warn"); continue; }
      eph.files.push({ name: file.name, size: file.size, content: bytesToB64(new Uint8Array(await file.arrayBuffer())) });
    }
    ephDrawFiles(); ephScheduleCheck();
  };
  $("eph-files").onclick = (e) => {
    const b = e.target.closest("button[data-name]"); if (!b) return;
    eph.files = eph.files.filter(f => f.name !== b.dataset.name); ephDrawFiles(); ephScheduleCheck();
  };
  $("eph-sign").onclick = ephSign;
  $("eph-run").onclick = ephRun;
  $("eph-deploy").onclick = ephDeploy;
  $("eph-jobs").onclick = (e) => {
    const tr = e.target.closest("tr[data-id]"); if (!tr) return;
    eph.openJob = eph.openJob === tr.dataset.id ? null : tr.dataset.id; eph.openLog = null;
    ephDrawJobs(); if (eph.openJob) ephLoadJob(eph.openJob);
  };
  $("eph-deploys").onclick = (e) => {
    const tr = e.target.closest("tr[data-node]"); if (!tr) return;
    const key = tr.dataset.node;
    eph.openDeployNode = eph.openDeployNode === key ? null : key; ephDrawDeploys();
  };
  ephDrawFiles(); ephHighlight();
}

const ephSigned = (t) => { const s = t.trim(); return !!s && !s.includes(":") && !/\s/.test(s); };
const ephRequest = (action, extra = {}) => ({
  action, job: $("eph-text").value, files: ephSigned($("eph-text").value) ? [] : eph.files.map(({ name, content }) => ({ name, content })),
  validity_minutes: Number($("eph-validity").value) || undefined, ...extra,
});

function ephDrawFiles() {
  const signed = ephSigned($("eph-text").value);
  $("eph-text").classList.toggle("signed", signed);
  $("eph-hl").classList.toggle("signed", signed);
  $("eph-attach").disabled = signed;
  $("eph-attach").title = signed ? "Un travail signé porte déjà ses fichiers : joignez-les avant de signer" : "";
  $("eph-files").innerHTML = eph.files.length
    ? eph.files.map(f => `<span class="chip">${icon("copy", "sm")}${esc(f.name)} <span class="faint">${Math.max(1, Math.round(f.size / 1024))} Kio</span>
        <button type="button" data-name="${esc(f.name)}" title="Retirer">${icon("x", "sm")}</button></span>`).join("")
    : `<span class="faint">Aucun fichier joint${signed ? " (un travail signé porte déjà les siens)" : ""}</span>`;
}

function ephScheduleCheck() {
  clearTimeout(eph.checkTimer);
  eph.checkTimer = setTimeout(ephCheck, 400);
}

async function ephCheck() {
  const text = $("eph-text").value;
  ephDrawFiles();
  if (!text.trim()) { eph.check = null; eph.checkError = ""; ephDrawCheck(); return; }
  try { eph.check = await call("POST", "/web/ephemeral", ephRequest("check")); eph.checkError = ""; }
  catch (e) { if (e.message === "401") return; eph.check = null; eph.checkError = e.message; }
  ephDrawCheck();
}

function ephDrawCheck() {
  const c = eph.check, box = $("eph-check"), state = $("eph-state");
  const signed = ephSigned($("eph-text").value), auth = eph.data?.authority;
  if (eph.checkError) {
    state.innerHTML = pill("invalide", "bad", true);
    box.innerHTML = `<div class="sh-callout eph-bad">${icon("alert", "sm")}<p>${esc(eph.checkError)}</p></div>`;
  } else if (!c) {
    state.innerHTML = ""; box.innerHTML = `<p class="faint">Écrivez ou chargez un travail pour voir ce qu'il fera.</p>`;
  } else {
    state.innerHTML = c.signed ? (c.valid ? pill("signé, valide", "ok", true) : pill("signé, refusé", "bad", true))
      : pill("YAML non signé", auth ? "info" : "warn", true);
    const list = (xs) => xs.length ? xs.map(x => `<code>${esc(x)}</code>`).join(" ") : dash;
    const steps = (xs) => xs.length ? `<ol class="eph-steps">${xs.map(x => `<li><code>${esc(x)}</code></li>`).join("")}</ol>` : dash;
    let html = `<dl class="kv">
      <dt>Nom</dt><dd><b>${esc(c.name)}</b></dd>
      <dt>Paquets</dt><dd>${list(c.packages)}</dd>
      <dt>Fichiers</dt><dd>${list(c.files)}</dd>
      <dt>run</dt><dd>${steps(c.run)}</dd>
      <dt>check</dt><dd>${steps(c.check)}</dd>`;
    if (c.signed) html += `<dt>Identifiant</dt><dd>${idv(c.id, 8)}</dd><dt>Accepté jusqu'au</dt><dd>${esc(c.expires)}</dd>`;
    html += `</dl>`;
    if (c.signed && !c.valid) html += `<div class="sh-callout eph-bad">${icon("alert", "sm")}<p>${esc(c.problem)}</p></div>`;
    if (!c.signed && !auth) html += `<div class="sh-callout">${icon("info", "sm")}<p>Ce nœud ne détient pas la clé de l'autorité USC :
      signez ce travail sur l'autorité (bouton « Signer », ou <code>execute ephemeral sign</code>) et collez ici le travail signé.</p></div>`;
    box.innerHTML = html;
  }
  ephDrawButtons();
}

function ephDrawButtons() {
  const signed = ephSigned($("eph-text").value), auth = eph.data?.authority;
  const ok = !!eph.check && !eph.checkError && (eph.check.signed ? eph.check.valid : auth);
  const write = canWrite && !eph.busy;
  $("eph-sign").disabled = !write || signed || !auth || !eph.check;
  $("eph-sign").title = signed ? "Ce travail est déjà signé" : !auth ? "Seule l'autorité USC signe" : "";
  $("eph-run").disabled = !write || !ok;
  $("eph-deploy").disabled = !write || !ok;
  $("eph-deploy").title = fleet?.scope ? "" : "Depuis un operator élu : ce nœud n'atteint peut-être pas les autres nœuds";
  $("eph-validity-row").classList.toggle("hidden", signed);
  const opts = ["all"];
  if (fleet?.scope) {
    for (const u of fleet.usds || []) opts.push("usd " + u);
    for (const m of new Set((fleet.nodes || []).map(n => n.mutation).filter(Boolean))) opts.push("mutation " + m);
    for (const n of fleet.nodes || []) opts.push("node " + n.id);
  }
  $("eph-targets-list").innerHTML = opts.map(o => `<option value="${esc(o)}">`).join("");
}

async function ephSign() {
  eph.busy = true; ephDrawButtons();
  try {
    const r = await call("POST", "/web/ephemeral", ephRequest("sign"));
    const blob = new Blob([r.text + "\n"], { type: "text/plain" });
    const a = Object.assign(document.createElement("a"), { href: URL.createObjectURL(blob), download: `${r.name}.signed` });
    a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    $("eph-text").value = r.text; $("eph-text").dispatchEvent(new Event("input"));
    eph.files = [];
    toast(`${r.name} signé`, "ok", `Identifiant ${r.id.slice(0, 8)}, accepté jusqu'au ${r.expires}.\nFichier ${r.name}.signed téléchargé.`);
  } catch (e) { if (e.message !== "401") toast("Signature refusée", "bad", e.message); }
  eph.busy = false; ephCheck();
}

async function ephRun() {
  const name = eph.check?.name || "ce travail";
  if (!await confirmDialog({ title: `Exécuter ${name} sur ce nœud ?`, ok: "Exécuter", ic: "terminal",
    body: "Il s'exécute une seule fois : un travail signé déjà exécuté ici n'est pas relancé." })) return;
  eph.busy = true; ephDrawButtons();
  try {
    const r = await call("POST", "/web/ephemeral", ephRequest("run"));
    eph.openJob = r.id; toast(`${r.name} lancé sur ce nœud`, "ok");
    await ephRefresh(); ephLoadJob(r.id);
  } catch (e) { if (e.message !== "401") toast("Exécution refusée", "bad", e.message); }
  eph.busy = false; ephDrawButtons();
}

async function ephDeploy() {
  const name = eph.check?.name || "ce travail", targets = $("eph-targets").value.trim() || "all";
  const batch = Math.max(0, Number($("eph-batch").value) || 0);
  if (!await confirmDialog({ title: `Déployer ${name} sur « ${targets} » ?`, ok: "Déployer", ic: "server",
    body: `${batch ? `${batch} nœud(s) à la fois` : "Tous les nœuds à la fois"} ; ${$("eph-keep").checked
      ? "les lots suivants continuent après un échec." : "arrêt au premier échec."}` })) return;
  eph.busy = true; ephDrawButtons();
  try {
    const r = await call("POST", "/web/ephemeral", ephRequest("deploy", {
      targets, batch, keep_going: $("eph-keep").checked, timeout: Number($("eph-timeout").value) || 1800 }));
    toast(`Déploiement de ${r.name} lancé`, "ok", `${r.nodes.length} nœud(s) visé(s).`);
    await ephRefresh();
  } catch (e) { if (e.message !== "401") toast("Déploiement refusé", "bad", e.message); }
  eph.busy = false; ephDrawButtons();
}

async function ephLoadJob(id) {
  try { eph.openLog = await call("GET", `/web/ephemeral?id=${encodeURIComponent(id)}`); }
  catch (e) { if (e.message !== "401") eph.openLog = { log: [e.message] }; }
  ephDrawJobs();
}

const ephLog = (lines) => `<pre class="eph-log">${esc((lines || []).join("\n") || "(aucune sortie)")}</pre>`;

function ephDrawJobs() {
  const jobs = eph.data?.jobs || [];
  $("eph-jobs-count").textContent = jobs.length;
  if (!jobs.length) { $("eph-jobs").innerHTML = emptyState("Aucune mutation éphémère n'a encore été exécutée sur ce nœud."); return; }
  $("eph-jobs").innerHTML = `<table><thead><tr><th>Id</th><th>Nom</th><th>Début</th><th>Résultat</th><th>Durée</th><th>Origine</th></tr></thead><tbody>`
    + jobs.map(j => `<tr class="clickable${eph.openJob === j.id ? " on" : ""}" data-id="${esc(j.id)}">
        <td class="mono">${esc(j.id.slice(0, 8))}</td><td><b>${esc(j.name)}</b></td><td class="mono">${esc(j.started)}</td>
        <td>${ephPill(j.status)}</td><td class="num">${esc(j.duration)} s</td><td>${esc(j.origin)}</td></tr>`
      + (eph.openJob === j.id ? `<tr class="eph-detail"><td colspan="6">${eph.openLog ? ephLog(eph.openLog.log) : '<span class="spinner"></span>'}</td></tr>` : "")).join("")
    + `</tbody></table>`;
}

function ephDrawDeploys() {
  const deploys = eph.data?.deploys || [];
  $("eph-deploys-card").classList.toggle("hidden", !deploys.length);
  $("eph-deploys").innerHTML = deploys.map(d => {
    const done = d.nodes.filter(n => n.status === "succeeded").length;
    const ended = d.nodes.filter(n => !["waiting", "running"].includes(n.status)).length;
    const pct = d.nodes.length ? Math.round(100 * ended / d.nodes.length) : 100;
    const failed = d.nodes.some(n => ["failed", "timeout", "error"].includes(n.status));
    return `<div class="eph-deploy">
      <div class="eph-deploy-head"><div><b>${esc(d.name)}</b> <span class="mono faint">${esc(d.job_id.slice(0, 8))}</span>
        <div class="muted">« ${esc(d.targets)} », ${d.batch ? `${d.batch} à la fois` : "tous à la fois"}${d.keep_going ? ", continue après un échec" : ""}
        · par ${esc(d.by)} le ${esc(d.started)}</div></div>
        <span>${d.status === "running" ? ephPill("running") : failed ? pill(`${done}/${d.nodes.length} réussi(s)`, "bad", true) : pill(`${done}/${d.nodes.length} réussi(s)`, "ok", true)}</span></div>
      <div class="eph-bar"><i style="width:${pct}%" class="${failed ? "bad" : ""}"></i></div>
      ${d.error ? `<div class="sh-callout eph-bad">${icon("alert", "sm")}<p>${esc(d.error)}</p></div>` : ""}
      <div class="table-wrap"><table><thead><tr><th>Nœud</th><th>Adresse</th><th>Résultat</th><th>Durée</th></tr></thead><tbody>`
      + d.nodes.map(n => { const key = `${d.id}/${n.node_id}`; return `<tr class="clickable" data-node="${esc(key)}">
          <td>${idv(n.node_id)}</td><td class="mono">${esc(n.address)}</td><td>${ephPill(n.status)}</td>
          <td class="num">${n.duration === "" ? dash : esc(n.duration) + " s"}</td></tr>`
        + (eph.openDeployNode === key ? `<tr class="eph-detail"><td colspan="4">${ephLog(n.log)}</td></tr>` : ""); }).join("")
      + `</tbody></table></div></div>`;
  }).join("");
}

async function ephRefresh() {
  try { eph.data = await call("GET", "/web/ephemeral"); }
  catch (e) { return; }
  ephDrawJobs(); ephDrawDeploys(); ephDrawButtons();
  if (eph.check === null && !eph.checkError) ephCheck(); else ephDrawCheck();
  if (eph.openJob) {
    const j = eph.data.jobs.find(x => x.id === eph.openJob);
    if (j && (j.status === "running" || eph.openLog?.status !== j.status)) ephLoadJob(eph.openJob);
  }
  const live = eph.data.jobs.some(j => j.status === "running") || eph.data.deploys.some(d => d.status === "running");
  clearTimeout(eph.timer);
  if (currentPage === "ephemeral") eph.timer = setTimeout(ephRefresh, live ? 2000 : REFRESH);
}

function ephActivate() { ephBuild(); ephRefresh(); }
function ephDeactivate() { clearTimeout(eph.timer); eph.timer = null; }
