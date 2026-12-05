"""Single-file Glass UI report. No external fonts, scripts or requests; data is inlined as JSON."""

TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<title>GPO Lint Report</title>
<style>
:root {
  --wall: #cdb9a3; --wall-2: #e9ddcf; --wood: #6b4a33; --wood-2: #8a6447; --floor: #b89a80; --glow: #fff6e6; --leaf: #6f7f52; --sofa-1: #4a3a30; --sofa-2: #2c221c; --rack: #3a2e27; --led: #7fd6a8;
  --ink: #2a2019; --ink-2: rgba(42, 32, 25, .66); --ink-3: rgba(42, 32, 25, .42);
  --glass: rgba(255, 250, 244, .20); --glass-edge: rgba(255, 255, 255, .55); --card: rgba(255, 252, 248, .52); --card-hi: rgba(255, 255, 255, .78); --solidcard: rgba(255, 252, 248, .86);
  --shadow: rgba(70, 40, 20, .22);
  --me: #e2583a; --good: #1f9a72; --good-bg: rgba(31, 154, 114, .14); --bad: #b83c25; --bad-bg: rgba(226, 88, 58, .14); --warn: #94590b; --warn-bg: rgba(200, 130, 20, .15); --info: #3f6f95; --info-bg: rgba(63, 111, 149, .13);
  --solid: #2a2019; --solid-fg: #fbf5ee; --orb-hi: #fff; --orb-lo: #3f6532;
  --f-ui: "Segoe UI", system-ui, -apple-system, "Helvetica Neue", Arial, sans-serif; --f-num: ui-monospace, "Cascadia Mono", "SF Mono", Consolas, monospace;
  --r-lg: 28px; --r-md: 18px; --r-pill: 999px;
}
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24; --rack: #120d0a; --led: #4fd1a1;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .70); --ink-3: rgba(246, 236, 226, .45);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .9);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15); --info: #8cc0ea; --info-bg: rgba(140, 192, 234, .14);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark } }
:root[data-theme="dark"] {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24; --rack: #120d0a; --led: #4fd1a1;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .70); --ink-3: rgba(246, 236, 226, .45);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .9);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15); --info: #8cc0ea; --info-bg: rgba(140, 192, 234, .14);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark }

* { box-sizing: border-box }
html, body { min-height: 100%; margin: 0 }
body { background: var(--wall); color: var(--ink); font-family: var(--f-ui); font-size: 14px; line-height: 1.5; -webkit-font-smoothing: antialiased; overflow-x: hidden }
.num { font-family: var(--f-num); font-variant-numeric: tabular-nums; letter-spacing: -.02em }

.room { position: fixed; inset: 0; z-index: 0; overflow: hidden;
  background: radial-gradient(60% 50% at 78% 18%, var(--glow), transparent 70%), linear-gradient(180deg, var(--wall-2) 0%, var(--wall) 62%, var(--floor) 62.2%, var(--floor) 100%) }
.room i { position: absolute; display: block }
.room .panel { left: 0; top: 0; width: 13%; height: 70%; background: repeating-linear-gradient(90deg, var(--wood) 0 18px, var(--wood-2) 18px 22px) }
.room .window { right: 9%; top: 11%; width: 24%; height: 34%; border-radius: 4px; background: linear-gradient(160deg, var(--glow), var(--wall-2)); opacity: .9 }
.room .rack { right: 38%; top: 20%; width: 9%; min-width: 70px; height: 46%; border-radius: 6px;
  background: radial-gradient(circle at 82% 50%, var(--led) 0 3px, transparent 4px) 0 0 / 100% 26px, repeating-linear-gradient(180deg, var(--rack) 0 22px, rgba(255,255,255,.08) 22px 26px);
  box-shadow: inset 0 0 0 5px var(--wood), 0 18px 40px -12px var(--shadow) }
.room .sofa { left: -4%; bottom: 8%; width: 34%; height: 22%; border-radius: 40px 40px 12px 12px; background: linear-gradient(180deg, var(--sofa-1), var(--sofa-2)) }
.room .lamp { left: 26%; top: 18%; width: 160px; height: 160px; border-radius: 50%; background: radial-gradient(circle, var(--glow) 0%, transparent 65%) }
.room .plant { right: 2%; bottom: 14%; width: 120px; height: 240px; border-radius: 60px 60px 20px 20px; background: radial-gradient(ellipse at 50% 30%, var(--leaf), transparent 70%) }
.room .table { left: 40%; bottom: 4%; width: 26%; height: 9%; border-radius: 50%; background: radial-gradient(ellipse, var(--wood-2), var(--wood) 70%, transparent 72%) }

.glass { background: var(--glass); -webkit-backdrop-filter: blur(26px) saturate(150%); backdrop-filter: blur(26px) saturate(150%);
  border: 1px solid var(--glass-edge); box-shadow: inset 0 1px 0 var(--glass-edge), 0 24px 60px -20px var(--shadow) }
.card { background: var(--card); border: 1px solid var(--glass-edge); border-radius: var(--r-md); box-shadow: inset 0 1px 0 var(--glass-edge); transition: transform .25s cubic-bezier(.2,.8,.2,1), background .25s }
.card.lift:hover { transform: translateY(-4px); background: var(--card-hi) }
.card.solid-read { background: var(--solidcard) }

.app { position: relative; z-index: 1; max-width: 1180px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px; padding: 18px 16px 110px }
.bar { display: flex; align-items: center; gap: 12px; padding: 7px 8px; border-radius: var(--r-pill) }
.who { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 13px; white-space: nowrap }
.who b { width: 30px; height: 30px; border-radius: 50%; display: grid; place-items: center; background: var(--solid); color: var(--solid-fg); font-size: 10px; letter-spacing: .04em }
.mid { flex: 1; min-width: 0; display: flex; align-items: center; gap: 8px; max-width: 460px; margin: 0 auto; padding: 7px 14px; border-radius: var(--r-pill); background: var(--card); font-size: 13px; color: var(--ink-2); overflow: hidden; white-space: nowrap; text-overflow: ellipsis }
.mid .orb { flex: none; width: 14px; height: 14px; border-radius: 50%; background: radial-gradient(circle at 35% 35%, var(--orb-hi), var(--me) 55%, var(--orb-lo)) }
.chip { font-size: 12px; padding: 6px 12px; border-radius: var(--r-pill); background: var(--card); white-space: nowrap; color: var(--ink-2) }
.theme { font: inherit; font-size: 12px; padding: 6px 12px; border-radius: var(--r-pill); border: 1px solid var(--glass-edge); background: var(--card); color: var(--ink); cursor: pointer; white-space: nowrap }

.stage { border-radius: var(--r-lg); padding: clamp(16px, 3vw, 30px); min-height: 60vh; min-width: 0 }
.app > *, .view > *, .grid2 > * { min-width: 0 }
.head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 12px; margin-bottom: 18px }
h1 { margin: 0; font-size: clamp(22px, 3.4vw, 30px); font-weight: 600; letter-spacing: -.02em }
.sub { margin: 4px 0 0; color: var(--ink-2); max-width: 70ch }
.tag { font-family: var(--f-num); font-size: 11px; padding: 7px 12px; border-radius: var(--r-pill); background: var(--solid); color: var(--solid-fg); white-space: nowrap }
.view { animation: unfrost .45s cubic-bezier(.2,.8,.2,1) both; display: flex; flex-direction: column; gap: 14px; min-width: 0 }
@keyframes unfrost { from { filter: blur(14px); opacity: .25; transform: scale(.985) } to { filter: none; opacity: 1; transform: none } }

.tiles { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px }
.tile { padding: 16px 18px; display: flex; flex-direction: column; gap: 6px; min-width: 0 }
.tile .lbl { font-size: 12px; color: var(--ink-2) }
.tile .big { font-size: 30px; font-weight: 500 }
.tile.solid { background: var(--solid); color: var(--solid-fg); border-color: transparent }
.tile.solid .lbl, .tile.solid .note { color: inherit; opacity: .78 }
.note { font-size: 12px; color: var(--ink-2) }
.pill { display: inline-flex; align-items: center; gap: 4px; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: var(--r-pill); width: fit-content; white-space: nowrap; text-transform: uppercase; letter-spacing: .03em }
.sev-critical, .sev-high { background: var(--bad-bg); color: var(--bad) }
.sev-medium { background: var(--warn-bg); color: var(--warn) }
.sev-low { background: var(--info-bg); color: var(--info) }
.sev-info, .pill.flat { background: var(--card); color: var(--ink-2) }
.pill.good { background: var(--good-bg); color: var(--good) }

.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 340px), 1fr)); gap: 14px }
.panel-card { padding: 18px 20px; min-width: 0 }
.panel-card h2 { margin: 0 0 10px; font-size: 15px; font-weight: 600 }
.panel-card p { margin: 0 0 10px; max-width: 72ch }

.bars { display: grid; grid-template-columns: 80px minmax(0, 1fr) 40px; gap: 6px 12px; align-items: center }
.track { height: 14px; border-radius: 7px; background: var(--card); overflow: hidden }
.track i { display: block; height: 100%; border-radius: 7px; background: var(--c) }

table { width: 100%; border-collapse: collapse; font-size: 13px }
th { text-align: left; font-weight: 500; color: var(--ink-2); font-size: 12px; padding: 0 10px 10px; white-space: nowrap }
td { padding: 9px 10px; border-top: 1px solid var(--glass-edge); vertical-align: top }
tbody tr:hover td { background: var(--card) }
td small { display: block; color: var(--ink-2); font-size: 12px; margin-top: 2px }
.scroll { overflow-x: auto }
.scroll table { min-width: 640px }
.lose { color: var(--ink-2); font-size: 12px }
.lose s { text-decoration-thickness: 1px }

.filters { display: flex; flex-wrap: wrap; gap: 8px; align-items: center }
.filters button, .soms button { font: inherit; font-size: 12.5px; padding: 6px 12px; border-radius: var(--r-pill); border: 1px solid var(--glass-edge); background: var(--card); color: var(--ink-2); cursor: pointer }
.filters button[aria-pressed="true"], .soms button[aria-pressed="true"] { background: var(--solid); color: var(--solid-fg); border-color: transparent }
.filters input { font: inherit; flex: 1 1 220px; min-width: 0; padding: 7px 14px; border-radius: var(--r-pill); border: 1px solid var(--glass-edge); background: var(--card-hi); color: var(--ink) }
.soms { display: flex; flex-wrap: wrap; gap: 8px }
.empty { padding: 18px; color: var(--ink-2) }
.kv { display: grid; grid-template-columns: auto 1fr; gap: 4px 14px; font-size: 13px }
.kv dt { color: var(--ink-2) }
.kv dd { margin: 0 }

.dock { position: fixed; z-index: 5; left: 50%; transform: translateX(-50%); bottom: 16px; display: flex; gap: 4px; padding: 6px; border-radius: var(--r-pill); max-width: calc(100vw - 24px); overflow-x: auto }
.dock button { font: inherit; font-size: 13px; font-weight: 500; color: var(--ink-2); background: transparent; border: 0; padding: 9px 15px; border-radius: var(--r-pill); cursor: pointer; white-space: nowrap }
.dock button:hover { color: var(--ink) }
.dock button[aria-current="page"] { background: var(--card-hi); color: var(--ink); box-shadow: 0 4px 14px -6px var(--shadow) }
button:focus-visible, input:focus-visible, [tabindex]:focus-visible { outline: 2px solid var(--me); outline-offset: 2px }

@media (prefers-reduced-motion: reduce) { .view { animation: none } .card { transition: none } .card.lift:hover { transform: none } }
@media (max-width: 860px) { .tiles { grid-template-columns: repeat(2, minmax(0, 1fr)) } .bar .chip { display: none } .room .rack { display: none } }
@media (max-width: 520px) { .who span { display: none } .tile .big { font-size: 24px } .dock button { padding: 9px 10px; font-size: 12.5px } }
</style>
</head>
<body>
<div class="room" aria-hidden="true"><i class="panel"></i><i class="window"></i><i class="rack"></i><i class="lamp"></i><i class="sofa"></i><i class="plant"></i><i class="table"></i></div>
<div class="app">
  <header class="bar glass">
    <div class="who"><b>GPO</b><span>gpo-lint</span></div>
    <div class="mid"><span class="orb" aria-hidden="true"></span><span id="mid"></span></div>
    <span class="chip" id="chip"></span>
    <button type="button" class="theme" id="theme" aria-label="Toggle light or dark theme">Theme</button>
  </header>
  <main class="stage glass" id="stage"></main>
</div>
<nav class="dock glass" aria-label="Views">
  <button type="button" data-view="overview">Overview</button>
  <button type="button" data-view="findings">Findings</button>
  <button type="button" data-view="ous">Per OU</button>
  <button type="button" data-view="conflicts">Conflicts</button>
  <button type="button" data-view="inventory">Inventory</button>
</nav>
<script type="application/json" id="data">/*DATA*/</script>
<script>
const D = JSON.parse(document.getElementById("data").textContent);
const stage = document.getElementById("stage");
const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const SEVS = ["critical", "high", "medium", "low", "info"];
const sevPill = s => `<span class="pill sev-${esc(s)}">${esc(s)}</span>`;
const COLORS = {critical: "var(--bad)", high: "var(--bad)", medium: "var(--warn)", low: "var(--info)", info: "var(--ink-3)"};
let sevFilter = "all", query = "", somPick = 0;

document.getElementById("mid").textContent = `${D.summary.gpos} GPOs, ${D.summary.findings} findings, ${D.summary.conflicts} conflicts`;
document.getElementById("chip").textContent = `baseline: ${D.baseline.name}`;

function perGpo() {
  const counts = {};
  D.findings.forEach(f => { if (!f.gpo.startsWith("(")) counts[f.gpo] = (counts[f.gpo] || 0) + 1 });
  const rows = Object.entries(counts).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 5);
  if (!rows.length) return `<p class="empty">No GPO-level findings.</p>`;
  const max = rows[0][1];
  return `<div class="bars" style="grid-template-columns:minmax(0,170px) minmax(0,1fr) 40px">${rows.map(([n, c]) => `<span style="font-size:12.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(n)}">${esc(n)}</span><div class="track"><i style="width:${(c / max * 100).toFixed(1)}%;--c:var(--me)"></i></div><span class="num">${c}</span>`).join("")}</div>`;
}
function overview() {
  const s = D.summary, by = s.by_severity, max = Math.max(1, ...SEVS.map(k => by[k] || 0));
  const top = D.findings.slice(0, 6);
  return `<div class="head"><div><h1>Group Policy audit</h1>
    <p class="sub">Offline review of ${s.gpos} GPOs across ${s.soms} domain and OU containers against the <b>${esc(D.baseline.name)}</b> profile. Thresholds are illustrative; compare with your organization's chosen benchmark.</p></div>
    <span class="tag">gpo-lint ${esc(D.version)}</span></div>
  <div class="tiles">
    <div class="card lift tile solid"><span class="lbl">Findings</span><span class="big num">${s.findings}</span><span class="note">all severities</span></div>
    <div class="card lift tile"><span class="lbl">High or critical</span><span class="big num">${(by.high || 0) + (by.critical || 0)}</span>${sevPill("high")}</div>
    <div class="card lift tile"><span class="lbl">Conflicts</span><span class="big num">${s.conflicts}</span><span class="pill flat">same setting, different values</span></div>
    <div class="card lift tile"><span class="lbl">GPOs</span><span class="big num">${s.gpos}</span><span class="pill flat">${s.soms} containers</span></div>
  </div>
  <div class="grid2">
    <section class="card panel-card"><h2>Findings by severity</h2><div class="bars">${SEVS.map(k => `<span>${sevPill(k)}</span><div class="track"><i style="width:${((by[k] || 0) / max * 100).toFixed(1)}%;--c:${COLORS[k]}"></i></div><span class="num">${by[k] || 0}</span>`).join("")}</div>
      <h2 style="margin-top:22px">GPOs with the most findings</h2>${perGpo()}</section>
    <section class="card panel-card solid-read"><h2>Top findings</h2>${top.length ? `<table><tbody>${top.map(f => `<tr><td>${sevPill(f.severity)}</td><td><b>${esc(f.title)}</b><small>${esc(f.gpo)}${f.som ? " at " + esc(f.som) : ""}</small></td></tr>`).join("")}</tbody></table>` : `<p class="empty">No findings.</p>`}</section>
  </div>
  <section class="card panel-card"><h2>How to read this</h2><p>Each finding names the GPO, the setting, the evidence from the export and a defensive fix. The Per OU view is an approximate resultant set of policy: it follows link order, Enforced and Block Inheritance, but not WMI filters, security filtering or loopback.</p>
  <p class="note">Inputs: ${esc(D.inputs.join(", ") || "(none)")}</p></section>`;
}

function findingRows() {
  const q = query.trim().toLowerCase();
  const rows = D.findings.filter(f => (sevFilter === "all" || f.severity === sevFilter) &&
    (!q || [f.id, f.title, f.gpo, f.som, f.setting, f.evidence].join(" ").toLowerCase().includes(q)));
  if (!rows.length) return `<p class="empty">No findings match.</p>`;
  return `<div class="scroll"><table><thead><tr><th>Severity</th><th>Finding</th><th>GPO</th><th>Setting</th></tr></thead><tbody>${rows.map(f => `<tr>
    <td>${sevPill(f.severity)}<small class="num">${esc(f.id)}</small></td>
    <td><b>${esc(f.title)}</b><small>${esc(f.evidence)}</small><small>Fix: ${esc(f.fix)}</small>${f.som ? `<small>Where: ${esc(f.som)}</small>` : ""}</td>
    <td>${esc(f.gpo)}</td><td>${esc(f.setting)}</td></tr>`).join("")}</tbody></table></div>`;
}
function findings() {
  const by = D.summary.by_severity;
  return `<div class="head"><div><h1>Findings</h1><p class="sub">Filter by severity or search any text: GPO name, setting, evidence, check id.</p></div><span class="tag">${D.findings.length} total</span></div>
  <div class="filters" role="group" aria-label="Severity filter">${["all", ...SEVS].map(k => `<button type="button" data-sev="${k}" aria-pressed="${k === sevFilter}">${k}${k === "all" ? "" : ` <span class="num">${by[k] || 0}</span>`}</button>`).join("")}
    <input type="search" id="q" placeholder="Search findings" aria-label="Search findings" value="${esc(query)}"></div>
  <section class="card panel-card solid-read" id="frows">${findingRows()}</section>`;
}

function ous() {
  if (!D.soms.length) return `<div class="head"><div><h1>Per OU</h1><p class="sub">No links found, so there is nothing to resolve.</p></div></div>`;
  const v = D.soms[Math.min(somPick, D.soms.length - 1)];
  return `<div class="head"><div><h1>Effective settings per container</h1><p class="sub">Approximate RSoP: the winning GPO for each setting, and the GPOs that lost and why. Pick a domain or OU.</p></div>${v.block_inheritance ? `<span class="tag">Block Inheritance</span>` : ""}</div>
  <div class="soms" role="group" aria-label="Container">${D.soms.map((s, i) => `<button type="button" data-som="${i}" aria-pressed="${i === somPick}">${esc(s.som)}</button>`).join("")}</div>
  <div class="grid2">
    <section class="card panel-card solid-read"><h2>Precedence (1 wins)</h2>${v.precedence.length ? `<div class="scroll"><table style="min-width:380px"><thead><tr><th>#</th><th>GPO</th><th>Linked at</th><th>Flags</th></tr></thead><tbody>${v.precedence.map(p => `<tr><td class="num">${p.rank}</td><td>${esc(p.gpo)}</td><td>${esc(p.linked_at)}</td><td>${p.enforced ? `<span class="pill sev-medium">enforced</span> ` : ""}<span class="pill flat">order ${p.link_order}</span></td></tr>`).join("")}</tbody></table></div>` : `<p class="empty">No GPOs apply.</p>`}
    ${v.skipped.length ? `<p class="note">Skipped: ${v.skipped.map(s => `${esc(s.gpo)} (${esc(s.reason)})`).join("; ")}</p>` : ""}</section>
    <section class="card panel-card solid-read"><h2>Local Administrators added by policy</h2>${v.local_admins.length ? `<table><tbody>${v.local_admins.map(a => `<tr><td>${esc(a.member)}</td><td class="lose">via ${esc(a.via.join(", "))}</td></tr>`).join("")}</tbody></table>` : `<p class="empty">No GPO changes local Administrators here.</p>`}</section>
  </div>
  <section class="card panel-card solid-read"><h2>Effective settings <span class="note">${v.settings.length}</span></h2>${v.settings.length ? `<div class="scroll"><table><thead><tr><th>Setting</th><th>Value</th><th>Winner</th><th>Lost to winner</th></tr></thead><tbody>${v.settings.map(s => `<tr>
    <td>${esc(s.name)}<small>${esc(s.section)} / ${esc(s.category)}</small></td><td class="num">${esc(s.value)}</td><td>${esc(s.winner)}<small>at ${esc(s.linked_at)}</small></td>
    <td>${s.losers.map(l => `<div class="lose"><s>${esc(l.gpo)} = ${esc(l.value)}</s><br>${esc(l.why)}</div>`).join("") || `<span class="lose">none</span>`}</td></tr>`).join("")}</tbody></table></div>` : `<p class="empty">No settings apply.</p>`}</section>`;
}

function conflicts() {
  return `<div class="head"><div><h1>Conflicts</h1><p class="sub">Two or more GPOs reach the same container and set different values. The winner is decided by Enforced, distance to the container and link order.</p></div><span class="tag">${D.conflicts.length}</span></div>
  ${D.conflicts.length ? `<div class="grid2">${D.conflicts.map(c => `<section class="card panel-card solid-read lift"><h2>${esc(c.setting)}</h2>
    <p class="note">${esc(c.section)} setting, seen in ${esc(c.soms.join(", "))}</p>
    <dl class="kv"><dt>Winner</dt><dd><b>${esc(c.winner.gpo)}</b> = <span class="num">${esc(c.winner.value)}</span><br><span class="note">linked at ${esc(c.winner.linked_at)}</span></dd>
    ${c.losers.map(l => `<dt>Loses</dt><dd><s>${esc(l.gpo)} = <span class="num">${esc(l.value)}</span></s><br><span class="note">${esc(l.why)}</span></dd>`).join("")}</dl></section>`).join("")}</div>` : `<section class="card panel-card"><p class="empty">No conflicts.</p></section>`}`;
}

function inventory() {
  return `<div class="head"><div><h1>GPO inventory</h1><p class="sub">Every GPO in the inputs with links, section status, WMI filter and security filtering as reported. Filters are listed, not evaluated.</p></div><span class="tag">${D.gpos.length} GPOs</span></div>
  <section class="card panel-card solid-read"><div class="scroll"><table><thead><tr><th>GPO</th><th>Links</th><th>Sections</th><th>WMI filter</th><th>Security filtering</th><th>Settings</th></tr></thead><tbody>${D.gpos.map(g => `<tr>
    <td><b>${esc(g.name)}</b><small class="num">${esc(g.guid)}</small></td>
    <td>${g.links.length ? g.links.map(l => `<div>${esc(l.som)} ${l.enforced ? `<span class="pill sev-medium">enforced</span>` : ""}${l.enabled ? "" : `<span class="pill flat">disabled</span>`}</div>`).join("") : `<span class="pill sev-low">unlinked</span>`}</td>
    <td>${g.computer_enabled ? `<span class="pill good">computer</span>` : `<span class="pill flat">computer off</span>`} ${g.user_enabled ? `<span class="pill good">user</span>` : `<span class="pill flat">user off</span>`}</td>
    <td>${esc(g.wmi_filter || "none")}</td><td>${esc(g.security_filtering.join(", ") || "not reported")}</td><td class="num">${g.setting_count}</td></tr>`).join("")}</tbody></table></div></section>`;
}

const VIEWS = {overview, findings, ous, conflicts, inventory};
let current = "overview";
function parseHash() {
  const out = {};
  location.hash.slice(1).split("&").forEach((p, i) => { const [k, v] = p.split("="); if (i === 0 && v === undefined) out.view = k; else if (k) out[k] = decodeURIComponent(v || "") });
  return out;
}
function applyTheme(t) { if (t === "light" || t === "dark") document.documentElement.setAttribute("data-theme", t) }
function show(name, keepHash) {
  current = VIEWS[name] ? name : "overview";
  stage.innerHTML = `<div class="view">${VIEWS[current]()}</div>`;
  document.querySelectorAll(".dock button").forEach(b => b.dataset.view === current ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  if (!keepHash) { try { history.replaceState(null, "", "#" + current) } catch (_) {} scrollTo({top: 0}) }
}
stage.addEventListener("click", e => {
  const sev = e.target.closest("[data-sev]"), som = e.target.closest("[data-som]");
  if (sev) { sevFilter = sev.dataset.sev; document.querySelectorAll("[data-sev]").forEach(b => b.setAttribute("aria-pressed", String(b === sev))); document.getElementById("frows").innerHTML = findingRows() }
  if (som) { somPick = +som.dataset.som; show("ous", true) }
});
stage.addEventListener("input", e => { if (e.target.id === "q") { query = e.target.value; document.getElementById("frows").innerHTML = findingRows() } });
document.querySelectorAll(".dock button").forEach(b => b.addEventListener("click", () => show(b.dataset.view)));
document.getElementById("theme").addEventListener("click", () => {
  const dark = document.documentElement.getAttribute("data-theme") === "dark" || (!document.documentElement.hasAttribute("data-theme") && matchMedia("(prefers-color-scheme: dark)").matches);
  applyTheme(dark ? "light" : "dark");
});
addEventListener("hashchange", () => { const h = parseHash(); applyTheme(h.theme); show(h.view, true) });
const h0 = parseHash(); applyTheme(h0.theme); if (h0.sev && (h0.sev === "all" || SEVS.includes(h0.sev))) sevFilter = h0.sev; show(h0.view, true);
</script>
</body>
</html>
"""
