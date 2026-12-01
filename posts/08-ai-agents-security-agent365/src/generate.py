# -*- coding: utf-8 -*-
"""Generates the use-case catalog HTML, the workbook JSON and the workbook ARM template.

Run it from anywhere: outputs land in the parent folder of this script.
"""
import html
import json
import os
import re
from collections import Counter, OrderedDict

from usecases import CATEGORIES, EV_DATA, EV_SCHEMA, SIMULATED, UC

OUT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HTML_FILE = "ai-agent-security-use-cases.html"
WORKBOOK_FILE = "agent365-workbook.json"
ARM_FILE = "agent365-workbook.arm.json"
SEV_LABEL = {"High": "High", "Medium": "Medium", "Low": "Low", "Informational": "Informational"}
SEV_ORDER = ["High", "Medium", "Low", "Informational"]
BY_ID = {u["id"]: u for u in UC}

# --------------------------------------------------------------------------- HTML
CSS = r'''
:root {
  color-scheme: light;
  --cp-bg: #f7f4ef; --cp-bg-elevated: #fcfbf8; --cp-surface: #ffffff; --cp-surface-soft: #f5f5f5;
  --cp-border: #dedede; --cp-border-strong: #919191; --cp-text: #242424; --cp-text-muted: #5c5c5c;
  --cp-text-soft: #6f6f6f; --cp-accent: #b11f4b; --cp-accent-hover: #9a1a41;
  --cp-accent-soft: rgba(177, 31, 75, 0.08); --cp-accent-fg: #ffffff; --cp-success: #16a34a;
  --cp-danger: #dc2626; --cp-warning: #f59e0b; --cp-link: #0078d4;
  --cp-shadow: 0 18px 48px rgba(0, 0, 0, 0.12); --cp-overlay: rgba(255, 255, 255, 0.8);
  --cp-panel: rgba(255, 255, 255, 0.86); --cp-panel-strong: rgba(255, 255, 255, 0.96);
  --cp-sheen: rgba(255, 255, 255, 0.55); --cp-highlight: rgba(177, 31, 75, 0.12);
}
html[data-theme="dark"] {
  color-scheme: dark;
  --cp-bg: #3d3b3a; --cp-bg-elevated: #343231; --cp-surface: #292929; --cp-surface-soft: #2e2e2e;
  --cp-border: #474747; --cp-border-strong: #5f5f5f; --cp-text: #dedede; --cp-text-muted: #919191;
  --cp-text-soft: #b0b0b0; --cp-accent: #fd8ea1; --cp-accent-hover: #fb7b91;
  --cp-accent-soft: rgba(253, 142, 161, 0.14); --cp-accent-fg: #1a1a1a; --cp-success: #4ade80;
  --cp-danger: #f87171; --cp-warning: #fbbf24; --cp-link: #4da6ff;
  --cp-shadow: 0 18px 48px rgba(0, 0, 0, 0.32); --cp-overlay: rgba(41, 41, 41, 0.88);
  --cp-panel: rgba(41, 41, 41, 0.72); --cp-panel-strong: rgba(41, 41, 41, 0.96);
  --cp-sheen: rgba(255, 255, 255, 0.04); --cp-highlight: rgba(253, 142, 161, 0.12);
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body { margin: 0; background: var(--cp-bg); color: var(--cp-text); line-height: 1.5;
  font-family: "Segoe UI", Aptos, Calibri, -apple-system, BlinkMacSystemFont, sans-serif; }
code, pre, .mono { font-family: Consolas, "Courier New", Courier, monospace; }
a { color: var(--cp-link); }
.wrap { max-width: 1180px; margin: 0 auto; padding: 0 24px; }
header.hero { background: var(--cp-bg-elevated); border-bottom: 1px solid var(--cp-border); padding: 48px 0 32px; }
.eyebrow { color: var(--cp-accent); font-weight: 600; letter-spacing: .08em; text-transform: uppercase; font-size: 12px; }
h1 { font-size: 34px; margin: 8px 0 12px; line-height: 1.2; }
h2 { font-size: 22px; margin: 0 0 12px; }
h3 { font-size: 16px; margin: 0 0 4px; }
.lead { color: var(--cp-text-muted); max-width: 840px; font-size: 16px; margin: 0; }
nav.top { position: sticky; top: 0; z-index: 10; background: var(--cp-panel-strong); border-bottom: 1px solid var(--cp-border); }
nav.top .wrap { display: flex; gap: 20px; align-items: center; height: 48px; overflow-x: auto; }
nav.top a { color: var(--cp-text-muted); text-decoration: none; font-size: 14px; white-space: nowrap; }
nav.top a:hover { color: var(--cp-accent); }
section { padding: 36px 0 8px; }
.grid { display: grid; gap: 16px; }
.kpis { grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); margin-top: 24px; }
.card { background: var(--cp-surface); border: 1px solid var(--cp-border); border-radius: 16px; padding: 16px 18px;
  box-shadow: 0 0 2px rgba(0,0,0,.12), 0 1px 2px rgba(0,0,0,.14); }
.kpi .n { font-size: 30px; font-weight: 700; color: var(--cp-accent); }
.kpi .l { color: var(--cp-text-muted); font-size: 13px; }
.cols2 { grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--cp-border); vertical-align: top; }
th { color: var(--cp-text-muted); font-weight: 600; background: var(--cp-surface-soft); }
.tablewrap { overflow-x: auto; border: 1px solid var(--cp-border); border-radius: 10px; background: var(--cp-surface); }
.toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin: 12px 0 16px; }
input[type=search] { flex: 1 1 260px; padding: 9px 12px; border: 1px solid var(--cp-border-strong); border-radius: 10px;
  background: var(--cp-surface); color: var(--cp-text); font: inherit; }
.chip { border: 1px solid var(--cp-border-strong); background: var(--cp-surface); color: var(--cp-text); border-radius: 999px;
  padding: 5px 12px; font: inherit; font-size: 13px; cursor: pointer; }
.chip[aria-pressed=true] { background: var(--cp-accent); border-color: var(--cp-accent); color: var(--cp-accent-fg); }
.btn { border: 1px solid var(--cp-border-strong); background: var(--cp-surface); color: var(--cp-text); border-radius: 10px;
  padding: 6px 12px; font: inherit; font-size: 13px; cursor: pointer; }
.btn:hover { border-color: var(--cp-accent); color: var(--cp-accent); }
details.uc { background: var(--cp-surface); border: 1px solid var(--cp-border); border-radius: 16px; margin-bottom: 12px;
  box-shadow: 0 0 2px rgba(0,0,0,.12), 0 1px 2px rgba(0,0,0,.14); }
details.uc > summary { list-style: none; cursor: pointer; padding: 14px 18px; display: flex; gap: 12px; align-items: center; flex-wrap: wrap; }
details.uc > summary::-webkit-details-marker { display: none; }
details.uc > summary::before { content: "▸"; color: var(--cp-accent); transition: transform .15s; }
details.uc[open] > summary::before { transform: rotate(90deg); }
.ucid { font-family: Consolas, monospace; font-weight: 700; color: var(--cp-accent); }
.ucname { font-weight: 600; flex: 1 1 320px; }
.badge { display: inline-block; border-radius: 999px; padding: 2px 10px; font-size: 12px; font-weight: 600; border: 1px solid currentColor; }
.sev-High { color: var(--cp-danger); background: color-mix(in srgb, var(--cp-danger) 12%, transparent); }
.sev-Medium { color: var(--cp-warning); background: color-mix(in srgb, var(--cp-warning) 14%, transparent); }
.sev-Low { color: var(--cp-link); background: color-mix(in srgb, var(--cp-link) 12%, transparent); }
.sev-Informational { color: var(--cp-text-muted); background: var(--cp-surface-soft); }
.ev-data { color: var(--cp-success); background: color-mix(in srgb, var(--cp-success) 12%, transparent); }
.ev-schema { color: var(--cp-text-muted); background: var(--cp-surface-soft); }
.tag { color: var(--cp-text-muted); font-size: 12px; border: 1px solid var(--cp-border); border-radius: 6px; padding: 1px 8px; }
.ucbody { padding: 4px 18px 18px; border-top: 1px solid var(--cp-border); }
.facts { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 8px 20px; margin: 14px 0; font-size: 13px; }
.facts dt { color: var(--cp-text-soft); font-size: 12px; }
.facts dd { margin: 0 0 4px; font-weight: 600; }
.ucbody h4 { margin: 14px 0 4px; font-size: 13px; color: var(--cp-text-muted); text-transform: uppercase; letter-spacing: .05em; }
.ucbody p { margin: 0; font-size: 14px; }
pre { background: var(--cp-surface-soft); border: 1px solid var(--cp-border); border-radius: 10px; padding: 12px 14px;
  overflow-x: auto; font-size: 12.5px; line-height: 1.45; margin: 6px 0 0; }
.val { font-size: 13px; margin-top: 12px; }
.val.data { color: var(--cp-success); }
.val.schema { color: var(--cp-text-muted); }
.note { border-left: 3px solid var(--cp-accent); background: var(--cp-accent-soft); padding: 10px 14px; border-radius: 0 10px 10px 0; font-size: 14px; }
.phase h3 { color: var(--cp-accent); }
.phase ul { margin: 6px 0 0; padding-left: 18px; font-size: 14px; }
.bar { height: 8px; border-radius: 4px; background: var(--cp-accent); }
.barbg { background: var(--cp-surface-soft); border-radius: 4px; }
footer { padding: 32px 0 56px; color: var(--cp-text-muted); font-size: 13px; }
#themeToggle { margin-left: auto; }
.hidden { display: none !important; }
@media print { nav.top, .toolbar, .btn { display: none !important; } details.uc { break-inside: avoid; }
  details.uc:not([open]) > .ucbody { display: block; } body { background: #fff; } }
'''

JS = r'''
(function () {
  var f = { cat: "ALL", sev: "ALL", typ: "ALL", ev: "ALL" };
  var cards = Array.prototype.slice.call(document.querySelectorAll("details.uc"));
  var q = document.getElementById("q");
  var counter = document.getElementById("counter");
  function apply() {
    var term = (q.value || "").toLowerCase().trim();
    var shown = 0;
    cards.forEach(function (c) {
      var ok = (f.cat === "ALL" || c.dataset.cat === f.cat) && (f.sev === "ALL" || c.dataset.sev === f.sev) &&
               (f.typ === "ALL" || c.dataset.type === f.typ) && (f.ev === "ALL" || c.dataset.ev === f.ev) &&
               (!term || c.dataset.search.indexOf(term) > -1);
      c.classList.toggle("hidden", !ok);
      if (ok) shown++;
    });
    counter.textContent = shown + " of " + cards.length + " cases";
  }
  function bind(group, key) {
    document.querySelectorAll('[data-group="' + group + '"] .chip').forEach(function (b) {
      b.addEventListener("click", function () {
        document.querySelectorAll('[data-group="' + group + '"] .chip').forEach(function (x) { x.setAttribute("aria-pressed", "false"); });
        b.setAttribute("aria-pressed", "true"); f[key] = b.dataset.value; apply();
      });
    });
  }
  bind("cat", "cat"); bind("sev", "sev"); bind("type", "typ"); bind("ev", "ev");
  q.addEventListener("input", apply);
  document.getElementById("expand").addEventListener("click", function () {
    var allOpen = cards.every(function (c) { return c.open || c.classList.contains("hidden"); });
    cards.forEach(function (c) { if (!c.classList.contains("hidden")) c.open = !allOpen; });
  });
  document.querySelectorAll("[data-copy]").forEach(function (b) {
    b.addEventListener("click", function (e) {
      e.preventDefault();
      var txt = document.getElementById(b.dataset.copy).innerText;
      (navigator.clipboard ? navigator.clipboard.writeText(txt) : Promise.reject()).then(function () {
        var old = b.textContent; b.textContent = "Copied"; setTimeout(function () { b.textContent = old; }, 1400);
      }).catch(function () {
        var t = document.createElement("textarea"); t.value = txt; document.body.appendChild(t); t.select();
        document.execCommand("copy"); document.body.removeChild(t);
      });
    });
  });
  document.getElementById("themeToggle").addEventListener("click", function () {
    var r = document.documentElement;
    r.setAttribute("data-theme", r.getAttribute("data-theme") === "dark" ? "light" : "dark");
  });
  apply();
})();
'''


def esc(s):
    return html.escape(str(s), quote=True)


def chips(group, items, label_all):
    out = ['<div data-group="%s" style="display:flex;gap:6px;flex-wrap:wrap">' % group,
           '<button class="chip" data-value="ALL" aria-pressed="true">%s</button>' % esc(label_all)]
    for value, label in items:
        out.append('<button class="chip" data-value="%s" aria-pressed="false">%s</button>' % (esc(value), esc(label)))
    out.append("</div>")
    return "".join(out)


def ev_label(u):
    return EV_DATA if u["ev"] == "data" else EV_SCHEMA


def card(u):
    pid = "q-" + u["id"]
    search = " ".join([u["id"], u["name"], u["desc"], u["why"], " ".join(u["sources"]), u["tactics"], u["mitre"],
                       u["owasp"]]).lower()
    facts = [
        ("Type", u["type"]), ("Severity", SEV_LABEL[u["sev"]]), ("Frequency / window", "%s / %s" % (u["freq"], u["window"])),
        ("MITRE ATT&CK tactics", u["tactics"]), ("Technique", u["mitre"]), ("OWASP LLM Top 10 (2025)", u["owasp"]),
        ("Data sources", ", ".join(u["sources"])), ("Validation", ev_label(u)),
    ]
    dl = "".join("<div><dt>%s</dt><dd>%s</dd></div>" % (esc(k), esc(v)) for k, v in facts)
    val = u["val"]
    if u["id"] in SIMULATED:
        val += " Logic checked with simulated rows: it flags the risky agent and leaves the healthy one alone."
    mark = "✔" if u["ev"] == "data" else "◐"
    return (
        '<details class="uc" id="{id}" data-cat="{cat}" data-sev="{sev}" data-type="{typ}" data-ev="{ev}" data-search="{search}">'
        '<summary><span class="ucid">{id}</span><span class="ucname">{name}</span>'
        '<span class="badge sev-{sev}">{sev_label}</span><span class="badge ev-{ev}">{evl}</span><span class="tag">{typ}</span></summary>'
        '<div class="ucbody"><dl class="facts">{dl}</dl>'
        '<h4>What it detects</h4><p>{desc}</p><h4>Why it matters</h4><p>{why}</p>'
        '<h4>Recommended response</h4><p>{resp}</p><h4>Tuning and false-positive reduction</h4><p>{tun}</p>'
        '<h4 style="display:flex;justify-content:space-between;align-items:center">KQL query'
        '<button class="btn" data-copy="{pid}">Copy KQL</button></h4><pre id="{pid}">{q}</pre>'
        '<div class="val {ev}">{mark} {val}</div></div></details>'
    ).format(id=u["id"], cat=u["cat"], sev=u["sev"], typ=esc(u["type"]), ev=u["ev"], evl=ev_label(u), search=esc(search),
             name=esc(u["name"]), sev_label=SEV_LABEL[u["sev"]], dl=dl, desc=esc(u["desc"]), why=esc(u["why"]),
             resp=esc(u["response"]), tun=esc(u["tuning"]), pid=pid, q=esc(u["query"]), val=esc(val), mark=mark)


TELEMETRY = [
    ("UnifiedAgentObservability", "Agent 365 connector (data lake only)", "Activity, tool usage and execution of Agent 365, Foundry and Copilot agents. Microsoft hasn't published its schema.", "Not present in the lab data lake"),
    ("AgentsInfo", "Defender XDR · Agent 365 registry", "Agent inventory: owners, permissions, MCP servers, guardrails, instructions, lifecycle, Entra identity.", "Defined, no data"),
    ("ASimAgentEventLogs", "ASIM Agent Event (Sentinel normalization)", "Execution events: tool invoked, model, tokens, source and target agent, finish reason.", "Defined, no data"),
    ("OTelTracesAgent", "Agent OpenTelemetry", "Agent execution traces (only base columns in the lab workspace).", "Defined, no data"),
    ("AADAgentRiskEvents", "Entra ID Protection", "Risk detections on agent identities.", "Defined, no data"),
    ("AADRiskyAgents", "Entra ID Protection", "Risk state of agent identities.", "Has data (1 row)"),
    ("CopilotActivity", "Purview · Copilot and agent audit", "Agent interactions and admin events (create, delete, enable), accessed resources, labels, plugins, guardrails.", "Has data"),
    ("AlertInfo · AlertEvidence", "Defender XDR · Security for AI", "Alerts on agents (AIAgent entity): malicious URL, obfuscated payload, credential, SSRF, injection, suspicious access.", "Has data (27 alerts in 30 days)"),
    ("AuditLogs · AADServicePrincipalSignInLogs · MicrosoftGraphActivityLogs", "Microsoft Entra · Agent ID", "Creation, credentials and permissions of agent identities (AgentIdentity, blueprints), sign-ins and Graph activity.", "Has data"),
]


def build_html():
    n = len(UC)
    by_cat = Counter(u["cat"] for u in UC)
    by_sev = Counter(u["sev"] for u in UC)
    rules = sum(1 for u in UC if u["type"] == "Analytics rule")
    with_data = sum(1 for u in UC if u["ev"] == "data")
    with_schema = n - with_data
    src_count = Counter(s for u in UC for s in u["sources"])

    kpis = [(n, "use cases"), (rules, "analytics rules"), (n - rules, "hunting and KPI queries"),
            (with_data, "validated with real data"), (with_schema, "validated against the real schema"),
            (by_sev["High"], "high severity")]
    kpi_html = "".join('<div class="card kpi"><div class="n">%s</div><div class="l">%s</div></div>' % (a, esc(b)) for a, b in kpis)

    cat_rows = "".join("<tr><td><b>%s</b></td><td>%s</td><td>%d</td></tr>" % (k, esc(v), by_cat[k]) for k, v in CATEGORIES.items())
    sev_rows = "".join(
        "<tr><td><span class='badge sev-%s'>%s</span></td><td>%d</td><td><div class='barbg'><div class='bar' style='width:%d%%'></div></div></td></tr>"
        % (s, SEV_LABEL[s], by_sev[s], round(100 * by_sev[s] / n)) for s in SEV_ORDER)
    src_rows = "".join("<tr><td class='mono'>%s</td><td>%d</td><td>%s</td></tr>" % (
        esc(s), src_count[s], esc(", ".join(u["id"] for u in UC if s in u["sources"]))) for s in sorted(src_count, key=lambda x: -src_count[x]))
    tel_rows = "".join("<tr><td class='mono'>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (esc(a), esc(b), esc(c), esc(d))
                       for a, b, c, d in TELEMETRY)

    phases = OrderedDict([
        ("Phase 1 · Visibility and inventory (weeks 1-2)", ["UC01", "UC06", "UC07", "UC30", "UC21", "UC22"]),
        ("Phase 2 · High-signal detections (weeks 3-4)", ["UC29", "UC14", "UC15", "UC23", "UC24", "UC02", "UC03", "UC05", "UC27", "UC28"]),
        ("Phase 3 · Baseline-driven detections (month 2)", ["UC09", "UC10", "UC11", "UC12", "UC18", "UC19", "UC20", "UC25", "UC26", "UC08"]),
        ("Phase 4 · Data and posture (month 3)", ["UC04", "UC13", "UC16", "UC17"]),
    ])
    assert sorted(i for v in phases.values() for i in v) == sorted(BY_ID), "some use cases are missing from the roadmap"
    phase_html = "".join(
        '<div class="card phase"><h3>%s</h3><ul>%s</ul></div>' % (
            esc(t), "".join("<li><b>%s</b> %s</li>" % (i, esc(BY_ID[i]["name"])) for i in ids))
        for t, ids in phases.items())

    filters = (
        '<div class="toolbar"><input id="q" type="search" placeholder="Search by keyword, table, tactic or ID…" aria-label="Search">'
        '<button class="btn" id="expand">Expand / collapse</button><span id="counter" class="tag"></span></div>'
        '<div class="toolbar">' + chips("cat", [(k, "%s · %s" % (k, v.split(" (")[0])) for k, v in CATEGORIES.items()], "All categories") + "</div>"
        '<div class="toolbar">' + chips("sev", [(s, SEV_LABEL[s]) for s in SEV_ORDER], "Any severity") +
        chips("type", [("Analytics rule", "Rules"), ("Hunting / KPI", "Hunting / KPI")], "All types") +
        chips("ev", [("data", "Real data"), ("schema", "Real schema")], "Any validation") + "</div>")

    cat_sections = []
    for k, v in CATEGORIES.items():
        cat_sections.append("<h2 style='margin-top:28px'>%s · %s</h2>" % (k, esc(v)))
        cat_sections.append("".join(card(u) for u in UC if u["cat"] == k))

    page = r'''<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI agent security and governance with Microsoft Sentinel — Use-case catalog</title>
<script>
  (() => {
    const param = new URLSearchParams(window.location.search).get("theme");
    const theme = param || (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    document.documentElement.setAttribute("data-theme", theme);
  })();
</script>
<style>__CSS__</style>
</head>
<body>
<header class="hero"><div class="wrap">
  <div class="eyebrow">Microsoft Sentinel · Agent 365 · Entra Agent ID · Security for AI</div>
  <h1>AI agent security and governance</h1>
  <p class="lead">A catalog of __N__ use cases, detections and hunting queries built on the agent inventory (AgentsInfo), normalized agent events (ASIM), agent identities in Entra, Security for AI alerts and Copilot audit, plus a ready-to-deploy governance workbook. The Agent 365 connector's own data lake table (UnifiedAgentObservability) wasn't available in the lab, so it's not used yet.</p>
  <div class="grid kpis">__KPIS__</div>
</div></header>
<nav class="top"><div class="wrap">
  <a href="#summary">Summary</a><a href="#telemetry">Telemetry</a><a href="#catalog">Catalog</a><a href="#roadmap">Roadmap</a>
  <a href="#workbook">Workbook</a><a href="#prereqs">Prerequisites</a>
  <button class="btn" id="themeToggle">Light / dark theme</button>
</div></nav>
<main class="wrap">
<section id="summary">
  <h2>Summary</h2>
  <p>AI agents read data, call tools and act with their own identities. The SOC needs to watch three surfaces: <b>what each agent is and what it can do</b> (inventory, permissions, MCP servers, guardrails), <b>what it does at runtime</b> (tools, models, tokens, agent-to-agent calls, data accessed) and <b>which identity it runs as</b> (Entra Agent ID, service principals, identity risk).</p>
  <div class="grid cols2" style="margin-top:14px">
    <div class="card"><h3>Use cases by category</h3><div class="tablewrap"><table><tr><th>Cat.</th><th>Description</th><th>Cases</th></tr>__CATROWS__</table></div></div>
    <div class="card"><h3>Use cases by severity</h3><div class="tablewrap"><table><tr><th>Severity</th><th>Cases</th><th>Share</th></tr>__SEVROWS__</table></div></div>
  </div>
  <p class="note" style="margin-top:16px"><b>How each case was validated.</b> “Validated with data” means the query ran in the lab workspace and returned (or ruled out) real rows. “Validated with schema” means the table exists in the workspace but isn't receiving data yet: the query compiles against the real schema (columns and types) and, where possible, its logic was checked with simulated rows. For that second group, double-check concrete values (for example <span class="mono">Availability</span>) once real data shows up.</p>
</section>
<section id="telemetry">
  <h2>Available telemetry</h2>
  <p>The Agent 365 connector brings agent telemetry from Agent 365, AI Foundry and Copilot into the Sentinel data lake in a lake-only table, <span class="mono">UnifiedAgentObservability</span>, whose schema Microsoft hasn't published. That table doesn't exist in the lab workspace, so none of the cases in this catalog depend on it. These are the other tables and sources I found:</p>
  <div class="tablewrap"><table><tr><th>Table</th><th>Source</th><th>Content</th><th>Status in the lab</th></tr>__TELROWS__</table></div>
  <p class="note" style="margin-top:12px">The <span class="mono">AgentsInfo</span> columns differ between the Sentinel table (<span class="mono">Name</span>, <span class="mono">AgentId</span>) and the Defender XDR schema (<span class="mono">AgentName</span>); the queries in this catalog use the Sentinel schema. If you run them from advanced hunting, adjust the names.</p>
  <h3 style="margin-top:20px">How each table is used in this catalog</h3>
  <div class="tablewrap"><table><tr><th>Table</th><th>Cases</th><th>Used in</th></tr>__SRCROWS__</table></div>
</section>
<section id="catalog">
  <h2>Use-case catalog</h2>
  <p>Each case includes the goal, the risk it mitigates, the recommended response, common tuning, a copy-ready KQL query and its validation result. Calibrate thresholds against your own baseline.</p>
  __FILTERS__
  __CARDS__
</section>
<section id="roadmap">
  <h2>Rollout roadmap</h2>
  <div class="grid cols2">__PHASES__</div>
</section>
<section id="workbook">
  <h2>Workbook “Agent 365 · AI agent security and governance”</h2>
  <div class="card">
    <p>The included workbook (<span class="mono">agent365-workbook.arm.json</span> for deployment and <span class="mono">agent365-workbook.json</span> for the Advanced Editor) has six tabs:</p>
    <ul>
      <li><b>Summary:</b> key indicators, Security for AI alerts per day, most active agents and platforms.</li>
      <li><b>Inventory (AgentsInfo):</b> agent catalog, no owner, high permissions, MCP servers, no guardrails and suspicious instructions.</li>
      <li><b>Execution (ASIM):</b> tools, tokens, models, new tools, agent-to-agent chains and content blocks.</li>
      <li><b>Activity (CopilotActivity):</b> labeled data, web search, mass access, protection and admin events.</li>
      <li><b>Identity:</b> agent identity risk, credentials, permissions and sign-ins.</li>
      <li><b>Threats:</b> Security for AI alerts by agent and platform, and correlation with risky users.</li>
    </ul>
    <div class="note">Deploy: <span class="mono">az deployment group create -g &lt;resource-group&gt; --template-file agent365-workbook.arm.json --parameters workspaceName=&lt;workspace&gt;</span>. Tabs based on empty tables will stay empty until the telemetry arrives.</div>
  </div>
</section>
<section id="prereqs">
  <h2>Prerequisites and considerations</h2>
  <div class="grid cols2">
    <div class="card"><h3>Connectors and logs</h3><ul>
      <li><b>Agent 365</b> connector (table <span class="mono">UnifiedAgentObservability</span>, data lake only) and the Sentinel data lake enabled. <span class="mono">AgentsInfo</span> inventory and <span class="mono">ASimAgentEventLogs</span> events depending on your Defender XDR setup and ASIM parsers.</li>
      <li>Microsoft Purview: Copilot and agent telemetry (<span class="mono">CopilotActivity</span>).</li>
      <li>Microsoft Entra ID: <span class="mono">AuditLogs</span>, service principal sign-ins, Graph Activity Logs and agent risk logs.</li>
      <li>Microsoft Defender XDR with Security for AI (alerts with the <span class="mono">AIAgent</span> entity).</li>
    </ul></div>
    <div class="card"><h3>Good practices</h3><ul>
      <li>Calibrate thresholds for 2 weeks in “log only” mode before creating incidents.</li>
      <li>Keep watchlists for: corporate domains, approved MCP servers, authorized agent pairs and agent developers.</li>
      <li>Review the real values of <span class="mono">Availability</span>, <span class="mono">Permissions</span> and <span class="mono">McpServers</span> once <span class="mono">AgentsInfo</span> telemetry arrives.</li>
      <li>Security for AI alerts are in preview and their titles may change.</li>
    </ul></div>
  </div>
  <p class="note" style="margin-top:16px">The domains, MCP servers and models in the queries are placeholders: replace them with your own values before enabling the rules.</p>
</section>
</main>
<footer><div class="wrap">Generated from queries validated in a Microsoft Sentinel lab workspace. The results shown in each case come from that environment and aren't representative of any other tenant.</div></footer>
<script>__JS__</script>
</body></html>'''
    page = (page.replace("__CSS__", CSS).replace("__JS__", JS).replace("__N__", str(n)).replace("__KPIS__", kpi_html)
            .replace("__CATROWS__", cat_rows).replace("__SEVROWS__", sev_rows).replace("__SRCROWS__", src_rows)
            .replace("__TELROWS__", tel_rows).replace("__FILTERS__", filters).replace("__CARDS__", "".join(cat_sections))
            .replace("__PHASES__", phase_html))
    with open(os.path.join(OUT, HTML_FILE), "w", encoding="utf-8", newline="\n") as f:
        f.write(page)


# --------------------------------------------------------------------------- Workbook
WS = "{Workspace}"
TR = "TimeGenerated {TimeRange}"


def _vis(tab):
    return {"parameterName": "tab", "comparison": "isEqualTo", "value": tab}


def kql(name, tab, title, query, viz=None, width=None, extra=None):
    c = {"version": "KqlItem/1.0", "title": title, "query": query, "size": 0, "queryType": 0,
         "resourceType": "microsoft.operationalinsights/workspaces", "crossComponentResources": [WS]}
    if viz:
        c["visualization"] = viz
        c["size"] = 1 if viz != "tiles" else 4
    else:
        c["gridSettings"] = {"filter": True}
    if extra:
        c.update(extra)
    item = {"type": 3, "content": c, "conditionalVisibility": _vis(tab), "name": name}
    if width:
        item["customWidth"] = str(width)
    return item


def text(name, tab, md):
    return {"type": 1, "content": {"json": md}, "conditionalVisibility": _vis(tab), "name": name}


def uc_query(uc_id):
    """Use-case query with its main time window swapped for the TimeRange parameter."""
    q = BY_ID[uc_id]["query"]
    q = re.sub(r"TimeGenerated > ago\(\d+[dhm]\)", TR, q)
    q = re.sub(r'let corporateDomains = dynamic\(\[.*?\]\);[^\n]*', 'let corporateDomains = split("{CorporateDomains}", ",");', q)
    return q


def uc_item(uc_id, tab, width=None, viz=None):
    u = BY_ID[uc_id]
    return kql("uc-" + uc_id.lower(), tab, "%s · %s" % (uc_id, u["name"]), uc_query(uc_id), viz=viz, width=width)


TABS = [("summary", "Summary"), ("inventory", "Inventory (AgentsInfo)"), ("execution", "Execution (ASIM)"),
        ("activity", "Activity (CopilotActivity)"), ("identity", "Identity"), ("threats", "Threats and correlation")]

TILES = {"titleContent": {"columnMatch": "Indicator", "formatter": 1},
         "leftContent": {"columnMatch": "Value", "formatter": 12, "formatOptions": {"palette": "auto"},
                         "numberFormat": {"unit": 17, "options": {"maximumSignificantDigits": 4, "maximumFractionDigits": 0}}},
         "showBorder": True}


def workbook_items():
    I = []
    I.append({"type": 1, "content": {"json": "## Agent 365 · AI agent security and governance\nVisibility into the inventory, execution, activity, identity and threats of your AI agents (Agent 365, Copilot Studio, Foundry, Agent Builder and Security Copilot). Sources: `AgentsInfo`, `ASimAgentEventLogs`, `CopilotActivity`, Entra ID, Defender XDR (Security for AI) and Purview. **Tabs based on tables with no data stay empty until the connector telemetry arrives.**"}, "name": "header"})
    I.append({"type": 9, "content": {"version": "KqlParameterItem/1.0", "parameters": [
        {"id": "p-sub", "version": "KqlParameterItem/1.0", "name": "Subscription", "label": "Subscription", "type": 6, "isRequired": True,
         "multiSelect": True, "quote": "'", "delimiter": ",", "queryType": 1, "resourceType": "microsoft.resourcegraph/resources",
         "query": "resources | summarize by subscriptionId | project value = strcat('/subscriptions/', subscriptionId), label = subscriptionId",
         "typeSettings": {"additionalResourceOptions": ["value::all"], "includeAll": True, "showDefault": False},
         "value": ["value::all"]},
        {"id": "p-ws", "version": "KqlParameterItem/1.0", "name": "Workspace", "label": "Workspace", "type": 5, "isRequired": True,
         "multiSelect": False, "queryType": 1, "resourceType": "microsoft.resourcegraph/resources",
         "query": "resources | where type =~ 'microsoft.operationalinsights/workspaces' | project value = id, label = name",
         "crossComponentResources": ["{Subscription}"],
         "typeSettings": {"resourceTypeFilter": {"microsoft.operationalinsights/workspaces": True},
                          "additionalResourceOptions": ["value::1"], "showDefault": False},
         "value": "value::1"},
        {"id": "p-tr", "version": "KqlParameterItem/1.0", "name": "TimeRange", "label": "Time range", "type": 4, "isRequired": True,
         "value": {"durationMs": 2592000000},
         "typeSettings": {"selectableValues": [{"durationMs": 86400000}, {"durationMs": 259200000}, {"durationMs": 604800000},
                                               {"durationMs": 1209600000}, {"durationMs": 2592000000}, {"durationMs": 7776000000}],
                          "allowCustom": True}},
        {"id": "p-dom", "version": "KqlParameterItem/1.0", "name": "CorporateDomains", "label": "Corporate domains (comma-separated)",
         "type": 1, "isRequired": True, "value": "contoso.com,ops.contoso.com"},
        {"id": "p-tab", "version": "KqlParameterItem/1.0", "name": "tab", "type": 1, "isRequired": False, "value": "summary",
         "isHiddenWhenLocked": True}], "style": "pills", "queryType": 0, "resourceType": "microsoft.operationalinsights/workspaces"},
        "name": "parameters"})
    links = [{"id": "tab-" + k, "cellValue": "tab", "linkTarget": "parameter", "linkLabel": label, "subTarget": k, "style": "link"}
             for k, label in TABS]
    I.append({"type": 11, "content": {"version": "LinkItem/1.0", "style": "tabs", "links": links}, "name": "tabs"})

    # ---- Summary
    I.append(kql("kpis", "summary", "Key indicators", '''let sfaAlerts = AlertInfo
    | where {TR}
    | where ServiceSource == "Security for AI"
    | summarize Value = dcount(AlertId) | extend Indicator = "Security for AI alerts";
let ca = CopilotActivity | where {TR};
union
  (AgentsInfo | where {TR} | summarize Value = dcount(AgentId) | extend Indicator = "Agents in the registry (AgentsInfo)"),
  (ca | where isnotempty(AgentName) | summarize Value = dcount(AgentName) | extend Indicator = "Agents with activity"),
  (ca | where RecordType == "CopilotInteraction" | summarize Value = count() | extend Indicator = "Interactions"),
  (ca | where RecordType in ("CreateCopilotPlugin", "DeleteCopilotPlugin", "EnableCopilotPlugin", "CopilotAgentManagement") | summarize Value = count() | extend Indicator = "Admin changes"),
  (AADServicePrincipalSignInLogs | where {TR} | where ServicePrincipalName has "Agent" | summarize Value = dcount(ServicePrincipalName) | extend Indicator = "Agent identities with activity"),
  (AADRiskyAgents | where {TR} | where RiskState in~ ("atRisk", "confirmedCompromised") | summarize Value = dcount(Id) | extend Indicator = "Agent identities at risk"),
  sfaAlerts
| project Indicator, Value'''.replace("{TR}", TR), viz="tiles", extra={"tileSettings": TILES}))
    I.append(kql("alerts-per-day", "summary", "Security for AI alerts per day and type", '''AlertInfo
| where {TR}
| where ServiceSource == "Security for AI"
| summarize Alerts = dcount(AlertId) by bin(TimeGenerated, 1d), Title'''.replace("{TR}", TR), viz="timechart", width=50))
    I.append(kql("top-agents", "summary", "Most active agents (interactions)", '''CopilotActivity
| where {TR} and isnotempty(AgentName) and RecordType == "CopilotInteraction"
| summarize Interactions = count() by AgentName
| top 15 by Interactions desc'''.replace("{TR}", TR), viz="barchart", width=50))
    I.append(kql("platform", "summary", "Agents by platform (activity)", '''CopilotActivity
| where {TR} and isnotempty(AgentName)
| summarize Agents = dcount(AgentName) by HostingPlatform = Workload'''.replace("{TR}", TR), viz="piechart", width=50))
    I.append(kql("models", "summary", "AI models in use", '''CopilotActivity
| where {TR} and isnotempty(AIModelName)
| summarize Events = count(), Agents = dcount(AgentName) by AIModelName
| order by Events desc'''.replace("{TR}", TR), width=50))

    # ---- Inventory
    I.append(text("inv-txt", "inventory", "### Agent inventory and posture\nBased on `AgentsInfo` (Agent 365 connector). If the tables come up empty, check that the connector is on and the table is streaming to the workspace."))
    I.append(kql("inv-catalog", "inventory", "Agent catalog (latest snapshot)", '''AgentsInfo
| where {TR}
| summarize arg_max(TimeGenerated, *) by AgentId
| project Name, Platform, LifecycleStatus, PublishedStatus, Availability, Model, Owners, EntraAgentID, InstanceCount, LastPublishedDateTime, LastUpdatedDateTime
| order by LastUpdatedDateTime desc'''.replace("{TR}", TR)))
    for uc_id, w in (("UC01", 50), ("UC02", 50), ("UC03", 50), ("UC04", 50), ("UC05", 50), ("UC07", 50)):
        I.append(uc_item(uc_id, "inventory", width=w))
    I.append(uc_item("UC06", "inventory"))

    # ---- Execution
    I.append(text("exe-txt", "execution", "### Execution telemetry (ASIM Agent Event)\nTools, models, tokens and agent-to-agent communication. Source: `ASimAgentEventLogs`."))
    I.append(kql("exe-tokens", "execution", "Tokens consumed per agent per day", '''ASimAgentEventLogs
| where {TR}
| extend Tokens = coalesce(InputTokensUsed, 0) + coalesce(OutputTokensUsed, 0)
| summarize Tokens = sum(Tokens) by bin(TimeGenerated, 1d), SrcAgentName'''.replace("{TR}", TR), viz="timechart", width=50))
    I.append(kql("exe-tools", "execution", "Most invoked tools", '''ASimAgentEventLogs
| where {TR} and isnotempty(ToolName)
| summarize Uses = count(), Agents = dcount(SrcAgentName) by ToolName, ToolOriginalType
| top 20 by Uses desc'''.replace("{TR}", TR), viz="barchart", width=50))
    I.append(kql("exe-models", "execution", "Models and providers", '''ASimAgentEventLogs
| where {TR} and isnotempty(ModelName)
| summarize Events = count(), Agents = dcount(SrcAgentName), Tokens = sum(coalesce(InputTokensUsed, 0) + coalesce(OutputTokensUsed, 0)) by ModelProviderName, ModelName
| order by Events desc'''.replace("{TR}", TR), width=50))
    for uc_id in ("UC09", "UC11", "UC12"):
        I.append(uc_item(uc_id, "execution", width=50))

    # ---- Activity
    I.append(text("act-txt", "activity", "### Agent activity and interactions\nSource: `CopilotActivity` (Purview audit). Data accessed, protection signals and admin events."))
    I.append(kql("act-admin", "activity", "Admin changes per day", '''CopilotActivity
| where {TR} and RecordType in ("CreateCopilotPlugin", "DeleteCopilotPlugin", "EnableCopilotPlugin", "DisableCopilotPlugin", "CopilotAgentManagement")
| summarize Events = count() by bin(TimeGenerated, 1d), RecordType'''.replace("{TR}", TR), viz="timechart", width=50))
    I.append(kql("act-labels", "activity", "Labeled document access by agent", '''CopilotActivity
| where {TR} and RecordType == "CopilotInteraction" and isnotempty(AgentName)
| mv-expand R = LLMEventData.AccessedResources
| where isnotempty(tostring(R.SensitivityLabelId))
| summarize Accesses = count(), Resources = dcount(tostring(R.SiteUrl)), Users = dcount(ActorName) by AgentName
| order by Accesses desc'''.replace("{TR}", TR), viz="barchart", width=50))
    for uc_id in ("UC13", "UC15", "UC16", "UC17", "UC18", "UC20"):
        I.append(uc_item(uc_id, "activity", width=50))

    # ---- Identity
    I.append(text("id-txt", "identity", "### Agent identities (Entra Agent ID)\nAgent identities are the ones with “Agent” in their name (`…-AgentIdentity`, `…-AgentIdentityBlueprint`) plus the agent risk tables."))
    I.append(kql("id-signins", "identity", "Agent identity sign-ins by result", '''AADServicePrincipalSignInLogs
| where {TR} and ServicePrincipalName has "Agent"
| summarize SignIns = count() by bin(TimeGenerated, 1d), Outcome = iff(ResultType == "0", "Success", "Failure")'''.replace("{TR}", TR), viz="timechart", width=50))
    I.append(kql("id-summary", "identity", "Agent identities: activity and IPs", '''AADServicePrincipalSignInLogs
| where {TR} and ServicePrincipalName has "Agent"
| summarize SignIns = count(), Failed = countif(ResultType != "0"), IPs = dcount(IPAddress), LastSeen = max(TimeGenerated),
            Resources = make_set(ResourceDisplayName, 3) by ServicePrincipalName
| order by SignIns desc'''.replace("{TR}", TR), width=50))
    for uc_id in ("UC21", "UC22", "UC23", "UC24", "UC25"):
        I.append(uc_item(uc_id, "identity", width=50))

    # ---- Threats
    I.append(text("thr-txt", "threats", "### Threats against agents and correlation\nDefender Security for AI alerts (`AIAgent` entity) and users who combine risk with agent usage."))
    I.append(uc_item("UC29", "threats"))
    I.append(uc_item("UC30", "threats"))
    I.append(uc_item("UC27", "threats", width=50))
    I.append(uc_item("UC28", "threats", width=50))
    return I


def build_workbook():
    wb = {"version": "Notebook/1.0", "items": workbook_items(),
          "$schema": "https://github.com/Microsoft/Application-Insights-Workbooks/blob/master/schema/workbook.json"}
    with open(os.path.join(OUT, WORKBOOK_FILE), "w", encoding="utf-8", newline="\n") as f:
        json.dump(wb, f, ensure_ascii=False, indent=2)
    wb_arm = dict(wb, fallbackResourceIds=["__WORKSPACE_ID__"])

    arm = {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "1.0.0.0",
        "parameters": {
            "workspaceName": {"type": "string", "metadata": {"description": "Name of the Log Analytics workspace with Microsoft Sentinel (same resource group)"}},
            "workbookDisplayName": {"type": "string", "defaultValue": "Agent 365 - AI agent security and governance"},
            "workbookId": {"type": "string", "defaultValue": "[newGuid()]"},
        },
        "variables": {"workspaceId": "[resourceId('Microsoft.OperationalInsights/workspaces', parameters('workspaceName'))]",
                      "workbookContent": json.dumps(wb_arm, ensure_ascii=False)},
        "resources": [{
            "type": "Microsoft.Insights/workbooks", "apiVersion": "2022-04-01", "name": "[parameters('workbookId')]",
            "location": "[resourceGroup().location]", "kind": "shared",
            "properties": {
                "displayName": "[parameters('workbookDisplayName')]",
                "serializedData": "[replace(variables('workbookContent'), '__WORKSPACE_ID__', variables('workspaceId'))]",
                "version": "1.0", "sourceId": "[variables('workspaceId')]", "category": "sentinel",
            },
        }],
    }
    with open(os.path.join(OUT, ARM_FILE), "w", encoding="utf-8", newline="\n") as f:
        json.dump(arm, f, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    build_html()
    build_workbook()
    wb_items = workbook_items()
    print("OK", len(UC), "use cases;", len(wb_items), "workbook items")
