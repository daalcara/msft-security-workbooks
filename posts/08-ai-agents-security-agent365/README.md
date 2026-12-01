# Your AI agents have identities, permissions and tool access. Is anyone watching them?

> **TL;DR** — 30 security use cases for AI agents (Agent 365, Copilot Studio, Foundry, Agent Builder, Security Copilot) with ready-to-run KQL for Microsoft Sentinel, a filterable HTML catalog to browse them, and a 6-tab governance workbook. Everything is generated from two small Python files, so you can add your own cases and rebuild.

## Why I built this

Last year the question was "should we let people use Copilot?". This year it's "wait, how many agents do we have, who built them, and why does that one have `Sites.FullControl.All`?"

AI agents are a weird new thing for a SOC: they read data like a user, call tools like an app, and authenticate with their own identity (Entra Agent ID). They also get their own attack class: prompt injection, poisoned instructions, sketchy MCP servers. The telemetry is spread across Defender XDR, Purview, Entra and a brand-new Agent 365 connector, and every table has its own idea of what an "agent" column is called.

I wanted a single place that says: *here's what you can detect today, here's the query, and here's how sure I am that it works.* So I went table by table in a lab workspace and wrote it all down.

## What you get

### A use-case catalog (HTML)

`ai-agent-security-use-cases.html` is a self-contained page (no server, no CDN) you can open locally or host on GitHub Pages. It has KPIs, a telemetry map, filter chips by category / severity / type / validation level, a search box, and one expandable card per use case with: what it detects, why it matters, recommended response, tuning tips, MITRE + OWASP LLM Top 10 mapping and a "Copy KQL" button.

![Use-case catalog](images/08-catalog.png)

The 30 cases are grouped in 5 categories:

| Cat. | Focus | Main table | Examples |
|---|---|---|---|
| A | Inventory and posture | `AgentsInfo` | agents with no owner, high-privilege permissions, MCP servers over plain HTTP or outside your allow-list, published agents without guardrails, instructions containing "ignore previous instructions"-style patterns |
| B | Execution telemetry | `ASimAgentEventLogs` | new tool used, token consumption spikes, agent-to-agent calls never seen before |
| C | Activity and interactions | `CopilotActivity` | indirect prompt injection (XPIA), web search + labeled documents in the same session, mass resource access, agent management from outside your domains |
| D | Agent identity | Entra logs | risky agent still enabled, credential added to an agent identity, high-privilege Graph permission granted, mass Graph reads |
| E | Threats and correlation | Defender XDR | risky users using agents, agents with several Security for AI alerts in a short time, threat map by platform |

### A governance workbook

Six tabs: **Summary**, **Inventory**, **Execution**, **Activity**, **Identity** and **Threats**. Each one mixes overview charts with the relevant use-case queries, all wired to a `TimeRange` parameter and a `CorporateDomains` parameter.

![Workbook summary](images/08-workbook-summary.png)

![Workbook identity tab](images/08-workbook-identity.png)

## How it works

Each card is tagged with how it was validated, and I want to be upfront about that:

- **Validated with data (18 cases)**: the query ran in my lab and returned (or correctly ruled out) real rows. Mostly `CopilotActivity`, Entra and Defender XDR.
- **Validated with schema (12 cases)**: the table exists but had no data in the lab (`AgentsInfo`, `ASimAgentEventLogs`, agent risk events). The query compiles against the real schema, and 11 of them were also checked with simulated rows. Check the actual values once your data shows up.

A couple of examples. Indirect prompt injection is refreshingly simple, because Purview already flags it:

```kql
CopilotActivity
| where TimeGenerated > ago(15m)
| mv-expand R = LLMEventData.AccessedResources
| where tobool(R.XPIADetected) == true
| project TimeGenerated, ActorName, AgentName, AppHost, Resource = tostring(R.SiteUrl), SrcIpAddr
```

And the "this agent is clearly having a bad day" correlation uses Security for AI alerts with an `AIAgent` entity:

```kql
AlertEvidence
| where TimeGenerated > ago(1d) and EntityType == "AIAgent"
| join kind=inner (AlertInfo | where ServiceSource == "Security for AI") on AlertId
| extend AF = parse_json(AdditionalFields)
| summarize Alerts = dcount(AlertId), Types = dcount(Title) by AgentName = tostring(AF.AgentName)
| where Types >= 2 or Alerts >= 3
```

(The real query in the catalog keeps more columns. This is the short version.)

### The generator

- `src/usecases.py` — the catalog itself: one `add(...)` call per use case with name, severity, frequency, MITRE, OWASP, sources, explanation and query.
- `src/generate.py` — builds the HTML, the workbook JSON and the ARM template from it. The workbook swaps each query's `ago(...)` window for `{TimeRange}` and the hard-coded domain list for `{CorporateDomains}`.

```bash
cd src
python generate.py   # -> ../ai-agent-security-use-cases.html, ../agent365-workbook.json, ../agent365-workbook.arm.json
```

Plain Python 3, no dependencies. Add a case, run it, done.

## Deploy it

**Workbook, portal:** in the Defender portal (security.microsoft.com) go to *Microsoft Sentinel > Threat management > Workbooks > Add workbook > Edit > Advanced Editor*, paste `agent365-workbook.json`, *Apply*, *Save*. The **Workspace** parameter preselects your Sentinel workspace (tagged *· Sentinel*); change it if you have more than one.

**Workbook, az CLI:**

```bash
az deployment group create \
  --resource-group <sentinel-rg> \
  --template-file agent365-workbook.arm.json \
  --parameters workspaceName=<sentinel-workspace>
```

**Analytics rules:** this post doesn't ship them as ARM. Pick the cases you want from the catalog, copy the KQL, and create a scheduled rule using the frequency, window and severity on the card. Run them for two weeks without creating incidents first and calibrate.

**Data you need** (as much of it as you can get):

- Agent 365 connector + Sentinel data lake, and `AgentsInfo` / `ASimAgentEventLogs` depending on your Defender XDR and ASIM setup
- Purview audit for Copilot and agents (`CopilotActivity`)
- Entra `AuditLogs`, service principal sign-ins, `MicrosoftGraphActivityLogs` and agent risk tables
- Defender XDR with Security for AI (alerts with the `AIAgent` entity)

## Gotchas / limits

- **This is a fast-moving area.** Table names, columns and alert titles are in preview and will change. Agent 365's own lake table (`UnifiedAgentObservability`) wasn't available in my lab, so nothing here depends on it yet.
- **`AgentsInfo` column names differ** between the Sentinel table (`Name`, `AgentId`) and the Defender XDR advanced hunting schema (`AgentName`). The queries use the Sentinel version.
- **Agent identities in sign-in logs** are matched by `ServicePrincipalName has "Agent"`. It's a heuristic that works with the default `…-AgentIdentity` naming, not a guarantee.
- **Placeholders**: `contoso.com`, approved MCP domains and model names in the queries are examples. Replace them (or better, move them to watchlists).
- Tabs backed by empty tables stay empty. That's not a bug, it's your telemetry roadmap.
- The `freq` / `window` values on the cards are suggestions, not gospel.

## Files

| File | What it is |
|---|---|
| `ai-agent-security-use-cases.html` | The use-case catalog (open in any browser) |
| `agent365-workbook.json` | Workbook for the Advanced Editor |
| `agent365-workbook.arm.json` | ARM template to deploy the workbook |
| `src/usecases.py` | The 30 use cases (data) |
| `src/generate.py` | Generates the three files above |
| `images/` | Screenshots |

[← Back to all posts](../../README.md)
