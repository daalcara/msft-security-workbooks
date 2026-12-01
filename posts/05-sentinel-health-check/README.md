# Is my Sentinel actually getting data? A health-check workbook

> **TL;DR** — One workbook that tells you which Log Analytics tables went quiet, which ones dropped in volume, which Sentinel connectors are failing and which agents stopped sending heartbeats. Paste the JSON, pick a workspace, done. Read-only, no setup beyond (optionally) turning on Sentinel health monitoring.

## Why I built this

Here's a classic: someone asks "are we still getting firewall logs?" and the honest answer is "uh... let me check". Data connectors page says *Connected*, the analytics rules are green, and yet the table hasn't received a single row since last Tuesday. Nobody notices until an incident needs that data.

Sentinel gives you bits and pieces (the connector page, `SentinelHealth`, `Heartbeat`, `Usage`), but I wanted **one screen** that answers three questions fast:

1. Which tables stopped or slowed down?
2. Which connectors are unhappy?
3. Which machines stopped talking?

And I wanted it to *not* cry wolf on tables that only get data once a day. So I built this.

## What you get

The workbook has a parameter bar on top and three sections.

**Parameters**: subscription + workspace picker (it preselects workspaces that have Sentinel on them), reference history (30/60/90 days), the "must have data in the last N days" window, a freshness threshold (24 h by default), a volume-drop threshold (50 % by default), an optional list of **required tables**, and an *All / Only problems* filter.

### 1. Log Analytics tables

Tiles with the totals, a bar chart of table status grouped by source (Entra ID, Defender XDR, Microsoft 365, AWS, GCP, servers, network, custom `_CL`...), a daily "tables with data" chart, and the main table. Every table lands in one of these states:

| State | What it means |
|---|---|
| ❌ Expected, no data | You listed it as required and it never showed up |
| ❌ No data in the window | Nothing in the last N days |
| ⚠️ No recent data | Late compared to its own usual cadence |
| ⚠️ Volume drop | Window volume dropped more than X % vs the previous window |
| 🆕 New | Too young to compare |
| ✅ Receiving | All good |

![Tables going quiet](images/05-tables.png)

### 2. Sentinel connectors

Reads `SentinelHealth` and shows each connector, its last status and the table it writes to. It reuses the table states from section 1, so it can spot the sneaky case "connector says *Success* but the destination table is empty".

![Connector health](images/05-connectors.png)

### 3. Agents

`Heartbeat` per computer: ✅ Active, ⚠️ Late heartbeat, ❌ No heartbeat. Great for finding that one domain controller whose AMA agent died.

![Agents and heartbeats](images/05-agents.png)

## How it works

A few KQL tricks I'm happy with:

**Cadence-aware freshness.** A table that gets data once a day shouldn't warn after 24 h and 5 minutes. So the workbook estimates each table's cadence (average hours between hours with data) and stretches the tolerance to 2.5× that:

```kusto
| extend Cadence=iff(ActiveHours >= 3,(LastSeen - FirstSeen) / 1h / (ActiveHours - 1),0.0)
| extend Tolerance=max_of(todouble(FreshnessHours), 2.5 * Cadence)
```

**Window vs previous window.** Volume drop compares the last N days with the N days before. Tiny tables (under 10 KB in the previous window) and brand-new tables are skipped, otherwise you'd get "-100 %!!" on noise.

**One definition of "receiving data".** Both the tables panel and the connectors panel use the same `TableStates` `let`, so the two sections can never disagree with each other.

**Required tables.** Tables that *never* sent anything don't exist in `Usage`, so you can't detect them by looking at data. The free-text parameter fixes that. Type `SecurityEvent, CommonSecurityLog` and the workbook parses it with `split` + `mv-expand` and does a `leftanti` join against what's actually there.

**Missing tables don't break anything.** `SentinelHealth` and `Heartbeat` are read with `union isfuzzy=true` plus an empty `datatable`, so the panel shows "no data" instead of a red error.

## Deploy it

1. Open **Microsoft Sentinel > Threat management > Workbooks > Add workbook** in the Defender portal (security.microsoft.com), or **Microsoft Sentinel > Workbooks** in the Azure portal.
2. Click **Edit**, then the **Advanced editor** (the `</>` icon).
3. Paste the content of [`SentinelHealthCheck.workbook.json`](SentinelHealthCheck.workbook.json), hit **Apply**, then **Save**.
4. Pick your subscription and workspace and let it run.

**Permissions**: *Microsoft Sentinel Reader* or *Log Analytics Reader* on the workspace. For the connectors section, turn on **Settings > Auditing and health monitoring** in Sentinel so `SentinelHealth` gets populated.

## Gotchas / limits

- `Usage` lags 1-3 hours and is hourly, so don't go below a 3 h freshness threshold.
- Tables that only get data during business hours may warn on weekends. Bump freshness to 72 h if that annoys you.
- Only connectors that write to `SentinelHealth` show up. Plenty of connectors don't report there, so the tables section is your real safety net.
- A connector in *No data in destination* isn't necessarily broken. Some sources only log when something happens.
- Decommissioned machines stay ❌ until their last heartbeat falls out of the history window.
- It's a workbook, not an alert. If you want a page at 3 AM, turn the same logic into an analytics rule or a log search alert.
- Snapshot in UTC, max 2000 rows per list.

## Files

| File | What it is |
|---|---|
| [`SentinelHealthCheck.workbook.json`](SentinelHealthCheck.workbook.json) | The workbook, ready to paste |
| `images/` | Screenshots |

The workbook is generated from [`src/workbook-builder/build-sentinel-health.mjs`](../../src/workbook-builder/build-sentinel-health.mjs), which also has tests and a few synthetic edge cases.

---

← Back to [all posts](../../README.md)
