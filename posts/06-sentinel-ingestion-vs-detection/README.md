# Paying for logs nobody reads? Sentinel ingestion vs detection

> **TL;DR** — A workbook that puts **how many GB each table costs you** next to **how many analytics rules actually read it**. You get the expensive tables with no detections, the "blind" rules whose tables are empty, and a per-computer/per-resource breakdown of who's filling a table. Plus a KQL file and a PowerShell script for when the workbook isn't enough.

## Why I built this

Every Sentinel cost conversation I've had goes the same way. "We ingest 400 GB a day, can we cut it?" "Sure, what do you use?" "...everything?"

The honest answer is usually: some tables feed half your detections, and some are just sitting there billing you. Then there's the reverse problem, which is scarier. You have rules querying tables that stopped receiving data months ago. Those rules are green, they never fire, and you think you're covered.

Answering that by hand means exporting every rule, grepping table names and cross-checking with `Usage`. I did it once with a script (it's in this folder), got tired, and turned it into a workbook.

## What you get

**Parameters**: workspace picker, period (7/30/90 days), which rules to analyze (*Enabled only*, the recommended default, or *Enabled and disabled*) and an *All / Only warnings* filter.

### 1. Ingestion per table and usage in rules

Tiles, a pie of billable GB by state, a daily chart (top 9 tables + "Other") and the main table. It shows each table's billable GB, GB/day, % of the bill, its plan, and the rules that read it. Every table gets a state:

| State | Meaning |
|---|---|
| ❌ Used by rules, no data | Rules read it but nothing arrived. Blind spot! |
| ⚠️ Billable ingestion, no rules | You pay for it and no rule reads it |
| ⚠️ Only in disabled rules | Only disabled rules would use it |
| ℹ️ Free, no rules | Free table, no rules, no drama |
| ✅ Used in detection | Data in, rules reading it |

![Tables vs rules](images/06-tables-vs-rules.png)

### 2. Ingestion by source

Pick a table and see **who** is filling it: by computer, Azure resource or identity, by event type or product, or both. There's a top-sources-over-time chart too. Nothing beats finding out that 60 % of `SecurityEvent` is one chatty server logging 4624s.

![Who fills SecurityEvent](images/06-by-source.png)

### 3. Detection rules and the tables they read

Every scheduled and NRT rule with its severity, its tables, which of them had no data in the period, and any functions or parsers.

![Rules and their tables](images/06-rules.png)

## How it works

This one has a few fun hacks.

**Calling the Sentinel API from a hidden parameter.** A hidden ARM-endpoint parameter calls `alertRules` and uses a JSONPath filter to keep only Scheduled/NRT rules (and only enabled ones, depending on your choice):

```
$.value[?(@.properties.enabled==true && (@.kind=='Scheduled' || @.kind=='NRT'))].properties
```

The *Rules to analyze* dropdown literally injects `@.properties.enabled==true && ` or `true && ` into that filter. Cheap, but it works.

**Shipping JSON into KQL.** The workbook joins the matching objects with `, `. So the rule list gets wrapped in brackets and dropped into a multi-line KQL string literal (triple backticks). No escaping, no base64:

```kusto
let RulesRaw = print Payload=parse_json(strcat('[',```{Rules}```,']'))
    | mv-expand with_itemindex=Id R=Payload
    | project Id, RuleName=tostring(R.displayName), RuleQuery=tostring(R.query) ...
```

**Finding tables in a query with regex.** Each query has its comments stripped first. Then `extract_all` looks for identifiers in *table positions*: start of a statement, after `(`, `{`, `=`, `;`, after `join`/`lookup`/`union` (with options like `kind=`), `workspace('x').Table` and `table('X')`. Matches are kept only if they're real tables in the workspace catalog. ASIM parsers (`_Im_*`, `imAuthentication`...) and `_GetWatchlist` are reported separately, because the workbook can't know which tables they read.

**Per-source breakdown without knowing the schema.** Every table names its "source" column differently. So the query uses `column_ifexists` on a list of candidates (`Computer`, `DeviceName`, `HostName`, `_ResourceId`, `UserPrincipalName`, `AppId`...) and takes the first non-empty one, summing `_BilledSize`.

## The extra scripts

- [`01-ingestion-by-source.kql`](01-ingestion-by-source.kql): quick ad-hoc queries for GB per table, the daily top 10 trend, GB per source across all tables, and CommonSecurityLog/Syslog per appliance.
- [`02-tables-in-rules.ps1`](02-tables-in-rules.ps1): the original PowerShell version. It pulls tables and rules via REST, cross-checks them with `Usage`, prints "ingestion with no rules" and "blind rules", and writes two CSVs. Use it when the workbook hits the size limit (see below):

```powershell
.\02-tables-in-rules.ps1 -SubscriptionId <subscription-id> -ResourceGroup <resource-group> -WorkspaceName <workspace-name> -Days 30
```

It needs `Az.Accounts` and `Az.OperationalInsights`, and its whole-word table matching gives a few more false positives than the workbook.

## Deploy it

1. **Microsoft Sentinel > Threat management > Workbooks > Add workbook > Edit > Advanced editor** (`</>`) in the Defender portal (security.microsoft.com). The Azure portal path (**Microsoft Sentinel > Workbooks**) works too.
2. Paste [`SentinelIngestionDetection.workbook.json`](SentinelIngestionDetection.workbook.json), click **Apply**, then **Save**.
3. Pick the workspace and wait for the rules to load.

**Permissions**: *Microsoft Sentinel Reader* (to read the rules) and *Log Analytics Reader* (to read the data).

## Gotchas / limits

- **~1 MB per request.** The rules travel inside every query, and Log Analytics rejects requests above roughly 1 MB. That's about 250-300 rules. If you see *Request entity too large*, stick to enabled rules or use the PowerShell script.
- **Triple backticks** in a rule's query or description break the rule panels (they close the literal early). Rare, but use the script if it happens.
- Only Sentinel **scheduled and NRT** rules count. Fusion, ML, Microsoft Security rules and Defender XDR custom detections aren't included.
- "No rules" doesn't mean "useless". Hunting, UEBA, workbooks, compliance and retention may need that table. Treat this as a starting point for filtering (DCR transforms) or for moving the table to a cheaper plan, not as a delete list.
- The by-source panel reads raw rows. On tables with tens of GB per day, 7 or 30 days can be slow or time out, so start with 1 day.
- Snapshot in UTC, max 2000 rows per list (500 in the by-source panel).

## Files

| File | What it is |
|---|---|
| [`SentinelIngestionDetection.workbook.json`](SentinelIngestionDetection.workbook.json) | The workbook |
| [`01-ingestion-by-source.kql`](01-ingestion-by-source.kql) | Standalone KQL helpers |
| [`02-tables-in-rules.ps1`](02-tables-in-rules.ps1) | PowerShell cross-check that writes CSVs |
| `images/` | Screenshots |

Generated from [`src/workbook-builder/build-sentinel-ingestion.mjs`](../../src/workbook-builder/build-sentinel-ingestion.mjs) (with tests and edge cases for the table-detection regexes).

---

← Back to [all posts](../../README.md)
