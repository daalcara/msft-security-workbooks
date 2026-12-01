# "We just connected Cosmos DB to Sentinel. Now what?" — 108 use cases for the data sources nobody writes detections for

> **TL;DR** — Two self-contained HTML catalogs with ready-to-paste KQL for nine "new" Azure data sources (Data Factory, Managed Airflow, Synapse, Data Explorer, Cosmos DB, PostgreSQL Flexible, Redis, Blob/ADLS Gen2 and Dataverse). Catalog one: **54 detections** (6 per source) with severity, frequency, lookback, entities, MITRE mapping, response level and false-positive notes. Catalog two: **54 correlations** that join those sources with the telemetry you already have (identity, mail, EDR, cloud, CASB and threat intel). Plus the Python generators so you can edit and rebuild them.

## Why I built this

Here's a conversation I keep having. A data platform team turns on diagnostic settings for their shiny data estate, the logs land in Sentinel, and then someone asks the SOC: *"great, what are we detecting on these?"*

The honest answer is usually "nothing". Content Hub has very little for ADFActivityRun, CDBDataPlaneRequests or DataverseActivity. The tables exist, the bill is real, nobody's watching.

So I sat down and wrote six detections per source. Then I wrote six more per source that correlate each one with the "classic" telemetry. A weird Cosmos DB key listing on its own is noise. The same key listing ten minutes after a risky sign-in from that identity is a case.

## What you get

### Detection catalog (`detection-use-cases.html`)

A single HTML file with no dependencies. Open it in any browser. Each source has six cards, and each card shows:

- title, MITRE tactic/technique and source tables;
- severity, **rule frequency and lookback** (so you can paste straight into a scheduled rule), threshold and entities;
- the KQL;
- a response level (R1 enrich, R2 contain, R3 eradicate, R4 recover/forensics) with concrete response steps;
- false-positive notes and how each query was validated.

You can filter by source, severity and response level.

![Detection catalog overview](images/12-detections-overview.png)

![A detection card with KQL](images/12-detection-card.png)

### Correlation catalog (`correlation-use-cases.html`)

The same idea, but every case joins a new source with one "pillar" of common telemetry:

| Pillar | Examples of tables |
|---|---|
| IDN (identity / UEBA) | SigninLogs, AADUserRiskEvents, AADRiskyUsers, BehaviorAnalytics, IdentityInfo |
| MAIL (MDO) | EmailEvents, EmailUrlInfo, UrlClickEvents |
| EDR (MDE) | DeviceProcessEvents, DeviceInfo, DeviceNetworkEvents, DeviceLogonEvents |
| CLOUD | AzureActivity, SecurityAlert |
| CASB | CloudAppEvents, BehaviorAnalytics |
| TI | ThreatIntelligenceIndicator |

It includes a coverage matrix (new source × pillar), so you can see the gaps at a glance. Each card states the join key it uses (UPN, AppId, IP, resource ID…).

![Correlation coverage matrix](images/12-correlation-matrix.png)

![A correlation card: ADF control plane x risky identities](images/12-correlation-card.png)

## How it works

Here's ADF-01, bulk exfiltration through a Copy activity:

```kusto
ADFActivityRun
| where TimeGenerated > ago(1h)
| where ActivityType == "Copy" and Status == "Succeeded"
| extend Bytes = tolong(parse_json(Output).dataWritten),
         SinkType = tostring(parse_json(Input).sink.type)
| where Bytes > 10737418240
| project TimeGenerated, PipelineName, ActivityName, Bytes, SinkType, _ResourceId
```

The correlations follow a simple pattern: take the suspicious data-plane event, then look for an identity, endpoint or mail signal for the same principal within a time window. Roughly:

```kusto
// simplified sketch; the real rules are in the HTML
let RiskyUsers = SigninLogs
    | where TimeGenerated > ago(1d) and RiskLevelDuringSignIn in ("high","medium")
    | project UPN = tolower(UserPrincipalName), RiskLevel = RiskLevelDuringSignIn;
<new-source table>
| where <suspicious data-plane operation>
| extend UPN = tolower(<caller column>)
| join kind=inner RiskyUsers on UPN
```

### Rebuilding the HTML

Both HTML files come from two Python scripts (Python 3, standard library only):

```bash
cd generator
python build_detections_report.py      # -> ../detection-use-cases.html
python build_correlations_report.py    # -> ../correlation-use-cases.html
```

Every use case is a plain dict in the `CASES` list. To add one, change a threshold or tweak the KQL, edit the dict and rerun. The correlations script imports the shared styles and source metadata from the detections script, so keep both files in the same folder.

## How I validated it

I'm not going to pretend 108 queries were all tested against production:

- **Dataverse** detections were validated against real data.
- The other eight sources were validated with a **schema harness** in the Sentinel data lake. Every column, `parse_json()` path and operator was checked against the real table schema, so the queries parse and run. Thresholds still need tuning on your data.
- For the correlations, the common-telemetry side (SigninLogs, DeviceNetworkEvents, EmailEvents…) was run against real tables. The new-source side reuses the validated detection logic.

Each card has a "validation" line that tells you which of these applies.

## Deploy it

1. Turn on **diagnostic settings** for each resource and send them to your Sentinel workspace. Use **resource-specific** tables where they exist (ADFActivityRun, ADFAirflow*, SynapseRbacOperations, SQLSecurityAuditEvents, CDBDataPlaneRequests, StorageBlobLogs, ADXCommand…). PostgreSQL Flexible lands in `AzureDiagnostics`, and the Redis cases use `ACRConnectedClientList` plus `AzureMetrics`.
2. For Dataverse, install the **Microsoft Dataverse** solution from Content Hub and enable its connector (it fills `DataverseActivity`). It needs Dataverse auditing turned on in the Power Platform admin center.
3. For the correlations you need the usual suspects: the Entra ID connector (sign-in + audit logs), Defender XDR (Device*/Email*/CloudAppEvents tables), Azure Activity and, for the TI cases, a threat intel connector.
4. Pick a use case, copy the KQL into **Analytics > Create > Scheduled query rule**, and use the frequency, lookback, severity and entities from the card.

Tune each threshold before you turn a rule on, or your SOC will hate you.

## Gotchas / limits

- **Resource-specific vs. AzureDiagnostics.** If a resource still sends to `AzureDiagnostics`, the column names differ (`OperationName` vs `operationName_s` and friends). The queries assume resource-specific tables, except PostgreSQL, which uses `AzureDiagnostics`.
- **Redis has no command-level logs.** You get the connected-client list (Premium), metrics and the control plane, not "who ran FLUSHALL". The Redis cases work with what's there.
- **ADX doesn't log client IPs** in `ADXCommand`/`ADXQuery`, so the ADX cases pivot on the principal instead.
- **The TI correlations return nothing** if you have no indicators in `ThreatIntelligenceIndicator`. That's working as designed, not broken.
- **Placeholders.** Some queries use example values like `contoso.com` (your corporate domain) or `corpstorage.blob.core.windows.net` (an approved storage account). Replace them with your own.
- Thresholds (10 GB per Copy activity and friends) are starting points, not gospel.

## Files

| File | What it is |
|---|---|
| `detection-use-cases.html` | 54 detections, 6 per source, with filters |
| `correlation-use-cases.html` | 54 correlations plus the coverage matrix |
| `generator/build_detections_report.py` | Source of truth for the detections; generates the first HTML |
| `generator/build_correlations_report.py` | Source of truth for the correlations; generates the second HTML |
| `images/` | Screenshots |

---

Back to the [index](../../README.md).
