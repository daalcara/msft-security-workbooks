# Data & connectors in the Defender portal: health, tiers and partners

> **TL;DR** — The new **Data & connectors** page in the Defender portal shows, across all workspaces, how many connectors you have, which ones are broken and how much data goes to the **analytics** tier vs the **data lake** tier. In my demo tenant that's 64 connectors installed, 28 active, **2 with errors** and 513.66 GB in 30 days, all of it in the analytics tier. Add the **Data Lake usage** view and the **Technology partners catalog**, and you can answer "what do we ingest, what does it cost and what's missing" without leaving the portal.

## 1. Data & connectors overview

`security.microsoft.com/data-management`. Tabs: **Overview**, **Connectors**, **Tables**. The overview is the screen I wish I'd had during every Sentinel health check:

- **Total connectors installed**: 64
- **Active connectors**: 28
- **Connectors with errors**: 2 (in red, so you can't miss it)
- **Volume trend**: daily volume, analytics + lake, with the average line (17.1 GB/day in my lab)
- **Total / Analytics tier / Lake tier** volume with month-over-month growth

![Data & connectors](images/23-data-connectors.png)

Two things jump out from my lab:

1. **64 installed, 28 active.** More than half the connectors don't send anything. Either they were installed by a solution and never configured, or the source is gone. Clean up or fix.
2. **Lake tier: 0 B.** Everything goes to the expensive tier. High-volume, low-detection-value tables (firewall, proxy, DNS, Netflow...) are candidates for the data lake. SOC optimization ([post 20](../20-soc-optimization-and-detections-as-code/)) tells you which ones.

## 2. Data lake usage

**Cost management → Data Lake usage** shows what goes into the lake, by meter and resource: 1.33 GB in the last 30 days in my lab (mostly asset tables), with a per-day chart and an export.

![Data lake usage](images/23-datalake-usage.png)

## 3. Technology partners catalog

`/interop/techpartnerscatalog` lists the supported partner integrations by category, starting with SIEM (Sentinel, Splunk, ArcSight, Elastic, QRadar...) and followed by many other categories. It's handy when someone asks "does Defender integrate with X?". You can filter by product, vendor, category and product integration.

![Technology partners catalog](images/23-partners.png)

## KQL: find the silent connectors

The overview tells you *how many*; these queries tell you *which*.

Tables that stopped sending data (in the last 30 days, nothing in the last 24 h):

```kql
Usage
| where TimeGenerated > ago(30d)
| where IsBillable == true
| summarize LastSeen = max(TimeGenerated), GB30d = round(sum(Quantity) / 1024, 2) by DataType
| where LastSeen < ago(1d)
| order by LastSeen asc
```

Connector health events (needs the health feature enabled in Sentinel settings):

```kql
SentinelHealth
| where TimeGenerated > ago(7d)
| where SentinelResourceType == "Data connector"
| summarize Last = arg_max(TimeGenerated, Status, Description) by SentinelResourceName
| where Status != "Success"
```

Top tables by volume, to decide what to move to the lake:

```kql
Usage
| where TimeGenerated > ago(30d)
| summarize GB = round(sum(Quantity) / 1024, 2) by DataType
| top 15 by GB
```

For a full ingestion-vs-detection view, the workbook in [post 06](../06-sentinel-ingestion-vs-detection/) cross-checks each table with the rules that use it.

## Try it yourself

1. Open **Data & connectors** and click the *Connectors with errors* card.
2. Run the three queries above in Advanced hunting (or in the workspace).
3. Pick one high-volume table with no rules using it and plan its move to the data lake tier.

## Links

- [Microsoft Sentinel data lake](https://learn.microsoft.com/azure/sentinel/datalake/sentinel-lake-overview)
- [Monitor data connector health](https://learn.microsoft.com/azure/sentinel/monitor-data-connector-health)
- [Ignite 2026 security recap](https://ignite2026.recapped.fi/all/)

*Screenshots from my demo tenant; workspace and resource names are blurred.*
