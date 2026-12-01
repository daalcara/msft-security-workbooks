# Your data is where the attackers are going: a Defender for Cloud workbook for databases, Storage and Key Vault

> **TL;DR** — A read-only, five-tab Azure workbook focused on **data workloads**: Defender CSPM, SQL, SQL on machines, open-source DBs, Cosmos DB, Storage and Key Vault. It shows coverage per environment, a **prioritized "what to enable" list**, account-by-account **Defender for Storage** settings, **attack paths** that end in your data, and open recommendations and alerts. Azure Resource Graph only, so no workspace and no Sentinel.

![Overview tab](images/03-overview.png)

## Why I built this

Defender for Cloud conversations always drift to *the data*: "is that storage account with the exports actually protected?".

Data workloads are sneaky, because "the plan is on" hides a lot of detail:

- Defender for Storage can be on at subscription level, while **malware scanning** or **sensitive data discovery** is off, or a specific account overrides the subscription settings.
- You can still be on the **classic** Storage plan without realising it.
- Defender CSPM can be "on" with half its features (sensitive data discovery, agentless scanning…) disabled.
- On AWS/GCP connectors, the Databases offering might simply not be there.

Posts [01](../01-defender-for-cloud-workloads-matrix/README.md) and [02](../02-defender-for-cloud-protected-vs-unprotected/README.md) are broad. This one zooms into data and answers *"what exactly do I still need to turn on, and where?"*.

## What you get

A **Subscriptions** picker and five tabs:

**1. Overview**: tiles for workloads fully on / with pending features / without a plan, plus protected, pending and unprotected Azure resources. Then a matrix (environment × workload, cells like `✅ 12/12 · On` or `⚠️ 30/41 · V2`), a donut by protection state, bars per workload and bars per subscription ("where the pending stuff is").

**2. To enable**: my favourite tab. One row per thing to do, sorted by priority:
- ❌ **High**: the plan is disabled.
- ⚠️ **Medium**: a key feature is off, or there are resources not covered (e.g. "On-upload malware scanning not enabled on accounts — 12 of 40 accounts").
- ⚪ **Low**: optional features (API posture, serverless).

Each row comes with a **Where to enable it** column (`Environment settings > subscription > …`, `Storage account > Microsoft Defender for Cloud`, etc.) so you can hand the list straight to whoever owns it.

![To enable tab](images/03-pending.png)

**3. Storage**: Defender for Storage account by account. Tiles for accounts with Defender settings, fully on (malware + sensitive data), with pending features, disabled, and GB scanned this month. Then a chart by configuration and subscription, and a table of the accounts that aren't complete. It flags account-level overrides and the GB/month cap.

![Storage tab](images/03-storage.png)

**4. CSPM and attack paths**: a Defender CSPM feature matrix per environment (✅ on, ❌ key feature off, ⚪ optional feature off, ➖ n/a). Below it, the **attack paths whose target is Storage, Key Vault or a database**, by risk level, with entry point and target.

**5. Recommendations and alerts**: open recommendations per workload and severity, the top 30 recommendations by affected resources, and open alerts on these workloads.

![CSPM and attack paths tab](images/03-cspm.png)

## How it works

Still 100% **Azure Resource Graph**. A few tricks worth stealing:

**One read, many facts.** I read `securityresources` once and tag rows as plan, Storage settings or Cosmos DB protection:

```kusto
securityresources
| where type in~ ('microsoft.security/pricings',
                  'microsoft.security/defenderforstoragesettings',
                  'microsoft.security/advancedthreatprotectionsettings')
| extend En=coalesce(tobool(properties.isEnabled),false),
         Mw=coalesce(tobool(properties.malwareScanning.onUpload.isEnabled),false),
         Sd=coalesce(tobool(properties.sensitiveDataDiscovery.isEnabled),false)
```

**Plan extensions as a bag.** Defender CSPM and Storage features live in `properties.extensions`. I pack them into a bag (`Feat`) and build an array of "features that are off" with `array_concat`. That array drives both the state icon and the pending list.

**Tiles that keep their order.** ARG doesn't keep row order after `mv-expand`, so tiles were shuffling on every refresh. The fix:

```kusto
| mv-expand with_itemindex=SortOrder Tiles
| order by SortOrder asc
```

**Synthetic edge cases.** `edge-cases-data-workloads.mjs` holds the scenarios a real tenant rarely has all at once: plan Free, plan not published, exclusions, classic Storage, features off, connectors without an offering… They run through the same KQL stages as the panels, either in Resource Graph Explorer or in `node --test`.

## Deploy it

You need **Reader** + **Security Reader** on the subscriptions. No workspace.

1. **Microsoft Defender for Cloud > Workbooks** (or **Azure Monitor > Workbooks**), then **+ New**.
2. **Edit**, then **Advanced Editor** (`</>`).
3. Select **Gallery Template**, not ARM.
4. Paste [`DefenderForCloud-DataWorkloads.workbook.json`](DefenderForCloud-DataWorkloads.workbook.json) and click **Apply**.
5. **Save as** a new workbook in your resource group.

Tip: start with the **To enable** tab, and then the Storage accounts with Defender **disabled**. That's usually where the quick wins are.

## Gotchas / limits

- **Protected ≠ healthy.** Agents, SQL extensions and sensors are not checked. Storage only counts as protected with Defender on **plus** malware scanning **plus** sensitive data discovery. Anything less is "pending features".
- **AWS/GCP show the plan level and features only** (Defender CSPM and Defender for Databases on the connector). No resource counts.
- **Recommendations are Azure only**, and attack paths only exist with **Defender CSPM** on. No attack paths without CSPM doesn't mean you're safe.
- **No alert rows ≠ no attacks**: check the scope and that alerts are published to ARG.
- **Not included**: GitHub, Azure DevOps, Docker Hub and JFrog (that's DevOps territory, see post 02).
- **500-row cap** on lists. Snapshot only, and only what your RBAC can see. Connectors need their host subscription selected.

## Files

| File | What it is |
|---|---|
| [`DefenderForCloud-DataWorkloads.workbook.json`](DefenderForCloud-DataWorkloads.workbook.json) | The workbook (gallery template). |
| [`../../src/workbook-builder/build-data-workloads.mjs`](../../src/workbook-builder/build-data-workloads.mjs) | Generator (`node build-data-workloads.mjs`). |
| [`../../src/workbook-builder/edge-cases-data-workloads.mjs`](../../src/workbook-builder/edge-cases-data-workloads.mjs) | Synthetic scenarios + ARG Explorer queries to replay them. |
| [`../../src/workbook-builder/build-data-workloads.test.mjs`](../../src/workbook-builder/build-data-workloads.test.mjs) | Tests (`node --test`). |

---

Part of my [Microsoft security workbooks](../../README.md) series. Previous: [post 02](../02-defender-for-cloud-protected-vs-unprotected/README.md). Next: [post 04, the big multicloud one](../04-defender-for-cloud-multicloud/README.md).
