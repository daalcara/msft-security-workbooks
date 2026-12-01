# One workbook to rule them all: Defender for Cloud across subscriptions, Azure and AWS

> **TL;DR** — A portable, read-only, eight-tab workbook that gives you the full Defender for Cloud picture across **many subscriptions and AWS**: plans and declared coverage, inventory per workload, CSPM recommendations, Secure Score, alerts, connected AWS accounts and compliance. One import, Azure Resource Graph only, no workspace, no Sentinel and no hard-coded IDs. Its whole philosophy: **inventory, purchased plan, assessment and effective protection are four different things**, and the workbook never pretends otherwise.

![Overview tab](images/04-overview.png)

## Why I built this

This was actually the first one of the series. The ask was simple: *"Give me one place where I can see our Defender for Cloud status across all subscriptions and the AWS accounts."*

The built-in Defender for Cloud views are great, but they're split across blades. Plus the numbers people throw around in meetings ("we have 2,000 resources and 95% are protected!") usually mix up very different things:

- **Inventory**: what exists.
- **Plan**: what you're paying for.
- **Assessment**: what Defender has looked at.
- **Effective protection**: what actually has a working sensor.

So I wanted one workbook that shows all of it, puts each number in the right bucket, and keeps reminding you which conclusions you *can't* draw from it.

## What you get

Four filters at the top: **Subscriptions**, **Cloud** (All / Azure / AWS), **Workload** (Servers, Containers, Storage, Databases, App Service, Key Vault & secrets, Resource Manager, APIs, AI, DevOps, Identities, Networking, Other…) and **Alert days**. Each tab says which filters apply to it (spoiler: *Days* only affects alerts, and *Compliance* only listens to *Subscriptions*).

The eight tabs:

1. **Overview**: visible subscriptions with Azure plan evidence (so you can spot the ones you can't read), inventory per cloud and workload, and current assessments per cloud and workload.
2. **Plans and coverage**: every Azure plan with tier, sub-plan and the **declared coverage** straight from `Microsoft.Security/pricings`. Also the published plan extensions, resource-level configuration, and Azure assets with or without a matching assessment.
3. **Workloads and inventory**: the full inventory grouped by type and source, plus an asset detail table. New or unknown resource types land in **Other** instead of silently disappearing.
4. **CSPM and recommendations**: open recommendations grouped, open findings per asset, and the published **Secure Score per subscription**. Percentages are not averaged, because averaging percentages is a crime.
5. **Alerts**: Defender for Cloud alerts from ARG (no Sentinel, no export), summarized by status, cloud and severity, then the detail.
6. **Connected AWS**: connectors with their account and configured offerings, assessed AWS assets per account and workload, the native `AWSResources` inventory (shown separately, more on that below) and open AWS assessments per account and service.
7. **Compliance**: regulatory standards published in scope, with passed, failed, skipped and unsupported controls.
8. **Guide and limits**: how to read every number, built into the workbook itself.

![Plans and coverage tab](images/04-coverage.png)
![Connected AWS tab](images/04-aws.png)
![Alerts tab](images/04-alerts.png)

## How it works

Pure **Azure Resource Graph**, against the `securityresources`, `resources`, `resourcecontainers` and `awsresources` tables.

The alerts tab is a nice example of making sense of messy data. Alerts don't come with a clean "cloud" or "workload" field, so I derive both:

```kusto
securityresources
| where type =~ 'microsoft.security/locations/alerts'
| extend AlertType=tostring(properties.AlertType),
    Cloud=case(tostring(properties.ResourceIdentifiers) contains 'arn:aws:','AWS',
               tostring(properties.ResourceIdentifiers) contains 'Azure','Azure','Other')
| where todatetime(properties.StartTimeUtc) >= ago({Days}d)
| extend Workload=case(AlertType startswith 'VM_' or AlertType startswith 'Linux_','Servers',
                       AlertType startswith 'K8S_','Containers',
                       AlertType startswith 'Storage_','Storage',
                       /* ... */ 'Other')
```

(Simplified. The real one checks a few more prefixes and patterns.)

The AWS side has one fun limitation: **ARG refuses to join `awsresources` with `securityresources`** in the same query. So the AWS inventory comes from two separate sources: assets that appear in Defender assessments (de-duplicated by ARN and subscription), and the native `AWSResources` table. The workbook shows them side by side, never summed. There's even a test that fails if any query mixes the two tables.

Detail tables are capped at **500 rows**. Aggregates are always calculated *before* the cap, so the totals stay honest.

## Deploy it

You need **Reader** on the subscriptions/resources plus **Security Reader** for Defender data. The workbook never elevates anything.

1. Open **Microsoft Defender for Cloud > Workbooks** (or **Azure Monitor > Workbooks**) and click **+ New**.
2. **Edit**, then **Advanced Editor** (`</>`).
3. Choose **Gallery Template**, *not* ARM template.
4. Paste [`DefenderForCloud-Multicloud.workbook.json`](DefenderForCloud-Multicloud.workbook.json) and click **Apply**.
5. **Save as** a new copy with your own name and resource group.

For the whole tenant, keep **All** in the Subscriptions picker and look at the first table in Overview to see what you *can't* read. Importing doesn't deploy or enable any plan.

## Gotchas / limits

- **Coverage ≠ inventory.** A Standard plan doesn't mean every asset is protected. `DeclaredCoverage` is the literal value Defender publishes; empty means *unknown*, not *healthy*.
- **Don't add the two AWS views up.** Assessed assets and `AWSResources` overlap. Also, an AWS VM onboarded through Arc shows up as an Azure resource *and* an AWS asset, so don't count both as unique machines.
- **GCP is not included** in inventory/assessments here. Posts [01](../01-defender-for-cloud-workloads-matrix/README.md) and [02](../02-defender-for-cloud-protected-vs-unprotected/README.md) cover GCP connectors.
- **One tenant at a time.** Each import queries the reader's tenant. Azure Lighthouse works if the delegation exists.
- **Snapshot, not history.** ARG doesn't guarantee full alert history either. No rows ≠ no attacks.
- **Big tenants**: 500-row cap on details. Use subsets of subscriptions or exports if you need more.

## Files

| File | What it is |
|---|---|
| [`DefenderForCloud-Multicloud.workbook.json`](DefenderForCloud-Multicloud.workbook.json) | The workbook (gallery template). |
| [`../../src/workbook-builder/build.mjs`](../../src/workbook-builder/build.mjs) | Generator (`node build.mjs`). |
| [`../../src/workbook-builder/build.test.mjs`](../../src/workbook-builder/build.test.mjs) | Tests (`node --test build.test.mjs`). |

---

Part of my [Microsoft security workbooks](../../README.md) series. Previous: [post 03, data workloads](../03-defender-for-cloud-data-workloads/README.md).
