# "Wait, which plans do we actually have on?" — a Defender for Cloud workload matrix

> **TL;DR** — One read-only Azure workbook that answers "which Defender for Cloud plan is on, for which workload, in which subscription or connector" in a single matrix. Azure, AWS, GCP, GitHub, Azure DevOps, GitLab, Docker Hub and JFrog all in one place. Built on Azure Resource Graph, so there's no Log Analytics workspace, no Sentinel and no hard-coded IDs. Import it, pick your subscriptions, done.

![Workload matrix overview](images/01-overview.png)

## Why I built this

Every Defender for Cloud conversation I have starts with the same question: *"OK, so what's actually enabled?"*

And the honest answer usually means clicking through **Environment settings**, subscription by subscription, then connector by connector, opening the plans blade each time and writing it down somewhere. With 3 subscriptions that's fine. With 40 subscriptions plus a couple of AWS accounts and a GitHub org, it's an afternoon gone and a spreadsheet that's out of date by Friday.

So I built a workbook that puts it all in one grid: **rows = environments** (Azure subscriptions and multicloud/DevOps connectors), **columns = workloads** (Servers, Containers, Storage, SQL, OSS DBs, Cosmos DB, App Service, Key Vault, Resource Manager, APIs, AI, CSPM, DevOps…), and every cell tells you the plan level.

## What you get

The workbook has a single **Subscriptions** picker at the top and seven panels:

1. **Summary tiles**: environments evaluated, workloads evaluated, how many are on / partial / without a plan, and the % of workloads with a plan.
2. **The matrix**: one row per environment and one column per workload. Each cell has an icon plus the plan level, for example `✅ P2`, `⚠️ V2`, `❌ Off` or `❌ Foundational`. A `➖` means the workload doesn't apply to that kind of environment (no Key Vault plan on a GitHub connector, for instance).
3. **Donut**: workloads by protection state, for the 10-second executive view.
4. **Stacked bars per workload**: how many environments have the plan on, partial or off for each workload.
5. **Uncovered exposure**: Azure resources per workload, split into *with plan* vs *no plan or excluded*. This is the "where is the blast radius" chart.
6. **What to enable or review**: a to-do list with the reason for each item, like "Defender plan disabled on the subscription", "Offering not enabled on the connector" or "Defender reports partial coverage".
7. **Resource-level exceptions**: Azure resources that were individually excluded from (or enabled into) a plan. People forget they did this. The workbook doesn't.

![Matrix close-up](images/01-matrix.png)
![Charts: state donut, per-workload bars and exposure](images/01-charts.png)
![What to enable and resource-level exceptions](images/01-review.png)

## How it works

Everything comes from **Azure Resource Graph**, so it's instant and spans every subscription you can read.

Azure plans come from `Microsoft.Security/pricings`. The trick is filtering to *subscription-level* pricings only (resource-level ones are a different story, see panel 7):

```kusto
securityresources
| where type =~ 'microsoft.security/pricings'
| where tolower(id) matches regex '^/subscriptions/[^/]+/providers/microsoft.security/pricings/[^/]+$'
| extend Tier=tostring(properties.pricingTier), SubPlan=tostring(properties.subPlan),
         Cover=tostring(properties.resourcesCoverageStatus)
| extend State=case(Tier =~ 'Free','No plan',
                    Cover in~ ('PartiallyCovered','NotCovered'),'Partial coverage',
                    'Plan enabled')
```

Multicloud and DevOps come from `microsoft.security/securityconnectors` in `resources`. Each connector lists its **offerings** (`DefenderForServersAws`, `DefenderCspmGcp`, …). The workbook maps every offering to the same workload names, so AWS and Azure land in the same columns.

The matrix itself is a `make_bag(pack(Workload, Cell))` per environment, which then gets exploded into one column per workload. Most of the code is a small Node.js generator (see *Files*). The workload list is defined once and the columns, colors and tests are all derived from it, so adding a workload is a one-line change.

A few opinions baked in:
- **Deprecated plans are hidden** (old Kubernetes, Container Registry and DNS plans). They only add noise.
- **DevOps shows Foundational**: there's no separate paid plan, the advanced stuff comes with Defender CSPM.
- **AKS nodes are not counted as servers**, so the exposure numbers don't double up.

## Deploy it

You need **Reader** on the subscriptions you want to see, plus **Security Reader** for the Defender data. No workspace and nothing to install.

1. Open **Microsoft Defender for Cloud > Workbooks** (or **Azure Monitor > Workbooks**) and click **+ New**.
2. Click **Edit**, then the **Advanced Editor** button (`</>`).
3. Make sure **Gallery Template** is selected (not ARM template).
4. Paste the content of [`DefenderForCloud-Workloads.workbook.json`](DefenderForCloud-Workloads.workbook.json) and click **Apply**.
5. **Save as** with your own name, subscription and resource group.

Importing the workbook doesn't enable or change any plan. It's 100% read-only.

## Gotchas / limits

- **Coverage is not protection.** A ✅ means Defender says the plan is on. It doesn't check that agents, sensors or extensions are actually running.
- **Resource counts are Azure only.** The exposure chart only counts Azure resources. Multicloud environments show plan levels, not resource counts. Post 02 handles the per-resource side.
- **The % is "workloads with a plan"**, not "% of resources protected". Different question, different post.
- **Connectors show up only if you select their host subscription.** A connector lives as an Azure resource in some subscription. If that subscription isn't in the picker, the AWS account disappears too.
- **It's a snapshot.** ARG shows the current state with no history, and you only see what your RBAC lets you see. An empty grid means "can't see anything", not "all good".

## Files

| File | What it is |
|---|---|
| [`DefenderForCloud-Workloads.workbook.json`](DefenderForCloud-Workloads.workbook.json) | The workbook (gallery template format). Paste it into the Advanced Editor. |
| [`../../src/workbook-builder/build-workloads.mjs`](../../src/workbook-builder/build-workloads.mjs) | Node.js generator. Run `node build-workloads.mjs` to rebuild the JSON. |
| [`../../src/workbook-builder/build-workloads.test.mjs`](../../src/workbook-builder/build-workloads.test.mjs) | Tests (`node --test build-workloads.test.mjs`). |

---

Part of my [Microsoft security workbooks](../../README.md) series. Next up: [post 02](../02-defender-for-cloud-protected-vs-unprotected/README.md) goes from "is the plan on?" to "how many resources are actually protected?".
