# "Plan on" ≠ "resources protected": counting what Defender for Cloud actually covers

> **TL;DR** — A read-only workbook that puts **protected / total resources** in every cell, per environment and per workload (for example `✅ 19/19 · P2` or `⚠️ 7/12 · P2`). Azure subscriptions plus AWS, GCP, GitHub, Azure DevOps, GitLab, Docker Hub and JFrog connectors. Azure Resource Graph only: no workspace, no Sentinel, nothing to deploy apart from the workbook.

![Resource summary and matrix](images/02-overview.png)

## Why I built this

My [previous workbook](../01-defender-for-cloud-workloads-matrix/README.md) tells you which Defender plans are on. Great. Then someone asks the follow-up: *"OK, so how many of our servers are actually covered?"* And the honest answer is "it depends":

- Someone excluded 5 VMs from the Servers plan two years ago "temporarily".
- Storage is on, but in a subscription that only has 2 of the 30 storage accounts.
- The AWS connector has Defender for Servers, but CSPM is still Foundational.
- Half the GitHub repos have agentless scanning on, half don't.

A plan level doesn't show any of that. Resource counts do. So this one flips the question from "is the plan on?" to "**how many resources are inside an enabled plan, and which ones aren't?**".

## What you get

One **Subscriptions** picker and nine panels:

1. **Resource summary tiles**: environments evaluated, resources evaluated, protected, unprotected and **% resources protected**.
2. **The matrix**: rows are environments (subscriptions or connectors) and columns are workloads. Every cell shows icon + protected/total + plan level:
   - `✅ 19/19 · P2`: plan on, everything inside it
   - `⚠️ 7/12 · P2`: plan on, but some resources excluded, or Defender reports partial coverage
   - `❌ 0/8 · Off`: no plan
   - `❔ 7 · n/a`: Defender doesn't publish the plan for that subscription, so we don't pretend it's protected
   - `➖`: doesn't apply, or there are no resources of that type
3. **Donut**: resources by protection state.
4. **Protected vs unprotected per workload**: stacked bars.
5. **Per cloud or platform**: Azure vs AWS vs GCP vs GitHub vs Azure DevOps.
6. **Per subscription or connector**: where the unprotected stuff lives.
7. **Detail table**: one row per environment and workload, most exposed first.
8. **What to enable or review**: the to-do list with the reason for each gap.
9. **Resource-level plan exceptions**: the forgotten exclusions, named.

![Matrix close-up](images/02-matrix.png)
![Charts by workload, cloud and environment](images/02-charts.png)
![Detail and review lists](images/02-review.png)

## How it works

Again 100% **Azure Resource Graph**. The hard part is deciding what "a resource" means for each workload and each cloud:

- **Azure**: VMs, VMSS and Arc servers (AKS nodes excluded), AKS and Arc Kubernetes, ACR, Storage accounts, SQL, SQL on machines, OSS databases, Cosmos DB, App Service (Functions excluded), Key Vault, APIM and Azure OpenAI/AI Services.
- **AWS / GCP**: the assets Defender actually assesses through the connector, such as EC2/Compute instances, EKS/GKE clusters, ECR/Artifact Registry repos and RDS/Cloud SQL. These come from `securityresources` assessments (`resourceDetails.ResourceType`), because ARG won't let you join the `awsresources` table with `securityresources`.
- **GitHub / Azure DevOps**: onboarded repositories. A repo counts as protected if agentless scanning is on.
- **GitLab, Docker Hub, JFrog**: no count in Resource Graph, so they show `n/a` instead of a fake 0.

I read `securityresources` once and tag every row with a "fact" (plan, per-resource exception, cloud asset, DevOps repo). Then I collapse everything to one row per environment + workload and derive the cell (simplified):

```kusto
| extend Cell=case(isnull(Total), strcat(Icon,' ',Level),        // CSPM, Resource Manager: no count
                   State == 'Plan not published', strcat(Icon,' ',tostring(Total),' · n/a'),
                   State == 'No resources', strcat(Icon,' 0 · ',Level),
                   strcat(Icon,' ',tostring(Prot),'/',tostring(Total),' · ',Level))
| summarize Plan=make_bag(pack(Workload,Cell)), Resources=sum(Total),
            Protected=sum(Prot), Unprotected=sum(Unprot) by Cloud, Environment, Identifier
```

Azure logic in one sentence: **plan on** means everything is protected except explicitly excluded resources, and **plan Free** means nothing is protected except resources enabled individually.

Because real tenants never have every weird combination, the generator ships **21 synthetic edge cases** (`edge-cases-resources.mjs`): plan off with resources enabled individually, more exclusions than resources, classic Storage, AWS connectors without offerings, and so on. They run through *the exact same KQL stage* as the panels, either in Resource Graph Explorer or via the tests.

## Deploy it

Requirements: **Reader** on the subscriptions plus **Security Reader**. No workspace needed.

1. Go to **Microsoft Defender for Cloud > Workbooks** (or **Azure Monitor > Workbooks**) and click **+ New**.
2. **Edit**, then **Advanced Editor** (`</>`).
3. Pick **Gallery Template**, not ARM.
4. Paste [`DefenderForCloud-WorkloadsResources.workbook.json`](DefenderForCloud-WorkloadsResources.workbook.json) and click **Apply**.
5. **Save as** with your own name and resource group.

Nothing gets enabled or changed. It's read-only.

## Gotchas / limits

- **"Protected" = inside an enabled plan and not excluded.** It does **not** check that the MDE agent, the Defender sensor or the SQL extension is deployed and healthy.
- **% is truncated**, not rounded. You only see 100% if *nothing* is missing. On purpose.
- **Arc overlap**: an EKS cluster or an AWS VM projected through Arc counts in its Azure subscription, *and* can also appear in the AWS connector row. Don't add the two up as unique machines.
- **500-row cap** on the detail and review tables, most exposed first. Totals and charts are calculated *before* the cap, so they stay correct.
- **Connectors need their host subscription selected**, same as in post 01.
- **Snapshot + RBAC**: current state only, and only what you can read. An empty cell or `❔` is *not* a green light.

## Files

| File | What it is |
|---|---|
| [`DefenderForCloud-WorkloadsResources.workbook.json`](DefenderForCloud-WorkloadsResources.workbook.json) | The workbook (gallery template). |
| [`../../src/workbook-builder/build-workloads-resources.mjs`](../../src/workbook-builder/build-workloads-resources.mjs) | Generator (`node build-workloads-resources.mjs`). |
| [`../../src/workbook-builder/edge-cases-resources.mjs`](../../src/workbook-builder/edge-cases-resources.mjs) | 21 synthetic scenarios + an ARG Explorer query to replay them. |
| [`../../src/workbook-builder/build-workloads-resources.test.mjs`](../../src/workbook-builder/build-workloads-resources.test.mjs) | Tests (`node --test`). |

---

Part of my [Microsoft security workbooks](../../README.md) series. Previous: [post 01, the plan matrix](../01-defender-for-cloud-workloads-matrix/README.md). Next: [post 03, data workloads](../03-defender-for-cloud-data-workloads/README.md).
