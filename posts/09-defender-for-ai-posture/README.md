# Is my AI stack actually secure? A Defender for Cloud workbook for AI Services alerts + posture

> **TL;DR** — One Azure workbook that puts everything Defender for Cloud knows about your AI resources (Azure OpenAI / AI Foundry / Cognitive Services, Azure Machine Learning and AI Search) on one page: Defender for AI Services alerts from Log Analytics, plus CSPM recommendations, network exposure, managed identity coverage and an inventory from Azure Resource Graph. It's portable: no hardcoded tenant, subscription or workspace. Import it, pick a workspace, done.

## Why I built this

Customers keep asking me the same question once they turn on **Defender for AI Services**: *"OK, so are my AI workloads secure or not?"*

The answer is spread all over the place. Jailbreak and prompt-injection alerts show up in the alerts blade, mixed with everything else. AI-related recommendations sit in the recommendations list under hundreds of VM and storage findings. And "is this Azure OpenAI account reachable from the internet?" means clicking through each resource's Networking tab.

I started from a Defender for AI workbook a colleague shared. It was tightly coupled to a demo tenant and relied on tables (`SecurityRecommendation`, `SecurityBaselineSummary`) that most workspaces simply don't have, or only have for VMs. After a few rounds of "Failed to resolve scalar expression" I rebuilt it from scratch around two data sources that are always there:

- `SecurityAlert` in your Log Analytics workspace, for alerts;
- **Azure Resource Graph** (`securityresources` and `resources`), for posture. ARG needs no export, connector or extra table, and it works in any tenant.

## What you get

Six sections, top to bottom:

1. **AI Services alerts.** KPI tiles (total, High/Medium/Low, open), a daily trend by severity, the top 10 affected AI resources and a list of open High alerts with a link to each one.

   ![AI alerts section](images/09-alerts.png)

2. **AI Services CSPM.** Total recommendations for AI resources, the recommendations grouped by assessment and resource type (High/Medium/Healthy/Unhealthy counts), and a per-resource details grid.

   ![CSPM section](images/09-cspm.png)

3. **AI Services secure posture.** Healthy vs. unhealthy by resource type, plus the most critical findings (unhealthy or High severity).

   ![Secure posture and critical findings](images/09-critical.png)

4. **AI Services inventory.** Every Cognitive Services account, ML workspace and Search service you can see, with location, resource group and subscription.
5. **Network exposure and identity.** `publicNetworkAccess`, the network ACL default action and the managed identity type for each AI resource, plus how many use a managed identity.
6. **Posture summary tiles.** One tile per AI resource type with the resource count. The query also computes public, private and with-identity counts if you want to add them to the tiles.

   ![Network exposure and posture summary](images/09-exposure.png)

## How it works

The alerts side is a simple filter on `SecurityAlert`. Defender for AI Services alerts have `AIServices` in `ProductComponentName`. As a safety net I also match on the usual alert-name keywords:

```kusto
let aiAlerts = SecurityAlert
| where TimeGenerated {TimeRange}
| where ProductName in~ ("Microsoft Defender for Cloud", "Azure Security Center")
| where ProductComponentName has "AIServices"
   or AlertName has_any ("Jailbreak", "phishing", "ASCII", "Reconnaissance",
                         "anonymized IP", "malicious URL", "agent", "Foundry");
```

The posture side is plain Resource Graph. Defender for Cloud assessments live in `securityresources`, and I keep only the three AI resource providers:

```kusto
securityresources
| where type =~ 'microsoft.security/assessments'
| extend assessmentName = tostring(properties.displayName),
         resourceId = tostring(coalesce(properties.resourceDetails.Id, properties.resourceDetails.id)),
         status = tostring(properties.status.code),
         severity = tostring(properties.metadata.severity)
| where resourceId has_any ('/providers/Microsoft.CognitiveServices/accounts/',
                            '/providers/Microsoft.MachineLearningServices/workspaces/',
                            '/providers/Microsoft.Search/searchServices/')
```

Network exposure reads the resource properties directly:

```kusto
resources
| where id contains '/providers/Microsoft.CognitiveServices/accounts/' or ...
| extend publicNetworkAccess = tostring(properties.publicNetworkAccess),
         defaultAction = tostring(properties.networkAcls.defaultAction),
         identityType = tostring(identity.type)
```

## Deploy it

1. Azure portal > **Monitor > Workbooks** (or **Microsoft Sentinel > Workbooks**) > **+ New** > the **</>** (Advanced Editor) button.
2. Paste the contents of `defender-for-ai-posture.workbook.json` over the gallery template and click **Apply**, then **Save**.
3. Pick the **Workspace** (the one your Defender for Cloud alerts land in) and a **Time range** (7, 30 or 90 days).

What you need:

- **Defender for Cloud** with the **AI Services** plan enabled, for the alerts. The CSPM part shows the free foundational CSPM recommendations; with **Defender CSPM** you get more AI-specific ones.
- Defender for Cloud alerts landing in Log Analytics: either the **Microsoft Defender for Cloud** connector in Sentinel or continuous export to the workspace. Otherwise `SecurityAlert` will be empty.
- **Reader** (or Security Reader) on the subscriptions you want to see, for the ARG sections, and read access to the workspace.

## Gotchas / limits

- **The ARG sections follow your portal subscription filter.** They don't have their own subscription parameter, so if you only see half your AI resources, check the global subscription filter in the portal (top-right directory/subscription settings).
- **The alert filter is name-based as a fallback.** `ProductComponentName has "AIServices"` is the main filter; the keyword list catches some alerts that arrive without it. "agent" is a broad keyword, so you may see a stray non-AI alert. Remove it if it gets noisy.
- **AI Foundry projects/hubs** show up as `MachineLearningServices/workspaces`, and Azure OpenAI as `CognitiveServices/accounts`. If you run AI in other resource types (for example, containers hosting your own models), they're not covered.
- **`publicNetworkAccess` isn't populated for every resource type.** The public/private tiles also look at `networkAcls.defaultAction`, so a resource can fall into neither bucket.
- Empty sections are normal on a fresh tenant: no AI resources means no rows, not an error.

## Files

| File | What it is |
|---|---|
| `defender-for-ai-posture.workbook.json` | Gallery-template JSON; paste into the workbook Advanced Editor |
| `images/` | Screenshots |

*Credits: the first version was inspired by a Defender for AI workbook a colleague shared; this one was rebuilt from scratch around SecurityAlert and Azure Resource Graph.*

---

Back to the [index](../../README.md).
