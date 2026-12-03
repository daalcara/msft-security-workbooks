# Protecting Microsoft Fabric with Microsoft Sentinel: 6 detections

> **TL;DR** — In post 16 I used Fabric *for* the SOC. This one flips it around: Fabric is now a crown-jewel data platform, so the SOC has to protect it. I connected the Power BI audit logs to Sentinel, added a report-only Conditional Access policy for Fabric resources, and wrote 6 analytics rules: who becomes Fabric admin, who adds secrets to Fabric apps, who signs in without MFA, who mass-exports data, who shares it outside the tenant and who changes tenant settings. One ARM template, deploy in a minute.

## Why I built this

Every Fabric project I see ends up holding the most interesting data in the company: finance, HR, customer data, and now even security data. And then nobody watches it. Fabric admins can flip tenant settings, users can export a whole report to Excel, and a share with an external guest is two clicks away.

The good news: all of that already lands in the **Power BI / Fabric audit log**, and Sentinel has a connector for it. Add Entra ID audit and sign-in logs and you can cover the identity side too. So I sat down and wrote the detections I'd actually want on day one.

## What you get

| File | What it is |
|---|---|
| `sentinel-rules.arm.json` | 6 scheduled analytics rules (FA1, FA2, FC1, FB1, FB2, FB3) with entity mapping, custom details and dynamic alert names |
| `kql/*.kql` | The same queries in Advanced Hunting format (30-day lookback) so you can try them before deploying anything |
| `kql/*-synthetic-test.kql` | FB2 and FB3 run against a fake `datatable`, so you can check the logic in a tenant where nobody has done anything naughty yet |
| `images/` | Screenshots from the lab |

## The 6 rules

| Rule | What it catches | Data | Severity | MITRE |
|---|---|---|---|---|
| **FA1** | Fabric Administrator role assigned or activated (direct or PIM) | `AuditLogs` | High | T1098 |
| **FA2** | Credential, secret or OAuth consent added to an app (Fabric runs on service principals) | `AuditLogs` | Medium | T1098 |
| **FC1** | Successful sign-in to Fabric-related resources (Power BI, ADX, Azure SQL, Cosmos DB) with no Conditional Access applied or single-factor only | `SigninLogs` | Medium | T1078, T1528 |
| **FB1** | One user exporting a lot (3+ exports, PDFs, Analyze in Excel, downloads... in one hour) | `PowerBIActivity` | Medium | T1567, T1530 |
| **FB2** | Data exposed outside the tenant: publish to web, external data shares, shares with guests or foreign domains | `PowerBIActivity` | High | T1537, T1567 |
| **FB3** | Control-plane changes: tenant settings, capacity admins, DLP / governance policies, workspace protections disabled, encryption keys | `PowerBIActivity` | Medium | T1562, T1098 |

## How it works

### 1. Get the Fabric audit log into Sentinel

Content hub → **Microsoft PowerBI** solution → connector **Microsoft PowerBI (Preview)** → Connect. That's it. It uses the Office Management API and writes to the `PowerBIActivity` table. Despite the name, it carries Fabric activity too (lakehouses, warehouses, external data shares, tenant settings...).

![Power BI connector in Sentinel](images/17-powerbi-connector.png)

You need Global Admin or Security Admin to connect it, and a Power BI license in the tenant.

### 2. A report-only Conditional Access policy for Fabric

Before writing FC1 I wanted to know how many sign-ins to Fabric resources would be hit by an MFA requirement. So I created a CA policy in **report-only** mode: all users, excluding the Global Administrator role (break-glass friendly), targeting Power BI Service, Azure Data Explorer, Azure SQL Database, Azure Storage and Azure Cosmos DB, requiring MFA.

![Report-only CA policy](images/17-ca-policy.png)

Report-only means zero impact on users, but the result shows up in every sign-in log. FC1 then flags successful sign-ins (interactive and non-interactive) to those resources where no CA policy applied or the sign-in was single-factor, grouped per user, resource, IP and hour. Run it for a couple of weeks and you know exactly who would break before you switch the policy to On.

### 3. The identity side: FA1 and FA2

- **FA1** looks for the Fabric Administrator role template (`a9ea8996-122f-4c74-9520-8edcd192826c`, same in every tenant) in `Add member to role`, PIM eligible/active assignments and PIM activations.
- **FA2** watches for new client secrets and certificates (`Add service principal credentials`, *Certificates and secrets management*) and OAuth consents (`Consent to application`). Fabric workspaces love service principals, and a secret on one of them is a quiet way back in.

### 4. The data side: FB1, FB2 and FB3

- **FB1** counts export-type operations per user per hour (`ExportReport`, `ExportArtifact`, `ExportArtifactDownload`, `AnalyzeInExcel`, `DownloadReport`, `PrintReport`...). Threshold is 3, tune it for your users. It groups alerts for the same account into one incident.
- **FB2** combines "direct" exposure (`PublishToWebReport`, `CreateExternalDataShare`, `CreateDataSharing`) with shares where a recipient is a guest (`#EXT#`) or has a domain that's not yours. Put your domains in `TenantDomains`.
- **FB3** is a list of 25 control-plane operations grouped into a readable `ChangeType`: "Tenant setting changed", "Capacity administration changed", "Governance or DLP policy changed", "Workspace protection weakened", "Admin override on workspaces", "Tenant encryption key changed".

All operation names come from the public [Fabric operation list](https://learn.microsoft.com/fabric/admin/operation-list), not from guessing.

### 5. Does it actually fire?

Yes. Here's the lab after a few hours: FB1 caught my test exports, FA1/FA2 caught a role and app change, and FB3 caught a tenant-setting toggle.

![Live alerts](images/17-live-alerts.png)

And FB1's incident, with both hourly alerts grouped on the same user:

![FB1 incident](images/17-incident.png)

FB2 I've only validated with the synthetic test (I wasn't going to publish a report to the web just for a screenshot 😅).

## Deploy it

```bash
az deployment group create \
  -g <resource-group> \
  --template-file sentinel-rules.arm.json \
  --parameters workspace=<sentinel-workspace-name>
```

Or Azure portal → *Deploy a custom template* → *Build your own template in the editor* → paste → Save.

Before deploying:

1. Connect the Power BI connector and wait until `PowerBIActivity` has data. A scheduled rule on a table that doesn't exist yet fails validation.
2. In FB2, replace `contoso.onmicrosoft.com` in `TenantDomains` with your own domains.
3. Fill `AllowedActors` in FB1/FB2/FB3 with service accounts that legitimately export or change settings.
4. Run the `kql/` versions in Advanced Hunting first and look at the noise.

## Lessons learned

- **`PowerBIActivity` is slow.** I measured 28–38 minutes between `TimeGenerated` and `ingestion_time()`. A classic "run every hour, look back 1 hour" rule silently misses events. The FB rules look back **6 hours** on `TimeGenerated` but only alert on rows **ingested in the last 65 minutes**, so late events are caught and nothing is alerted twice.
- **`ActorUserId` is not the Entra object ID** in this table, it's a PUID. Map the account entity with the UPN (`ActorName`), not with `AadUserId`.
- **Many exports have no IP.** `ExportArtifact`, `AnalyzeInExcel` and others come with an empty `SrcIpAddr`. Don't make the IP mandatory or you lose half the events; use `take_anyif(SrcIpAddr, isnotempty(SrcIpAddr))`.
- **Lots of service noise.** `RunArtifact` and `GetDatasourceDetailsWithCredentialsAsync` fire constantly with a GUID or "PowerBI" as actor. Filtering on `ActorName contains "@"` keeps only humans (`has "@"` is unreliable for punctuation, use `contains`).
- **Synthetic tests are underrated.** Shadowing the table with `let PowerBIActivity = datatable(...)` lets you test FB2/FB3 logic in a tenant where those events never happened.
- **Report-only CA first, always.** It costs nothing and gives you the data to write FC1 and to plan the real policy.

## Disclaimer

Built and tested in a lab tenant with demo data. Thresholds, allow-lists and severities are a starting point, not a recommendation for your production environment. Not an official Microsoft artifact.
