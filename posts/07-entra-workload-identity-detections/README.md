# Who's minding the robots? Workload identity visibility + 4 detections for Entra

> **TL;DR** — A workbook that answers "how many service principals and managed identities do we have, which ones need a Workload Identities license, which are broken, which are risky, and which does Conditional Access actually protect?" Plus 4 Sentinel analytics rules for the classic workload-identity attacks: high-privilege app permissions, new credentials, sign-ins from new IPs and brute-force-ish auth failures. All of it runs on plain Entra logs in Log Analytics.

## Why I built this

Identity security conversations always end up about users: MFA, risky sign-ins, Conditional Access. Meanwhile, in the corner, hundreds of service principals and managed identities sit with secrets that never expire, Graph permissions nobody remembers granting and zero Conditional Access coverage.

Then someone mentions **Microsoft Entra Workload ID Premium** and the first question is: *"How many workload identities do we have, and which would we license?"* Nobody knows. The portal gives you a list, not "which ones are active, single-tenant, failing and unprotected".

So I built a workbook that answers that from logs you probably already collect, plus the detections I always end up recommending next.

## What you get

### The workbook (5 tabs)

- **Summary** — key indicators (active SPs, managed identities, home-tenant vs. third-party apps, failures), SPs by origin, Conditional Access coverage and active identities per day.

  ![Summary tab](images/07-summary.png)

- **Inventory** — active home-tenant (single-tenant) service principals sorted by activity. These are your Workload ID Premium license candidates: managed identities and multi-tenant third-party apps don't count. There's also a full inventory with a health column and an "Open in Entra" link per row.
- **Hygiene** — identities by activity bucket (fixed 90-day window), failures grouped by cause, identities inactive for 30+ days, and the SPs with the most authentication failures.

  ![Hygiene tab](images/07-hygiene.png)

- **Security** — new IPs in the last 7 days compared with the previous period, SPs authenticating from 20+ distinct IPs, and Conditional Access coverage.

  ![Security tab](images/07-security.png)
- **Governance** — credentials created or changed, application permissions granted to SPs, consents, Conditional Access policy changes, and roles assigned outside PIM.

  ![Governance tab](images/07-governance.png)

### The 4 analytics rules

| Rule | Severity | Runs every / looks back | MITRE |
|---|---|---|---|
| High-privilege application permission granted to a service principal | High | 1h / 1h | Privilege Escalation, Persistence · T1098.003 |
| Credential added to an application or service principal | Medium, High if the actor isn't an owner | 1h / 14d | Persistence, Privilege Escalation · T1098.001 |
| Service principal or managed identity signed in from a new IP | Medium | 1h / 14d | Initial Access · T1078.004 |
| Service principal or managed identity with persistent authentication failures | Low | 1d / 1d | Initial Access · T1078.004 |

## How it works

Everything comes from four Entra log categories: `AADServicePrincipalSignInLogs`, `AADManagedIdentitySignInLogs`, `AuditLogs` and (for the risk bits) `AADRiskyServicePrincipals` / `AADServicePrincipalRiskEvents`.

The "license candidate" logic is basically "it signed in, and the app is owned by my own tenant":

```kql
AADServicePrincipalSignInLogs
| where TimeGenerated {TimeRange}
| where AppOwnerTenantId == AADTenantId   // home-tenant apps only
| summarize Logins = count(), LastSeen = max(TimeGenerated) by ServicePrincipalName, AppId
```

The **high-privilege permission** rule watches `AuditLogs` for `Add app role assignment to service principal` and matches the granted role against a short list of scary Graph permissions (`Directory.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`, `Application.ReadWrite.All`, `AppRoleAssignment.ReadWrite.All`, `Mail.ReadWrite`, `Sites.FullControl.All`…). Edit the `criticalPermissions` list to taste.

The **new credential** rule fires on any secret or certificate added to an app or SP: rare enough to be worth a look, and the #1 persistence trick after an app gets compromised. Since v1.1 it also checks **who** added it: if the actor is a user who isn't a known owner of that app or SP, the alert goes up from Medium to **High** (via `alertSeverityColumnName`). Known owners come from two places:

- `Add owner to application` / `Add owner to service principal` events in `AuditLogs` (last 14 days, the max a scheduled rule can look back).
- An optional watchlist with alias `WorkloadIdentityOwners` and columns `ObjectId` and `OwnerUPN`, so you can load the full owner list from Graph. If it doesn't exist the rule still works.

```powershell
Connect-MgGraph -Scopes "Application.Read.All"
Get-MgApplication -All | ForEach-Object { $app = $_
  Get-MgApplicationOwner -ApplicationId $app.Id | ForEach-Object {
    [pscustomobject]@{ ObjectId = $app.Id; OwnerUPN = $_.AdditionalProperties.userPrincipalName } } } |
  Export-Csv owners.csv -NoTypeInformation   # repeat with Get-MgServicePrincipalOwner for SPs
```

The **new IP** rule is the most interesting one. It covers service principals **and managed identities** (since v1.1 it unions `AADServicePrincipalSignInLogs` with `AADManagedIdentitySignInLogs` and adds an `IdentityType` column). It only considers identities with a stable history (at least 5 active days in the previous 14) and flags a successful sign-in from an IP never seen before:

```kql
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(14d) and ResultType == "0"
| summarize FirstSeen = min(TimeGenerated) by ServicePrincipalId, IPAddress
| where FirstSeen > ago(1h)
// ...joined with the number of prior active days (>= 5)
```

The **auth failures** rule counts failed sign-ins per SP or managed identity per day and alerts at 100+. Usually that means an expired secret hammering away, and occasionally it means someone is guessing.

## Deploy it

**Workbook** — in the Azure portal go to *Microsoft Sentinel > Workbooks > Add workbook* (or *Entra ID > Monitoring & health > Workbooks > New*), open the **Advanced Editor**, paste the contents of `workload-identities-workbook.json`, click *Apply*, then save. It preselects every workspace with Sentinel enabled (tagged *· Sentinel* in the dropdown); change it if your Entra logs go somewhere else.

**Analytics rules**, either:

- **Portal**: *Sentinel > Analytics > Import* and select `workload-identity-analytics-rules.arm.json`, or
- **az CLI**:

```bash
az deployment group create \
  --resource-group <sentinel-rg> \
  --template-file workload-identity-analytics-rules.arm.json \
  --parameters workspaceName=<sentinel-workspace>
```

The individual YAML files under `rules/` are there if you manage content as code (or just want to read them).

**Prerequisites**: Entra diagnostic settings sending `ServicePrincipalSignInLogs`, `ManagedIdentitySignInLogs` and `AuditLogs` to the workspace. Add `RiskyServicePrincipals` and `ServicePrincipalRiskEvents` if you have Workload ID Premium and want the risk data.

## Bonus: list the SPs and show their "notes" field

First question after every demo: *"which SPs are those, and what does each app's notes field say?"* Notes aren't in the sign-in logs, but with the **Sentinel data lake** Entra asset tables you can join them in. Not production-tested, so treat it as a starting point:

```kql
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(30d)
| where AppOwnerTenantId == AADTenantId
| summarize Logins = count(), LastSeen = max(TimeGenerated) by ServicePrincipalName, ServicePrincipalId, AppId
| join kind=leftouter (EntraApplications | summarize arg_max(_SnapshotTime, *) by appId
    | project AppId = appId, AppNotes = notes, AppDescription = description) on AppId
| join kind=leftouter (EntraServicePrincipals | summarize arg_max(_SnapshotTime, *) by appId
    | project AppId = appId, SPNotes = notes) on AppId
| project ServicePrincipalName, AppId, Logins, LastSeen, AppNotes, SPNotes, AppDescription
| order by Logins desc
```

No data lake? Microsoft Graph PowerShell does the trick: `Get-MgServicePrincipal -All -Property displayName,appId,notes`.

## Gotchas / limits

- **Logs only see what signs in.** An SP that never authenticated in the period is invisible here. For a complete list (and expiring secrets), use Graph:

  ```powershell
  Connect-MgGraph -Scopes "Application.Read.All"
  Get-MgApplication -All | ForEach-Object { $a = $_; ($a.PasswordCredentials + $a.KeyCredentials) |
    Where-Object EndDateTime | ForEach-Object { [pscustomobject]@{ App = $a.DisplayName; Expires = $_.EndDateTime } } } |
    Where-Object Expires -lt (Get-Date).AddDays(60) | Sort-Object Expires
  ```

- **Failure causes are my interpretation** of the error codes (700027 bad cert/assertion, 7000222 expired secret, 7000215 invalid secret, 7000112 disabled app, 700213 federated credential not found, 700016 app not in tenant, 53003 blocked by CA). Double-check against the official AADSTS docs if a code looks off.
- **License counting is an estimate.** Use it to size the conversation, not to sign the order.
- **The new-IP rule will be noisy** for SPs running on cloud infrastructure with dynamic egress IPs. Exclude them by name or IP range.
- **Owner check only knows what it's told.** Without the watchlist it only sees owners added in the last 14 days, so older apps show *No owner data* and stay at Medium. Load the watchlist if you want the High severity to mean something.
- **Managed identity sign-ins often have no IP.** The new-IP rule skips those rows, so for managed identities it mostly helps with the failures rule.
- The rules deploy **enabled**. Want to tune first? Set `enabled` to `false` in the ARM template.

My usual rollout: fix what's broken (expired secrets are usually most of the failures), pilot a report-only CA policy on 5–10 SPs, deploy the rules, then add access reviews.

## Files

| File | What it is |
|---|---|
| `workload-identities-workbook.json` | Workbook (paste into the Advanced Editor) |
| `workload-identity-analytics-rules.arm.json` | ARM template with the 4 analytics rules |
| `rules/*.yaml` | The same 4 rules in Sentinel YAML format |
| `images/` | Screenshots |

[← Back to all posts](../../README.md)
