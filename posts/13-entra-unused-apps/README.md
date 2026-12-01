# Which Entra apps has nobody used in a year? (KQL edition)

> **TL;DR** — A workbook that reads your Entra sign-in logs in Log Analytics and lists the app registrations and enterprise apps with **no activity for 30 days, 6 months, 1 year...** It checks all five sign-in tables, counts an app as used whether it's the client *or* the API being called, splits apps into own / third-party / Microsoft, and tells you up front whether you have enough log history to trust the answer.

## Why I built this

App sprawl is real. Every tenant I look at has hundreds of service principals: proofs of concept from 2019, that SaaS trial someone connected once, three copies of "Test-App-Final". Each one is a potential credential that nobody watches, and some of them have scary permissions.

The question is always "which ones can I safely clean up?". The Entra portal gives you bits of the answer, but I wanted something filterable and exportable that I could point at any workspace already collecting sign-in logs. The catch is that "no sign-ins" is easy to get wrong:

- Daemon apps using client credentials only show up in `AADServicePrincipalSignInLogs`. If you don't export that category, they look dead while running every night.
- An API is *used* when other apps call it, even if it never signs in itself.
- If your workspace only holds 90 days of logs, you can't claim "unused for a year".

So this workbook tries hard not to lie to you.

## What you get

**Parameters**: subscription and workspace (it preselects the workspace with the longest retention and shows each workspace's retention in the dropdown), history to analyze (up to 2 years), the inactivity threshold (30 days to 2 years, 1 year by default), app owner (*Own and third-party* by default, so Microsoft's own apps stay out of the way) and *Inactive only / All*.

### Data coverage (read this first)

One row per sign-in table, showing records, first and last record, and days of history:

| State | Meaning |
|---|---|
| ✅ Enough | History covers your threshold |
| ⚠️ Not enough history | e.g. 120 days of logs vs a 365-day threshold |
| ⚠️ Ingestion stopped | No new records for 3+ days |
| ❌ No data | A required table is empty: wrong workspace or diagnostic category not enabled |
| ➖ No data (optional) | `MicrosoftServicePrincipalSignInLogs` isn't exported, which is fine |

![Data coverage](images/13-coverage.png)

### Summary and aging

Tiles (apps with activity, active, inactive, % inactive) and a pie chart in five age buckets: `< 30 days`, `30-89`, `90-179`, `180-364`, `≥ 365 days`.

![Summary and aging](images/13-summary.png)

> In my lab nothing had been idle for a full year, so for these two screenshots I dropped the "No activity for" threshold to 30 days.

### The list

Every app over the threshold, oldest first. You get the state (🟡 < 6 months, 🟠 6-12 months, 🔴 ≥ 1 year), name, AppId, owner, last activity and days idle. It also shows **how** the app was last seen (e.g. `Resource · Non-interactive user`), all the activity types in history, sign-in counts (total and successful) and the first time it appeared. The grid has a filter box, and you can export it to Excel from the panel menu.

![Unused apps list](images/13-list.png)

## How it works

**Five tables, one pass each.** Each sign-in table is summarized *before* the union (so we're not shoving millions of rows around), and `union isfuzzy=true` means a missing table doesn't break the query. Columns are read with `column_ifexists`, because the schemas differ slightly between tables:

```kusto
(AADServicePrincipalSignInLogs
    | where TimeGenerated {TimeRange}
    | summarize LastSeen=max(TimeGenerated), SignIns=count(), ...
        by AppId=tolower(tostring(column_ifexists('AppId',''))),
           ResId=tolower(tostring(column_ifexists('ResourceIdentity',''))), ...
    | extend SignInType='Service principal')
```

**Client or resource, both count.** Every summarized row becomes two activity rows: one for the calling app (`AppId`) and one for the API being called (`ResourceIdentity`). Then `arg_max(LastSeen, SignInType, Role)` per app keeps the latest activity and how it happened. Failed sign-ins count too, because a failing app is still *something* trying to use it.

**Owner from the owner tenant.** `AppOwnerTenantId` equal to your tenant means *Own*. If it's one of Microsoft's two public first-party tenants (`f8cdef31-...` and `72f988bf-...`), it's *Microsoft*. Anything else is *Third-party*, and empty is *Unknown*.

**Workspace picker in Resource Graph.** It preselects the workspace with the highest retention. Resource Graph has no window functions, so it uses a `join` on a constant key against `max(retentionInDays)` instead.

## Deploy it

1. Go to **Microsoft Sentinel > Workbooks**, **Azure Monitor > Workbooks** or **Entra admin center > Monitoring & health > Workbooks**, then **Add workbook / New**.
2. **Edit > Advanced editor** (`</>`), paste [`EntraID-UnusedApps.workbook.json`](EntraID-UnusedApps.workbook.json), **Apply**, **Save**.
3. Pick the workspace that receives your Entra diagnostic logs.

**Prerequisites**: Entra diagnostic settings sending `SignInLogs`, `NonInteractiveUserSignInLogs`, `ServicePrincipalSignInLogs` and `ManagedIdentitySignInLogs` (optionally `MicrosoftServicePrincipalSignInLogs`) to the workspace. **Permissions**: *Log Analytics Reader* on that workspace.

## Gotchas / limits

- **Apps that never signed in don't show up at all.** Logs only know about apps that did something. For those, check **Entra > Usage & insights > Service principal sign-in activity** or Graph `reports/servicePrincipalSignInActivities` (beta). That one also goes beyond your log retention, so it's a nice cross-check.
- **History = retention.** It depends on your workspace retention and on when you turned on the export. Entra itself only keeps 30 days (7 on Free).
- **Don't delete straight from this list.** Disable the app first and wait a full business cycle: month-end jobs, quarterly reports, that annual audit thing.
- Max 2000 rows (oldest first), times in UTC, and you only see what your account can see in the workspace.

## Files

| File | What it is |
|---|---|
| [`EntraID-UnusedApps.workbook.json`](EntraID-UnusedApps.workbook.json) | The workbook |
| `images/` | Screenshots |

Generated from [`src/workbook-builder/build-entra-unused-apps.mjs`](../../src/workbook-builder/build-entra-unused-apps.mjs). The tests include synthetic edge cases for every age boundary (29/30, 89/90, 179/180, 364/365 days) and every owner type.

---

← Back to [all posts](../../README.md)
