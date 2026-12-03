# Microsoft Fabric as a SOC analytics playground (on top of Sentinel)

> **TL;DR** — I mirrored a Microsoft Sentinel workspace into Microsoft Fabric (no pipelines), ran detections with Spark, scored Microsoft Graph activity with an Isolation Forest tracked in MLflow, enriched everything with 21k IOCs from public feeds, built a Direct Lake Power BI report and an Activator email alert, and finally ported the detections back to Sentinel as 5 analytics rules. All on a Fabric trial, in a lab tenant.

## Why I built this

Sentinel is great at "run this KQL every hour and raise an incident". It's less great when you want to do the data-science-y stuff: train a model on 30 days of Graph activity, join against a big threat intel list, or just poke at the data in a notebook without worrying about query limits.

Fabric keeps coming up in those conversations, so I wanted an honest answer to: *how much effort is it to get Sentinel data into Fabric and do something useful with it?* Spoiler: way less than I expected. The hard part was not the plumbing, it was deciding what "useful" means in a quiet lab tenant.

## What you get

| File | What it is |
|---|---|
| `src/soc_analytics_real_data.py` | The notebook (as `# %%` cells) that works on the mirrored Sentinel tables: inventory, detections, Azure correlation, ML anomalies, threat intel |
| `src/synthetic_scenario.py` | Optional first part: generates fake attack telemetry (contoso.com users) so you can see what the detections look like when something actually happens |
| `sentinel-rules.arm.json` | The 5 detections ported back to Sentinel as scheduled analytics rules |
| `images/` | Screenshots from the lab |

## How it works

### 1. Getting Sentinel data into Fabric: the mirror

Fabric can **mirror an Azure Monitor (Log Analytics) workspace** as a catalog item. Point it at the Sentinel workspace, pick the tables, and they show up in OneLake as Delta tables that keep syncing. No ADF pipeline, no export rules, no extra storage bill for the copy.

I mirrored 13 tables: `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADServicePrincipalSignInLogs`, `AADManagedIdentitySignInLogs`, `AuditLogs`, `AzureActivity`, `MicrosoftGraphActivityLogs`, `OfficeActivity`, `SentinelHealth`, `SentinelAudit`, `Usage`, `Watchlist` and `NSPAccessLogs`.

![Sentinel mirror in Fabric](images/16-mirror.png)

Then, in a lakehouse (`soc_lakehouse`), I created **shortcuts** to those tables, so for Spark they're just `spark.table("SigninLogs")`. Here's the whole workspace at the end of the demo:

![Fabric workspace](images/16-workspace.png)

### 2. Detections with Spark

The notebook runs a handful of detections over the real data and writes them to a `soc_detections`-style Delta table:

- **Graph 401/403 bursts**: 10+ failures in 10 minutes from the same app and IP (recon with a token that doesn't have the rights)
- **New IP for a "regular" app**: a /24 never seen before for an app with a stable history
- **Sensitive Graph writes**: POST/PATCH/PUT/DELETE on applications, service principals, role assignments, consents, CA policies, auth methods...
- **Workload identity auth failures**: service principals and managed identities failing to sign in
- **Password spray and repeated failures** on non-interactive sign-ins
- **Graph volume spikes**: mean + 3 standard deviations per hour
- **Azure correlation**: privileged Azure operations (role assignments, Key Vault, diagnostic settings, key/SAS listing, Defender for Cloud settings) mapped back to the service principal or managed identity that made them

Result in the lab: **104 findings, 69 High/Critical**. Before you panic: these are baseline/hygiene signals in a quiet tenant (mostly apps legitimately writing to sensitive Graph endpoints), not incidents. Which is exactly the point of running them in a notebook first: you see the noise before it becomes an analytics rule.

![Notebook](images/16-notebook-top.png)

### 3. Machine learning: Isolation Forest + MLflow

For Microsoft Graph I built one row per **app and hour** (requests, distinct IPs, distinct endpoints, % errors, % writes, sensitive writes, 401/403s). Each hour is normalized against **that app's own baseline** (median + IQR), because "500 requests" is normal for one app and wild for another. Then an Isolation Forest scores everything, and the run (params, metrics, model) goes to an MLflow experiment.

Numbers: 11,673 app-hours from 80 apps → **117 anomalous hours**. Every anomaly comes with a "driver" (the feature that deviates the most, e.g. `sensitive_writes (z=+12.4)`), so an analyst can understand *why* without reading the model.

![ML anomalies in the notebook](images/16-notebook-ml.png)

### 4. Threat intel from public feeds

The notebook downloads 5 public feeds (IPsum level 3, Spamhaus DROP, Tor exit nodes, Emerging Threats, Feodo Tracker), **21,103 indicators**, and matches every IP seen in sign-ins, Graph and Azure Activity, including CIDR ranges.

Matches: **0**. Honestly, good news, the lab has no real attacks. I kept it because it shows the pattern and it feeds the alert below.

### 5. Power BI (Direct Lake) + Activator

A semantic model in **Direct Lake** mode on top of the Delta tables, and a 3-page report: SOC summary, ML + threat intel, and the synthetic scenario.

![SOC summary report](images/16-report-summary.png)

![ML and threat intel page](images/16-report-ml-ti.png)

The synthetic page is there so people can see what the detections look like with actual attacks (fake contoso.com users, impossible travel, brute force followed by privileged Azure operations):

![Synthetic scenario](images/16-report-simulated.png)

On top of the report, an **Activator** rule watches the "IOC matches" measure and sends an email the moment it goes above 0:

![Activator rule](images/16-activator.png)

### 6. Back to Sentinel

A notebook is great for exploring, but your SOC lives in Sentinel. So the detections that proved useful were ported to KQL as 5 scheduled rules (`sentinel-rules.arm.json`):

| Rule | Severity | Lookback |
|---|---|---|
| Microsoft Graph 401/403 error burst | Medium | 1h |
| Password spray (interactive + non-interactive) | High | 1h |
| Azure privileged operation (roles, logging, Key Vault, keys, Defender for Cloud) | Medium | 1h |
| New sensitive Microsoft Graph write by an application (14-day baseline) | High | 14d |
| Workload identity authentication failures | Medium | 1h |

Two of them already have tuning from the lab: the 401/403 burst needs 2+ distinct endpoints (or 50+ failures), and the Azure privileged operation rule has a `PlatformPrincipals` list. Fill that list with the object IDs of Microsoft platform service principals that legitimately list keys in *your* tenant.

## Deploy it

1. **Fabric**: create a workspace on a Fabric capacity (a trial works), add a **Mirrored Azure Monitor** item pointing to your Sentinel workspace, and select the tables above.
2. Create a lakehouse and add **shortcuts** to the mirrored tables.
3. Create a notebook, attach the lakehouse as default, and paste the cells from `src/` (`synthetic_scenario.py` is optional).
4. Build the semantic model in Direct Lake and the report with whatever visuals you like. I didn't include the report definition because it's tied to workspace IDs.
5. **Sentinel**: deploy the rules:

```powershell
az deployment group create -g <resource-group> --template-file sentinel-rules.arm.json --parameters workspace=<sentinel-workspace-name>
```

## Lessons learned

- **The mirror is the easy part.** A few clicks and it just keeps syncing. Mind the tables you pick: `MicrosoftGraphActivityLogs` is by far the largest.
- **Direct Lake: go through OneLake, not the SQL endpoint.** The OneLake flavour worked first time; the SQL endpoint one kept failing on the same tables.
- **Per-entity baselines matter more than the algorithm.** A raw Isolation Forest just flags the busiest apps; normalizing per app is what makes the anomalies meaningful.
- **Cost.** An F2 is around $0.36/hour and you can pause it; OneLake storage is around $0.023/GB/month. Fine for a lab, but do the math before you mirror your whole Sentinel workspace.
- **Fabric doesn't replace Sentinel.** Use it to explore, train and report, then put the rules where the incidents live.

## Disclaimer

Personal project, not an official Microsoft product. Lab tenant: app names and IDs in the screenshots are masked, the synthetic users are fake. Review every query and threshold before using it in production.
