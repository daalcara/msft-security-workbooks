# OT visibility in Sentinel, the quick-start version (one workbook + two rules)

> **TL;DR** — A small, no-frills starter kit for teams that are just beginning to watch OT/ICS from Microsoft Sentinel: a five-panel workbook (alerts, traffic trend, top sources, top destinations/ports, open incidents) and two ARM-deployable analytics rules: registry changes on critical assets, and remote sign-ins outside business hours or from unusual countries. It's not a full OT monitoring solution. It's the thing you put up on day one while the real OT sensors get deployed.

## Why I built this

OT conversations tend to start big: Defender for IoT sensors, SPAN ports, Purdue levels, asset inventories... All great, and all take weeks. Meanwhile the SOC lead asks a much simpler question: *"can I have **something** on a screen this week that shows what's going on around the plant network?"*

Usually there's already useful data in the workspace: firewall logs via CEF in `CommonSecurityLog`, Global Secure Access traffic in `NetworkAccessTraffic`, alerts and incidents from everything else. So I put together a dashboard with just those tables, plus two detections for the two things that worry OT people most once the basics are covered:

1. Someone tampering with the engineering workstation or HMI (services, autostart keys, anything that smells like PLC/SCADA software).
2. Someone connecting remotely at 3 AM, or from a country where you have no staff.

Simple on purpose. You can read every query in a minute and adapt it.

## What you get

### The workbook

`ot-visibility.workbook.json` has five panels:

- **OT alerts by severity**: `SecurityAlert` + `NetworkAccessAlerts`, last 24 hours.
- **OT network traffic trend**: hourly allowed vs. blocked events from `CommonSecurityLog` + `NetworkAccessTraffic`.
- **Top 10 OT sources**: by number of connections (source IP or user).
- **Top 20 OT destinations and ports**: where the traffic goes. Unexpected ports like 502 (Modbus) or 44818 (EtherNet/IP) from IT segments are exactly what you want to spot here.
- **Active / high-risk OT incidents**: last 7 days, High severity or not closed.

![Workbook overview](images/11-workbook-overview.png)

![Top destinations and incidents](images/11-workbook-destinations.png)

> Heads-up: my lab has no OT sensors, so the traffic, sources and destinations panels are empty in the screenshots. With real OT telemetry (CommonSecurityLog from your OT firewalls or NetworkAccessTraffic) they fill up.

### Rule 1: critical asset change (registry / persistence)

`rules/ot-critical-asset-registry-change.json`: High severity, runs hourly on `DeviceRegistryEvents`. It fires on `RegistryValueSet` / `RegistryKeyCreated` in sensitive locations (Services, Winlogon, SecurityProviders, Run/RunOnce) or in any key with OT keywords (PLC, SCADA, HMI, OPC, Modbus, DNP3, ICS, PROFINET), skipping system accounts. Maps Host, Account and RegistryKey entities.

### Rule 2: remote access off-hours or from an unusual country

`rules/ot-remote-access-off-hours-unusual-country.json`: Medium severity, runs hourly on `SigninLogs`. Successful sign-ins outside 07:00–19:00 UTC or from a country not in the allowed list. Each alert says *why* it fired (off hours, unusual country, or both) and maps Account and IP entities.
## How it works

The registry rule is basically a keyword list plus a "not SYSTEM" filter:

```kql
let SensitivePaths = dynamic([
    '\\CurrentControlSet\\Services', '\\Winlogon', '\\SecurityProviders',
    '\\CurrentVersion\\Run', 'RunOnce',
    'PLC', 'SCADA', 'HMI', 'OPC', 'Modbus', 'DNP3', 'ICS', 'PROFINET'
]);
let SystemAccounts = dynamic(['system','ntauthority','local service','network service','localservice','networkservice']);
DeviceRegistryEvents
| where TimeGenerated > ago(1h)
| where RegistryKey has_any (SensitivePaths)
| where ActionType in ('RegistryValueSet','RegistryKeyCreated')
| where tolower(InitiatingProcessAccountName) !in (SystemAccounts)
```

The remote access rule computes two flags and a human-readable reason:

```kql
let AllowedCountries = dynamic(['US', 'ES']);
let WorkStartHour = 7;
let WorkEndHour = 19;
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType == "0"
| extend HourUTC = datetime_part('hour', TimeGenerated)
| extend OffHours = (HourUTC < WorkStartHour or HourUTC >= WorkEndHour)
| extend UnusualCountry = Location !in (AllowedCountries)
| where OffHours or UnusualCountry
| extend Reason = case(
    OffHours and UnusualCountry, "Off hours + unusual country",
    OffHours, "Outside business hours",
    UnusualCountry, "Unusual country",
    "Unknown")
```

## Deploy it

**Workbook:** Defender portal (security.microsoft.com) → **Microsoft Sentinel** → **Threat management** → **Workbooks** → **Add workbook** → **Edit** → **Advanced editor**, paste the JSON, **Apply**, save. No parameters: it uses the workspace it's saved in.

**Rules:** each file is an ARM template. In the portal: **Deploy a custom template** → **Build your own template** → paste → pick the resource group, set `workspace` to your Sentinel workspace name and leave `ruleId` as the default (`newGuid()`). Or from the CLI:

```bash
az deployment group create -g <resource-group> \
  --template-file rules/ot-critical-asset-registry-change.json \
  --parameters workspace=<workspace-name>
```

To update a rule later instead of creating a duplicate, pass the same `ruleId` you got the first time.

**Data you need:**

| Piece | Tables | Connector |
|---|---|---|
| Workbook | `SecurityAlert`, `SecurityIncident`, `CommonSecurityLog`, `NetworkAccessTraffic`, `NetworkAccessAlerts` | Any alert source, CEF/Syslog via AMA for firewalls, Global Secure Access (optional: missing tables are skipped thanks to `isfuzzy=true`) |
| Registry rule | `DeviceRegistryEvents` | Microsoft Defender XDR (MDE on the OT-adjacent Windows boxes) |
| Remote access rule | `SigninLogs` | Microsoft Entra ID |

## Gotchas / limits

- **The workbook isn't actually filtered to OT.** It shows *all* alerts and *all* firewall/GSA traffic. To make it really OT-only, add a filter: `ProductName` for Defender for IoT alerts, `DeviceVendor` / `DeviceProduct` for your OT firewalls, or your OT subnets with `ipv4_is_in_any_range()`.
- **Fixed time windows.** 24 hours for alerts and traffic, 7 days for incidents, no time picker. Edit the `ago()`s if you want more.
- **Incidents can repeat.** `SecurityIncident` keeps a row per update, so add `| summarize arg_max(TimeGenerated, *) by IncidentNumber` if you see duplicates.
- **Country and hours are examples.** `AllowedCountries` defaults to US and ES, and the hours are UTC. Set both to your reality.
- **Keyword matching is broad.** `'ICS'` and `'OPC'` can match unrelated keys. Run the rule query in Logs for a week before enabling it, and allowlist the noise.
- **Alert per result.** Both rules create one alert per row (grouped into incidents by Host/Account). That's fine for low-volume detections, but switch to a single alert per run if they turn out to be chatty.
- `T0839` is an ATT&CK for ICS technique. If your Sentinel rejects it, remove it from `techniques`.

## Files

| File | What it is |
|---|---|
| `ot-visibility.workbook.json` | The five-panel OT visibility workbook |
| `rules/ot-critical-asset-registry-change.json` | ARM template: critical asset registry change rule |
| `rules/ot-remote-access-off-hours-unusual-country.json` | ARM template: off-hours / unusual country remote access rule |
| `images/` | Screenshots |

Back to the [index](../../README.md).
