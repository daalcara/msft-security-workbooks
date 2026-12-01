# -*- coding: utf-8 -*-
"\nGenerator for the second HTML report: CORRELATIONS between the 9 new sources\n(Azure data platform) and the common telemetry you already have\n(identity/UEBA, endpoint/MDE, mail/MDO, cloud, CASB, TI).\n\n54 correlation detections (9 new sources x 6 patterns). All KQL was\nvalidated in the KQL engine of the Sentinel data lake:\n- The common-telemetry side ran against REAL DATA.\n- The new-source side was validated with a schema-accurate harness that mirrors\n  the real Azure Monitor tables (except Dataverse, validated 100% against real data).\n"
import html
import json
import os
from build_detections_report import HIGHLIGHT_JS, SOURCES

WORKSPACE_NAME = "<your-sentinel-workspace>"

# ---------------------------------------------------------------------------
# Common telemetry pillars (sources you already ingest)
# ---------------------------------------------------------------------------
PILLARS = {
    "IDN": {"name": "Identity / UEBA",
            "tables": "SigninLogs, AADUserRiskEvents, AADRiskyUsers, BehaviorAnalytics, IdentityInfo"},
    "MAIL": {"name": "Mail (MDO)",
             "tables": "EmailEvents, EmailUrlInfo, UrlClickEvents"},
    "EDR": {"name": "Endpoint (MDE)",
            "tables": "DeviceProcessEvents, DeviceInfo, DeviceNetworkEvents, DeviceLogonEvents"},
    "CLOUD": {"name": "Cloud / Control plane",
              "tables": "AzureActivity, SecurityAlert"},
    "CASB": {"name": "CASB / UEBA",
             "tables": "CloudAppEvents, BehaviorAnalytics"},
    "TI": {"name": "Threat Intelligence",
           "tables": "ThreatIntelligenceIndicator"},
}

# Display order of the new sources
SOURCE_ORDER = ["ADF", "AIR", "SYN", "ADX", "COS", "PG", "RED", "BLOB", "DV"]

RESPONSE_LEGEND = {
    "R1": "Enrich — correlate with UEBA/TI, geolocate the IP, review the actor's history. No blocking.",
    "R2": "Contain — revoke session/token, disable key/SAS, force MFA, isolate the resource.",
    "R3": "Eradicate — disable account/SPN, block IP, pause pipeline/trigger, revoke role.",
    "R4": "Recover/Forensics — snapshot and preserve evidence, restore PITR/backup, IR ticket, review blast radius.",
}

# ---------------------------------------------------------------------------
# Shared KQL blocks (validated against real data). Each rule embeds
# only the blocks it needs so it stays self-contained and deployable.
# ---------------------------------------------------------------------------
LET_RISKY_USERS = r'''let RiskyUsers = union isfuzzy=true
    (AADRiskyUsers | where RiskState in ("atRisk","confirmedCompromised") or RiskLevel in ("high","medium")
       | project UPN=tolower(UserPrincipalName), RiskLevel, RiskSrc="AADRiskyUsers"),
    (AADUserRiskEvents | where TimeGenerated > ago(7d) and RiskLevel in ("high","medium")
       | project UPN=tolower(UserPrincipalName), RiskLevel, RiskSrc="AADUserRiskEvents"),
    (SigninLogs | where TimeGenerated > ago(1d) and RiskLevelDuringSignIn in ("high","medium")
       | project UPN=tolower(UserPrincipalName), RiskLevel=RiskLevelDuringSignIn, RiskSrc="SigninLogs");'''

LET_RISKY_IPS = r'''let RiskyIPs = union isfuzzy=true
    (AADUserRiskEvents | where TimeGenerated>ago(7d) and RiskLevel in ("high","medium")
       | project RIp=IpAddress, RiskLevel, RiskSrc="RiskEvent"),
    (SigninLogs | where TimeGenerated>ago(1d) and RiskLevelDuringSignIn in ("high","medium")
       | project RIp=IPAddress, RiskLevel=RiskLevelDuringSignIn, RiskSrc="Signin"),
    (BehaviorAnalytics | where TimeGenerated>ago(2d) and InvestigationPriority>=5
       | project RIp=SourceIPAddress, RiskLevel=tostring(InvestigationPriority), RiskSrc="UEBA");'''

LET_PHISH = r'''let PhishVictims = union isfuzzy=true
    (UrlClickEvents | where TimeGenerated > ago(2d) and (ThreatTypes has "Phish" or ThreatTypes has "Malware")
       | project UPN=tolower(AccountUpn), Signal=strcat("UrlClick:",ThreatTypes), PhishWhen=TimeGenerated),
    (EmailEvents | where TimeGenerated > ago(2d) and isnotempty(ThreatTypes) and DeliveryAction == "Delivered"
       | project UPN=tolower(RecipientEmailAddress), Signal=strcat("Email:",ThreatTypes), PhishWhen=TimeGenerated);'''

LET_SUSP_HOSTS = r'''let SuspHosts = DeviceProcessEvents
    | where TimeGenerated>ago(1d)
    | where FileName in~ ("powershell.exe","pwsh.exe","az.exe","azcopy.exe","rclone.exe","python.exe","psql.exe","pg_dump.exe","kusto.explorer.exe")
        or ProcessCommandLine has_any ("Invoke-WebRequest","DownloadString","azcopy","rclone","Export-")
    | summarize HostWhen=max(TimeGenerated), Procs=make_set(FileName,10) by UPN=tolower(AccountUpn), DeviceName;'''

LET_SUSP_DEV_IPS = r'''let SuspDevIPs = DeviceInfo
    | where TimeGenerated>ago(1d) and isnotempty(PublicIP)
    | join kind=inner (DeviceProcessEvents | where TimeGenerated>ago(1d)
        | where FileName in~ ("psql.exe","pg_dump.exe","redis-cli.exe","powershell.exe","python.exe","azcopy.exe")
        | summarize by DeviceName) on DeviceName
    | summarize by PublicIP, DeviceName;'''

LET_CORP_IPS = r'''let CorpSigninIPs = SigninLogs | where TimeGenerated>ago(7d) and isnotempty(IPAddress) | summarize by IP=IPAddress;'''

LET_TI = r'''let TI = ThreatIntelligenceIndicator | where Active == true and isnotempty(NetworkIP)
    | project TiIp=NetworkIP, ThreatType, ConfidenceScore;'''

LET_CASB_IPS = r'''let CasbIPs = CloudAppEvents
    | where TimeGenerated>ago(1d) and isnotempty(IPAddress)
      and (ActionType has "Download" or ActionType has "Delete" or ActionType has "Anomal" or ActionType has "Impossible")
    | summarize CasbActs=make_set(ActionType,5) by CIp=IPAddress;'''

SHARED_LETS = {
    "risky_users": LET_RISKY_USERS,
    "risky_ips": LET_RISKY_IPS,
    "phish": LET_PHISH,
    "susp_hosts": LET_SUSP_HOSTS,
    "susp_dev_ips": LET_SUSP_DEV_IPS,
    "corp_ips": LET_CORP_IPS,
    "ti": LET_TI,
    "casb_ips": LET_CASB_IPS,
}


def build_kql(needs, body):
    "Builds the final self-contained KQL: shared let blocks + body."
    parts = [SHARED_LETS[n] for n in needs]
    parts.append(body.strip())
    return "\n".join(parts)


CASES = []

# ===========================================================================
# 1) AZURE DATA FACTORY v2  (actor = AzureActivity.Caller / CallerIpAddress)
# ===========================================================================
CASES.extend([
 {
  "source": "ADF", "id": "ADF-COR-01",
  "title": "Risky actor operating Data Factory (compromised identity x ADF control plane)",
  "pillar": "IDN",
  "mitre_tactic": "Persistence / Exfiltration",
  "mitre_technique": "T1078 Valid Accounts; T1567 Exfiltration Over Web Service",
  "severity": "High", "frequency": "15 minutes", "lookback": "1 hour",
  "threshold": ">=1 ADF operation run by a user flagged high/medium risk in Entra ID Protection / UEBA.",
  "entities": "Account (Caller/UPN), IP (CallerIpAddress)",
  "join_key": "AzureActivity.Caller  x  RiskyUsers.UPN",
  "description": "Joins ADF control-plane operations (create/edit pipelines, linked services, datasets, trigger runs) with the list of risky identities from Entra ID Protection, risky sign-ins and UEBA. A risky actor touching ADF is a prime candidate for persistence or exfiltration through pipelines.",
  "response_level": "R2",
  "response_text": "Revoke the user's sessions (Revoke-AzureADUserAllRefreshToken), force MFA and review pipelines/linked services created or modified in the window. If confirmed, pause triggers.",
  "fp_notes": "Legit data engineers with an isolated risky sign-in. Tune by excluding known service accounts and prioritize RiskLevel=high.",
  "needs": ["risky_users"],
  "body": r'''let AdfOps = AzureActivity
    | where TimeGenerated > ago(1h) and ResourceProviderValue == "MICROSOFT.DATAFACTORY"
    | where tolower(OperationNameValue) has_any ("createrun","pipelines/write","linkedservices/write","datasets/write","triggers/write","dataflows/write")
    | project OpWhen=TimeGenerated, UPN=tolower(Caller), CallerIpAddress, OperationNameValue, ActivityStatusValue;
AdfOps
| join kind=inner RiskyUsers on UPN
| project TimeGenerated=OpWhen, UPN, CallerIpAddress, OperationNameValue, ActivityStatusValue, RiskLevel, RiskSrc
| sort by TimeGenerated desc''',
 },
 {
  "source": "ADF", "id": "ADF-COR-02",
  "title": "Phishing victim creates or runs ADF pipelines",
  "pillar": "MAIL",
  "mitre_tactic": "Initial Access / Exfiltration",
  "mitre_technique": "T1566 Phishing; T1078 Valid Accounts",
  "severity": "High", "frequency": "1 hour", "lookback": "2 days (phishing) / 1 hour (ADF)",
  "threshold": "ADF operation after a malicious email was delivered or a phishing URL was clicked by the same user.",
  "entities": "Account (UPN), IP (CallerIpAddress)",
  "join_key": "AzureActivity.Caller  x  PhishVictims.UPN (OpWhen > PhishWhen)",
  "description": "Detects the post-compromise chain: a user who got phished (MDO: delivered email with ThreatTypes, or a click on a malicious URL) then runs operations in ADF. Correlates mail (MDO) with the data control plane.",
  "response_level": "R2",
  "response_text": "Contain the account (revoke token, reset credentials), review inbox rules and the ADF changes made after the click. Escalate to IR if data was copied.",
  "fp_notes": "The malicious email may have been blocked (filter DeliveryAction=Delivered) or the click may be a SafeLinks false positive; validate ThreatTypes.",
  "needs": ["phish"],
  "body": r'''let AdfOps = AzureActivity
    | where TimeGenerated > ago(1h) and ResourceProviderValue == "MICROSOFT.DATAFACTORY"
    | where tolower(OperationNameValue) has_any ("createrun","pipelines/write","linkedservices/write","datasets/write","triggers/write")
    | project OpWhen=TimeGenerated, UPN=tolower(Caller), CallerIpAddress, OperationNameValue;
AdfOps
| join kind=inner PhishVictims on UPN
| where OpWhen > PhishWhen
| project TimeGenerated=OpWhen, UPN, CallerIpAddress, OperationNameValue, Signal, PhishWhen
| sort by TimeGenerated desc''',
 },
 {
  "source": "ADF", "id": "ADF-COR-03",
  "title": "ADF operations from an endpoint running exfiltration tools",
  "pillar": "EDR",
  "mitre_tactic": "Exfiltration",
  "mitre_technique": "T1567 Exfiltration Over Web Service; T1048 Exfil Over Alternative Protocol",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 day",
  "threshold": "Same UPN runs az/azcopy/rclone/powershell on an endpoint (MDE) and operates ADF.",
  "entities": "Account (UPN), Host (DeviceName)",
  "join_key": "AzureActivity.Caller  x  SuspHosts.UPN (MDE)",
  "description": "Correlates the ADF control plane with suspicious data-movement processes seen by Defender for Endpoint (azcopy, rclone, az cli, Invoke-WebRequest). It means the ADF actor is working from a host that's ready to exfiltrate.",
  "response_level": "R2",
  "response_text": "Isolate the device if azcopy/rclone to external destinations is confirmed; collect command lines and destinations; review the datasets/linked services accessed.",
  "fp_notes": "azcopy/az cli are legit on data engineering hosts. Prioritize rclone and non-corporate destinations.",
  "needs": ["susp_hosts"],
  "body": r'''let AdfOps = AzureActivity
    | where TimeGenerated > ago(1d) and ResourceProviderValue == "MICROSOFT.DATAFACTORY"
    | where tolower(OperationNameValue) has_any ("createrun","pipelines/write","linkedservices/write","datasets/write")
    | project OpWhen=TimeGenerated, UPN=tolower(Caller), CallerIpAddress, OperationNameValue;
AdfOps
| join kind=inner SuspHosts on UPN
| project TimeGenerated=OpWhen, UPN, DeviceName, Procs, OperationNameValue, CallerIpAddress
| sort by TimeGenerated desc''',
 },
 {
  "source": "ADF", "id": "ADF-COR-04",
  "title": "Bulk copy burst correlated with a Linked Service/credential change",
  "pillar": "CLOUD",
  "mitre_tactic": "Exfiltration / Persistence",
  "mitre_technique": "T1567 Exfiltration; T1078.004 Cloud Accounts",
  "severity": "High", "frequency": "15 minutes", "lookback": "1 hour",
  "threshold": "Copy activity reading > 1 GB in the same 10-minute window as a linked service/credential write.",
  "entities": "IP (CallerIpAddress), CloudApplication (Data Factory)",
  "join_key": "bin(TimeGenerated,10m): ADFActivityRun(Copy)  x  AzureActivity(write)",
  "description": "Joins the data plane (ADFActivityRun: copy with large read volume) with the control plane (AzureActivity: linked service or credential create/edit) by time proximity. The classic 'create a new destination and dump data' pattern.",
  "response_level": "R3",
  "response_text": "Pause the pipeline/trigger, disable the suspicious linked service, rotate the credential and open an IR case. Review the copy destination (sink) and volume.",
  "fp_notes": "Legit massive nightly ETL loads overlapping with deployments. Exclude maintenance windows and approved platform pipelines.",
  "needs": [],
  "body": r'''let AdfWrite = AzureActivity
    | where TimeGenerated > ago(1h) and ResourceProviderValue == "MICROSOFT.DATAFACTORY"
      and tolower(OperationNameValue) has_any ("linkedservices/write","credentials/write","datasets/write")
    | project WWhen=TimeGenerated, UPN=tolower(Caller), CallerIpAddress, OperationNameValue, b=bin(TimeGenerated,10m);
let AdfCopy = ADFActivityRun
    | where TimeGenerated > ago(1h) and ActivityType == "Copy"
    | extend DataRead=toreal(parse_json(Output).dataRead)
    | where DataRead > 1000000000
    | project CWhen=TimeGenerated, PipelineName, ActivityName, DataRead, b=bin(TimeGenerated,10m);
AdfWrite
| join kind=inner AdfCopy on b
| project TimeGenerated=CWhen, UPN, CallerIpAddress, OperationNameValue, PipelineName, ActivityName, DataReadGB=round(DataRead/1000000000.0,2)
| sort by TimeGenerated desc''',
 },
 {
  "source": "ADF", "id": "ADF-COR-05",
  "title": "Impossible travel: ADF actor from 2 countries / IP not seen in sign-ins",
  "pillar": "IDN",
  "mitre_tactic": "Defense Evasion / Initial Access",
  "mitre_technique": "T1078 Valid Accounts; T1090 Proxy",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 day (ADF) / 7 days (sign-ins)",
  "threshold": "Caller with >=2 sign-in countries and an ADF operation IP never seen in their SigninLogs.",
  "entities": "Account (UPN), IP (CallerIpAddress)",
  "join_key": "AzureActivity.Caller  x  SigninLogs.make_set(Location/IPAddress)",
  "description": "Profiles the user's sign-in geography (countries and IPs) and flags ADF operations whose IP isn't in their authentication history: a sign of a stolen token or proxy.",
  "response_level": "R1",
  "response_text": "Enrich with IP geolocation and ASN; compare with sign-in impossible travel; if the IP is anonymous/hosting, escalate to containment.",
  "fp_notes": "Corporate VPN or egress NAT not present in SigninLogs. Keep a list of known corporate ranges.",
  "needs": [],
  "body": r'''let AdfOps = AzureActivity
    | where TimeGenerated > ago(1d) and ResourceProviderValue == "MICROSOFT.DATAFACTORY"
    | where isnotempty(CallerIpAddress)
    | project OpWhen=TimeGenerated, UPN=tolower(Caller), AdfIp=CallerIpAddress, OperationNameValue;
let Geo = SigninLogs
    | where TimeGenerated > ago(7d) and isnotempty(UserPrincipalName)
    | summarize Countries=make_set(Location,10), Ips=make_set(IPAddress,50) by UPN=tolower(UserPrincipalName);
AdfOps
| join kind=inner Geo on UPN
| where array_length(Countries) >= 2 and array_index_of(Ips, AdfIp) == -1
| project TimeGenerated=OpWhen, UPN, AdfIp, OperationNameValue, Countries
| sort by TimeGenerated desc''',
 },
 {
  "source": "ADF", "id": "ADF-COR-06",
  "title": "ADF operation from an IP in Threat Intelligence",
  "pillar": "TI",
  "mitre_tactic": "Command and Control",
  "mitre_technique": "T1071 Application Layer Protocol",
  "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
  "threshold": "CallerIpAddress of an ADF operation matches an active TI IP indicator.",
  "entities": "IP (CallerIpAddress)",
  "join_key": "AzureActivity.CallerIpAddress  x  ThreatIntelligenceIndicator.NetworkIP",
  "description": "Matches the source IP of ADF operations against active threat indicators (ThreatIntelligenceIndicator). High-fidelity detection of known malicious infrastructure.",
  "response_level": "R3",
  "response_text": "Block the IP on the firewall/WAF, revoke the actor's session and review all activity from that IP. Correlate with the TI provider.",
  "fp_notes": "Expired or low-confidence TI indicators. Filter on ConfidenceScore and Active==true.",
  "needs": ["ti"],
  "body": r'''let AdfOps = AzureActivity
    | where TimeGenerated > ago(1h) and ResourceProviderValue == "MICROSOFT.DATAFACTORY" and isnotempty(CallerIpAddress)
    | project TimeGenerated, UPN=tolower(Caller), AIp=CallerIpAddress, OperationNameValue;
AdfOps
| join kind=inner TI on $left.AIp == $right.TiIp
| project TimeGenerated, UPN, AIp, OperationNameValue, ThreatType, ConfidenceScore
| sort by TimeGenerated desc''',
 },
])

# ===========================================================================
# 2) MANAGED AIRFLOW  (actor = IP extracted from Message; no reliable UPN)
# ===========================================================================
CASES.extend([
 {
  "source": "AIR", "id": "AIR-COR-01",
  "title": "Airflow Worker/Web contacted from a risky IP (UEBA/Entra)",
  "pillar": "IDN",
  "mitre_tactic": "Initial Access",
  "mitre_technique": "T1078 Valid Accounts; T1133 External Remote Services",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 hour",
  "threshold": "IP present in Airflow logs that matches a risky IP (risky sign-in, UEBA priority>=5).",
  "entities": "IP (extracted from Message)",
  "join_key": "extract(IP, Message)  x  RiskyIPs.RIp",
  "description": "Pulls IPs out of Airflow logs (Web/Worker/Task) and matches them with risky IPs from Entra ID Protection, risky sign-ins and UEBA. Catches orchestrator access from a suspicious source.",
  "response_level": "R1",
  "response_text": "Enrich the IP (ASN/geo), review which DAGs ran from that IP and whether connections/variables changed.",
  "fp_notes": "Internal IR VNet IPs may overlap with NAT. Prioritize public IPs.",
  "needs": ["risky_ips"],
  "body": r'''let AirIPs = union isfuzzy=true
    (ADFAirflowWebLogs), (ADFAirflowWorkerLogs), (ADFAirflowTaskLogs)
    | where TimeGenerated > ago(1h)
    | extend AIp = extract(@"([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})", 1, Message)
    | where isnotempty(AIp)
    | summarize AirWhen=max(TimeGenerated), Hits=count(), Sample=take_any(Message) by AIp, DataFactoryName;
AirIPs
| join kind=inner RiskyIPs on $left.AIp == $right.RIp
| project TimeGenerated=AirWhen, AIp, DataFactoryName, Hits, RiskLevel, RiskSrc, Sample
| sort by TimeGenerated desc''',
 },
 {
  "source": "AIR", "id": "AIR-COR-02",
  "title": "Airflow IP matches an endpoint running exfiltration tools",
  "pillar": "EDR",
  "mitre_tactic": "Exfiltration",
  "mitre_technique": "T1567 Exfiltration Over Web Service",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 day",
  "threshold": "Public IP of an MDE endpoint (with azcopy/rclone/python) shows up in Airflow logs.",
  "entities": "IP, Host (DeviceName)",
  "join_key": "extract(IP, Message)  x  DeviceInfo.PublicIP (with suspicious process)",
  "description": "Correlates Airflow IPs with public IPs of managed devices running copy/exfiltration utilities, tying the orchestrator to an attacker-controlled host.",
  "response_level": "R2",
  "response_text": "Isolate the device, review the DAGs and connections touched and the host's outbound traffic.",
  "fp_notes": "Legit admin hosts that manage Airflow via CLI. Keep an allowlist.",
  "needs": ["susp_dev_ips"],
  "body": r'''let AirIPs = union isfuzzy=true
    (ADFAirflowWebLogs), (ADFAirflowWorkerLogs), (ADFAirflowTaskLogs)
    | where TimeGenerated > ago(1d)
    | extend AIp = extract(@"([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})", 1, Message)
    | where isnotempty(AIp)
    | summarize AirWhen=max(TimeGenerated), Hits=count() by AIp, DataFactoryName;
AirIPs
| join kind=inner SuspDevIPs on $left.AIp == $right.PublicIP
| project TimeGenerated=AirWhen, AIp, DeviceName, DataFactoryName, Hits
| sort by TimeGenerated desc''',
 },
 {
  "source": "AIR", "id": "AIR-COR-03",
  "title": "Same IP reconfigures the Integration Runtime and runs DAGs",
  "pillar": "CLOUD",
  "mitre_tactic": "Persistence",
  "mitre_technique": "T1078.004 Cloud Accounts; T1053 Scheduled Task/Job",
  "severity": "High", "frequency": "1 hour", "lookback": "1 day",
  "threshold": "IP that shows up in Airflow logs and also as CallerIpAddress in ADF/IR write operations.",
  "entities": "IP",
  "join_key": "extract(IP, Message)  x  AzureActivity.CallerIpAddress (MICROSOFT.DATAFACTORY write)",
  "description": "Joins the Airflow data plane (DAG runs) with the control plane (AzureActivity: Integration Runtime / factory changes) by shared IP. Points to an actor who orchestrates and reconfigures.",
  "response_level": "R3",
  "response_text": "Review IR/linked service changes from that IP, pause suspicious DAGs and revoke related credentials.",
  "fp_notes": "Corporate egress IP used by engineers for both things. Correlate with the Caller identity.",
  "needs": [],
  "body": r'''let AirIPs = union isfuzzy=true
    (ADFAirflowWebLogs), (ADFAirflowWorkerLogs), (ADFAirflowTaskLogs)
    | where TimeGenerated > ago(1d)
    | extend AIp = extract(@"([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})", 1, Message)
    | where isnotempty(AIp)
    | summarize AirWhen=max(TimeGenerated), Hits=count() by AIp, DataFactoryName;
let AdfCp = AzureActivity
    | where TimeGenerated > ago(1d) and ResourceProviderValue == "MICROSOFT.DATAFACTORY"
      and tolower(OperationNameValue) has "write" and isnotempty(CallerIpAddress)
    | summarize CpWhen=max(TimeGenerated), Ops=make_set(OperationNameValue,10) by CIp=CallerIpAddress, Caller;
AirIPs
| join kind=inner AdfCp on $left.AIp == $right.CIp
| project TimeGenerated=AirWhen, AIp, DataFactoryName, Caller, Ops, Hits
| sort by TimeGenerated desc''',
 },
 {
  "source": "AIR", "id": "AIR-COR-04",
  "title": "Airflow access from an external IP never seen in corporate sign-ins",
  "pillar": "IDN",
  "mitre_tactic": "Initial Access / Command and Control",
  "mitre_technique": "T1133 External Remote Services; T1090 Proxy",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 hour (Airflow) / 7 days (sign-ins)",
  "threshold": "Public (non-private range) IP in Airflow logs that doesn't show up in any SigninLogs over 7 days.",
  "entities": "IP",
  "join_key": "extract(IP, Message)  leftanti  SigninLogs.IPAddress",
  "description": "Detects public IPs interacting with Airflow that have never shown up as the source of a corporate sign-in: unauthorized access or attacker infrastructure.",
  "response_level": "R1",
  "response_text": "Geolocate and classify the IP; if it's hosting/anonymous, block it and review the related activity.",
  "fp_notes": "SaaS services or partners calling Airflow through the API. Keep an allowlist of partner IPs.",
  "needs": ["corp_ips"],
  "body": r'''let AirIPs = union isfuzzy=true
    (ADFAirflowWebLogs), (ADFAirflowWorkerLogs), (ADFAirflowTaskLogs)
    | where TimeGenerated > ago(1h)
    | extend AIp = extract(@"([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})", 1, Message)
    | where isnotempty(AIp)
      and not(ipv4_is_in_any_range(AIp, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
    | summarize AirWhen=max(TimeGenerated), Hits=count(), Sample=take_any(Message) by AIp, DataFactoryName;
AirIPs
| join kind=leftanti CorpSigninIPs on $left.AIp == $right.IP
| project TimeGenerated=AirWhen, AIp, DataFactoryName, Hits, Sample
| sort by TimeGenerated desc''',
 },
 {
  "source": "AIR", "id": "AIR-COR-05",
  "title": "Airflow IP present in Threat Intelligence",
  "pillar": "TI",
  "mitre_tactic": "Command and Control",
  "mitre_technique": "T1071 Application Layer Protocol",
  "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
  "threshold": "IP in Airflow logs matches an active TI IP indicator.",
  "entities": "IP",
  "join_key": "extract(IP, Message)  x  ThreatIntelligenceIndicator.NetworkIP",
  "description": "Matches the IPs extracted from Airflow logs against active threat indicators.",
  "response_level": "R3",
  "response_text": "Block the IP, review DAGs/connections touched from it and correlate with the TI provider.",
  "fp_notes": "Expired or low-confidence indicators. Filter on ConfidenceScore and Active==true.",
  "needs": ["ti"],
  "body": r'''let AirIPs = union isfuzzy=true
    (ADFAirflowWebLogs), (ADFAirflowWorkerLogs), (ADFAirflowTaskLogs)
    | where TimeGenerated > ago(1h)
    | extend AIp = extract(@"([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})", 1, Message)
    | where isnotempty(AIp)
    | summarize AirWhen=max(TimeGenerated), Hits=count() by AIp, DataFactoryName;
AirIPs
| join kind=inner TI on $left.AIp == $right.TiIp
| project TimeGenerated=AirWhen, AIp, DataFactoryName, Hits, ThreatType, ConfidenceScore
| sort by TimeGenerated desc''',
 },
 {
  "source": "AIR", "id": "AIR-COR-06",
  "title": "Airflow IP with anomalous CASB activity (mass download/delete)",
  "pillar": "CASB",
  "mitre_tactic": "Exfiltration",
  "mitre_technique": "T1567.002 Exfiltration to Cloud Storage",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 day",
  "threshold": "IP in Airflow logs that also generates anomalous downloads/deletes in CloudAppEvents (MDCA).",
  "entities": "IP",
  "join_key": "extract(IP, Message)  x  CloudAppEvents.IPAddress",
  "description": "Correlates Airflow IPs with anomalous cloud-app activity (Defender for Cloud Apps): mass downloads, deletes, impossible travel. Ties the orchestrator to SaaS exfiltration.",
  "response_level": "R2",
  "response_text": "Review CASB sessions from that IP, apply a session/block policy and review related DAGs.",
  "fp_notes": "Legit data syncs. Prioritize Delete and Impossible travel actions.",
  "needs": ["casb_ips"],
  "body": r'''let AirIPs = union isfuzzy=true
    (ADFAirflowWebLogs), (ADFAirflowWorkerLogs), (ADFAirflowTaskLogs)
    | where TimeGenerated > ago(1d)
    | extend AIp = extract(@"([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})", 1, Message)
    | where isnotempty(AIp)
    | summarize AirWhen=max(TimeGenerated), Hits=count() by AIp, DataFactoryName;
AirIPs
| join kind=inner CasbIPs on $left.AIp == $right.CIp
| project TimeGenerated=AirWhen, AIp, DataFactoryName, Hits, CasbActs
| sort by TimeGenerated desc''',
 },
])

# ===========================================================================
# 3) SYNAPSE ANALYTICS  (actor UPN = ServerPrincipalName, IP = ClientIp)
# ===========================================================================
CASES.extend([
 {
  "source": "SYN", "id": "SYN-COR-01",
  "title": "Risky identity querying Synapse SQL",
  "pillar": "IDN",
  "mitre_tactic": "Collection / Exfiltration",
  "mitre_technique": "T1078 Valid Accounts; T1213 Data from Information Repositories",
  "severity": "High", "frequency": "15 minutes", "lookback": "1 hour",
  "threshold": ">=1 audited statement by a principal flagged high/medium risk.",
  "entities": "Account (ServerPrincipalName), IP (ClientIp)",
  "join_key": "SQLSecurityAuditEvents.ServerPrincipalName  x  RiskyUsers.UPN",
  "description": "Joins Synapse SQL auditing (SQLSecurityAuditEvents) with risky identities from Entra ID Protection/UEBA. A risky actor querying the data warehouse is a high exfiltration risk.",
  "response_level": "R2",
  "response_text": "Revoke sessions, force MFA, review the statements and tables accessed and the volume returned.",
  "fp_notes": "Legit analysts with a one-off risky sign-in. Prioritize RiskLevel=high and bulk SELECT statements.",
  "needs": ["risky_users"],
  "body": r'''let SynAccess = SQLSecurityAuditEvents
    | where TimeGenerated > ago(1h) and isnotempty(ServerPrincipalName)
    | summarize SynWhen=max(TimeGenerated), Stmts=count(), Dbs=make_set(DatabaseName,10) by UPN=tolower(ServerPrincipalName), ClientIp;
SynAccess
| join kind=inner RiskyUsers on UPN
| project TimeGenerated=SynWhen, UPN, ClientIp, Dbs, Stmts, RiskLevel, RiskSrc
| sort by TimeGenerated desc''',
 },
 {
  "source": "SYN", "id": "SYN-COR-02",
  "title": "Phishing victim accesses Synapse after the compromise",
  "pillar": "MAIL",
  "mitre_tactic": "Initial Access / Collection",
  "mitre_technique": "T1566 Phishing; T1213 Data from Information Repositories",
  "severity": "High", "frequency": "1 hour", "lookback": "2 days (phishing) / 1 hour (SQL)",
  "threshold": "SQL access after a malicious email was delivered or a phishing URL was clicked.",
  "entities": "Account (UPN), IP (ClientIp)",
  "join_key": "ServerPrincipalName  x  PhishVictims.UPN (SynWhen > PhishWhen)",
  "description": "Chains phishing (MDO) with data warehouse access by the same user: a sign of account takeover used for data collection.",
  "response_level": "R2",
  "response_text": "Contain the account, review mail rules and the queries run after the click.",
  "fp_notes": "Filter DeliveryAction=Delivered and real ThreatTypes to avoid benign SafeLinks clicks.",
  "needs": ["phish"],
  "body": r'''let SynAccess = SQLSecurityAuditEvents
    | where TimeGenerated > ago(1h) and isnotempty(ServerPrincipalName)
    | summarize SynWhen=max(TimeGenerated), Stmts=count(), Dbs=make_set(DatabaseName,10) by UPN=tolower(ServerPrincipalName), ClientIp;
SynAccess
| join kind=inner PhishVictims on UPN
| where SynWhen > PhishWhen
| project TimeGenerated=SynWhen, UPN, ClientIp, Dbs, Stmts, Signal, PhishWhen
| sort by TimeGenerated desc''',
 },
 {
  "source": "SYN", "id": "SYN-COR-03",
  "title": "Synapse access from an endpoint running exfiltration tools",
  "pillar": "EDR",
  "mitre_tactic": "Exfiltration",
  "mitre_technique": "T1567 Exfiltration Over Web Service; T1048",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 day",
  "threshold": "Same UPN queries Synapse and runs bcp/sqlcmd/powershell/python on an MDE endpoint.",
  "entities": "Account (UPN), Host (DeviceName)",
  "join_key": "ServerPrincipalName  x  SuspHosts.UPN (MDE)",
  "description": "Correlates Synapse SQL access with export/exfiltration processes on the same user's endpoint (Defender for Endpoint).",
  "response_level": "R2",
  "response_text": "Isolate the host if copy tools hit external destinations; review queries and volume.",
  "fp_notes": "Legit BI/ETL tools. Keep an allowlist of analytics hosts.",
  "needs": ["susp_hosts"],
  "body": r'''let SynAccess = SQLSecurityAuditEvents
    | where TimeGenerated > ago(1d) and isnotempty(ServerPrincipalName)
    | summarize SynWhen=max(TimeGenerated), Stmts=count(), Dbs=make_set(DatabaseName,10) by UPN=tolower(ServerPrincipalName), ClientIp;
SynAccess
| join kind=inner SuspHosts on UPN
| project TimeGenerated=SynWhen, UPN, DeviceName, Procs, Dbs, Stmts, ClientIp
| sort by TimeGenerated desc''',
 },
 {
  "source": "SYN", "id": "SYN-COR-04",
  "title": "Synapse RBAC escalation followed by data access",
  "pillar": "CLOUD",
  "mitre_tactic": "Privilege Escalation / Collection",
  "mitre_technique": "T1078.004 Cloud Accounts; T1098 Account Manipulation",
  "severity": "High", "frequency": "1 hour", "lookback": "1 day",
  "threshold": "Same Caller does an RBAC/firewall/admin write in Synapse and queries data.",
  "entities": "Account (UPN), IP (CallerIpAddress/ClientIp)",
  "join_key": "AzureActivity(MICROSOFT.SYNAPSE write).Caller  x  SQLSecurityAuditEvents.ServerPrincipalName",
  "description": "Joins the Synapse control plane (role changes, firewall rules, admins) with data access by the same actor: privilege escalation followed by collection.",
  "response_level": "R3",
  "response_text": "Revert the role assignment/firewall rule, revoke sessions and review the data accessed.",
  "fp_notes": "Platform admins making legit changes. Correlate with a change ticket.",
  "needs": [],
  "body": r'''let SynAccess = SQLSecurityAuditEvents
    | where TimeGenerated > ago(1d) and isnotempty(ServerPrincipalName)
    | summarize SynWhen=max(TimeGenerated), Dbs=make_set(DatabaseName,10) by UPN=tolower(ServerPrincipalName), ClientIp;
let SynCp = AzureActivity
    | where TimeGenerated > ago(1d) and ResourceProviderValue == "MICROSOFT.SYNAPSE"
      and tolower(OperationNameValue) has_any ("roleassignments/write","firewallrules/write","administrators/write","keys/write")
    | project CpWhen=TimeGenerated, UPN=tolower(Caller), CallerIpAddress, OperationNameValue;
SynCp
| join kind=inner SynAccess on UPN
| project TimeGenerated=CpWhen, UPN, CallerIpAddress, OperationNameValue, ClientIp, Dbs, SynWhen
| sort by TimeGenerated desc''',
 },
 {
  "source": "SYN", "id": "SYN-COR-05",
  "title": "Impossible travel: Synapse access from an IP not seen in sign-ins",
  "pillar": "IDN",
  "mitre_tactic": "Defense Evasion",
  "mitre_technique": "T1078 Valid Accounts; T1090 Proxy",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 day (SQL) / 7 days (sign-ins)",
  "threshold": "Principal with >=2 sign-in countries and a Synapse ClientIp never seen in their SigninLogs.",
  "entities": "Account (UPN), IP (ClientIp)",
  "join_key": "ServerPrincipalName  x  SigninLogs.make_set(Location/IPAddress)",
  "description": "Flags Synapse access whose client IP isn't in the user's authentication history and also spans multiple geographies: a sign of a stolen token.",
  "response_level": "R1",
  "response_text": "Enrich the IP (ASN/geo), compare with sign-in impossible travel and escalate if it's hosting/anonymous.",
  "fp_notes": "VPN/NAT not reflected in SigninLogs. Keep known corporate ranges.",
  "needs": [],
  "body": r'''let SynAccess = SQLSecurityAuditEvents
    | where TimeGenerated > ago(1d) and isnotempty(ServerPrincipalName) and isnotempty(ClientIp)
    | summarize SynWhen=max(TimeGenerated), Dbs=make_set(DatabaseName,10) by UPN=tolower(ServerPrincipalName), ClientIp;
let Geo = SigninLogs
    | where TimeGenerated > ago(7d) and isnotempty(UserPrincipalName)
    | summarize Countries=make_set(Location,10), Ips=make_set(IPAddress,50) by UPN=tolower(UserPrincipalName);
SynAccess
| join kind=inner Geo on UPN
| where array_length(Countries) >= 2 and array_index_of(Ips, ClientIp) == -1
| project TimeGenerated=SynWhen, UPN, ClientIp, Dbs, Countries
| sort by TimeGenerated desc''',
 },
 {
  "source": "SYN", "id": "SYN-COR-06",
  "title": "Synapse access from an IP in Threat Intelligence",
  "pillar": "TI",
  "mitre_tactic": "Command and Control",
  "mitre_technique": "T1071 Application Layer Protocol",
  "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
  "threshold": "ClientIp of a Synapse statement matches an active TI IP indicator.",
  "entities": "IP (ClientIp)",
  "join_key": "SQLSecurityAuditEvents.ClientIp  x  ThreatIntelligenceIndicator.NetworkIP",
  "description": "Matches the client IP of Synapse access against active threat indicators.",
  "response_level": "R3",
  "response_text": "Block the IP, revoke sessions and review all queries from that source.",
  "fp_notes": "Expired indicators. Filter on ConfidenceScore and Active==true.",
  "needs": ["ti"],
  "body": r'''let SynAccess = SQLSecurityAuditEvents
    | where TimeGenerated > ago(1h) and isnotempty(ClientIp)
    | summarize SynWhen=max(TimeGenerated), Stmts=count(), Dbs=make_set(DatabaseName,10) by UPN=tolower(ServerPrincipalName), ClientIp;
SynAccess
| join kind=inner TI on $left.ClientIp == $right.TiIp
| project TimeGenerated=SynWhen, UPN, ClientIp, Dbs, Stmts, ThreatType, ConfidenceScore
| sort by TimeGenerated desc''',
 },
])

# ===========================================================================
# 4) AZURE DATA EXPLORER  (actor UPN = User; no IP -> UEBA/CASB by objectId)
# ===========================================================================
CASES.extend([
 {
  "source": "ADX", "id": "ADX-COR-01",
  "title": "Risky identity running queries/commands in ADX",
  "pillar": "IDN",
  "mitre_tactic": "Collection / Exfiltration",
  "mitre_technique": "T1078 Valid Accounts; T1213 Data from Information Repositories",
  "severity": "High", "frequency": "15 minutes", "lookback": "1 hour",
  "threshold": ">=1 ADX query/command by a high/medium risk principal.",
  "entities": "Account (User)",
  "join_key": "ADXQuery/ADXCommand.User  x  RiskyUsers.UPN",
  "description": "Joins ADX activity (ADXQuery/ADXCommand) with risky identities. ADX doesn't log the client IP, so we pivot on the principal (User).",
  "response_level": "R2",
  "response_text": "Revoke sessions, force MFA and review the commands (.export, .show) and databases queried.",
  "fp_notes": "Legit analysts with a one-off risk flag. Prioritize .export commands and RiskLevel=high.",
  "needs": ["risky_users"],
  "body": r'''let AdxAccess = union isfuzzy=true (ADXQuery), (ADXCommand)
    | where TimeGenerated > ago(1h) and isnotempty(User)
    | summarize AdxWhen=max(TimeGenerated), Ops=count(), Dbs=make_set(DatabaseName,10) by UPN=tolower(User);
AdxAccess
| join kind=inner RiskyUsers on UPN
| project TimeGenerated=AdxWhen, UPN, Dbs, Ops, RiskLevel, RiskSrc
| sort by TimeGenerated desc''',
 },
 {
  "source": "ADX", "id": "ADX-COR-02",
  "title": "Phishing victim runs commands in ADX",
  "pillar": "MAIL",
  "mitre_tactic": "Initial Access / Collection",
  "mitre_technique": "T1566 Phishing; T1213",
  "severity": "High", "frequency": "1 hour", "lookback": "2 days (phishing) / 1 hour (ADX)",
  "threshold": "ADX activity after delivered/clicked phishing for the same user.",
  "entities": "Account (User)",
  "join_key": "ADX.User  x  PhishVictims.UPN (AdxWhen > PhishWhen)",
  "description": "Chains phishing (MDO) with ADX activity by the same user.",
  "response_level": "R2",
  "response_text": "Contain the account, review mail rules and the ADX commands run after the click.",
  "fp_notes": "Filter real ThreatTypes and DeliveryAction=Delivered.",
  "needs": ["phish"],
  "body": r'''let AdxAccess = union isfuzzy=true (ADXQuery), (ADXCommand)
    | where TimeGenerated > ago(1h) and isnotempty(User)
    | summarize AdxWhen=max(TimeGenerated), Ops=count(), Dbs=make_set(DatabaseName,10) by UPN=tolower(User);
AdxAccess
| join kind=inner PhishVictims on UPN
| where AdxWhen > PhishWhen
| project TimeGenerated=AdxWhen, UPN, Dbs, Ops, Signal, PhishWhen
| sort by TimeGenerated desc''',
 },
 {
  "source": "ADX", "id": "ADX-COR-03",
  "title": "ADX activity from an endpoint running exfiltration tools",
  "pillar": "EDR",
  "mitre_tactic": "Exfiltration",
  "mitre_technique": "T1567 Exfiltration Over Web Service",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 day",
  "threshold": "Same UPN runs kusto.explorer/powershell/python and operates ADX.",
  "entities": "Account (User), Host (DeviceName)",
  "join_key": "ADX.User  x  SuspHosts.UPN (MDE)",
  "description": "Correlates ADX activity with suspicious processes on the same user's endpoint.",
  "response_level": "R2",
  "response_text": "Isolate the host if data was exported; review .export commands and destinations.",
  "fp_notes": "Legit analytics tools. Prioritize rclone/azcopy and .export to external storage.",
  "needs": ["susp_hosts"],
  "body": r'''let AdxAccess = union isfuzzy=true (ADXQuery), (ADXCommand)
    | where TimeGenerated > ago(1d) and isnotempty(User)
    | summarize AdxWhen=max(TimeGenerated), Ops=count(), Dbs=make_set(DatabaseName,10) by UPN=tolower(User);
AdxAccess
| join kind=inner SuspHosts on UPN
| project TimeGenerated=AdxWhen, UPN, DeviceName, Procs, Dbs, Ops
| sort by TimeGenerated desc''',
 },
 {
  "source": "ADX", "id": "ADX-COR-04",
  "title": "Permission/database change in ADX followed by a data query",
  "pillar": "CLOUD",
  "mitre_tactic": "Privilege Escalation / Persistence",
  "mitre_technique": "T1078.004 Cloud Accounts; T1098 Account Manipulation",
  "severity": "High", "frequency": "1 hour", "lookback": "1 day",
  "threshold": "Same Caller does a write on MICROSOFT.KUSTO (principalassignments/databases) and queries data.",
  "entities": "Account (UPN), IP (CallerIpAddress)",
  "join_key": "AzureActivity(MICROSOFT.KUSTO write).Caller  x  ADX.User",
  "description": "Joins the ADX control plane (principal assignments, database creation) with query activity by the same actor.",
  "response_level": "R3",
  "response_text": "Revert the principal assignment, revoke sessions and review the data accessed.",
  "fp_notes": "Platform admins. Correlate with a change ticket.",
  "needs": [],
  "body": r'''let AdxAccess = union isfuzzy=true (ADXQuery), (ADXCommand)
    | where TimeGenerated > ago(1d) and isnotempty(User)
    | summarize AdxWhen=max(TimeGenerated), Dbs=make_set(DatabaseName,10) by UPN=tolower(User);
let AdxCp = AzureActivity
    | where TimeGenerated > ago(1d) and ResourceProviderValue == "MICROSOFT.KUSTO"
      and tolower(OperationNameValue) has_any ("principalassignments/write","databases/write","clusters/write")
    | project CpWhen=TimeGenerated, UPN=tolower(Caller), CallerIpAddress, OperationNameValue;
AdxCp
| join kind=inner AdxAccess on UPN
| project TimeGenerated=CpWhen, UPN, CallerIpAddress, OperationNameValue, Dbs, AdxWhen
| sort by TimeGenerated desc''',
 },
 {
  "source": "ADX", "id": "ADX-COR-05",
  "title": "ADX activity by a user with high UEBA investigation priority",
  "pillar": "CASB",
  "mitre_tactic": "Collection",
  "mitre_technique": "T1213 Data from Information Repositories",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 day",
  "threshold": "ADX user with UEBA InvestigationPriority >=5.",
  "entities": "Account (User)",
  "join_key": "ADX.User  x  BehaviorAnalytics.UserPrincipalName",
  "description": "Correlates ADX activity with the UEBA anomalous-behavior score (BehaviorAnalytics), highlighting principals that deviate from their baseline.",
  "response_level": "R1",
  "response_text": "Enrich with the UEBA detail (ActivityType/ActionType) and decide on containment based on context.",
  "fp_notes": "Role/project changes that temporarily raise the priority. Check the trend.",
  "needs": [],
  "body": r'''let AdxAccess = union isfuzzy=true (ADXQuery), (ADXCommand)
    | where TimeGenerated > ago(1d) and isnotempty(User)
    | summarize AdxWhen=max(TimeGenerated), Ops=count(), Dbs=make_set(DatabaseName,10) by UPN=tolower(User);
let Ueba = BehaviorAnalytics
    | where TimeGenerated > ago(1d) and InvestigationPriority >= 5
    | summarize Prio=max(InvestigationPriority), Acts=make_set(ActivityType,10) by UPN=tolower(UserPrincipalName);
AdxAccess
| join kind=inner Ueba on UPN
| project TimeGenerated=AdxWhen, UPN, Dbs, Ops, Prio, Acts
| sort by Prio desc''',
 },
 {
  "source": "ADX", "id": "ADX-COR-06",
  "title": "ADX user with anomalous downloads/deletes in cloud apps (CASB)",
  "pillar": "CASB",
  "mitre_tactic": "Exfiltration",
  "mitre_technique": "T1567.002 Exfiltration to Cloud Storage",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 day",
  "threshold": "ADX UPN (resolved to objectId) with Download/Delete/Impossible actions in CloudAppEvents.",
  "entities": "Account (User)",
  "join_key": "ADX.User -> IdentityInfo.AccountObjectId  x  CloudAppEvents.AccountObjectId",
  "description": "Resolves the ADX UPN to its objectId via IdentityInfo and matches it with anomalous cloud-app activity (Defender for Cloud Apps). Ties ADX data access to SaaS exfiltration.",
  "response_level": "R2",
  "response_text": "Apply a CASB session policy, review downloads and correlate with ADX .export commands.",
  "fp_notes": "Legit syncs. Prioritize Delete and Impossible travel.",
  "needs": [],
  "body": r'''let AdxAccess = union isfuzzy=true (ADXQuery), (ADXCommand)
    | where TimeGenerated > ago(1d) and isnotempty(User)
    | summarize AdxWhen=max(TimeGenerated), Ops=count(), Dbs=make_set(DatabaseName,10) by UPN=tolower(User);
let Ident = IdentityInfo
    | summarize arg_max(TimeGenerated, AccountObjectId) by UPN=tolower(AccountUPN);
let Casb = CloudAppEvents
    | where TimeGenerated > ago(1d) and (ActionType has "Download" or ActionType has "Delete" or ActionType has "Impossible")
    | summarize CasbActs=make_set(ActionType,5), CasbCnt=count() by AccountObjectId;
AdxAccess
| join kind=inner Ident on UPN
| join kind=inner Casb on AccountObjectId
| project TimeGenerated=AdxWhen, UPN, Dbs, Ops, CasbActs, CasbCnt
| sort by CasbCnt desc''',
 },
])

# ===========================================================================
# 5) COSMOS DB  (actor oid = AadPrincipalId -> UPN; IP = ClientIpAddress)
# ===========================================================================
CASES.extend([
 {
  "source": "COS", "id": "COS-COR-01",
  "title": "Risky identity accessing Cosmos DB (data plane)",
  "pillar": "IDN",
  "mitre_tactic": "Collection / Exfiltration",
  "mitre_technique": "T1078 Valid Accounts; T1530 Data from Cloud Storage",
  "severity": "High", "frequency": "15 minutes", "lookback": "1 hour",
  "threshold": "AadPrincipalId (resolved to UPN) flagged high/medium risk with data-plane requests.",
  "entities": "Account (AadPrincipalId->UPN), IP (ClientIpAddress)",
  "join_key": "CDBDataPlaneRequests.AadPrincipalId -> IdentityInfo -> UPN  x  RiskyUsers.UPN",
  "description": "Resolves the objectId of Cosmos data-plane requests to UPN via IdentityInfo and matches it with risky identities. Catches container reads by compromised accounts.",
  "response_level": "R2",
  "response_text": "Revoke sessions/token, review containers accessed and RU/bytes returned; consider rotating keys.",
  "fp_notes": "Legit apps with managed identity flagged by mistake. Prioritize interactive users.",
  "needs": ["risky_users"],
  "body": r'''let CosAccess = CDBDataPlaneRequests
    | where TimeGenerated > ago(1h) and isnotempty(AadPrincipalId)
    | summarize CosWhen=max(TimeGenerated), Reqs=count(), Bytes=sum(ResponseLength), Ip=take_any(ClientIpAddress), Dbs=make_set(DatabaseName,10) by AccountObjectId=tostring(AadPrincipalId);
let Ident = IdentityInfo | summarize arg_max(TimeGenerated, AccountUPN) by AccountObjectId;
CosAccess
| join kind=inner Ident on AccountObjectId
| extend UPN=tolower(AccountUPN)
| join kind=inner RiskyUsers on UPN
| project TimeGenerated=CosWhen, UPN, Ip, Dbs, Reqs, Bytes, RiskLevel, RiskSrc
| sort by TimeGenerated desc''',
 },
 {
  "source": "COS", "id": "COS-COR-02",
  "title": "Phishing victim accesses Cosmos DB after the compromise",
  "pillar": "MAIL",
  "mitre_tactic": "Initial Access / Collection",
  "mitre_technique": "T1566 Phishing; T1530 Data from Cloud Storage",
  "severity": "High", "frequency": "1 hour", "lookback": "2 days (phishing) / 1 hour (Cosmos)",
  "threshold": "Cosmos access after phishing of the same user.",
  "entities": "Account (UPN), IP (ClientIpAddress)",
  "join_key": "AadPrincipalId->UPN  x  PhishVictims.UPN (CosWhen > PhishWhen)",
  "description": "Chains phishing (MDO) with Cosmos data-plane access by the same user.",
  "response_level": "R2",
  "response_text": "Contain the account, review mail rules and the containers accessed after the click.",
  "fp_notes": "Filter real ThreatTypes and DeliveryAction=Delivered.",
  "needs": ["phish"],
  "body": r'''let CosAccess = CDBDataPlaneRequests
    | where TimeGenerated > ago(1h) and isnotempty(AadPrincipalId)
    | summarize CosWhen=max(TimeGenerated), Reqs=count(), Ip=take_any(ClientIpAddress), Dbs=make_set(DatabaseName,10) by AccountObjectId=tostring(AadPrincipalId);
let Ident = IdentityInfo | summarize arg_max(TimeGenerated, AccountUPN) by AccountObjectId;
CosAccess
| join kind=inner Ident on AccountObjectId
| extend UPN=tolower(AccountUPN)
| join kind=inner PhishVictims on UPN
| where CosWhen > PhishWhen
| project TimeGenerated=CosWhen, UPN, Ip, Dbs, Reqs, Signal, PhishWhen
| sort by TimeGenerated desc''',
 },
 {
  "source": "COS", "id": "COS-COR-03",
  "title": "Cosmos DB access from an endpoint running exfiltration tools",
  "pillar": "EDR",
  "mitre_tactic": "Exfiltration",
  "mitre_technique": "T1567 Exfiltration Over Web Service",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 day",
  "threshold": "Same UPN accesses Cosmos and runs suspicious processes on an MDE endpoint.",
  "entities": "Account (UPN), Host (DeviceName)",
  "join_key": "AadPrincipalId->UPN  x  SuspHosts.UPN (MDE)",
  "description": "Correlates Cosmos access with exfiltration processes on the same user's endpoint.",
  "response_level": "R2",
  "response_text": "Isolate the host if there's copying to external destinations; review containers and volume read.",
  "fp_notes": "Legit dev tools (python SDK). Prioritize rclone/azcopy.",
  "needs": ["susp_hosts"],
  "body": r'''let CosAccess = CDBDataPlaneRequests
    | where TimeGenerated > ago(1d) and isnotempty(AadPrincipalId)
    | summarize CosWhen=max(TimeGenerated), Reqs=count(), Bytes=sum(ResponseLength), Dbs=make_set(DatabaseName,10) by AccountObjectId=tostring(AadPrincipalId);
let Ident = IdentityInfo | summarize arg_max(TimeGenerated, AccountUPN) by AccountObjectId;
CosAccess
| join kind=inner Ident on AccountObjectId
| extend UPN=tolower(AccountUPN)
| join kind=inner SuspHosts on UPN
| project TimeGenerated=CosWhen, UPN, DeviceName, Procs, Dbs, Reqs, Bytes
| sort by TimeGenerated desc''',
 },
 {
  "source": "COS", "id": "COS-COR-04",
  "title": "Primary-key access correlated with key regeneration",
  "pillar": "CLOUD",
  "mitre_tactic": "Defense Evasion / Credential Access",
  "mitre_technique": "T1552 Unsecured Credentials; T1078.004 Cloud Accounts",
  "severity": "High", "frequency": "1 hour", "lookback": "1 day",
  "threshold": "Requests with AuthTokenType=MasterKey from an IP that also did listKeys/regenerateKey.",
  "entities": "IP (ClientIpAddress), CloudApplication (Cosmos)",
  "join_key": "CDBDataPlaneRequests(MasterKey).ClientIpAddress  x  AzureActivity(MICROSOFT.DOCUMENTDB listKeys/regenerateKey).CallerIpAddress",
  "description": "Primary-key access bypasses Entra ID and per-user auditing. This case correlates it with control-plane operations on the keys (list/regenerate) from the same IP: a key theft/use pattern.",
  "response_level": "R3",
  "response_text": "Rotate the Cosmos account keys, move to data RBAC (disable keys), block the IP and open IR.",
  "fp_notes": "Legacy apps that legitimately use the primary key. Goal: move to AAD; meanwhile, allowlist the app IPs.",
  "needs": [],
  "body": r'''let CosKey = CDBDataPlaneRequests
    | where TimeGenerated > ago(1d) and AuthTokenType == "MasterKey" and isnotempty(ClientIpAddress)
    | summarize KWhen=max(TimeGenerated), Reqs=count(), Dbs=make_set(DatabaseName,10) by Ip=ClientIpAddress;
let CpKeys = AzureActivity
    | where TimeGenerated > ago(1d) and ResourceProviderValue == "MICROSOFT.DOCUMENTDB"
      and tolower(OperationNameValue) has_any ("listkeys","regeneratekey")
    | project CpWhen=TimeGenerated, Caller, CallerIpAddress, OperationNameValue;
CosKey
| join kind=inner CpKeys on $left.Ip == $right.CallerIpAddress
| project TimeGenerated=KWhen, Ip, Dbs, Reqs, Caller, OperationNameValue, CpWhen
| sort by TimeGenerated desc''',
 },
 {
  "source": "COS", "id": "COS-COR-05",
  "title": "Impossible travel: Cosmos access from an IP not seen in sign-ins",
  "pillar": "IDN",
  "mitre_tactic": "Defense Evasion",
  "mitre_technique": "T1078 Valid Accounts; T1090 Proxy",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 day (Cosmos) / 7 days (sign-ins)",
  "threshold": "UPN with >=2 sign-in countries and a Cosmos ClientIpAddress never seen in their SigninLogs.",
  "entities": "Account (UPN), IP (ClientIpAddress)",
  "join_key": "AadPrincipalId->UPN  x  SigninLogs.make_set(Location/IPAddress)",
  "description": "Flags Cosmos access whose IP isn't in the user's authentication history and spans multiple geographies.",
  "response_level": "R1",
  "response_text": "Enrich the IP, compare with sign-in impossible travel and escalate if it's hosting/anonymous.",
  "fp_notes": "VPN/NAT not reflected in SigninLogs. Keep corporate ranges.",
  "needs": [],
  "body": r'''let CosAccess = CDBDataPlaneRequests
    | where TimeGenerated > ago(1d) and isnotempty(AadPrincipalId) and isnotempty(ClientIpAddress)
    | summarize CosWhen=max(TimeGenerated), Ip=take_any(ClientIpAddress), Dbs=make_set(DatabaseName,10) by AccountObjectId=tostring(AadPrincipalId);
let Ident = IdentityInfo | summarize arg_max(TimeGenerated, AccountUPN) by AccountObjectId;
let Geo = SigninLogs
    | where TimeGenerated > ago(7d) and isnotempty(UserPrincipalName)
    | summarize Countries=make_set(Location,10), Ips=make_set(IPAddress,50) by UPN=tolower(UserPrincipalName);
CosAccess
| join kind=inner Ident on AccountObjectId
| extend UPN=tolower(AccountUPN)
| join kind=inner Geo on UPN
| where array_length(Countries) >= 2 and array_index_of(Ips, Ip) == -1
| project TimeGenerated=CosWhen, UPN, Ip, Dbs, Countries
| sort by TimeGenerated desc''',
 },
 {
  "source": "COS", "id": "COS-COR-06",
  "title": "Cosmos DB access from an IP in Threat Intelligence",
  "pillar": "TI",
  "mitre_tactic": "Command and Control",
  "mitre_technique": "T1071 Application Layer Protocol",
  "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
  "threshold": "ClientIpAddress of a Cosmos request matches an active TI IP indicator.",
  "entities": "IP (ClientIpAddress)",
  "join_key": "CDBDataPlaneRequests.ClientIpAddress  x  ThreatIntelligenceIndicator.NetworkIP",
  "description": "Matches the client IP of Cosmos requests against active threat indicators.",
  "response_level": "R3",
  "response_text": "Block the IP, rotate keys if applicable and review all requests from that source.",
  "fp_notes": "Expired indicators. Filter on ConfidenceScore and Active==true.",
  "needs": ["ti"],
  "body": r'''let CosAccess = CDBDataPlaneRequests
    | where TimeGenerated > ago(1h) and isnotempty(ClientIpAddress)
    | summarize CosWhen=max(TimeGenerated), Reqs=count(), Dbs=make_set(DatabaseName,10) by Ip=ClientIpAddress;
CosAccess
| join kind=inner TI on $left.Ip == $right.TiIp
| project TimeGenerated=CosWhen, Ip, Dbs, Reqs, ThreatType, ConfidenceScore
| sort by TimeGenerated desc''',
 },
])

# ===========================================================================
# 6) POSTGRESQL FLEXIBLE SERVER  (IP/user extracted from Message in AzureDiagnostics)
# ===========================================================================
CASES.extend([
 {
  "source": "PG", "id": "PG-COR-01",
  "title": "PostgreSQL connection from a risky IP (UEBA/Entra)",
  "pillar": "IDN",
  "mitre_tactic": "Initial Access / Collection",
  "mitre_technique": "T1078 Valid Accounts; T1213",
  "severity": "High", "frequency": "15 minutes", "lookback": "1 hour",
  "threshold": "PostgreSQL connection IP that matches a risky IP (risky sign-in / UEBA>=5).",
  "entities": "IP (host from Message), Account (user from Message)",
  "join_key": "extract(host, Message)  x  RiskyIPs.RIp",
  "description": "Pulls the IP and user from PostgreSQL logs (AzureDiagnostics/PostgreSQLLogs) and matches the IP with risky sources. Requires log_connections/pgaudit to be enabled.",
  "response_level": "R2",
  "response_text": "Review sessions from that IP, block it on the server firewall and rotate the credentials of the role used.",
  "fp_notes": "Shared app IPs. Prioritize admin roles (azure_pg_admin) and off-hours connections.",
  "needs": ["risky_ips"],
  "body": r'''let PgConn = AzureDiagnostics
    | where TimeGenerated > ago(1h) and ResourceProvider == "MICROSOFT.DBFORPOSTGRESQL" and Category == "PostgreSQLLogs"
    | extend PgIp = extract("host=([0-9.]+)", 1, Message), PgUser = extract("user=([^ ]+)", 1, Message)
    | where isnotempty(PgIp)
    | summarize PgWhen=max(TimeGenerated), Conns=count(), Users=make_set(PgUser,10) by PgIp, Resource;
PgConn
| join kind=inner RiskyIPs on $left.PgIp == $right.RIp
| project TimeGenerated=PgWhen, PgIp, Resource, Users, Conns, RiskLevel, RiskSrc
| sort by TimeGenerated desc''',
 },
 {
  "source": "PG", "id": "PG-COR-02",
  "title": "PostgreSQL connection from an endpoint running exfiltration tools",
  "pillar": "EDR",
  "mitre_tactic": "Exfiltration",
  "mitre_technique": "T1567 Exfiltration Over Web Service",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 day",
  "threshold": "Public IP of an MDE endpoint (with psql/pg_dump) connecting to PostgreSQL.",
  "entities": "IP, Host (DeviceName)",
  "join_key": "extract(host, Message)  x  DeviceInfo.PublicIP (with pg_dump/psql)",
  "description": "Correlates PostgreSQL connections with public IPs of devices running psql/pg_dump: a sign of a database dump.",
  "response_level": "R2",
  "response_text": "Isolate the host, review dump size and tables accessed.",
  "fp_notes": "Legit DBAs using pg_dump. Keep an allowlist of admin workstations.",
  "needs": ["susp_dev_ips"],
  "body": r'''let PgConn = AzureDiagnostics
    | where TimeGenerated > ago(1d) and ResourceProvider == "MICROSOFT.DBFORPOSTGRESQL" and Category == "PostgreSQLLogs"
    | extend PgIp = extract("host=([0-9.]+)", 1, Message)
    | where isnotempty(PgIp)
    | summarize PgWhen=max(TimeGenerated), Conns=count() by PgIp, Resource;
PgConn
| join kind=inner SuspDevIPs on $left.PgIp == $right.PublicIP
| project TimeGenerated=PgWhen, PgIp, DeviceName, Resource, Conns
| sort by TimeGenerated desc''',
 },
 {
  "source": "PG", "id": "PG-COR-03",
  "title": "Same IP reconfigures the server firewall and connects to PostgreSQL",
  "pillar": "CLOUD",
  "mitre_tactic": "Defense Evasion / Persistence",
  "mitre_technique": "T1562.007 Disable/Modify Cloud Firewall; T1078.004",
  "severity": "High", "frequency": "1 hour", "lookback": "1 day",
  "threshold": "IP that shows up in connection logs and as CallerIpAddress in a server firewall/config write.",
  "entities": "IP",
  "join_key": "extract(host, Message)  x  AzureActivity(MICROSOFT.DBFORPOSTGRESQL write).CallerIpAddress",
  "description": "Joins the data plane (connection) with the control plane (firewallRules/configuration change) from the same IP: open the door and walk in.",
  "response_level": "R3",
  "response_text": "Revert the firewall rule, block the IP and review subsequent access.",
  "fp_notes": "IaC automation that changes the firewall and connects. Correlate with pipeline/ticket.",
  "needs": [],
  "body": r'''let PgConn = AzureDiagnostics
    | where TimeGenerated > ago(1d) and ResourceProvider == "MICROSOFT.DBFORPOSTGRESQL" and Category == "PostgreSQLLogs"
    | extend PgIp = extract("host=([0-9.]+)", 1, Message)
    | where isnotempty(PgIp)
    | summarize PgWhen=max(TimeGenerated), Conns=count() by PgIp, Resource;
let PgCp = AzureActivity
    | where TimeGenerated > ago(1d) and ResourceProviderValue == "MICROSOFT.DBFORPOSTGRESQL"
      and tolower(OperationNameValue) has_any ("firewallrules/write","configurations/write","write")
      and isnotempty(CallerIpAddress)
    | project CpWhen=TimeGenerated, Caller, CallerIpAddress, OperationNameValue;
PgConn
| join kind=inner PgCp on $left.PgIp == $right.CallerIpAddress
| project TimeGenerated=PgWhen, PgIp, Resource, Caller, OperationNameValue, Conns, CpWhen
| sort by TimeGenerated desc''',
 },
 {
  "source": "PG", "id": "PG-COR-04",
  "title": "PostgreSQL connection from an external IP never seen in sign-ins",
  "pillar": "IDN",
  "mitre_tactic": "Initial Access",
  "mitre_technique": "T1078 Valid Accounts; T1090 Proxy",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 hour (PG) / 7 days (sign-ins)",
  "threshold": "Public (non-private) IP in PostgreSQL logs that doesn't show up in any SigninLogs over 7 days.",
  "entities": "IP",
  "join_key": "extract(host, Message)  leftanti  SigninLogs.IPAddress",
  "description": "Detects PostgreSQL connections from public IPs never seen as a corporate sign-in source.",
  "response_level": "R1",
  "response_text": "Geolocate/classify the IP; if it's hosting/anonymous, block it and review the SQL activity.",
  "fp_notes": "Services/partners with their own IP. Keep an allowlist of app IPs.",
  "needs": ["corp_ips"],
  "body": r'''let PgConn = AzureDiagnostics
    | where TimeGenerated > ago(1h) and ResourceProvider == "MICROSOFT.DBFORPOSTGRESQL" and Category == "PostgreSQLLogs"
    | extend PgIp = extract("host=([0-9.]+)", 1, Message), PgUser = extract("user=([^ ]+)", 1, Message)
    | where isnotempty(PgIp)
      and not(ipv4_is_in_any_range(PgIp, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
    | summarize PgWhen=max(TimeGenerated), Conns=count(), Users=make_set(PgUser,10) by PgIp, Resource;
PgConn
| join kind=leftanti CorpSigninIPs on $left.PgIp == $right.IP
| project TimeGenerated=PgWhen, PgIp, Resource, Users, Conns
| sort by TimeGenerated desc''',
 },
 {
  "source": "PG", "id": "PG-COR-05",
  "title": "PostgreSQL connection from an IP in Threat Intelligence",
  "pillar": "TI",
  "mitre_tactic": "Command and Control",
  "mitre_technique": "T1071 Application Layer Protocol",
  "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
  "threshold": "PostgreSQL connection IP matches an active TI IP indicator.",
  "entities": "IP",
  "join_key": "extract(host, Message)  x  ThreatIntelligenceIndicator.NetworkIP",
  "description": "Matches the PostgreSQL connection IP against active threat indicators.",
  "response_level": "R3",
  "response_text": "Block the IP on the server firewall, rotate credentials and review the activity.",
  "fp_notes": "Expired indicators. Filter on ConfidenceScore and Active==true.",
  "needs": ["ti"],
  "body": r'''let PgConn = AzureDiagnostics
    | where TimeGenerated > ago(1h) and ResourceProvider == "MICROSOFT.DBFORPOSTGRESQL" and Category == "PostgreSQLLogs"
    | extend PgIp = extract("host=([0-9.]+)", 1, Message)
    | where isnotempty(PgIp)
    | summarize PgWhen=max(TimeGenerated), Conns=count() by PgIp, Resource;
PgConn
| join kind=inner TI on $left.PgIp == $right.TiIp
| project TimeGenerated=PgWhen, PgIp, Resource, Conns, ThreatType, ConfidenceScore
| sort by TimeGenerated desc''',
 },
 {
  "source": "PG", "id": "PG-COR-06",
  "title": "PostgreSQL IP with anomalous CASB activity",
  "pillar": "CASB",
  "mitre_tactic": "Exfiltration",
  "mitre_technique": "T1567.002 Exfiltration to Cloud Storage",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 day",
  "threshold": "PostgreSQL connection IP that also generates anomalous downloads/deletes in CloudAppEvents.",
  "entities": "IP",
  "join_key": "extract(host, Message)  x  CloudAppEvents.IPAddress",
  "description": "Correlates PostgreSQL connections with anomalous cloud-app activity from the same IP.",
  "response_level": "R2",
  "response_text": "Review CASB sessions from that IP, apply a session policy and review SQL access.",
  "fp_notes": "Legit syncs. Prioritize Delete and Impossible travel.",
  "needs": ["casb_ips"],
  "body": r'''let PgConn = AzureDiagnostics
    | where TimeGenerated > ago(1d) and ResourceProvider == "MICROSOFT.DBFORPOSTGRESQL" and Category == "PostgreSQLLogs"
    | extend PgIp = extract("host=([0-9.]+)", 1, Message)
    | where isnotempty(PgIp)
    | summarize PgWhen=max(TimeGenerated), Conns=count() by PgIp, Resource;
PgConn
| join kind=inner CasbIPs on $left.PgIp == $right.CIp
| project TimeGenerated=PgWhen, PgIp, Resource, Conns, CasbActs
| sort by TimeGenerated desc''',
 },
])

# ===========================================================================
# 7) AZURE CACHE FOR REDIS  (IP = ClientIp from ACRConnectedClientList)
# ===========================================================================
CASES.extend([
 {
  "source": "RED", "id": "RED-COR-01",
  "title": "Redis client connected from a risky IP",
  "pillar": "IDN",
  "mitre_tactic": "Initial Access",
  "mitre_technique": "T1078 Valid Accounts; T1133 External Remote Services",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 hour",
  "threshold": "ClientIp from the Redis client list matches a risky IP.",
  "entities": "IP (ClientIp)",
  "join_key": "ACRConnectedClientList.ClientIp  x  RiskyIPs.RIp",
  "description": "Joins the list of clients connected to Redis (Premium, ConnectedClientList) with risky IPs. Redis doesn't log at command level, so the client list is the main signal.",
  "response_level": "R2",
  "response_text": "Review Redis firewall rules, rotate the access key and restrict to the VNet.",
  "fp_notes": "Shared app IPs. Prioritize unexpected public IPs.",
  "needs": ["risky_ips"],
  "body": r'''let RedClients = ACRConnectedClientList
    | where TimeGenerated > ago(1h) and isnotempty(ClientIp)
    | summarize RedWhen=max(TimeGenerated), Conns=sum(ClientCount), Caches=make_set(CacheName,10) by ClientIp;
RedClients
| join kind=inner RiskyIPs on $left.ClientIp == $right.RIp
| project TimeGenerated=RedWhen, ClientIp, Caches, Conns, RiskLevel, RiskSrc
| sort by TimeGenerated desc''',
 },
 {
  "source": "RED", "id": "RED-COR-02",
  "title": "Redis client from an endpoint running suspicious tools",
  "pillar": "EDR",
  "mitre_tactic": "Collection",
  "mitre_technique": "T1213 Data from Information Repositories",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 day",
  "threshold": "Public IP of an MDE endpoint (redis-cli/python) in the Redis client list.",
  "entities": "IP, Host (DeviceName)",
  "join_key": "ACRConnectedClientList.ClientIp  x  DeviceInfo.PublicIP (with redis-cli)",
  "description": "Correlates Redis clients with public IPs of devices running redis-cli/python: a sign of direct cache access outside the application.",
  "response_level": "R2",
  "response_text": "Isolate the host, rotate the Redis key and restrict network access.",
  "fp_notes": "Legit diagnostic tools. Prioritize non-admin hosts.",
  "needs": ["susp_dev_ips"],
  "body": r'''let RedClients = ACRConnectedClientList
    | where TimeGenerated > ago(1d) and isnotempty(ClientIp)
    | summarize RedWhen=max(TimeGenerated), Conns=sum(ClientCount), Caches=make_set(CacheName,10) by ClientIp;
RedClients
| join kind=inner SuspDevIPs on $left.ClientIp == $right.PublicIP
| project TimeGenerated=RedWhen, ClientIp, DeviceName, Caches, Conns
| sort by TimeGenerated desc''',
 },
 {
  "source": "RED", "id": "RED-COR-03",
  "title": "Same IP regenerates the Redis key and connects to the cache",
  "pillar": "CLOUD",
  "mitre_tactic": "Credential Access / Persistence",
  "mitre_technique": "T1552 Unsecured Credentials; T1078.004",
  "severity": "High", "frequency": "1 hour", "lookback": "1 day",
  "threshold": "IP in the client list that also did regenerateKey/write on MICROSOFT.CACHE.",
  "entities": "IP",
  "join_key": "ACRConnectedClientList.ClientIp  x  AzureActivity(MICROSOFT.CACHE regenerateKey).CallerIpAddress",
  "description": "Joins cache connections with Redis key regeneration/listing from the same IP: an access-key theft pattern.",
  "response_level": "R3",
  "response_text": "Rotate the key, restrict to VNet/Private Link, block the IP and open IR.",
  "fp_notes": "Key-rotation automation. Correlate with pipeline/ticket.",
  "needs": [],
  "body": r'''let RedClients = ACRConnectedClientList
    | where TimeGenerated > ago(1d) and isnotempty(ClientIp)
    | summarize RedWhen=max(TimeGenerated), Conns=sum(ClientCount), Caches=make_set(CacheName,10) by ClientIp;
let RedCp = AzureActivity
    | where TimeGenerated > ago(1d) and ResourceProviderValue == "MICROSOFT.CACHE"
      and tolower(OperationNameValue) has_any ("regeneratekey","listkeys","write") and isnotempty(CallerIpAddress)
    | project CpWhen=TimeGenerated, Caller, CallerIpAddress, OperationNameValue;
RedClients
| join kind=inner RedCp on $left.ClientIp == $right.CallerIpAddress
| project TimeGenerated=RedWhen, ClientIp, Caches, Caller, OperationNameValue, Conns, CpWhen
| sort by TimeGenerated desc''',
 },
 {
  "source": "RED", "id": "RED-COR-04",
  "title": "Redis client from an external IP never seen in sign-ins",
  "pillar": "IDN",
  "mitre_tactic": "Initial Access",
  "mitre_technique": "T1078 Valid Accounts; T1090 Proxy",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 hour (Redis) / 7 days (sign-ins)",
  "threshold": "Public (non-private) ClientIp that doesn't show up in any SigninLogs over 7 days.",
  "entities": "IP",
  "join_key": "ACRConnectedClientList.ClientIp  leftanti  SigninLogs.IPAddress",
  "description": "Detects Redis clients from public IPs never seen as a corporate sign-in source (the cache should only be reachable from the VNet).",
  "response_level": "R1",
  "response_text": "Geolocate the IP; if it's external/hosting, restrict Redis to Private Link and block it.",
  "fp_notes": "Many deployments use private IPs: a public IP showing up is suspicious on its own.",
  "needs": ["corp_ips"],
  "body": r'''let RedClients = ACRConnectedClientList
    | where TimeGenerated > ago(1h) and isnotempty(ClientIp)
      and not(ipv4_is_in_any_range(ClientIp, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
    | summarize RedWhen=max(TimeGenerated), Conns=sum(ClientCount), Caches=make_set(CacheName,10) by ClientIp;
RedClients
| join kind=leftanti CorpSigninIPs on $left.ClientIp == $right.IP
| project TimeGenerated=RedWhen, ClientIp, Caches, Conns
| sort by TimeGenerated desc''',
 },
 {
  "source": "RED", "id": "RED-COR-05",
  "title": "Redis client from an IP in Threat Intelligence",
  "pillar": "TI",
  "mitre_tactic": "Command and Control",
  "mitre_technique": "T1071 Application Layer Protocol",
  "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
  "threshold": "Redis ClientIp matches an active TI IP indicator.",
  "entities": "IP",
  "join_key": "ACRConnectedClientList.ClientIp  x  ThreatIntelligenceIndicator.NetworkIP",
  "description": "Matches clients connected to Redis against active threat indicators.",
  "response_level": "R3",
  "response_text": "Block the IP, rotate the key and restrict network access.",
  "fp_notes": "Expired indicators. Filter on ConfidenceScore and Active==true.",
  "needs": ["ti"],
  "body": r'''let RedClients = ACRConnectedClientList
    | where TimeGenerated > ago(1h) and isnotempty(ClientIp)
    | summarize RedWhen=max(TimeGenerated), Conns=sum(ClientCount), Caches=make_set(CacheName,10) by ClientIp;
RedClients
| join kind=inner TI on $left.ClientIp == $right.TiIp
| project TimeGenerated=RedWhen, ClientIp, Caches, Conns, ThreatType, ConfidenceScore
| sort by TimeGenerated desc''',
 },
 {
  "source": "RED", "id": "RED-COR-06",
  "title": "Redis client IP with anomalous CASB activity",
  "pillar": "CASB",
  "mitre_tactic": "Exfiltration",
  "mitre_technique": "T1567.002 Exfiltration to Cloud Storage",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 day",
  "threshold": "Redis ClientIp that also generates anomalous downloads/deletes in CloudAppEvents.",
  "entities": "IP",
  "join_key": "ACRConnectedClientList.ClientIp  x  CloudAppEvents.IPAddress",
  "description": "Correlates Redis clients with anomalous cloud-app activity from the same IP.",
  "response_level": "R2",
  "response_text": "Review CASB sessions, apply a session policy and rotate the Redis key.",
  "fp_notes": "Legit syncs. Prioritize Delete and Impossible travel.",
  "needs": ["casb_ips"],
  "body": r'''let RedClients = ACRConnectedClientList
    | where TimeGenerated > ago(1d) and isnotempty(ClientIp)
    | summarize RedWhen=max(TimeGenerated), Conns=sum(ClientCount), Caches=make_set(CacheName,10) by ClientIp;
RedClients
| join kind=inner CasbIPs on $left.ClientIp == $right.CIp
| project TimeGenerated=RedWhen, ClientIp, Caches, Conns, CasbActs
| sort by TimeGenerated desc''',
 },
])

# ===========================================================================
# 8) BLOB STORAGE / ADLS Gen2  (oid = RequesterObjectId -> UPN; IP = CallerIpAddress)
# ===========================================================================
CASES.extend([
 {
  "source": "BLOB", "id": "BLOB-COR-01",
  "title": "Risky identity downloading Blob/ADLS in volume",
  "pillar": "IDN",
  "mitre_tactic": "Collection / Exfiltration",
  "mitre_technique": "T1078 Valid Accounts; T1530 Data from Cloud Storage",
  "severity": "High", "frequency": "15 minutes", "lookback": "1 hour",
  "threshold": "RequesterObjectId (->UPN) high/medium risk with GetBlob and meaningful volume.",
  "entities": "Account (RequesterObjectId->UPN), IP (CallerIpAddress)",
  "join_key": "StorageBlobLogs.RequesterObjectId -> IdentityInfo -> UPN  x  RiskyUsers.UPN",
  "description": "Resolves the objectId of Blob reads to UPN via IdentityInfo and matches it with risky identities. Catches storage data downloads by compromised accounts.",
  "response_level": "R2",
  "response_text": "Revoke sessions, review containers and bytes downloaded; consider rotating keys / revoking SAS.",
  "fp_notes": "App managed identities flagged by mistake. Prioritize interactive users and >1 GB.",
  "needs": ["risky_users"],
  "body": r'''let BlobAccess = StorageBlobLogs
    | where TimeGenerated > ago(1h) and OperationName in ("GetBlob","ReadFile")
    | summarize BWhen=max(TimeGenerated), Ops=count(), Bytes=sum(ResponseBodySize), Ip=take_any(CallerIpAddress), Accts=make_set(AccountName,5) by AccountObjectId=tostring(RequesterObjectId);
let Ident = IdentityInfo | summarize arg_max(TimeGenerated, AccountUPN) by AccountObjectId;
BlobAccess
| join kind=inner Ident on AccountObjectId
| extend UPN=tolower(AccountUPN)
| join kind=inner RiskyUsers on UPN
| project TimeGenerated=BWhen, UPN, Ip, Accts, Ops, Bytes, RiskLevel, RiskSrc
| sort by Bytes desc''',
 },
 {
  "source": "BLOB", "id": "BLOB-COR-02",
  "title": "Phishing victim downloads data from Blob/ADLS",
  "pillar": "MAIL",
  "mitre_tactic": "Initial Access / Collection",
  "mitre_technique": "T1566 Phishing; T1530 Data from Cloud Storage",
  "severity": "High", "frequency": "1 hour", "lookback": "2 days (phishing) / 1 hour (Blob)",
  "threshold": "Blob download after phishing of the same user.",
  "entities": "Account (UPN), IP (CallerIpAddress)",
  "join_key": "RequesterObjectId->UPN  x  PhishVictims.UPN (BWhen > PhishWhen)",
  "description": "Chains phishing (MDO) with storage data downloads by the same user.",
  "response_level": "R2",
  "response_text": "Contain the account, review mail rules and the blobs downloaded after the click.",
  "fp_notes": "Filter real ThreatTypes and DeliveryAction=Delivered.",
  "needs": ["phish"],
  "body": r'''let BlobAccess = StorageBlobLogs
    | where TimeGenerated > ago(1h) and OperationName in ("GetBlob","ReadFile")
    | summarize BWhen=max(TimeGenerated), Ops=count(), Bytes=sum(ResponseBodySize), Ip=take_any(CallerIpAddress) by AccountObjectId=tostring(RequesterObjectId);
let Ident = IdentityInfo | summarize arg_max(TimeGenerated, AccountUPN) by AccountObjectId;
BlobAccess
| join kind=inner Ident on AccountObjectId
| extend UPN=tolower(AccountUPN)
| join kind=inner PhishVictims on UPN
| where BWhen > PhishWhen
| project TimeGenerated=BWhen, UPN, Ip, Ops, Bytes, Signal, PhishWhen
| sort by TimeGenerated desc''',
 },
 {
  "source": "BLOB", "id": "BLOB-COR-03",
  "title": "Blob download from an endpoint IP running azcopy/rclone (triple correlation)",
  "pillar": "EDR",
  "mitre_tactic": "Exfiltration",
  "mitre_technique": "T1567.002 Exfiltration to Cloud Storage; T1048",
  "severity": "High", "frequency": "1 hour", "lookback": "1 day",
  "threshold": "Blob access IP = public IP of an MDE endpoint running azcopy/rclone.",
  "entities": "IP (CallerIpAddress), Host (DeviceName)",
  "join_key": "StorageBlobLogs.CallerIpAddress  x  DeviceInfo.PublicIP  x  DeviceProcessEvents(azcopy/rclone)",
  "description": "Triple correlation: Blob access from an IP that matches the public endpoint (DeviceInfo) of a device running bulk-copy tools (DeviceProcessEvents). The full exfiltration chain.",
  "response_level": "R3",
  "response_text": "Isolate the device, block the IP, revoke SAS/rotate keys and open an IR case. Review volume and destination.",
  "fp_notes": "Legit azcopy backups/migrations. Exclude approved jobs and backup storage.",
  "needs": [],
  "body": r'''let BlobIps = StorageBlobLogs
    | where TimeGenerated > ago(1d) and OperationName in ("GetBlob","ReadFile") and isnotempty(CallerIpAddress)
    | summarize BWhen=max(TimeGenerated), Bytes=sum(ResponseBodySize), Ops=count() by Ip=CallerIpAddress, AccountName;
let DevSusp = DeviceInfo
    | where TimeGenerated > ago(1d) and isnotempty(PublicIP)
    | join kind=inner (DeviceProcessEvents
        | where TimeGenerated > ago(1d) and FileName in~ ("azcopy.exe","rclone.exe","powershell.exe","python.exe")
        | summarize Procs=make_set(FileName,5) by DeviceName) on DeviceName
    | summarize Procs=take_any(Procs) by PublicIP, DeviceName;
BlobIps
| join kind=inner DevSusp on $left.Ip == $right.PublicIP
| project TimeGenerated=BWhen, Ip, DeviceName, Procs, AccountName, Ops, Bytes
| sort by Bytes desc''',
 },
 {
  "source": "BLOB", "id": "BLOB-COR-04",
  "title": "Anonymous/SAS Blob access correlated with key listing",
  "pillar": "CLOUD",
  "mitre_tactic": "Credential Access / Defense Evasion",
  "mitre_technique": "T1552 Unsecured Credentials; T1078.004",
  "severity": "High", "frequency": "1 hour", "lookback": "1 day",
  "threshold": "Access with AuthenticationType SAS/Anonymous from an IP that also did listKeys/regenerateKey.",
  "entities": "IP (CallerIpAddress), CloudApplication (Storage)",
  "join_key": "StorageBlobLogs(SAS/Anonymous).CallerIpAddress  x  AzureActivity(MICROSOFT.STORAGE listKeys).CallerIpAddress",
  "description": "SAS or anonymous access bypasses Entra ID. This case correlates it with control-plane operations on the keys (list/regenerate) from the same IP: storage credential theft/abuse.",
  "response_level": "R3",
  "response_text": "Rotate keys, revoke active SAS, disable anonymous/key access (force Entra ID) and block the IP.",
  "fp_notes": "CDNs or apps that legitimately use SAS. Goal: move to Entra ID; meanwhile, allowlist IPs.",
  "needs": [],
  "body": r'''let BlobKeyless = StorageBlobLogs
    | where TimeGenerated > ago(1d) and AuthenticationType in ("SAS","Anonymous") and isnotempty(CallerIpAddress)
    | summarize BWhen=max(TimeGenerated), Ops=count(), Bytes=sum(ResponseBodySize), Accts=make_set(AccountName,5) by Ip=CallerIpAddress, AuthenticationType;
let CpKeys = AzureActivity
    | where TimeGenerated > ago(1d) and ResourceProviderValue == "MICROSOFT.STORAGE"
      and tolower(OperationNameValue) has_any ("listkeys","regeneratekey")
    | project CpWhen=TimeGenerated, Caller, CallerIpAddress, OperationNameValue;
BlobKeyless
| join kind=inner CpKeys on $left.Ip == $right.CallerIpAddress
| project TimeGenerated=BWhen, Ip, AuthenticationType, Accts, Ops, Bytes, Caller, OperationNameValue
| sort by TimeGenerated desc''',
 },
 {
  "source": "BLOB", "id": "BLOB-COR-05",
  "title": "Impossible travel: Blob access from an IP not seen in sign-ins",
  "pillar": "IDN",
  "mitre_tactic": "Defense Evasion",
  "mitre_technique": "T1078 Valid Accounts; T1090 Proxy",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 day (Blob) / 7 days (sign-ins)",
  "threshold": "UPN with >=2 sign-in countries and a Blob CallerIpAddress never seen in their SigninLogs.",
  "entities": "Account (UPN), IP (CallerIpAddress)",
  "join_key": "RequesterObjectId->UPN  x  SigninLogs.make_set(Location/IPAddress)",
  "description": "Flags Blob access whose IP isn't in the user's authentication history and spans multiple geographies.",
  "response_level": "R1",
  "response_text": "Enrich the IP, compare with sign-in impossible travel and escalate if it's hosting/anonymous.",
  "fp_notes": "VPN/NAT not reflected in SigninLogs. Keep corporate ranges.",
  "needs": [],
  "body": r'''let BlobAccess = StorageBlobLogs
    | where TimeGenerated > ago(1d) and OperationName in ("GetBlob","ReadFile") and isnotempty(CallerIpAddress)
    | summarize BWhen=max(TimeGenerated), Ip=take_any(CallerIpAddress), Bytes=sum(ResponseBodySize) by AccountObjectId=tostring(RequesterObjectId);
let Ident = IdentityInfo | summarize arg_max(TimeGenerated, AccountUPN) by AccountObjectId;
let Geo = SigninLogs
    | where TimeGenerated > ago(7d) and isnotempty(UserPrincipalName)
    | summarize Countries=make_set(Location,10), Ips=make_set(IPAddress,50) by UPN=tolower(UserPrincipalName);
BlobAccess
| join kind=inner Ident on AccountObjectId
| extend UPN=tolower(AccountUPN)
| join kind=inner Geo on UPN
| where array_length(Countries) >= 2 and array_index_of(Ips, Ip) == -1
| project TimeGenerated=BWhen, UPN, Ip, Bytes, Countries
| sort by TimeGenerated desc''',
 },
 {
  "source": "BLOB", "id": "BLOB-COR-06",
  "title": "Blob/ADLS access from an IP in Threat Intelligence",
  "pillar": "TI",
  "mitre_tactic": "Command and Control",
  "mitre_technique": "T1071 Application Layer Protocol",
  "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
  "threshold": "CallerIpAddress of a Blob access matches an active TI IP indicator.",
  "entities": "IP (CallerIpAddress)",
  "join_key": "StorageBlobLogs.CallerIpAddress  x  ThreatIntelligenceIndicator.NetworkIP",
  "description": "Matches the Blob/ADLS access IP against active threat indicators.",
  "response_level": "R3",
  "response_text": "Block the IP, revoke SAS/rotate keys and review all access from that source.",
  "fp_notes": "Expired indicators. Filter on ConfidenceScore and Active==true.",
  "needs": ["ti"],
  "body": r'''let BlobAccess = StorageBlobLogs
    | where TimeGenerated > ago(1h) and isnotempty(CallerIpAddress)
    | summarize BWhen=max(TimeGenerated), Ops=count(), Bytes=sum(ResponseBodySize), Accts=make_set(AccountName,5) by Ip=CallerIpAddress;
BlobAccess
| join kind=inner TI on $left.Ip == $right.TiIp
| project TimeGenerated=BWhen, Ip, Accts, Ops, Bytes, ThreatType, ConfidenceScore
| sort by TimeGenerated desc''',
 },
])

# ===========================================================================
# 9) DATAVERSE  (REAL DATA; actor UPN = UserUpn, IP = ClientIp)
# ===========================================================================
CASES.extend([
 {
  "source": "DV", "id": "DV-COR-01",
  "title": "Risky identity operating in Dataverse",
  "pillar": "IDN",
  "mitre_tactic": "Collection / Exfiltration",
  "mitre_technique": "T1078 Valid Accounts; T1213 Data from Information Repositories",
  "severity": "High", "frequency": "15 minutes", "lookback": "1 hour",
  "threshold": "UserUpn flagged high/medium risk with Dataverse activity.",
  "entities": "Account (UserUpn), IP (ClientIp)",
  "join_key": "DataverseActivity.UserUpn  x  RiskyUsers.UPN",
  "description": "Joins Dataverse activity (REAL data in the original workspace) with risky identities from Entra ID Protection/UEBA.",
  "response_level": "R2",
  "response_text": "Revoke sessions, force MFA and review the entities/records accessed in Dataverse.",
  "fp_notes": "Business users with a one-off risk flag. Prioritize RiskLevel=high and export operations.",
  "needs": ["risky_users"],
  "body": r'''let DvAccess = DataverseActivity
    | where TimeGenerated > ago(1h) and isnotempty(UserUpn)
    | summarize DvWhen=max(TimeGenerated), Ops=count(), Ents=make_set(EntityName,10), Ip=take_any(ClientIp) by UPN=tolower(UserUpn);
DvAccess
| join kind=inner RiskyUsers on UPN
| project TimeGenerated=DvWhen, UPN, Ip, Ents, Ops, RiskLevel, RiskSrc
| sort by TimeGenerated desc''',
 },
 {
  "source": "DV", "id": "DV-COR-02",
  "title": "Phishing victim accesses Dataverse after the compromise",
  "pillar": "MAIL",
  "mitre_tactic": "Initial Access / Collection",
  "mitre_technique": "T1566 Phishing; T1213",
  "severity": "High", "frequency": "1 hour", "lookback": "2 days (phishing) / 1 hour (Dataverse)",
  "threshold": "Dataverse activity after phishing of the same user.",
  "entities": "Account (UserUpn), IP (ClientIp)",
  "join_key": "DataverseActivity.UserUpn  x  PhishVictims.UPN (DvWhen > PhishWhen)",
  "description": "Chains phishing (MDO) with Dataverse access by the same user.",
  "response_level": "R2",
  "response_text": "Contain the account, review mail rules and the records accessed after the click.",
  "fp_notes": "Filter real ThreatTypes and DeliveryAction=Delivered.",
  "needs": ["phish"],
  "body": r'''let DvAccess = DataverseActivity
    | where TimeGenerated > ago(1h) and isnotempty(UserUpn)
    | summarize DvWhen=max(TimeGenerated), Ops=count(), Ents=make_set(EntityName,10), Ip=take_any(ClientIp) by UPN=tolower(UserUpn);
DvAccess
| join kind=inner PhishVictims on UPN
| where DvWhen > PhishWhen
| project TimeGenerated=DvWhen, UPN, Ip, Ents, Ops, Signal, PhishWhen
| sort by TimeGenerated desc''',
 },
 {
  "source": "DV", "id": "DV-COR-03",
  "title": "Dataverse access from an endpoint running exfiltration tools",
  "pillar": "EDR",
  "mitre_tactic": "Exfiltration",
  "mitre_technique": "T1567 Exfiltration Over Web Service",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 day",
  "threshold": "Same UPN accesses Dataverse and runs suspicious processes on an MDE endpoint.",
  "entities": "Account (UserUpn), Host (DeviceName)",
  "join_key": "DataverseActivity.UserUpn  x  SuspHosts.UPN (MDE)",
  "description": "Correlates Dataverse access with exfiltration processes on the same user's endpoint. When validated against real data this pattern returned ~8,900 matches, handy for threshold tuning.",
  "response_level": "R2",
  "response_text": "Isolate the host if there was an export; review entities accessed and connector/export usage.",
  "fp_notes": "High volume in real environments: scope it to export operations and non-admin hosts. Needs tuning.",
  "needs": ["susp_hosts"],
  "body": r'''let DvAccess = DataverseActivity
    | where TimeGenerated > ago(1d) and isnotempty(UserUpn)
    | summarize DvWhen=max(TimeGenerated), Ops=count(), Ents=make_set(EntityName,10) by UPN=tolower(UserUpn);
DvAccess
| join kind=inner SuspHosts on UPN
| project TimeGenerated=DvWhen, UPN, DeviceName, Procs, Ents, Ops
| sort by Ops desc''',
 },
 {
  "source": "DV", "id": "DV-COR-04",
  "title": "Dataverse user with an active Defender alert",
  "pillar": "CLOUD",
  "mitre_tactic": "Collection",
  "mitre_technique": "T1213 Data from Information Repositories",
  "severity": "High", "frequency": "1 hour", "lookback": "1 day",
  "threshold": "Dataverse UserUpn that shows up as CompromisedEntity in a SecurityAlert.",
  "entities": "Account (UserUpn)",
  "join_key": "DataverseActivity.UserUpn  x  SecurityAlert.CompromisedEntity",
  "description": "Correlates Dataverse activity with security alerts (Defender/Sentinel) on the same entity, prioritizing access by users already flagged by other products.",
  "response_level": "R2",
  "response_text": "Consolidate into the Sentinel incident, review the scope of the alerts and contain according to severity.",
  "fp_notes": "Informational/low alerts. Prioritize AlertSeverity High/Medium.",
  "needs": [],
  "body": r'''let DvAccess = DataverseActivity
    | where TimeGenerated > ago(1d) and isnotempty(UserUpn)
    | summarize DvWhen=max(TimeGenerated), Ops=count(), Ents=make_set(EntityName,10), Ip=take_any(ClientIp) by UPN=tolower(UserUpn);
let Alerts = SecurityAlert
    | where TimeGenerated > ago(1d) and isnotempty(CompromisedEntity)
    | summarize AlertNames=make_set(AlertName,10), Sev=max(AlertSeverity) by Entity=tolower(CompromisedEntity);
DvAccess
| join kind=inner Alerts on $left.UPN == $right.Entity
| project TimeGenerated=DvWhen, UPN, Ip, Ents, Ops, AlertNames, Sev
| sort by TimeGenerated desc''',
 },
 {
  "source": "DV", "id": "DV-COR-05",
  "title": "Impossible travel: Dataverse access from an IP not seen in sign-ins",
  "pillar": "IDN",
  "mitre_tactic": "Defense Evasion",
  "mitre_technique": "T1078 Valid Accounts; T1090 Proxy",
  "severity": "Medium", "frequency": "1 hour", "lookback": "1 day (Dataverse) / 7 days (sign-ins)",
  "threshold": "UPN with >=2 sign-in countries and a Dataverse ClientIp never seen in their SigninLogs.",
  "entities": "Account (UserUpn), IP (ClientIp)",
  "join_key": "DataverseActivity.UserUpn  x  SigninLogs.make_set(Location/IPAddress)",
  "description": "Flags Dataverse access whose IP isn't in the user's authentication history and spans multiple geographies.",
  "response_level": "R1",
  "response_text": "Enrich the IP, compare with sign-in impossible travel and escalate if it's hosting/anonymous.",
  "fp_notes": "VPN/NAT not reflected in SigninLogs. Keep corporate ranges.",
  "needs": [],
  "body": r'''let DvAccess = DataverseActivity
    | where TimeGenerated > ago(1d) and isnotempty(UserUpn) and isnotempty(ClientIp)
    | summarize DvWhen=max(TimeGenerated), Ents=make_set(EntityName,10), Ip=take_any(ClientIp) by UPN=tolower(UserUpn);
let Geo = SigninLogs
    | where TimeGenerated > ago(7d) and isnotempty(UserPrincipalName)
    | summarize Countries=make_set(Location,10), Ips=make_set(IPAddress,50) by UPN=tolower(UserPrincipalName);
DvAccess
| join kind=inner Geo on UPN
| where array_length(Countries) >= 2 and array_index_of(Ips, Ip) == -1
| project TimeGenerated=DvWhen, UPN, Ip, Ents, Countries
| sort by TimeGenerated desc''',
 },
 {
  "source": "DV", "id": "DV-COR-06",
  "title": "Dataverse access from an IP in Threat Intelligence",
  "pillar": "TI",
  "mitre_tactic": "Command and Control",
  "mitre_technique": "T1071 Application Layer Protocol",
  "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
  "threshold": "ClientIp of a Dataverse operation matches an active TI IP indicator.",
  "entities": "IP (ClientIp)",
  "join_key": "DataverseActivity.ClientIp  x  ThreatIntelligenceIndicator.NetworkIP",
  "description": "Matches the client IP of Dataverse activity against active threat indicators.",
  "response_level": "R3",
  "response_text": "Block the IP, revoke sessions and review all Dataverse activity from that source.",
  "fp_notes": "Expired indicators. Filter on ConfidenceScore and Active==true.",
  "needs": ["ti"],
  "body": r'''let DvAccess = DataverseActivity
    | where TimeGenerated > ago(1h) and isnotempty(ClientIp)
    | summarize DvWhen=max(TimeGenerated), Ops=count(), Ents=make_set(EntityName,10) by Ip=ClientIp, UPN=tolower(UserUpn);
DvAccess
| join kind=inner TI on $left.Ip == $right.TiIp
| project TimeGenerated=DvWhen, UPN, Ip, Ents, Ops, ThreatType, ConfidenceScore
| sort by TimeGenerated desc''',
 },
])

# ---------------------------------------------------------------------------
# Correlation-specific implementation notes
# ---------------------------------------------------------------------------
CORR_NOTES = [
 ("Correlation rules = need BOTH connectors",
  "Each detection joins a new source (data platform) with common telemetry you already have (identity, mail, endpoint, cloud, CASB, TI). The rule only produces useful results if BOTH sides are ingested, so declare the requiredDataConnectors for both sides when you package it."),
 ("Entity mapping for investigation",
  "Always map Account (UPN/objectId), IP and Host in Sentinel rules to unlock the investigation graph, UEBA and incident grouping. The KQL already projects these columns with clear names."),
 ("Threat Intelligence dependency",
  "The TI pillar rules (6 cases, one per source) need an active TI connector (ThreatIntelligenceIndicator). With no indicators the syntax is valid but the result is 0. Deploy them disabled until TI is on (Defender TI / MISP / TAXII)."),
 ("Incident grouping and noise suppression",
  "Group alerts by Account/IP in a 5-hour window (entity-based grouping) so the incident doesn't fragment. For the endpoint cases (e.g. DV-COR-03, which returned ~8,900 rows on real data) raise the threshold and scope it to export operations before enabling it in production."),
 ("objectId -> UPN resolution via IdentityInfo",
  "Blob and Cosmos identify the actor by objectId (RequesterObjectId / AadPrincipalId). It's resolved to UPN with IdentityInfo (arg_max by AccountObjectId). Requires the UEBA/IdentityInfo connector to be populated."),
 ("Sources without client IP (ADX, Synapse Spark)",
  "ADX doesn't expose the client IP; the correlation pivots on the principal (User) and is reinforced with UEBA (BehaviorAnalytics) and CASB (CloudAppEvents by objectId). Keep it in mind when mapping entities."),
 ("Geo / impossible travel with make_set",
  "The geolocation cases build the history of sign-in countries and IPs (SigninLogs, 7 days) and flag access from unseen IPs. Keep a watchlist of corporate/VPN ranges to reduce false positives."),
 ("Frequency vs. NRT",
  "The proposed frequencies (5/15 min, 1 h) balance detection and cost. For the most critical R3/R4 cases (Cosmos primary key, Blob SAS+listKeys, Redis regenerateKey) consider an NRT (near-real-time) rule."),
]


# ---------------------------------------------------------------------------
# Render
# ---------------------------------------------------------------------------
def esc(s):
    return html.escape(str(s), quote=True)


SEV_CLASS = {"Critical": "sev-critical", "High": "sev-high", "Medium": "sev-medium", "Low": "sev-low"}
RESP_CLASS = {"R1": "r1", "R2": "r2", "R3": "r3", "R4": "r4"}
PILLAR_ORDER = ["IDN", "MAIL", "EDR", "CLOUD", "CASB", "TI"]
PILLAR_CLASS = {"IDN": "pil-idn", "MAIL": "pil-mail", "EDR": "pil-edr",
                "CLOUD": "pil-cloud", "CASB": "pil-casb", "TI": "pil-ti"}


def render_card(c):
    kql = build_kql(c["needs"], c["body"])
    sev_cls = SEV_CLASS.get(c["severity"], "sev-medium")
    resp_cls = RESP_CLASS.get(c["response_level"], "r1")
    pil = PILLARS[c["pillar"]]
    pil_cls = PILLAR_CLASS.get(c["pillar"], "pil-idn")
    src_name = SOURCES[c["source"]]["name"]
    tables_new = ", ".join(SOURCES[c["source"]]["tables"])
    tables_common = pil["tables"]
    ti_dep = (c["pillar"] == "TI") or ("ti" in c["needs"])
    is_real = c["source"] == "DV"
    val_badge = "badge-real" if is_real else "badge-sim"
    val_label = ("Validated in the KQL engine — real data (Dataverse)" if is_real
                 else "Validated in the KQL engine — real common telemetry + schema harness for the new source")
    ti_html = ("<div class=\"ti-warn\"><strong>Requires a Threat Intelligence connector:</strong> with no active indicators the result is 0 (the syntax is still valid). Deploy it disabled until TI is on.</div>"
               if ti_dep else "")
    search = (c['id'] + ' ' + c['title'] + ' ' + c['mitre_technique'] + ' ' + pil['name'] + ' '
              + src_name + ' ' + c['join_key']).lower()
    return f'''
    <div class="card" data-source="{esc(c['source'])}" data-sev="{esc(c['severity'])}"
         data-resp="{esc(c['response_level'])}" data-pillar="{esc(c['pillar'])}"
         data-text="{esc(search)}">
      <div class="card-head" onclick="toggleCard(this)">
        <div class="card-head-left">
          <span class="cid">{esc(c['id'])}</span>
          <span class="ctitle">{esc(c['title'])}</span>
        </div>
        <div class="card-head-right">
          <span class="chip {pil_cls}">{esc(c['pillar'])}</span>
          <span class="chip {sev_cls}">{esc(c['severity'])}</span>
          <span class="chip {resp_cls}">{esc(c['response_level'])}</span>
          <span class="chevron">&#9662;</span>
        </div>
      </div>
      <div class="card-body">
        <div class="corr-line">
          <span class="corr-a">{esc(src_name)}</span>
          <span class="corr-x">&#10005;</span>
          <span class="corr-b {pil_cls}">{esc(pil['name'])}</span>
        </div>
        <div class="meta-grid">
          <div><span class="k">MITRE tactic</span><span class="v">{esc(c['mitre_tactic'])}</span></div>
          <div><span class="k">Technique</span><span class="v">{esc(c['mitre_technique'])}</span></div>
          <div><span class="k">Rule frequency</span><span class="v">{esc(c['frequency'])}</span></div>
          <div><span class="k">Look-back</span><span class="v">{esc(c['lookback'])}</span></div>
          <div><span class="k">Threshold</span><span class="v">{esc(c['threshold'])}</span></div>
          <div><span class="k">Entities</span><span class="v">{esc(c['entities'])}</span></div>
          <div class="wide"><span class="k">Correlation key</span><span class="v mono">{esc(c['join_key'])}</span></div>
          <div class="wide"><span class="k">Tables — new source</span><span class="v mono">{esc(tables_new)}</span></div>
          <div class="wide"><span class="k">Tables — common telemetry</span><span class="v mono">{esc(tables_common)}</span></div>
        </div>
        <p class="desc">{esc(c['description'])}</p>
        <div class="kql-block">
          <div class="kql-head">
            <span>KQL</span>
            <button class="copy-btn" onclick="copyKql(this)">Copy</button>
          </div>
          <pre class="kql"><code>{esc(kql)}</code></pre>
        </div>
        <div class="resp-box {resp_cls}-box">
          <span class="resp-label">Response {esc(c['response_level'])}</span>
          <p>{esc(c['response_text'])}</p>
        </div>
        <div class="fp"><strong>False positives:</strong> {esc(c['fp_notes'])}</div>
        {ti_html}
        <div class="val {val_badge}">{esc(val_label)}</div>
      </div>
    </div>'''


def render_source_section(code):
    meta = SOURCES[code]
    cases = [c for c in CASES if c["source"] == code]
    cards = "\n".join(render_card(c) for c in cases)
    return f'''
    <section class="source-section" id="src-{esc(code)}" data-source="{esc(code)}">
      <div class="source-header">
        <h2>{esc(meta['name'])}</h2>
        <span class="count-pill">{len(cases)} correlations</span>
      </div>
      <div class="source-meta">
        <div><span class="k">Connector / ingestion</span><span class="v">{esc(meta['connector'])}</span></div>
        <div><span class="k">Source tables</span><span class="v mono">{esc(', '.join(meta['tables']))}</span></div>
      </div>
      {cards}
    </section>'''


def render_toc():
    rows = []
    for code in SOURCE_ORDER:
        meta = SOURCES[code]
        n = len([c for c in CASES if c["source"] == code])
        rows.append(
            f'<a class="toc-item" href="#src-{esc(code)}"><span class="toc-code">{esc(code)}</span>'
            f'<span class="toc-name">{esc(meta["name"])}</span>'
            f'<span class="toc-n">{n}</span></a>'
        )
    return "\n".join(rows)


def render_pillars():
    items = []
    for k in PILLAR_ORDER:
        p = PILLARS[k]
        items.append(
            f'<div class="legend-row"><span class="chip {PILLAR_CLASS[k]}">{esc(k)}</span>'
            f'<span><b>{esc(p["name"])}</b><br><span class="mono muted">{esc(p["tables"])}</span></span></div>'
        )
    return "\n".join(items)


def render_legend():
    return "".join(
        f'<div class="legend-row"><span class="chip {RESP_CLASS[k]}">{esc(k)}</span>'
        f'<span>{esc(v)}</span></div>'
        for k, v in RESPONSE_LEGEND.items()
    )


def render_matrix():
    head = "".join(f'<th><span class="chip {PILLAR_CLASS[p]}">{esc(p)}</span></th>' for p in PILLAR_ORDER)
    rows = []
    for code in SOURCE_ORDER:
        cells = []
        for p in PILLAR_ORDER:
            ids = [c["id"].split("-")[-1] for c in CASES if c["source"] == code and c["pillar"] == p]
            if ids:
                links = " ".join(
                    f'<a class="mx-id" href="#src-{esc(code)}">{esc(i)}</a>' for i in ids
                )
                cells.append(f'<td class="mx-on">{links}</td>')
            else:
                cells.append('<td class="mx-off">&middot;</td>')
        rows.append(
            f'<tr><th class="mx-src"><a href="#src-{esc(code)}">{esc(code)}</a></th>{"".join(cells)}</tr>'
        )
    return f'''<table class="matrix">
      <thead><tr><th class="mx-src">Source \\ Pillar</th>{head}</tr></thead>
      <tbody>{"".join(rows)}</tbody>
    </table>'''


def render_notes():
    return "\n".join(
        f'<div class="note"><h3>{esc(t)}</h3><p>{esc(b)}</p></div>' for t, b in CORR_NOTES
    )

def build_html():
    total = len(CASES)
    n_sources = len(SOURCE_ORDER)
    n_pillars = len(PILLAR_ORDER)
    sections = "\n".join(render_source_section(code) for code in SOURCE_ORDER)
    src_options = "".join(
        f'<option value="{esc(k)}">{esc(k)} - {esc(SOURCES[k]["name"])}</option>' for k in SOURCE_ORDER
    )
    pil_options = "".join(
        f'<option value="{esc(k)}">{esc(k)} - {esc(PILLARS[k]["name"])}</option>' for k in PILLAR_ORDER
    )
    return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sentinel correlations — New sources x common telemetry ({total})</title>
<style>
:root {{
  --bg:#0b1220; --bg2:#111a2e; --card:#16213e; --card2:#1b2748;
  --txt:#e6ecf5; --muted:#93a3bd; --line:#26324f;
  --accent:#4da3ff; --accent2:#7c5cff;
  --crit:#ff4d6d; --high:#ff8a3d; --med:#ffd23f; --low:#59d99a;
  --r1:#59d99a; --r2:#ffd23f; --r3:#ff8a3d; --r4:#ff4d6d;
  --idn:#4da3ff; --mail:#7c5cff; --edr:#59d99a; --cloud:#38d6d6; --casb:#ff8a3d; --ti:#ff4d6d;
}}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:linear-gradient(180deg,#0b1220,#0d1526); color:var(--txt);
  font-family:'Segoe UI',system-ui,-apple-system,Roboto,Arial,sans-serif; line-height:1.5; }}
a {{ color:var(--accent); text-decoration:none; }}
.wrap {{ max-width:1180px; margin:0 auto; padding:24px; }}
header.top {{ background:linear-gradient(120deg,#132244,#1a1440); border:1px solid var(--line);
  border-radius:16px; padding:28px 30px; margin-bottom:22px; }}
header.top h1 {{ margin:0 0 6px; font-size:25px; }}
header.top .sub {{ color:var(--muted); font-size:15px; }}
.badges {{ display:flex; gap:10px; flex-wrap:wrap; margin-top:16px; }}
.badge {{ background:var(--card); border:1px solid var(--line); border-radius:20px;
  padding:6px 14px; font-size:13px; color:var(--txt); }}
.badge b {{ color:var(--accent); }}
.grid2 {{ display:grid; grid-template-columns:1fr 1fr; gap:18px; margin-bottom:22px; }}
.panel {{ background:var(--card); border:1px solid var(--line); border-radius:14px; padding:18px 20px; }}
.panel h2 {{ margin:0 0 12px; font-size:16px; color:var(--accent); }}
.toc-item {{ display:flex; align-items:center; gap:10px; padding:7px 10px; border-radius:9px; border:1px solid transparent; }}
.toc-item:hover {{ background:var(--card2); border-color:var(--line); }}
.toc-code {{ font-family:ui-monospace,Consolas,monospace; font-size:12px; background:var(--bg2);
  border:1px solid var(--line); border-radius:6px; padding:2px 7px; color:var(--accent); min-width:46px; text-align:center; }}
.toc-name {{ flex:1; font-size:14px; }}
.toc-n {{ color:var(--muted); font-size:13px; }}
.legend-row {{ display:flex; align-items:flex-start; gap:10px; margin-bottom:9px; font-size:13.5px; color:var(--muted); }}
.legend-row span:last-child {{ padding-top:1px; }}
.muted {{ color:var(--muted); }}
.matrix-panel {{ background:var(--card); border:1px solid var(--line); border-radius:14px; padding:18px 20px; margin-bottom:22px; overflow-x:auto; }}
.matrix-panel h2 {{ margin:0 0 12px; font-size:16px; color:var(--accent); }}
table.matrix {{ border-collapse:collapse; width:100%; font-size:13px; }}
table.matrix th, table.matrix td {{ border:1px solid var(--line); padding:7px 9px; text-align:center; }}
table.matrix thead th {{ background:var(--bg2); }}
table.matrix th.mx-src {{ text-align:left; background:var(--bg2); font-family:ui-monospace,Consolas,monospace; }}
.mx-on {{ background:rgba(77,163,255,.08); }}
.mx-off {{ color:var(--line); }}
.mx-id {{ display:inline-block; font-family:ui-monospace,Consolas,monospace; font-size:12px;
  background:var(--card2); border:1px solid var(--line); border-radius:5px; padding:1px 6px; margin:1px; }}
.controls {{ position:sticky; top:0; z-index:20; background:rgba(11,18,32,.92); backdrop-filter:blur(8px);
  border:1px solid var(--line); border-radius:12px; padding:12px 14px; margin-bottom:22px;
  display:flex; gap:12px; flex-wrap:wrap; align-items:center; }}
.controls input[type=search] {{ flex:1; min-width:220px; background:var(--bg2); border:1px solid var(--line);
  color:var(--txt); border-radius:9px; padding:9px 12px; font-size:14px; }}
.controls select {{ background:var(--bg2); border:1px solid var(--line); color:var(--txt);
  border-radius:9px; padding:9px 10px; font-size:14px; }}
.controls .res {{ color:var(--muted); font-size:13px; margin-left:auto; }}
.source-section {{ margin-bottom:30px; }}
.source-header {{ display:flex; align-items:center; gap:12px; margin:26px 0 6px; padding-bottom:8px; border-bottom:2px solid var(--line); }}
.source-header h2 {{ margin:0; font-size:20px; }}
.count-pill {{ background:var(--accent); color:#04101f; font-weight:600; font-size:12px; border-radius:20px; padding:3px 11px; }}
.source-meta {{ display:grid; grid-template-columns:1fr; gap:6px; background:var(--card2);
  border:1px solid var(--line); border-radius:11px; padding:12px 15px; margin:10px 0 16px; }}
.source-meta .k {{ color:var(--muted); font-size:12px; display:block; text-transform:uppercase; letter-spacing:.03em; }}
.source-meta .v {{ font-size:13.5px; }}
.card {{ background:var(--card); border:1px solid var(--line); border-radius:13px; margin-bottom:12px; overflow:hidden; }}
.card-head {{ display:flex; justify-content:space-between; align-items:center; padding:14px 17px; cursor:pointer; gap:12px; }}
.card-head:hover {{ background:var(--card2); }}
.card-head-left {{ display:flex; align-items:center; gap:12px; flex:1; min-width:0; }}
.cid {{ font-family:ui-monospace,Consolas,monospace; font-size:12.5px; color:var(--accent);
  background:var(--bg2); border:1px solid var(--line); border-radius:6px; padding:3px 9px; white-space:nowrap; }}
.ctitle {{ font-size:15px; font-weight:600; }}
.card-head-right {{ display:flex; align-items:center; gap:8px; }}
.chip {{ font-size:11.5px; font-weight:700; border-radius:20px; padding:3px 10px; white-space:nowrap; }}
.sev-critical {{ background:rgba(255,77,109,.16); color:var(--crit); border:1px solid var(--crit); }}
.sev-high {{ background:rgba(255,138,61,.15); color:var(--high); border:1px solid var(--high); }}
.sev-medium {{ background:rgba(255,210,63,.14); color:var(--med); border:1px solid var(--med); }}
.sev-low {{ background:rgba(89,217,154,.14); color:var(--low); border:1px solid var(--low); }}
.r1 {{ background:rgba(89,217,154,.14); color:var(--r1); border:1px solid var(--r1); }}
.r2 {{ background:rgba(255,210,63,.14); color:var(--r2); border:1px solid var(--r2); }}
.r3 {{ background:rgba(255,138,61,.15); color:var(--r3); border:1px solid var(--r3); }}
.r4 {{ background:rgba(255,77,109,.16); color:var(--r4); border:1px solid var(--r4); }}
.pil-idn {{ background:rgba(77,163,255,.14); color:var(--idn); border:1px solid var(--idn); }}
.pil-mail {{ background:rgba(124,92,255,.16); color:var(--mail); border:1px solid var(--mail); }}
.pil-edr {{ background:rgba(89,217,154,.14); color:var(--edr); border:1px solid var(--edr); }}
.pil-cloud {{ background:rgba(56,214,214,.14); color:var(--cloud); border:1px solid var(--cloud); }}
.pil-casb {{ background:rgba(255,138,61,.15); color:var(--casb); border:1px solid var(--casb); }}
.pil-ti {{ background:rgba(255,77,109,.16); color:var(--ti); border:1px solid var(--ti); }}
.chevron {{ color:var(--muted); transition:transform .18s; }}
.card.open .chevron {{ transform:rotate(180deg); }}
.card-body {{ display:none; padding:4px 17px 18px; border-top:1px solid var(--line); }}
.card.open .card-body {{ display:block; }}
.corr-line {{ display:flex; align-items:center; gap:12px; flex-wrap:wrap; margin:14px 0 4px; font-size:14px; }}
.corr-a {{ background:var(--bg2); border:1px solid var(--line); border-radius:8px; padding:5px 12px; font-weight:600; }}
.corr-x {{ color:var(--accent2); font-weight:700; }}
.corr-b {{ border-radius:8px; padding:5px 12px; font-weight:600; }}
.meta-grid {{ display:grid; grid-template-columns:repeat(3,1fr); gap:10px 18px; margin:14px 0; }}
.meta-grid .wide {{ grid-column:1 / -1; }}
.meta-grid .k {{ display:block; color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.03em; }}
.meta-grid .v {{ font-size:13.5px; }}
.mono {{ font-family:ui-monospace,Consolas,monospace; font-size:12.5px; }}
.desc {{ color:#c7d2e6; font-size:14px; margin:6px 0 14px; }}
.kql-block {{ border:1px solid var(--line); border-radius:10px; overflow:hidden; margin-bottom:14px; }}
.kql-head {{ display:flex; justify-content:space-between; align-items:center; background:var(--bg2); padding:7px 12px; font-size:12px; color:var(--muted); }}
.copy-btn {{ background:var(--accent); color:#04101f; border:none; border-radius:6px; padding:4px 12px; font-size:12px; font-weight:600; cursor:pointer; }}
.copy-btn:hover {{ filter:brightness(1.1); }}
.copy-btn.done {{ background:var(--low); }}
pre.kql {{ margin:0; padding:14px 15px; background:#0a1120; overflow-x:auto; }}
pre.kql code {{ font-family:ui-monospace,Consolas,monospace; font-size:12.7px; color:#cfe3ff; white-space:pre; }}
.t-kw {{ color:#7cc5ff; font-weight:600; }}
.t-fn {{ color:#c792ea; }}
.t-str {{ color:#9ece6a; }}
.t-num {{ color:#ff9e64; }}
.t-com {{ color:#6b7a99; font-style:italic; }}
.t-op {{ color:#f7768e; font-weight:700; }}
.resp-box {{ border-radius:10px; padding:11px 14px; margin-bottom:12px; border-left:4px solid; background:var(--card2); }}
.r1-box {{ border-color:var(--r1); }} .r2-box {{ border-color:var(--r2); }}
.r3-box {{ border-color:var(--r3); }} .r4-box {{ border-color:var(--r4); }}
.resp-label {{ font-weight:700; font-size:12px; text-transform:uppercase; letter-spacing:.04em; color:var(--muted); }}
.resp-box p {{ margin:5px 0 0; font-size:13.5px; }}
.fp {{ font-size:13px; color:var(--muted); margin-bottom:10px; }}
.ti-warn {{ font-size:12.5px; color:#ffd9a0; background:rgba(255,138,61,.10); border:1px solid var(--high);
  border-radius:8px; padding:7px 11px; margin-bottom:10px; }}
.val {{ font-size:12px; border-radius:8px; padding:7px 11px; }}
.badge-real {{ background:rgba(89,217,154,.12); border:1px solid var(--r1); color:var(--low); }}
.badge-sim {{ background:rgba(77,163,255,.10); border:1px solid var(--accent); color:var(--accent); }}
.notes-section {{ margin-top:34px; }}
.note {{ background:var(--card); border:1px solid var(--line); border-left:4px solid var(--accent2);
  border-radius:11px; padding:14px 18px; margin-bottom:12px; }}
.note h3 {{ margin:0 0 6px; font-size:15px; color:var(--accent); }}
.note p {{ margin:0; font-size:13.7px; color:#c7d2e6; }}
footer {{ color:var(--muted); font-size:12.5px; text-align:center; margin:30px 0 10px; }}
.hidden {{ display:none !important; }}
@media (max-width:820px) {{
  .grid2 {{ grid-template-columns:1fr; }}
  .meta-grid {{ grid-template-columns:1fr 1fr; }}
}}
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <h1>Detection correlations — New sources &#215; common telemetry (Microsoft Sentinel)</h1>
    <div class="sub">{total} correlation rules ({n_sources} data platform sources &#215; 6) that join each
      new source with the telemetry you already have ({n_pillars} pillars: identity/UEBA, mail, endpoint, cloud, CASB, TI).
      KQL validated in the data lake engine, with frequency, severity, MITRE ATT&amp;CK, entities and response (R1-R4).</div>
    <div class="badges">
      <span class="badge">Workspace: <b>{esc(WORKSPACE_NAME)}</b></span>
      <span class="badge"><b>{total}</b> correlations</span>
      <span class="badge"><b>{n_sources}</b> sources &#215; <b>{n_pillars}</b> pillars</span>
      <span class="badge">Dataverse: <b>real data</b></span>
    </div>
  </header>

  <div class="grid2">
    <div class="panel">
      <h2>New sources</h2>
      {render_toc()}
    </div>
    <div class="panel">
      <h2>Common telemetry pillars</h2>
      {render_pillars()}
    </div>
  </div>

  <div class="matrix-panel">
    <h2>Coverage matrix (new source &#215; common pillar)</h2>
    {render_matrix()}
  </div>

  <div class="grid2">
    <div class="panel">
      <h2>Response levels</h2>
      {render_legend()}
    </div>
    <div class="panel">
      <h2>How to read each case</h2>
      <div class="legend-row"><span class="chip pil-idn">Pillar</span><span>Common telemetry the new source is correlated with.</span></div>
      <div class="legend-row"><span class="chip sev-high">Sev</span><span>Proposed rule severity (High/Medium/Low in Sentinel).</span></div>
      <div class="legend-row"><span class="chip r3">R#</span><span>Recommended response level (Enrich / Contain / Eradicate / Recover).</span></div>
      <div class="legend-row"><span class="chip badge-sim" style="color:var(--accent)">i</span><span>Each card includes the correlation key, the tables on both sides and self-contained KQL (copy and paste).</span></div>
    </div>
  </div>

  <div class="controls">
    <input type="search" id="search" placeholder="Search by ID, title, MITRE technique, pillar or correlation key..."
           oninput="applyFilters()">
    <select id="fSource" onchange="applyFilters()"><option value="">All sources</option>{src_options}</select>
    <select id="fPillar" onchange="applyFilters()"><option value="">All pillars</option>{pil_options}</select>
    <select id="fSev" onchange="applyFilters()">
      <option value="">Any severity</option><option>High</option><option>Medium</option><option>Low</option>
    </select>
    <select id="fResp" onchange="applyFilters()">
      <option value="">Any response</option><option>R1</option><option>R2</option><option>R3</option><option>R4</option>
    </select>
    <span class="res" id="resCount"></span>
  </div>

  {sections}

  <div class="notes-section">
    <div class="source-header"><h2>Implementation notes and recommendations</h2></div>
    {render_notes()}
  </div>

  <footer>
    {total} correlations validated in the Sentinel data lake KQL engine &middot;
    Common telemetry against real data; new sources with a schema-accurate Azure Monitor harness (Dataverse: real data).
  </footer>
</div>

<script>
function toggleCard(head) {{ head.parentElement.classList.toggle('open'); }}
function copyKql(btn) {{
  var codeEl = btn.closest('.kql-block').querySelector('code');
  var code = codeEl.getAttribute('data-raw'); if (code === null) {{ code = codeEl.innerText; }}
  navigator.clipboard.writeText(code).then(function() {{
    var t = btn.textContent; btn.textContent = 'Copied!'; btn.classList.add('done');
    setTimeout(function() {{ btn.textContent = t; btn.classList.remove('done'); }}, 1400);
  }});
}}
function applyFilters() {{
  var q = document.getElementById('search').value.trim().toLowerCase();
  var src = document.getElementById('fSource').value;
  var pil = document.getElementById('fPillar').value;
  var sev = document.getElementById('fSev').value;
  var resp = document.getElementById('fResp').value;
  var cards = document.querySelectorAll('.card');
  var visible = 0;
  cards.forEach(function(c) {{
    var ok = true;
    if (src && c.dataset.source !== src) ok = false;
    if (pil && c.dataset.pillar !== pil) ok = false;
    if (sev && c.dataset.sev !== sev) ok = false;
    if (resp && c.dataset.resp !== resp) ok = false;
    if (q && c.dataset.text.indexOf(q) === -1) ok = false;
    c.classList.toggle('hidden', !ok);
    if (ok) visible++;
  }});
  document.querySelectorAll('.source-section').forEach(function(s) {{
    var any = s.querySelectorAll('.card:not(.hidden)').length;
    s.classList.toggle('hidden', any === 0);
  }});
  document.getElementById('resCount').textContent = visible + ' / ' + cards.length + ' cases';
}}
{HIGHLIGHT_JS}
document.addEventListener('DOMContentLoaded', function() {{ applyFilters(); highlightAll(); }});
</script>
</body>
</html>'''


def main():
    out_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "correlation-use-cases.html")
    html_str = build_html()
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html_str)
    print("OK -> " + out_path)
    print("Total correlations:", len(CASES))
    by_src = {}
    for c in CASES:
        by_src[c["source"]] = by_src.get(c["source"], 0) + 1
    print("By source:", by_src)


if __name__ == "__main__":
    main()

