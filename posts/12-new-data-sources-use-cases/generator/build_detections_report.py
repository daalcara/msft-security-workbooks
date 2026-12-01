# -*- coding: utf-8 -*-
"\nGenerator for the HTML report of Microsoft Sentinel detection use cases.\n54 detections (9 sources x 6). Every KQL was validated in the KQL engine\nof the Sentinel data lake (Dataverse against real data; the rest via a\nschema-accurate harness that mirrors the real Azure Monitor tables).\n"
import html
import json
import os

WORKSPACE_NAME = "<your-sentinel-workspace>"

# ---------------------------------------------------------------------------
# Per-source / connector metadata
# ---------------------------------------------------------------------------
SOURCES = {
    "ADF": {
        "name": "Azure Data Factory v2 / Data Flows",
        "connector": "Diagnostic Settings -> Log Analytics. Categories: PipelineRuns, ActivityRuns, TriggerRuns. Control plane via AzureActivity.",
        "tables": ["ADFActivityRun", "ADFPipelineRun", "ADFTriggerRun", "AzureActivity"],
        "note": "ADFActivityRun exposes Input/Output as a JSON string (parse_json). The control plane (linked services, IR, endpoints) comes through AzureActivity.",
    },
    "AIR": {
        "name": "Managed Airflow (ADF Workflow Orchestration)",
        "connector": "Airflow Integration Runtime Diagnostic Settings. Categories: AirflowTaskLogs, AirflowWebLogs, AirflowWorkerLogs, AirflowDagProcessingLogs, AirflowSchedulerLogs.",
        "tables": ["ADFAirflowTaskLogs", "ADFAirflowWebLogs", "ADFAirflowWorkerLogs",
                   "ADFAirflowDagProcessingLogs"],
        "note": "These tables deliver the event mostly in the Message column (text). IPs and hosts are pulled out with extract()/regex.",
    },
    "SYN": {
        "name": "Synapse Analytics (SQL Dedicated/Serverless + Spark)",
        "connector": "SQL auditing -> SQLSecurityAuditEvents. Workspace Diagnostic Settings: SynapseRbacOperations, SynapseGatewayApiRequests, IntegrationPipelineRuns. Control plane via AzureActivity.",
        "tables": ["SQLSecurityAuditEvents", "SynapseRbacOperations",
                   "SynapseGatewayApiRequests", "AzureActivity"],
        "note": "SynapseRbacOperations.Identity and SynapseGatewayApiRequests.Identity are dynamic (use tostring(Identity.name)). They don't expose the client IP.",
    },
    "ADX": {
        "name": "Azure Data Explorer (Kusto)",
        "connector": "ADX cluster Diagnostic Settings. Categories: Command, Query, TableUsageStatistics, IngestionResults. Control plane via AzureActivity.",
        "tables": ["ADXCommand", "ADXQuery", "AzureActivity"],
        "note": "ADXCommand/ADXQuery do NOT include the client IP; pivot on Principal/User. The full command lives in the Text column.",
    },
    "COS": {
        "name": "Cosmos DB (Serverless / PITR / Snapshot)",
        "connector": "Cosmos account Diagnostic Settings. Categories: DataPlaneRequests, ControlPlaneRequests, QueryRuntimeStatistics. Control plane via AzureActivity.",
        "tables": ["CDBDataPlaneRequests", "CDBControlPlaneRequests", "AzureActivity"],
        "note": "CDBDataPlaneRequests.StatusCode is an int. RequestCharge = RUs consumed. AuthTokenType tells AAD apart from the primary key.",
    },
    "PG": {
        "name": "PostgreSQL Flexible Server",
        "connector": "Server Diagnostic Settings. Categories: PostgreSQLLogs, PostgreSQLFlexSessions, PostgreSQLFlexQueryStoreRuntime. They land in AzureDiagnostics.",
        "tables": ["AzureDiagnostics (MICROSOFT.DBFORPOSTGRESQL)", "AzureActivity"],
        "note": "Requires log_connections/log_disconnections/pgaudit. The detail lives in Message; IP and user are pulled out with regex.",
    },
    "RED": {
        "name": "Azure Cache for Redis (Basic / Standard / Premium)",
        "connector": "Diagnostic Settings: ConnectedClientList (Premium with networking only). Metrics via AzureMetrics. Control plane via AzureActivity.",
        "tables": ["ACRConnectedClientList", "AzureMetrics", "AzureActivity"],
        "note": "Redis has NO command-level log. Visibility = connected client list (Premium), metrics (connections) and control plane.",
    },
    "BLOB": {
        "name": "Blob Storage / ADLS Gen2 / Change Feed",
        "connector": "Blob resource Diagnostic Settings. Categories: StorageRead, StorageWrite, StorageDelete -> StorageBlobLogs. Control plane via AzureActivity.",
        "tables": ["StorageBlobLogs", "AzureActivity"],
        "note": "StorageBlobLogs.StatusCode is a string. AuthenticationType tells Anonymous/SAS/AccountKey/OAuth apart. ObjectKey = blob path.",
    },
    "DV": {
        "name": "Dataverse (Dynamics 365)",
        "connector": "Dataverse connector -> DataverseActivity. Was ALREADY INGESTED in the original workspace (validated with real data).",
        "tables": ["DataverseActivity"],
        "note": "The real verb lives in Message (Operation is always CrmDefaultActivity). EntityName observed: systemuser/authentication/Unknown. UserType: Regular/Admin.",
    },
}

# Response levels
RESPONSE_LEGEND = {
    "R1": "Enrich — correlate with UEBA/TI, geolocate the IP, review the actor's history. No blocking.",
    "R2": "Contain — revoke session/token, disable key/SAS, force MFA, isolate the resource.",
    "R3": "Eradicate — disable account/SPN, block IP, pause pipeline/trigger, revoke role.",
    "R4": "Recover/Forensics — snapshot and preserve evidence, restore PITR/backup, IR ticket, review blast radius.",
}

CASES = []

# ---------------------------------------------------------------------------
# 1) Azure Data Factory v2 / Data Flows
# ---------------------------------------------------------------------------
CASES.extend([
    {
        "source": "ADF", "id": "ADF-01",
        "title": "Bulk exfiltration via Copy activity (anomalous volume)",
        "mitre_tactic": "Exfiltration", "mitre_technique": "T1567.002",
        "tables": ["ADFActivityRun"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "> 10 GB written in a single Copy activity",
        "entities": "AzureResource (PipelineName), CloudApplication (SinkType)",
        "description": "Detects Copy activities moving anomalous data volumes to a sink: a classic sign of exfiltration through a legit pipeline.",
        "kql": r'''ADFActivityRun
| where TimeGenerated > ago(1h)
| where ActivityType == "Copy" and Status == "Succeeded"
| extend Bytes = tolong(parse_json(Output).dataWritten),
         SinkType = tostring(parse_json(Input).sink.type)
| where Bytes > 10737418240
| project TimeGenerated, PipelineName, ActivityName, Bytes, SinkType, _ResourceId''',
        "response_level": "R2",
        "response_text": "Check the sink against approved destinations; if it's external, pause the pipeline/trigger, revoke the sink linked service's credentials and open an exfiltration case.",
        "fp_notes": "Legit large-volume ETL loads. Tune the threshold per pipeline and exclude known backup/replication pipelines with an allowlist.",
        "validation_note": "Validated (schema harness). parse_json(Output).dataWritten and parse_json(Input).sink.type confirmed.",
    },
    {
        "source": "ADF", "id": "ADF-02",
        "title": "Linked Service created/modified by an unauthorized actor",
        "mitre_tactic": "Credential Access", "mitre_technique": "T1552.001",
        "tables": ["AzureActivity"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "Any write outside the CI/CD allowlist",
        "entities": "Account (Caller), IP (CallerIpAddress), AzureResource",
        "description": "A linked service stores credentials/connection strings. Creating or modifying one outside the deployment SPNs is a secret-theft path.",
        "kql": r'''let AllowedActors = dynamic(["cicd-spn","deploy-sp"]);
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue contains "linkedservices/write"
| where Caller !in (AllowedActors)
| project TimeGenerated, Caller, CallerIpAddress, _ResourceId''',
        "response_level": "R3",
        "response_text": "Check the change against an approved change ticket; if there's none, revert the linked service, rotate the exposed secret and disable the actor.",
        "fp_notes": "Legit manual deployments by data engineers. Keep the CI/CD SPN allowlist up to date and include known break-glass accounts.",
        "validation_note": "Validated (harness). OperationNameValue uses contains to tolerate provider variations.",
    },
    {
        "source": "ADF", "id": "ADF-03",
        "title": "Manual pipeline run outside the scheduler",
        "mitre_tactic": "Execution", "mitre_technique": "T1072",
        "tables": ["AzureActivity"],
        "severity": "Medium", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "createrun by an actor outside the scheduling allowlist",
        "entities": "Account (Caller), IP (CallerIpAddress), AzureResource",
        "description": "Manual pipeline invocation (createrun) by an actor that isn't the trigger/scheduler: possible abuse of the orchestration platform to run code.",
        "kql": r'''let ScheduledActors = dynamic(["adf-trigger-spn","scheduler-spn"]);
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue contains "pipelines/createrun/action"
| where Caller !in (ScheduledActors)
| project TimeGenerated, Caller, CallerIpAddress, _ResourceId''',
        "response_level": "R1",
        "response_text": "Enrich with the actor's UEBA; if the pipeline runs code or moves sensitive data, escalate to R2 and suspend the trigger.",
        "fp_notes": "Manual reruns during incidents/operations. Document authorized operators in the allowlist.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "ADF", "id": "ADF-04",
        "title": "Burst of activity failures (sabotage / availability)",
        "mitre_tactic": "Impact", "mitre_technique": "T1499",
        "tables": ["ADFActivityRun"],
        "severity": "Medium", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": ">= 10 failures in the same pipeline",
        "entities": "AzureResource (PipelineName)",
        "description": "Failures concentrated in one pipeline: could be sabotage, tampering with source/sink credentials or induced degradation.",
        "kql": r'''ADFActivityRun
| where TimeGenerated > ago(1h)
| where Status == "Failed"
| summarize Failures = count(), Errors = make_set(ErrorCode, 10) by PipelineName, _ResourceId
| where Failures >= 10
| project PipelineName, Failures, Errors, _ResourceId''',
        "response_level": "R1",
        "response_text": "Review error codes; if they point to repeated auth/permission denied, correlate with recent linked service changes (ADF-02) and escalate.",
        "fp_notes": "Platform or data-source incidents. Correlate with service health before treating it as intentional.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "ADF", "id": "ADF-05",
        "title": "Integration Runtime created/registered (persistence)",
        "mitre_tactic": "Persistence", "mitre_technique": "T1578.002",
        "tables": ["AzureActivity"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "Any integrationruntimes/write",
        "entities": "Account (Caller), IP (CallerIpAddress), AzureResource",
        "description": "A new Self-Hosted IR can bridge into on-prem/external networks and act as a persistence mechanism and an uncontrolled data-movement path.",
        "kql": r'''AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue contains "integrationruntimes/write"
| project TimeGenerated, Caller, CallerIpAddress, _ResourceId''',
        "response_level": "R3",
        "response_text": "Check the IR against the approved inventory; if unknown, delete it, revoke its auth key and review which linked services reference it.",
        "fp_notes": "Legit IR provisioning. Correlate with infrastructure tickets.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "ADF", "id": "ADF-06",
        "title": "Managed network / managed private endpoint changes (evasion)",
        "mitre_tactic": "Defense Evasion", "mitre_technique": "T1578",
        "tables": ["AzureActivity"],
        "severity": "Medium", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "write on managedPrivateEndpoints / managedVirtualNetworks / factories",
        "entities": "Account (Caller), IP (CallerIpAddress), AzureResource",
        "description": "Changes to the managed network or private endpoints can open data egress paths or disable the factory's network isolation.",
        "kql": r'''AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue contains "managedprivateendpoints/write"
    or OperationNameValue contains "managedvirtualnetworks"
    or OperationNameValue contains "factories/write"
| project TimeGenerated, OperationNameValue, Caller, CallerIpAddress, _ResourceId''',
        "response_level": "R2",
        "response_text": "Review the approved endpoint/destination; if it exposes an unauthorized resource, revert the change and validate the managed VNet rules.",
        "fp_notes": "Legit architecture changes. Require network approval for these operations.",
        "validation_note": "Validated (harness).",
    },
])

# ---------------------------------------------------------------------------
# 2) Managed Airflow
# ---------------------------------------------------------------------------
CASES.extend([
    {
        "source": "AIR", "id": "AIR-01",
        "title": "System command execution in a DAG (BashOperator/os.system)",
        "mitre_tactic": "Execution", "mitre_technique": "T1059",
        "tables": ["ADFAirflowDagProcessingLogs"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "Shell execution patterns present in the DAG",
        "entities": "AzureResource (DataFactoryName)",
        "description": "DAGs that call shell/subprocess can be used to run arbitrary commands on Airflow workers (RCE inside the orchestrator).",
        "kql": r'''ADFAirflowDagProcessingLogs
| where TimeGenerated > ago(1h)
| where Message contains "BashOperator" or Message contains "subprocess"
    or Message contains "os.system" or Message contains "bash_command"
    or Message contains "/bin/sh"
| project TimeGenerated, DataFactoryName, Message''',
        "response_level": "R2",
        "response_text": "Review the DAG and its author; if the command is malicious, disable the DAG, isolate the worker and check the DAG repo for unauthorized commits.",
        "fp_notes": "Lots of DAGs use BashOperator legitimately. Refine with an allowlist of known DAGs or look for specific patterns (curl|wget|base64|/tmp).",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "AIR", "id": "AIR-02",
        "title": "Airflow UI access from an external IP",
        "mitre_tactic": "Initial Access", "mitre_technique": "T1190",
        "tables": ["ADFAirflowWebLogs"],
        "severity": "Medium", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "Source IP outside corporate RFC1918 ranges",
        "entities": "IP (SrcIp)",
        "description": "Hits on the Airflow webserver from non-corporate addresses: possible public exposure or unauthorized access to the orchestration plane.",
        "kql": r'''let Allow = dynamic(["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"]);
ADFAirflowWebLogs
| where TimeGenerated > ago(1h)
| extend SrcIp = extract(@'^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', 1, Message)
| where isnotempty(SrcIp) and ipv4_is_in_any_range(SrcIp, Allow) == false
| project TimeGenerated, SrcIp, Message''',
        "response_level": "R1",
        "response_text": "Geolocate the IP and correlate with the user; if it's unauthorized, restrict network access to the UI (private endpoint / NSG) and force re-authentication.",
        "fp_notes": "VPN or egress gateways not in the allowlist. Extend Allow with the VPN CIDRs.",
        "validation_note": "Validated (harness). extract() + ipv4_is_in_any_range confirmed.",
    },
    {
        "source": "AIR", "id": "AIR-03",
        "title": "Access to Connections/Variables (Airflow secret theft)",
        "mitre_tactic": "Credential Access", "mitre_technique": "T1552",
        "tables": ["ADFAirflowWebLogs"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "Access to /connections or /variables endpoints",
        "entities": "AzureResource (DataFactoryName)",
        "description": "Airflow Connections and Variables store credentials. Hits on their API/UI endpoints may mean secret harvesting.",
        "kql": r'''ADFAirflowWebLogs
| where TimeGenerated > ago(1h)
| where Message contains "/api/v1/connections" or Message contains "/api/v1/variables"
    or Message contains "/connection/" or Message contains "/variable/"
| project TimeGenerated, Message''',
        "response_level": "R2",
        "response_text": "Identify the actor; if the access isn't operational, rotate the affected connections/variables and review the rest of the environment's secrets.",
        "fp_notes": "Legit connection administration. Correlate with the authenticated user and their role.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "AIR", "id": "AIR-04",
        "title": "Burst of task failures across multiple DAGs (availability)",
        "mitre_tactic": "Impact", "mitre_technique": "T1499",
        "tables": ["ADFAirflowTaskLogs"],
        "severity": "Medium", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": ">= 20 failures spanning >= 3 DAGs",
        "entities": "AzureResource (DataFactoryName)",
        "description": "Widespread task failures across several DAGs at once can mean sabotage, resource exhaustion or dependency tampering.",
        "kql": r'''ADFAirflowTaskLogs
| where TimeGenerated > ago(1h)
| where Message contains "FAILED" or Message contains "up_for_retry"
| summarize Failures = count(), Dags = dcount(DagId) by DataFactoryName
| where Failures >= 20 and Dags >= 3
| project DataFactoryName, Failures, Dags''',
        "response_level": "R1",
        "response_text": "Check whether it matches a deployment or config change; correlate with AIR-01/AIR-05 in case the environment was tampered with.",
        "fp_notes": "Failed deployments or platform incidents. Correlate with the change window.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "AIR", "id": "AIR-05",
        "title": "Airflow users or roles created/edited (persistence)",
        "mitre_tactic": "Persistence", "mitre_technique": "T1136",
        "tables": ["ADFAirflowWebLogs"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "Access to /users/add|edit or /roles/add|edit",
        "entities": "AzureResource (DataFactoryName)",
        "description": "Creation or modification of Airflow RBAC users/roles: a persistence and escalation mechanism inside the orchestrator.",
        "kql": r'''ADFAirflowWebLogs
| where TimeGenerated > ago(1h)
| where Message contains "/users/add" or Message contains "/users/edit"
    or Message contains "/roles/edit" or Message contains "/roles/add"
| project TimeGenerated, Message''',
        "response_level": "R3",
        "response_text": "Check the change against access management; if not authorized, remove the user/role, review active sessions and rotate admin credentials.",
        "fp_notes": "Legit user management. Require approval for RBAC changes.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "AIR", "id": "AIR-06",
        "title": "Outbound connection from the worker to a non-corporate destination (C2/exfil)",
        "mitre_tactic": "Exfiltration / C2", "mitre_technique": "T1041",
        "tables": ["ADFAirflowWorkerLogs"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "External IP or a host that doesn't end in the corporate domain",
        "entities": "IP (DstIp), Host (DstHost)",
        "description": "An Airflow worker opening connections to external IPs/hosts may be exfiltrating data or talking to command-and-control infrastructure.",
        "kql": r'''let Allow = dynamic(["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"]);
ADFAirflowWorkerLogs
| where TimeGenerated > ago(1h)
| extend DstIp = extract(@'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', 1, Message),
         DstHost = extract(@'to ([a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})', 1, Message)
| where (isnotempty(DstIp) and ipv4_is_in_any_range(DstIp, Allow) == false)
    or (isnotempty(DstHost) and DstHost !endswith "contoso.com")
| project TimeGenerated, DstIp, DstHost, Message''',
        "response_level": "R2",
        "response_text": "Block the destination on the egress firewall; identify the responsible DAG/task, isolate the worker and preserve logs for forensics.",
        "fp_notes": "Legit integrations with external SaaS/APIs. Replace contoso.com with your real domain and keep an allowlist of approved destinations.",
        "validation_note": "Validated (harness). !endswith and double extract confirmed.",
    },
])

# ---------------------------------------------------------------------------
# 3) Synapse Analytics (SQL / Spark)
# ---------------------------------------------------------------------------
CASES.extend([
    {
        "source": "SYN", "id": "SYN-01",
        "title": "SQL injection / dangerous commands in Synapse SQL",
        "mitre_tactic": "Initial Access / Execution", "mitre_technique": "T1190 / T1059",
        "tables": ["SQLSecurityAuditEvents"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "Dangerous patterns present in Statement",
        "entities": "Account (ServerPrincipalName), IP (ClientIp), AzureResource (DatabaseName)",
        "description": "Statements that point to SQLi or abuse of dangerous surface (xp_cmdshell, OPENROWSET, sp_configure, UNION SELECT, WAITFOR DELAY) against the Synapse SQL pool.",
        "kql": r'''SQLSecurityAuditEvents
| where TimeGenerated > ago(1h)
| where Statement contains "xp_cmdshell" or Statement contains "sys.sql_logins"
    or Statement contains "OPENROWSET" or Statement contains "xp_dirtree"
    or Statement contains "UNION SELECT" or Statement contains "WAITFOR DELAY"
    or Statement contains "sp_configure"
| project TimeGenerated, ServerPrincipalName, ClientIp, DatabaseName, Statement''',
        "response_level": "R2",
        "response_text": "Block the source IP if external, review the app/query that issued the statement and disable the principal if abuse is confirmed.",
        "fp_notes": "Admin/BI tools that legitimately use OPENROWSET. Exclude known service principals.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "SYN", "id": "SYN-02",
        "title": "Exfiltration / bulk read from Synapse (CETAS, OPENROWSET, rows)",
        "mitre_tactic": "Exfiltration", "mitre_technique": "T1567",
        "tables": ["SQLSecurityAuditEvents"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "> 1,000,000 rows affected or CREATE EXTERNAL TABLE / OPENROWSET",
        "entities": "Account (ServerPrincipalName), AzureResource (DatabaseName)",
        "description": "Queries that read massive volumes or create external tables (CETAS) to dump data to storage: a classic Synapse exfiltration pattern.",
        "kql": r'''SQLSecurityAuditEvents
| where TimeGenerated > ago(1h)
| where AffectedRows > 1000000 or Statement contains "CREATE EXTERNAL TABLE"
    or Statement contains "OPENROWSET"
| project TimeGenerated, ServerPrincipalName, DatabaseName, AffectedRows, Statement''',
        "response_level": "R2",
        "response_text": "Check the external CETAS destination; if not approved, revoke the principal's permissions and review the destination storage for dumped data.",
        "fp_notes": "Legit large analytics workloads. Tune the row threshold per database.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "SYN", "id": "SYN-03",
        "title": "Role assignment (RBAC) changes in the Synapse workspace",
        "mitre_tactic": "Privilege Escalation", "mitre_technique": "T1098",
        "tables": ["SynapseRbacOperations"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "roleAssignments/write or /delete",
        "entities": "Account (Identity.name), AzureResource",
        "description": "Synapse role assignments added or removed (e.g. Synapse Administrator) that grant control over the workspace: escalation or persistence.",
        "kql": r'''SynapseRbacOperations
| where TimeGenerated > ago(1h)
| where OperationName contains "roleAssignments/write"
    or OperationName contains "roleAssignments/delete"
| extend Actor = tostring(Identity.name)
| project TimeGenerated, Actor, OperationName, RoleAssignmentId, _ResourceId''',
        "response_level": "R3",
        "response_text": "Check the change against access management; if not authorized, revert the assignment and review which resources were exposed.",
        "fp_notes": "Legit engineer onboarding. Require approval for admin roles.",
        "validation_note": "Validated (harness). Identity is dynamic -> tostring(Identity.name).",
    },
    {
        "source": "SYN", "id": "SYN-04",
        "title": "Burst of Synapse gateway API errors (brute force / enum)",
        "mitre_tactic": "Credential Access", "mitre_technique": "T1110",
        "tables": ["SynapseGatewayApiRequests"],
        "severity": "Medium", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": ">= 10 failures per identity",
        "entities": "Account (Identity.name), AzureResource",
        "description": "High rate of Failure responses on the workspace gateway API: brute force, enumeration or credential abuse.",
        "kql": r'''SynapseGatewayApiRequests
| where TimeGenerated > ago(1h)
| where ResultType == "Failure"
| summarize Failures = count(), Uris = make_set(RequestUri, 5) by Actor = tostring(Identity.name), _ResourceId
| where Failures >= 10
| project Actor, Failures, Uris, _ResourceId''',
        "response_level": "R1",
        "response_text": "Correlate with UEBA and IP; if it's brute force, escalate to R2 (revoke session, force MFA) and check whether any attempt succeeded.",
        "fp_notes": "Transient errors or misconfigured clients. Tune the threshold to normal volume.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "SYN", "id": "SYN-05",
        "title": "Permissive firewall rule on the Synapse workspace (evasion)",
        "mitre_tactic": "Defense Evasion", "mitre_technique": "T1562.007",
        "tables": ["AzureActivity"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "Firewall rule 0.0.0.0 / 255.255.255.255 (whole Internet)",
        "entities": "Account (Caller), IP (CallerIpAddress), AzureResource",
        "description": "Creation of a firewall rule that opens the workspace to the whole Internet, killing network isolation.",
        "kql": r'''AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue contains "workspaces/firewallrules/write"
| extend P = parse_json(Properties)
| where tostring(P.startIpAddress) == "0.0.0.0" or tostring(P.endIpAddress) == "255.255.255.255"
| project TimeGenerated, Caller, CallerIpAddress, StartIp = tostring(P.startIpAddress),
          EndIp = tostring(P.endIpAddress), _ResourceId''',
        "response_level": "R3",
        "response_text": "Remove the permissive rule right away, restore the approved range and review access received during the exposure window.",
        "fp_notes": "The 'Allow Azure services' rule (0.0.0.0) is common; validate context before treating it as abuse.",
        "validation_note": "Validated (harness). parse_json(Properties) confirmed.",
    },
    {
        "source": "SYN", "id": "SYN-06",
        "title": "New linked service / credential in Synapse (secret theft)",
        "mitre_tactic": "Credential Access", "mitre_technique": "T1552",
        "tables": ["AzureActivity"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "write on linkedservices or credentials",
        "entities": "Account (Caller), IP (CallerIpAddress), AzureResource",
        "description": "Creation/modification of workspace linked services or credentials, which store secrets and can be used to pivot to other resources.",
        "kql": r'''AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue contains "linkedservices/write"
    or OperationNameValue contains "credentials/write"
| project TimeGenerated, OperationNameValue, Caller, CallerIpAddress, _ResourceId''',
        "response_level": "R2",
        "response_text": "Check against a change ticket; if there's none, revert and rotate the related secret.",
        "fp_notes": "Legit CI/CD deployments. Keep an allowlist of deployment SPNs.",
        "validation_note": "Validated (harness).",
    },
])

# ---------------------------------------------------------------------------
# 4) Azure Data Explorer (Kusto)
# ---------------------------------------------------------------------------
CASES.extend([
    {
        "source": "ADX", "id": "ADX-01",
        "title": "Data export to external storage (.export)",
        "mitre_tactic": "Exfiltration", "mitre_technique": "T1567.002",
        "tables": ["ADXCommand"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": ".export to a storage account that is not the approved one",
        "entities": "Account (User/Principal), AzureResource (DatabaseName)",
        "description": ".export commands to external storage URLs that aren't the approved corporate storage: straight exfiltration out of ADX.",
        "kql": r'''ADXCommand
| where TimeGenerated > ago(1h)
| where Text startswith ".export" and Text contains "http"
| where not(Text contains "corpstorage.blob.core.windows.net")
| project TimeGenerated, User, Principal, DatabaseName, Text, _ResourceId''',
        "response_level": "R2",
        "response_text": "Identify the destination; if it's not approved, revoke the principal's permissions and review the destination storage. Block the account if abuse is confirmed.",
        "fp_notes": "Legit exports to approved storage. Replace 'corpstorage.blob.core.windows.net' with the real FQDN of your approved storage.",
        "validation_note": "Validated (harness). Remember to customize the approved FQDN.",
    },
    {
        "source": "ADX", "id": "ADX-02",
        "title": "Data deletion / purge in ADX (destruction)",
        "mitre_tactic": "Impact", "mitre_technique": "T1485",
        "tables": ["ADXCommand"],
        "severity": "Critical", "frequency": "5 minutes", "lookback": "5 minutes",
        "threshold": ".drop / .purge / .clear table",
        "entities": "Account (User/Principal), AzureResource (DatabaseName)",
        "description": "Destructive commands that drop tables or extents or purge records: potential data destruction or evidence wiping.",
        "kql": r'''ADXCommand
| where TimeGenerated > ago(1h)
| where Text startswith ".drop" or Text startswith ".purge" or Text startswith ".clear table"
| project TimeGenerated, User, Principal, DatabaseName, Text, _ResourceId''',
        "response_level": "R4",
        "response_text": "Preserve evidence, assess restoring from the cluster's backup/PITR, disable the principal and open an IR ticket for data destruction.",
        "fp_notes": "Legit maintenance (dropping temp tables). Exclude known operations principals.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "ADX", "id": "ADX-03",
        "title": "Retention / cache policy changes (evasion)",
        "mitre_tactic": "Defense Evasion", "mitre_technique": "T1562.001",
        "tables": ["ADXCommand"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "alter policy retention / caching",
        "entities": "Account (User/Principal), AzureResource (DatabaseName)",
        "description": "Lowering retention can delete data/evidence early; changing caching affects availability. Both are platform tampering.",
        "kql": r'''ADXCommand
| where TimeGenerated > ago(1h)
| where Text contains "policy retention" or Text contains "policy caching"
| project TimeGenerated, User, Principal, DatabaseName, Text, _ResourceId''',
        "response_level": "R2",
        "response_text": "Validate the change; if it lowers retention without approval, revert it and confirm no data was lost within the new window.",
        "fp_notes": "Legit cost/performance tuning. Require approval for retention changes.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "ADX", "id": "ADX-04",
        "title": "New principal running control commands (anomalous access)",
        "mitre_tactic": "Valid Accounts", "mitre_technique": "T1078",
        "tables": ["ADXCommand"],
        "severity": "Medium", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "Principal missing from the 14-day baseline",
        "entities": "Account (Principal/User), AzureResource",
        "description": "A principal that hadn't run commands in the last 14 days shows up issuing control commands: possible compromised account or lateral access.",
        "kql": r'''let baseline = toscalar(ADXCommand
    | where TimeGenerated between (ago(14d) .. ago(1h))
    | summarize make_set(Principal, 10000));
ADXCommand
| where TimeGenerated > ago(1h)
| where Principal !in (baseline)
| summarize Cmds = count(), Sample = make_set(Text, 5) by Principal, User, _ResourceId''',
        "response_level": "R1",
        "response_text": "Enrich with UEBA; if the principal or its commands look suspicious, escalate to R2 (revoke session) and review recent access grants.",
        "fp_notes": "Legit new employees/services. The 14-day baseline cuts noise; extend it if there's seasonality.",
        "validation_note": "Validated (harness). toscalar + make_set + between confirmed.",
    },
    {
        "source": "ADX", "id": "ADX-05",
        "title": "External table / continuous-export / data connection (persistence-exfil)",
        "mitre_tactic": "Persistence / Exfiltration", "mitre_technique": "T1567",
        "tables": ["ADXCommand"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "create external table / continuous-export / data connection",
        "entities": "Account (User/Principal), AzureResource (DatabaseName)",
        "description": "Creating external tables, continuous exports or data connections sets up a persistent data egress channel out of ADX.",
        "kql": r'''ADXCommand
| where TimeGenerated > ago(1h)
| where Text contains ".create external table" or Text contains "continuous-export"
    or Text contains "data connection"
| project TimeGenerated, User, Principal, DatabaseName, Text, _ResourceId''',
        "response_level": "R3",
        "response_text": "Validate the destination; if not approved, remove the export/connection, revoke the principal's permissions and review data already exported.",
        "fp_notes": "Legit data integrations. Keep an inventory of approved exports/connections.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "ADX", "id": "ADX-06",
        "title": "Cluster/DB role grants (.add admins/users)",
        "mitre_tactic": "Privilege Escalation", "mitre_technique": "T1098",
        "tables": ["ADXCommand"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": ".add admins/users/viewers",
        "entities": "Account (User/Principal), AzureResource (DatabaseName)",
        "description": "Adding principals to cluster or database admin/access roles: privilege escalation and persistence.",
        "kql": r'''ADXCommand
| where TimeGenerated > ago(1h)
| where Text startswith ".add" and (Text contains "admins" or Text contains "users"
    or Text contains "viewers")
| project TimeGenerated, User, Principal, DatabaseName, Text, _ResourceId''',
        "response_level": "R3",
        "response_text": "Check against access management; if not authorized, revoke the granted role and find out which principal granted it.",
        "fp_notes": "Legit access onboarding. Require approval for cluster admin roles.",
        "validation_note": "Validated (harness).",
    },
])

# ---------------------------------------------------------------------------
# 5) Cosmos DB (Serverless / PITR / Snapshot)
# ---------------------------------------------------------------------------
CASES.extend([
    {
        "source": "COS", "id": "COS-01",
        "title": "Bulk data-plane read (exfiltration)",
        "mitre_tactic": "Exfiltration", "mitre_technique": "T1530",
        "tables": ["CDBDataPlaneRequests"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "> 10,000 RU or > 1 MB or > 50 ops per identity/IP",
        "entities": "Account (AadPrincipalId), IP (ClientIpAddress), AzureResource",
        "description": "A principal/IP consuming RUs or pulling bytes way above normal via Query/ReadFeed/Read: a sign of a collection dump.",
        "kql": r'''CDBDataPlaneRequests
| where TimeGenerated > ago(1h)
| where OperationName in ("Query","ReadFeed","Read")
| summarize TotalRU = sum(RequestCharge), TotalBytes = sum(ResponseLength), Ops = count()
    by AadPrincipalId, ClientIpAddress, DatabaseName, CollectionName
| where TotalRU > 10000 or TotalBytes > 1000000 or Ops > 50''',
        "response_level": "R2",
        "response_text": "Correlate with the principal's normal pattern; if it's exfiltration, revoke access, rotate keys and review the affected collection.",
        "fp_notes": "Legit large analytics/ETL jobs. Tune thresholds per collection and exclude ETL SPNs.",
        "validation_note": "Validated (harness). StatusCode is an int in Cosmos.",
    },
    {
        "source": "COS", "id": "COS-02",
        "title": "Burst of denied access (401/403) — brute force",
        "mitre_tactic": "Credential Access", "mitre_technique": "T1110",
        "tables": ["CDBDataPlaneRequests"],
        "severity": "Medium", "frequency": "15 minutes", "lookback": "15 minutes",
        "threshold": ">= 10 401/403 responses from one IP",
        "entities": "IP (ClientIpAddress)",
        "description": "High rate of unauthorized/denied access from one IP, a sign of brute force against Cosmos keys or tokens.",
        "kql": r'''CDBDataPlaneRequests
| where TimeGenerated > ago(1h)
| where StatusCode in (401,403)
| summarize Failures = count() by ClientIpAddress
| where Failures >= 10''',
        "response_level": "R1",
        "response_text": "Geolocate the IP; if hostile, block it on the account firewall and confirm no later request succeeded.",
        "fp_notes": "Misconfigured apps with expired keys. Correlate with recent deployments.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "COS", "id": "COS-03",
        "title": "Cosmos account key regeneration / listing",
        "mitre_tactic": "Credential Access", "mitre_technique": "T1552",
        "tables": ["AzureActivity"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "regenerateKey or listKeys",
        "entities": "Account (Caller), IP (CallerIpAddress), AzureResource",
        "description": "listKeys exposes the primary key and regenerateKey can be used to take control or cause a denial of service for legit apps.",
        "kql": r'''AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue contains "regeneratekey" or OperationNameValue contains "listkeys"''',
        "response_level": "R2",
        "response_text": "Check against approved operations; if it's an unauthorized listKeys, assume the key is compromised, rotate it and move to AAD/RBAC access.",
        "fp_notes": "listKeys is frequent in deployments (ARM/Terraform). Filter out known automation SPNs.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "COS", "id": "COS-04",
        "title": "Data-plane access from an external IP",
        "mitre_tactic": "Valid Accounts", "mitre_technique": "T1078",
        "tables": ["CDBDataPlaneRequests"],
        "severity": "Medium", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "ClientIp outside corporate ranges",
        "entities": "IP (ClientIpAddress), Account (AadPrincipalId)",
        "description": "Data operations from non-corporate addresses: possible access with stolen credentials or public exposure of the account.",
        "kql": r'''let Allow = dynamic(["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"]);
CDBDataPlaneRequests
| where TimeGenerated > ago(1h)
| where isnotempty(ClientIpAddress) and ipv4_is_in_any_range(ClientIpAddress, Allow) == false
| summarize Ops = count(), Dbs = make_set(DatabaseName, 5) by ClientIpAddress, AadPrincipalId''',
        "response_level": "R1",
        "response_text": "Geolocate and correlate with the principal; if it's illicit access, apply an IP firewall and force credential rotation.",
        "fp_notes": "Cloud services with a public IP or an unlisted VPN. Add approved CIDRs to Allow.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "COS", "id": "COS-05",
        "title": "Sensitive configuration changes (firewall / backup / account)",
        "mitre_tactic": "Defense Evasion", "mitre_technique": "T1578 / T1562",
        "tables": ["AzureActivity"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "write/delete on databaseAccounts, firewallRules or backupPolicy",
        "entities": "Account (Caller), IP (CallerIpAddress), AzureResource",
        "description": "Changes to the firewall, backup policy (PITR) or the account itself that can open access, disable recovery or set up sabotage.",
        "kql": r'''AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue contains "databaseaccounts/write"
    or OperationNameValue contains "databaseaccounts/delete"
    or OperationNameValue contains "firewallrules"
    or OperationNameValue contains "backuppolic"''',
        "response_level": "R2",
        "response_text": "Validate the change; if it disables backups or opens the firewall, revert it right away and verify PITR restore capability.",
        "fp_notes": "Legit infrastructure changes. Require approval for firewall and backup policy.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "COS", "id": "COS-06",
        "title": "Primary-key use from an external IP (non-AAD)",
        "mitre_tactic": "Valid Accounts", "mitre_technique": "T1078",
        "tables": ["CDBDataPlaneRequests"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "AuthTokenType != AAD from an external IP",
        "entities": "IP (ClientIpAddress), CloudApplication (AuthTokenType)",
        "description": "Primary-key (non-AAD) access from an external IP: a high-risk combo that suggests a leaked key being used outside the corporate network.",
        "kql": r'''let Allow = dynamic(["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"]);
CDBDataPlaneRequests
| where TimeGenerated > ago(1h)
| where AuthTokenType != "AAD"
| where isnotempty(ClientIpAddress) and ipv4_is_in_any_range(ClientIpAddress, Allow) == false
| summarize Ops = count() by ClientIpAddress, AuthTokenType''',
        "response_level": "R2",
        "response_text": "Assume the key is compromised: rotate it, block the IP and move the app to AAD/RBAC auth with Managed Identity.",
        "fp_notes": "Legacy integrations still using keys. Inventory and migrate them; temporarily exclude their IPs.",
        "validation_note": "Validated (harness).",
    },
])

# ---------------------------------------------------------------------------
# 6) PostgreSQL Flexible Server
# ---------------------------------------------------------------------------
CASES.extend([
    {
        "source": "PG", "id": "PG-01",
        "title": "PostgreSQL authentication brute force",
        "mitre_tactic": "Credential Access", "mitre_technique": "T1110",
        "tables": ["AzureDiagnostics (PostgreSQLLogs)"],
        "severity": "Medium", "frequency": "15 minutes", "lookback": "15 minutes",
        "threshold": ">= 10 password failures from one IP",
        "entities": "IP (SrcIp), Account (DbUser), AzureResource (Resource)",
        "description": "Multiple 'password authentication failed' from the same IP: brute force against database users.",
        "kql": r'''AzureDiagnostics
| where TimeGenerated > ago(1h)
| where ResourceProvider == "MICROSOFT.DBFORPOSTGRESQL" and Category == "PostgreSQLLogs"
| where Message contains "password authentication failed"
| extend SrcIp = extract(@'host=(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', 1, Message),
         DbUser = extract(@'for user "([^"]+)"', 1, Message)
| summarize Failures = count(), Users = make_set(DbUser, 10) by SrcIp, Resource
| where Failures >= 10''',
        "response_level": "R1",
        "response_text": "Geolocate the IP; if hostile, block it on the server firewall and check there's no later 'connection authorized' from the same IP.",
        "fp_notes": "An app with an expired password generates lots of failures. Correlate with deployments.",
        "validation_note": "Validated (harness). Requires log_connections enabled.",
    },
    {
        "source": "PG", "id": "PG-02",
        "title": "Admin account login from an external IP",
        "mitre_tactic": "Valid Accounts", "mitre_technique": "T1078",
        "tables": ["AzureDiagnostics (PostgreSQLLogs)"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "connection authorized for an admin user from an external IP",
        "entities": "Account (DbUser), IP (SrcIp)",
        "description": "Authorized connection by an admin account (azure_pg_admin, postgres, *admin) from outside the corporate network.",
        "kql": r'''let Allow = dynamic(["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"]);
AzureDiagnostics
| where TimeGenerated > ago(1h)
| where ResourceProvider == "MICROSOFT.DBFORPOSTGRESQL" and Category == "PostgreSQLLogs"
| where Message contains "connection authorized"
| extend DbUser = extract(@'user=([A-Za-z0-9_]+)', 1, Message),
         SrcIp = extract(@'host=(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', 1, Message)
| where DbUser in ("azure_pg_admin","azuresu","pg_admin","postgres") or DbUser contains "admin"
| where isnotempty(SrcIp) and ipv4_is_in_any_range(SrcIp, Allow) == false''',
        "response_level": "R2",
        "response_text": "Confirm with the owner; if it's not legit, revoke the session, rotate the admin password and restrict the firewall to corporate ranges.",
        "fp_notes": "DBA connecting through an unlisted VPN. Add the admin CIDR to Allow.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "PG", "id": "PG-03",
        "title": "Dangerous execution: COPY PROGRAM / reading server files",
        "mitre_tactic": "Execution", "mitre_technique": "T1059",
        "tables": ["AzureDiagnostics (PostgreSQLLogs)"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "COPY ... PROGRAM, CREATE EXTENSION, pg_read_server_files",
        "entities": "AzureResource (Resource)",
        "description": "COPY ... PROGRAM runs OS commands; pg_read_*_file reads server files. RCE/escalation paths inside PostgreSQL.",
        "kql": r'''AzureDiagnostics
| where TimeGenerated > ago(1h)
| where ResourceProvider == "MICROSOFT.DBFORPOSTGRESQL" and Category == "PostgreSQLLogs"
| where (Message contains "COPY" and Message contains "PROGRAM")
    or Message contains "CREATE EXTENSION" or Message contains "pg_read_server_files"
    or Message contains "pg_read_binary_file"''',
        "response_level": "R2",
        "response_text": "Identify the user/query; if it's abuse, revoke superuser privileges and review installed extensions.",
        "fp_notes": "CREATE EXTENSION is common in migrations. Narrow it down to non-approved extensions.",
        "validation_note": "Validated (harness). Requires pgaudit/log_statement for max coverage.",
    },
    {
        "source": "PG", "id": "PG-04",
        "title": "Exfiltration via COPY TO / pg_dump",
        "mitre_tactic": "Exfiltration", "mitre_technique": "T1567",
        "tables": ["AzureDiagnostics (PostgreSQLLogs)"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "COPY ... TO STDOUT, pg_dump or COPY to file",
        "entities": "AzureResource (Resource)",
        "description": "Data dumps through COPY TO STDOUT or pg_dump: the pattern of bulk extraction of the database contents.",
        "kql": r'''AzureDiagnostics
| where TimeGenerated > ago(1h)
| where ResourceProvider == "MICROSOFT.DBFORPOSTGRESQL" and Category == "PostgreSQLLogs"
| where (Message contains "COPY" and Message contains "TO STDOUT")
    or Message contains "pg_dump" or Message contains "TO '/"
| summarize Exports = count(), Samples = make_set(Message, 5) by Resource
| where Exports >= 1''',
        "response_level": "R2",
        "response_text": "Correlate with scheduled backups; if it isn't one, identify the actor, revoke access and review where the data went.",
        "fp_notes": "Legit pg_dump backups. Exclude the scheduled backup window/user.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "PG", "id": "PG-05",
        "title": "Permissive firewall rule (0.0.0.0) on the server",
        "mitre_tactic": "Defense Evasion", "mitre_technique": "T1562.007",
        "tables": ["AzureActivity"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "firewallRules with 0.0.0.0 / 255.255.255.255",
        "entities": "Account (Caller), IP (CallerIpAddress), AzureResource",
        "description": "Firewall rule that exposes the Flexible Server to the whole Internet, removing network isolation.",
        "kql": r'''AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue contains "flexibleservers/firewallrules/write"
| extend P = parse_json(Properties)
| where tostring(P.startIpAddress) == "0.0.0.0" or tostring(P.endIpAddress) == "255.255.255.255"''',
        "response_level": "R3",
        "response_text": "Remove the rule, restore the approved ranges and review connections received during the exposure.",
        "fp_notes": "The 'Allow public access from Azure services' rule uses 0.0.0.0; validate intent.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "PG", "id": "PG-06",
        "title": "Auditing/logging disabled (pgaudit, log_connections)",
        "mitre_tactic": "Defense Evasion", "mitre_technique": "T1562",
        "tables": ["AzureActivity"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "configurations/write that turns off logging/pgaudit",
        "entities": "Account (Caller), AzureResource",
        "description": "Server parameter changes that disable pgaudit or connection logging, reducing security visibility (anti-forensics).",
        "kql": r'''AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue contains "flexibleservers/configurations/write"
| extend Cfg = tostring(parse_json(Properties).configurationName),
         Val = tostring(parse_json(Properties).value)
| where Cfg in ("pgaudit.log","log_connections","log_disconnections","log_retention_days")
    or Val in ("off","none")''',
        "response_level": "R2",
        "response_text": "Revert the parameter to the approved secure config and find out why it was disabled and what happened during the log-less window.",
        "fp_notes": "Legit performance tuning. Require approval for audit parameters.",
        "validation_note": "Validated (harness). parse_json(Properties).configurationName confirmed.",
    },
])

# ---------------------------------------------------------------------------
# 7) Azure Cache for Redis (Basic / Standard / Premium)
# ---------------------------------------------------------------------------
CASES.extend([
    {
        "source": "RED", "id": "RED-01",
        "title": "Redis client connected from an external IP (Premium)",
        "mitre_tactic": "Valid Accounts", "mitre_technique": "T1078",
        "tables": ["ACRConnectedClientList"],
        "severity": "Medium", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "ClientIp outside corporate ranges",
        "entities": "IP (ClientIp), AzureResource (CacheName)",
        "description": "Clients connected to the cache from non-corporate addresses: possible unauthorized access or public exposure of the instance.",
        "kql": r'''let Allow = dynamic(["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"]);
ACRConnectedClientList
| where TimeGenerated > ago(1h)
| where isnotempty(ClientIp) and ipv4_is_in_any_range(ClientIp, Allow) == false
| summarize Conns = sum(ClientCount), Caches = make_set(CacheName, 5) by ClientIp''',
        "response_level": "R1",
        "response_text": "Geolocate the IP; if it's illicit, restrict access with firewall/private endpoint and rotate the Redis access key.",
        "fp_notes": "Only Premium with VNet emits this table. Add legit service CIDRs to Allow.",
        "validation_note": "Validated (harness). Redis doesn't log at command level.",
    },
    {
        "source": "RED", "id": "RED-02",
        "title": "Spike of distinct clients per cache (abuse / scanning)",
        "mitre_tactic": "Impact", "mitre_technique": "T1499",
        "tables": ["ACRConnectedClientList"],
        "severity": "Medium", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "> 40 distinct client IPs against one cache",
        "entities": "AzureResource (CacheName)",
        "description": "An anomalous number of distinct clients connecting can mean scanning, abuse or a botnet using the cache.",
        "kql": r'''ACRConnectedClientList
| where TimeGenerated > ago(1h)
| summarize DistinctClients = dcount(ClientIp) by CacheName
| where DistinctClients > 40''',
        "response_level": "R1",
        "response_text": "Review where the clients come from; if unexpected, apply the firewall and review connection metrics (RED-05).",
        "fp_notes": "Apps with many instances/pods generate many IPs. Tune the threshold to the real deployment size.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "RED", "id": "RED-03",
        "title": "Redis access key regeneration",
        "mitre_tactic": "Credential Access", "mitre_technique": "T1552",
        "tables": ["AzureActivity"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "regenerateKey",
        "entities": "Account (Caller), IP (CallerIpAddress), AzureResource",
        "description": "Regenerating the access key can be used to hijack access or cause a denial of service for legit apps.",
        "kql": r'''AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue contains "regeneratekey"''',
        "response_level": "R2",
        "response_text": "Check against approved operations; if not approved, find out who got the new key and restore access for the affected apps.",
        "fp_notes": "Planned key rotation. Correlate with known rotation processes.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "RED", "id": "RED-04",
        "title": "Non-SSL port enabled on Redis (evasion)",
        "mitre_tactic": "Defense Evasion", "mitre_technique": "T1562",
        "tables": ["AzureActivity"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "write with enableNonSslPort = true",
        "entities": "Account (Caller), AzureResource",
        "description": "Enabling the non-TLS port (6379) exposes Redis traffic in clear text, making data and credential sniffing easy.",
        "kql": r'''AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue contains "cache/redis/write"
| extend P = parse_json(Properties)
| where tostring(P.enableNonSslPort) =~ "true"''',
        "response_level": "R2",
        "response_text": "Disable the non-SSL port right away and check whether there were clear-text connections during the exposure window.",
        "fp_notes": "Rarely legit. Treat it almost always as a hardening drift.",
        "validation_note": "Validated (harness). parse_json(Properties).enableNonSslPort confirmed.",
    },
    {
        "source": "RED", "id": "RED-05",
        "title": "Spike of concurrent connections (DoS / abuse)",
        "mitre_tactic": "Impact", "mitre_technique": "T1499",
        "tables": ["AzureMetrics"],
        "severity": "Medium", "frequency": "15 minutes", "lookback": "15 minutes",
        "threshold": "max connectedclients > 1000",
        "entities": "AzureResource (Resource)",
        "description": "A very high max of concurrent connections can mean resource exhaustion, a connection leak or a denial-of-service attack.",
        "kql": r'''AzureMetrics
| where TimeGenerated > ago(1h)
| where MetricName == "connectedclients"
| summarize MaxConns = max(Maximum) by Resource
| where MaxConns > 1000''',
        "response_level": "R1",
        "response_text": "Correlate with RED-02; if it's abuse, apply limits/firewall, and scale capacity if it's legit load.",
        "fp_notes": "Legit traffic spikes. Tune the threshold to your SKU's limit.",
        "validation_note": "Validated (harness). Avoided the real() cast over case().",
    },
    {
        "source": "RED", "id": "RED-06",
        "title": "Destructive / import-export operations on the cache",
        "mitre_tactic": "Impact", "mitre_technique": "T1485",
        "tables": ["AzureActivity"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "export/import/delete/forceReboot",
        "entities": "Account (Caller), AzureResource",
        "description": "Export (possible dataset exfiltration), import (tampering), delete or forceReboot (destruction/availability) on the Redis instance.",
        "kql": r'''AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue contains "redis/export" or OperationNameValue contains "redis/import"
    or OperationNameValue contains "redis/delete" or OperationNameValue contains "forcereboot"''',
        "response_level": "R3",
        "response_text": "Check against approved operations; if not approved, disable the actor, and for exports review the destination storage for dumped data.",
        "fp_notes": "Planned maintenance. Correlate with authorized change windows.",
        "validation_note": "Validated (harness).",
    },
])

# ---------------------------------------------------------------------------
# 8) Blob Storage / ADLS Gen2 / Change Feed
# ---------------------------------------------------------------------------
CASES.extend([
    {
        "source": "BLOB", "id": "BLOB-01",
        "title": "Mass blob download (exfiltration)",
        "mitre_tactic": "Exfiltration", "mitre_technique": "T1530",
        "tables": ["StorageBlobLogs"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "> 1 GB downloaded or > 1000 GetBlob per actor/IP",
        "entities": "IP (CallerIpAddress), Account (RequesterObjectId), AzureResource (AccountName)",
        "description": "An actor/IP downloading a volume or number of objects way above normal: the pattern of a container dump.",
        "kql": r'''StorageBlobLogs
| where TimeGenerated > ago(1h)
| where OperationName == "GetBlob"
| summarize TotalBytes = sum(ResponseBodySize), Ops = count()
    by CallerIpAddress, RequesterObjectId, AccountName
| where TotalBytes > 1000000000 or Ops > 1000''',
        "response_level": "R2",
        "response_text": "Correlate with the actor's pattern; if it's exfiltration, revoke the token/SAS, firewall the IP and review the objects accessed.",
        "fp_notes": "Legit large-volume backups/replication. Exclude known service identities.",
        "validation_note": "Validated (harness). StatusCode is a string.",
    },
    {
        "source": "BLOB", "id": "BLOB-02",
        "title": "Successful anonymous blob access (public exposure)",
        "mitre_tactic": "Initial Access", "mitre_technique": "T1190",
        "tables": ["StorageBlobLogs"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "AuthenticationType Anonymous with a 2xx response",
        "entities": "IP (CallerIpAddress), AzureResource (AccountName)",
        "description": "Successful anonymous access means public containers: data leakage or an initial-access surface.",
        "kql": r'''StorageBlobLogs
| where TimeGenerated > ago(1h)
| where AuthenticationType == "Anonymous"
| where StatusCode startswith "2"
| summarize Ops = count(), Objects = make_set(ObjectKey, 10) by CallerIpAddress, AccountName''',
        "response_level": "R2",
        "response_text": "Disable public access on the container/account, review which objects were served and assess the impact of the exposed data.",
        "fp_notes": "Legitimately public static sites/CDN. Exclude those specific accounts/containers.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "BLOB", "id": "BLOB-03",
        "title": "SAS access from an external IP",
        "mitre_tactic": "Exfiltration", "mitre_technique": "T1567",
        "tables": ["StorageBlobLogs"],
        "severity": "Medium", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "AuthenticationType SAS from a non-corporate IP",
        "entities": "IP (CallerIpAddress), AzureResource (AccountName)",
        "description": "SAS tokens used from external addresses: possibly a leaked token used outside the corporate network.",
        "kql": r'''let Allow = dynamic(["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"]);
StorageBlobLogs
| where TimeGenerated > ago(1h)
| where AuthenticationType == "SAS"
| where isnotempty(CallerIpAddress) and ipv4_is_in_any_range(CallerIpAddress, Allow) == false
| summarize Ops = count() by CallerIpAddress, AccountName''',
        "response_level": "R2",
        "response_text": "If the SAS wasn't meant for external use, revoke it (rotate the signing key) and apply SAS policies with IP restrictions.",
        "fp_notes": "Legit external partners/services using SAS. Keep an allowlist of their IPs.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "BLOB", "id": "BLOB-04",
        "title": "Mass deletion of blobs/containers (destruction)",
        "mitre_tactic": "Impact", "mitre_technique": "T1485",
        "tables": ["StorageBlobLogs"],
        "severity": "High", "frequency": "15 minutes", "lookback": "15 minutes",
        "threshold": ">= 50 DeleteBlob/DeleteContainer per actor/IP",
        "entities": "IP (CallerIpAddress), Account (RequesterObjectId), AzureResource",
        "description": "Mass deletion of objects or containers: data destruction, ransomware or evidence wiping.",
        "kql": r'''StorageBlobLogs
| where TimeGenerated > ago(1h)
| where OperationName in ("DeleteBlob","DeleteContainer")
| summarize Deletes = count(), Objects = dcount(ObjectKey)
    by CallerIpAddress, RequesterObjectId, AccountName
| where Deletes >= 50''',
        "response_level": "R4",
        "response_text": "Preserve evidence, restore from soft-delete/versioning/backup, disable the actor and open an IR ticket for data destruction.",
        "fp_notes": "Legit cleanup/retention jobs. Exclude known lifecycle-management identities.",
        "validation_note": "Validated (harness).",
    },
    {
        "source": "BLOB", "id": "BLOB-05",
        "title": "Executable/webshell upload (malware staging)",
        "mitre_tactic": "Persistence", "mitre_technique": "T1608 / T1105",
        "tables": ["StorageBlobLogs"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "PutBlob of executable extensions (exe, ps1, aspx, jsp...)",
        "entities": "IP (CallerIpAddress), Account (RequesterObjectId), AzureResource",
        "description": "Uploading binaries/scripts/webshells to storage, used to stage malware or serve payloads.",
        "kql": r'''StorageBlobLogs
| where TimeGenerated > ago(1h)
| where OperationName in ("PutBlob","PutBlockList")
| extend Ext = tolower(extract(@'\.([a-z0-9]{2,5})$', 1, tolower(ObjectKey)))
| where Ext in ("exe","dll","ps1","aspx","jsp","php","sh","bat","cmd","scr","jar")
| summarize Ops = count(), Files = make_set(ObjectKey, 10)
    by CallerIpAddress, RequesterObjectId, AccountName''',
        "response_level": "R2",
        "response_text": "Review the uploaded files; if malicious, quarantine them, identify the identity/IP and check whether they were served/executed.",
        "fp_notes": "Deployment pipelines uploading artifacts (jar, dll). Exclude known artifact containers.",
        "validation_note": "Validated (harness). Extension extract() confirmed.",
    },
    {
        "source": "BLOB", "id": "BLOB-06",
        "title": "Sensitive storage control-plane changes",
        "mitre_tactic": "Credential Access", "mitre_technique": "T1552",
        "tables": ["AzureActivity"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": "regenerateKey / listKeys / networkRuleSet / storageAccounts write",
        "entities": "Account (Caller), IP (CallerIpAddress), AzureResource",
        "description": "listKeys/regenerateKey expose or rotate account keys; networkRuleSet changes can open the storage firewall.",
        "kql": r'''AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue contains "storageaccounts/regeneratekey"
    or OperationNameValue contains "storageaccounts/listkeys"
    or OperationNameValue contains "networkruleset"
    or OperationNameValue contains "storageaccounts/write"''',
        "response_level": "R2",
        "response_text": "Check against approved operations; if it's an unauthorized listKeys, assume the key is compromised, rotate it and move to AAD/Managed Identity access.",
        "fp_notes": "listKeys is frequent in ARM/Terraform deployments. Filter out automation SPNs.",
        "validation_note": "Validated (harness).",
    },
])

# ---------------------------------------------------------------------------
# 9) Dataverse (Dynamics 365) — VALIDATED AGAINST REAL DATA
# ---------------------------------------------------------------------------
CASES.extend([
    {
        "source": "DV", "id": "DV-01",
        "title": "Bulk record export / read (exfiltration)",
        "mitre_tactic": "Exfiltration", "mitre_technique": "T1567",
        "tables": ["DataverseActivity"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 day",
        "threshold": "Export / RetrieveMultiple activity per user",
        "entities": "Account (UserId/UserUpn), IP (ClientIp)",
        "description": "Users running export operations or bulk reads (RetrieveMultiple) on entities: a CRM data extraction pattern.",
        "kql": r'''DataverseActivity
| where TimeGenerated > ago(1d)
| where Message contains "Export" or Message contains "RetrieveMultiple"
| summarize Events = count(), Entities = make_set(EntityName, 20) by UserId, UserUpn, ClientIp
| where Events >= 1
| project UserId, UserUpn, ClientIp, Events, Entities''',
        "response_level": "R2",
        "response_text": "Correlate with the user's role and usual pattern; if it's exfiltration, revoke the session and review the exported entities.",
        "fp_notes": "Legit reports/integrations use RetrieveMultiple. Raise the Events threshold to the real volume and exclude integration service accounts.",
        "validation_note": "Validated against REAL DATA (DataverseActivity). The verb is in Message.",
    },
    {
        "source": "DV", "id": "DV-02",
        "title": "User operating from multiple IPs (compromised account / impossible travel)",
        "mitre_tactic": "Valid Accounts", "mitre_technique": "T1078",
        "tables": ["DataverseActivity"],
        "severity": "Medium", "frequency": "1 hour", "lookback": "1 day",
        "threshold": ">= 3 distinct IPs per user",
        "entities": "Account (UserId/UserUpn), IP",
        "description": "The same user operating from several IPs in a short time can mean shared/compromised credentials or impossible travel.",
        "kql": r'''DataverseActivity
| where TimeGenerated > ago(1d)
| where isnotempty(ClientIp)
| summarize IPs = dcount(ClientIp), IpSet = make_set(ClientIp, 50) by UserId, UserUpn
| where IPs >= 3
| project UserId, UserUpn, IPs, IpSet''',
        "response_level": "R1",
        "response_text": "Geolocate the IPs; if there's impossible travel, force MFA re-authentication and review the suspicious session's activity.",
        "fp_notes": "Mobile/VPN users with changing IPs. Correlate with geolocation before escalating.",
        "validation_note": "Validated against REAL DATA (DataverseActivity).",
    },
    {
        "source": "DV", "id": "DV-03",
        "title": "Anomalous volume of modify/delete operations (impact)",
        "mitre_tactic": "Impact", "mitre_technique": "T1485 / T1565",
        "tables": ["DataverseActivity"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": ">= 50 write/delete operations per user",
        "entities": "Account (UserId/UserUpn), IP (ClientIp)",
        "description": "Burst of BulkDelete/Delete/Update/SetState/Upsert by one user: a sign of mass tampering or destruction of business data.",
        "kql": r'''DataverseActivity
| where TimeGenerated > ago(1h)
| where Message in ("BulkDelete","Delete","Update","SetState","Upsert")
| summarize Ops = count(), OpTypes = make_set(Message, 10), Entities = make_set(EntityName, 20)
    by UserId, UserUpn, ClientIp
| where Ops >= 50
| project UserId, UserUpn, ClientIp, Ops, OpTypes, Entities''',
        "response_level": "R4",
        "response_text": "Preserve evidence, assess restoring the affected records, disable the account if it's destruction and open an IR ticket.",
        "fp_notes": "Legit data loads/migrations. Exclude integration/ETL accounts and tune the threshold.",
        "validation_note": "Validated against REAL DATA (DataverseActivity).",
    },
    {
        "source": "DV", "id": "DV-04",
        "title": "systemuser provisioning + role/team changes (escalation/persistence)",
        "mitre_tactic": "Escalation / Persistence", "mitre_technique": "T1098 / T1136",
        "tables": ["DataverseActivity"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 day",
        "threshold": "Create/Associate/Disassociate on systemuser",
        "entities": "Account (UserId/UserUpn), IP (ClientIp)",
        "description": "New system users and role/team membership changes (Associate/Disassociate) on systemuser: privilege escalation and persistence in Dataverse.",
        "kql": r'''DataverseActivity
| where TimeGenerated > ago(1d)
| where EntityName == "systemuser" and Message in ("Create","Associate","Disassociate")
| summarize Changes = count(), Verbs = make_set(Message, 10) by UserId, UserUpn, ClientIp
| where Changes >= 1
| project UserId, UserUpn, ClientIp, Changes, Verbs''',
        "response_level": "R3",
        "response_text": "Check against access management; if not authorized, revert the role/team membership and disable the created account.",
        "fp_notes": "Legit user onboarding. Require approval for role/team changes.",
        "validation_note": "Validated against REAL DATA. ADAPTED: uses systemuser + Associate/Disassociate (there were no plugin/workflow events in the real data).",
    },
    {
        "source": "DV", "id": "DV-05",
        "title": "Privilege enumeration / recon (discovery)",
        "mitre_tactic": "Discovery", "mitre_technique": "T1087 / T1069",
        "tables": ["DataverseActivity"],
        "severity": "Medium", "frequency": "1 hour", "lookback": "1 hour",
        "threshold": ">= 50 privilege/metadata enumeration calls",
        "entities": "Account (UserId/UserUpn), IP (ClientIp)",
        "description": "High volume of RetrieveUserPrivileges / RetrieveAllEntities and friends: permission and schema recon ahead of escalation or exfiltration.",
        "kql": r'''DataverseActivity
| where TimeGenerated > ago(1h)
| where Message in ("RetrieveUserPrivileges","RetrieveUsersPrivilegesThroughTeams",
    "RetrieveUserPrivilegeByPrivilegeName","RetrieveAllEntities","RetrieveTotalRecordCount",
    "RetrieveAllOptionSets")
| summarize Recon = count(), Verbs = make_set(Message, 10), Ents = make_set(EntityName, 10)
    by UserId, UserUpn, ClientIp
| where Recon >= 50
| project UserId, UserUpn, ClientIp, Recon, Verbs, Ents''',
        "response_level": "R1",
        "response_text": "Correlate with UEBA; if the pattern looks like recon by an unusual actor, escalate to R2 and watch for follow-up write/export actions.",
        "fp_notes": "The D365 client makes these calls routinely on load; set the threshold above the normal per-user volume.",
        "validation_note": "Validated against REAL DATA. ADAPTED from plugin persistence (0 events) to privilege enumeration, which does exist in the data.",
    },
    {
        "source": "DV", "id": "DV-06",
        "title": "Sensitive activity by privileged (Admin) accounts",
        "mitre_tactic": "Valid Accounts", "mitre_technique": "T1078.004",
        "tables": ["DataverseActivity"],
        "severity": "High", "frequency": "1 hour", "lookback": "1 day",
        "threshold": "Sensitive operations run by UserType Admin",
        "entities": "Account (UserId/UserUpn), IP (ClientIp)",
        "description": "Accounts with UserType Admin running sensitive operations (BulkDelete, component export, user creation/changes, SetState): privileged account abuse.",
        "kql": r'''DataverseActivity
| where TimeGenerated > ago(1d)
| where UserType == "Admin"
| where Message in ("BulkDelete","ExportComponentVersionFile","Create","Associate",
    "Disassociate","SetState","Update")
| summarize AdminOps = count(), Verbs = make_set(Message, 10), Ents = make_set(EntityName, 10)
    by UserId, UserUpn, ClientIp
| where AdminOps >= 1
| project UserId, UserUpn, ClientIp, AdminOps, Verbs, Ents''',
        "response_level": "R2",
        "response_text": "Verify the admin action is expected; if not, revoke the session, review the scope of the change and apply just-in-time access to privileged accounts.",
        "fp_notes": "Admins do these things legitimately. Raise the threshold and/or restrict to specific sensitive entities to cut noise.",
        "validation_note": "Validated against REAL DATA. ADAPTED to sensitive UserType=Admin activity (the data had no genuine role changes).",
    },
])

# ---------------------------------------------------------------------------
# Implementation notes (rendered at the end of the report)
# ---------------------------------------------------------------------------
IMPLEMENTATION_NOTES = [
    ("Turn on the connectors / Diagnostic Settings",
     "Except for sources you already ingest, each one needs its data connector or the resource's Diagnostic Settings pointed at your Sentinel workspace. I recommend governing this with Azure Policy (DeployIfNotExists) to force log shipping on every instance, current and future."),
    ("Collection mode: resource-specific vs AzureDiagnostics",
     "Many resources let you choose between dedicated tables (resource-specific, e.g. StorageBlobLogs, ADXCommand) and the generic AzureDiagnostics table. The KQL in this report assumes dedicated tables where they exist and AzureDiagnostics for PostgreSQL. IMPORTANT: after enabling each connector, re-check the exact column names in your workspace, because they change between the two modes."),
    ("KQL validation status",
     "All 54 KQL queries ran in the Sentinel data lake KQL engine. Dataverse (DV-01..06) was validated against REAL data already ingested. The other 8 sources were validated with a schema-accurate harness mirroring the real Azure Monitor tables (it checks syntax, column names, operators, JSON parsing and detection logic). When you turn on each connector, run each query against real data to calibrate thresholds."),
    ("Must-do customizations before deploying",
     "Replace the RFC1918 allowlist ranges with your real corporate CIDRs; change 'contoso.com' (AIR-06) to your real domain; change 'corpstorage.blob.core.windows.net' (ADX-01) to the FQDN of your approved storage; fill in the CI/CD SPN allowlists (ADF-02, SYN-06). Numeric thresholds are starting points: tune them with 1-2 weeks of baseline per resource."),
    ("UEBA and baselines",
     "Turn on UEBA in Sentinel to enrich Account/IP and unlock the R1 responses (impossible travel, peer group, first time an actor/resource is seen). Some rules (ADX-04) already include a dynamic baseline; the rest benefit from watchlists of approved actors and IPs."),
    ("Known observability limits",
     "Redis doesn't log at command level: visibility is limited to ACRConnectedClientList (Premium with VNet only), metrics and control plane. ADX/ADXQuery don't include the client IP (pivot on Principal/User). SynapseRbacOperations/GatewayApiRequests don't expose the IP either. Keep it in mind when mapping entities and designing triage."),
    ("Recommended quick wins",
     "Start with Dataverse (DV-01..06 are ready to go if it's already ingested), Blob Storage and PostgreSQL Flexible Server: they cover the most exfiltration/impact surface for the least enablement effort. ADF/Airflow/Synapse/ADX add coverage of the analytics pipeline and the control plane."),
    ("Entity mapping and automation (SOAR)",
     "Map the Account, IP, AzureResource and CloudApplication entities in every rule so the R2/R3 responses can be automated with Playbooks (Logic Apps): revoke session (AAD), disable account/SPN, block IP on the firewall, rotate key/SAS, pause pipeline/trigger or isolate the resource."),
    ("Deployment artifacts (not included here)",
     "The original project also exported the rules as an ARM template, per-rule YAML (Sentinel Repositories / Content Hub format) and a CSV summary. Those exports aren't part of this repo: use the KQL in each card to create the Scheduled rules in your own workspace."),
    ("How to deploy in your environment",
     "Portal: Microsoft Sentinel > Analytics > Create > Scheduled query rule, paste the KQL from the card and use the suggested frequency/lookback/threshold. Map entities (Account, IP, AzureResource). For CI/CD, keep the rules as YAML in a repo connected through Sentinel Repositories."),
    ("Parameters for your rules",
     "queryFrequency = proposed frequency; queryPeriod = the query's real window (ago()); triggerOperator=GreaterThan and triggerThreshold=0 because the threshold is already baked into the KQL (where ... >= N). Severity: Sentinel Scheduled rules only support High/Medium/Low, so 'Critical' maps to High (keep the Critical label in the title and description). createIncident=true; incident grouping off by default (adjustable)."),
    ("Before you enable: checklist",
     "Set workspaceName to your own; confirm every connector is ingesting and re-check column names (resource-specific vs AzureDiagnostics), since they affect both the 'query' and the 'entityMappings'; calibrate thresholds with 1-2 weeks of baseline; fill in allowlists and domains. Deploy rules disabled first and enable them after tuning."),
]


# ---------------------------------------------------------------------------
# KQL syntax highlighting (injected into the report <script>).
# Raw string: keeps regex backslashes and avoids doubling braces.
# ---------------------------------------------------------------------------
HIGHLIGHT_JS = r'''
function hlKQL(txt) {
  var KW = {"let":1,"where":1,"summarize":1,"project":1,"project-away":1,"project-rename":1,
    "extend":1,"by":1,"order":1,"sort":1,"take":1,"top":1,"limit":1,"distinct":1,"join":1,
    "union":1,"on":1,"render":1,"mv-expand":1,"mvexpand":1,"parse":1,"evaluate":1,"count":1,
    "and":1,"or":1,"not":1,"in":1,"has":1,"has_any":1,"has_all":1,"contains":1,"contains_cs":1,
    "startswith":1,"endswith":1,"between":1,"asc":1,"desc":1,"kind":1,"step":1,"range":1,
    "print":1,"datatable":1};
  var FN = {"ago":1,"now":1,"bin":1,"floor":1,"make_set":1,"make_list":1,"make_bag":1,"dcount":1,
    "dcountif":1,"countif":1,"sum":1,"sumif":1,"avg":1,"min":1,"max":1,"percentile":1,"arg_max":1,
    "arg_min":1,"strcat":1,"strlen":1,"substring":1,"split":1,"replace":1,"tolower":1,"toupper":1,
    "tostring":1,"toint":1,"tolong":1,"todouble":1,"toreal":1,"todatetime":1,"totimespan":1,
    "extract":1,"extract_all":1,"parse_json":1,"iff":1,"iif":1,"case":1,"coalesce":1,"isnotempty":1,
    "isempty":1,"isnull":1,"isnotnull":1,"array_length":1,"set_has_element":1,"ipv4_is_in_range":1,
    "ipv4_is_in_any_range":1,"ipv4_is_private":1,"hourofday":1,"dayofweek":1,"startofday":1,
    "format_datetime":1,"datetime_diff":1,"column_ifexists":1,"dynamic":1,"pack":1,"pack_array":1};
  function esc(s) { return s.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;"); }
  var RE = /(\/\/[^\n]*)|(@?"(?:[^"\\]|\\.)*")|(@?'(?:[^'\\]|\\.)*')|(\b\d+(?:\.\d+)?(?:ms|[smhd])\b)|(\b\d+(?:\.\d+)?\b)|([A-Za-z_][A-Za-z0-9_]*)|(\|)/g;
  var out = "", last = 0, m;
  while ((m = RE.exec(txt)) !== null) {
    out += esc(txt.slice(last, m.index));
    last = RE.lastIndex;
    if (m[1]) { out += '<span class="t-com">' + esc(m[1]) + '</span>'; }
    else if (m[2] || m[3]) { out += '<span class="t-str">' + esc(m[2] || m[3]) + '</span>'; }
    else if (m[4] || m[5]) { out += '<span class="t-num">' + esc(m[4] || m[5]) + '</span>'; }
    else if (m[6]) {
      var w = m[6], lw = w.toLowerCase();
      var after = /^\s*\(/.test(txt.slice(RE.lastIndex));
      if (KW[lw]) { out += '<span class="t-kw">' + esc(w) + '</span>'; }
      else if (FN[lw] || after) { out += '<span class="t-fn">' + esc(w) + '</span>'; }
      else { out += esc(w); }
    }
    else if (m[7]) { out += '<span class="t-op">|</span>'; }
  }
  out += esc(txt.slice(last));
  return out;
}
function highlightAll() {
  var nodes = document.querySelectorAll('pre.kql code');
  for (var i = 0; i < nodes.length; i++) {
    var el = nodes[i];
    if (el.getAttribute('data-raw') === null) { el.setAttribute('data-raw', el.textContent); }
    el.innerHTML = hlKQL(el.getAttribute('data-raw'));
  }
}
'''


# ---------------------------------------------------------------------------
# Render HTML
# ---------------------------------------------------------------------------
def esc(s):
    return html.escape(str(s), quote=True)


SEV_CLASS = {
    "Critical": "sev-critical",
    "High": "sev-high",
    "Medium": "sev-medium",
    "Low": "sev-low",
}
RESP_CLASS = {"R1": "r1", "R2": "r2", "R3": "r3", "R4": "r4"}


def render_card(c):
    sev_cls = SEV_CLASS.get(c["severity"], "sev-medium")
    resp_cls = RESP_CLASS.get(c["response_level"], "r1")
    tables = ", ".join(c["tables"])
    real = "real" in c["validation_note"].lower() and "real data" in c["validation_note"].lower()
    val_badge = "badge-real" if real else "badge-sim"
    val_label = "Validated (real data)" if real else "Validated (simulated)"
    return f'''
    <div class="card" data-source="{esc(c['source'])}" data-sev="{esc(c['severity'])}"
         data-resp="{esc(c['response_level'])}"
         data-text="{esc((c['id'] + ' ' + c['title'] + ' ' + c['mitre_technique'] + ' ' + tables).lower())}">
      <div class="card-head" onclick="toggleCard(this)">
        <div class="card-head-left">
          <span class="cid">{esc(c['id'])}</span>
          <span class="ctitle">{esc(c['title'])}</span>
        </div>
        <div class="card-head-right">
          <span class="chip {sev_cls}">{esc(c['severity'])}</span>
          <span class="chip {resp_cls}">{esc(c['response_level'])}</span>
          <span class="chevron">▾</span>
        </div>
      </div>
      <div class="card-body">
        <div class="meta-grid">
          <div><span class="k">MITRE tactic</span><span class="v">{esc(c['mitre_tactic'])}</span></div>
          <div><span class="k">Technique</span><span class="v">{esc(c['mitre_technique'])}</span></div>
          <div><span class="k">Rule frequency</span><span class="v">{esc(c['frequency'])}</span></div>
          <div><span class="k">Look-back</span><span class="v">{esc(c['lookback'])}</span></div>
          <div><span class="k">Threshold</span><span class="v">{esc(c['threshold'])}</span></div>
          <div><span class="k">Entities</span><span class="v">{esc(c['entities'])}</span></div>
          <div class="wide"><span class="k">Tables</span><span class="v mono">{esc(tables)}</span></div>
        </div>
        <p class="desc">{esc(c['description'])}</p>
        <div class="kql-block">
          <div class="kql-head">
            <span>KQL</span>
            <button class="copy-btn" onclick="copyKql(this)">Copy</button>
          </div>
          <pre class="kql"><code>{esc(c['kql'])}</code></pre>
        </div>
        <div class="resp-box {resp_cls}-box">
          <span class="resp-label">Response {esc(c['response_level'])}</span>
          <p>{esc(c['response_text'])}</p>
        </div>
        <div class="fp"><strong>False positives:</strong> {esc(c['fp_notes'])}</div>
        <div class="val {val_badge}">{esc(val_label)} — {esc(c['validation_note'])}</div>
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
        <span class="count-pill">{len(cases)} cases</span>
      </div>
      <div class="source-meta">
        <div><span class="k">Connector / ingestion</span><span class="v">{esc(meta['connector'])}</span></div>
        <div><span class="k">Tables</span><span class="v mono">{esc(', '.join(meta['tables']))}</span></div>
        <div><span class="k">Note</span><span class="v">{esc(meta['note'])}</span></div>
      </div>
      {cards}
    </section>'''


def render_toc():
    rows = []
    for code, meta in SOURCES.items():
        n = len([c for c in CASES if c["source"] == code])
        rows.append(
            f'<a class="toc-item" href="#src-{esc(code)}"><span class="toc-code">{esc(code)}</span>'
            f'<span class="toc-name">{esc(meta["name"])}</span>'
            f'<span class="toc-n">{n}</span></a>'
        )
    return "\n".join(rows)


def render_legend():
    items = "".join(
        f'<div class="legend-row"><span class="chip {RESP_CLASS[k]}">{k}</span>'
        f'<span>{esc(v)}</span></div>'
        for k, v in RESPONSE_LEGEND.items()
    )
    return items


def render_notes():
    out = []
    for title, body in IMPLEMENTATION_NOTES:
        out.append(f'<div class="note"><h3>{esc(title)}</h3><p>{esc(body)}</p></div>')
    return "\n".join(out)


def build_html():
    total = len(CASES)
    n_sources = len(SOURCES)
    sections = "\n".join(render_source_section(code) for code in SOURCES)
    return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sentinel use cases — New data sources ({total} detections)</title>
<style>
:root {{
  --bg: #0b1220; --bg2: #111a2e; --card: #16213e; --card2: #1b2748;
  --txt: #e6ecf5; --muted: #93a3bd; --line: #26324f;
  --accent: #4da3ff; --accent2: #7c5cff;
  --crit: #ff4d6d; --high: #ff8a3d; --med: #ffd23f; --low: #59d99a;
  --r1: #59d99a; --r2: #ffd23f; --r3: #ff8a3d; --r4: #ff4d6d;
}}
* {{ box-sizing: border-box; }}
body {{ margin:0; background:linear-gradient(180deg,#0b1220,#0d1526); color:var(--txt);
  font-family:'Segoe UI',system-ui,-apple-system,Roboto,Arial,sans-serif; line-height:1.5; }}
a {{ color:var(--accent); text-decoration:none; }}
.wrap {{ max-width:1180px; margin:0 auto; padding:24px; }}
header.top {{ background:linear-gradient(120deg,#132244,#1a1440); border:1px solid var(--line);
  border-radius:16px; padding:28px 30px; margin-bottom:22px; }}
header.top h1 {{ margin:0 0 6px; font-size:26px; }}
header.top .sub {{ color:var(--muted); font-size:15px; }}
.badges {{ display:flex; gap:10px; flex-wrap:wrap; margin-top:16px; }}
.badge {{ background:var(--card); border:1px solid var(--line); border-radius:20px;
  padding:6px 14px; font-size:13px; color:var(--txt); }}
.badge b {{ color:var(--accent); }}
.grid2 {{ display:grid; grid-template-columns:1fr 1fr; gap:18px; margin-bottom:22px; }}
.panel {{ background:var(--card); border:1px solid var(--line); border-radius:14px; padding:18px 20px; }}
.panel h2 {{ margin:0 0 12px; font-size:16px; color:var(--accent); }}
.toc-item {{ display:flex; align-items:center; gap:10px; padding:8px 10px; border-radius:9px;
  border:1px solid transparent; }}
.toc-item:hover {{ background:var(--card2); border-color:var(--line); }}
.toc-code {{ font-family:ui-monospace,Consolas,monospace; font-size:12px; background:var(--bg2);
  border:1px solid var(--line); border-radius:6px; padding:2px 7px; color:var(--accent); min-width:46px; text-align:center; }}
.toc-name {{ flex:1; font-size:14px; }}
.toc-n {{ color:var(--muted); font-size:13px; }}
.legend-row {{ display:flex; align-items:flex-start; gap:10px; margin-bottom:9px; font-size:13.5px; color:var(--muted); }}
.legend-row span:last-child {{ padding-top:2px; }}
.controls {{ position:sticky; top:0; z-index:20; background:rgba(11,18,32,.92);
  backdrop-filter:blur(8px); border:1px solid var(--line); border-radius:12px;
  padding:12px 14px; margin-bottom:22px; display:flex; gap:12px; flex-wrap:wrap; align-items:center; }}
.controls input[type=search] {{ flex:1; min-width:220px; background:var(--bg2); border:1px solid var(--line);
  color:var(--txt); border-radius:9px; padding:9px 12px; font-size:14px; }}
.controls select {{ background:var(--bg2); border:1px solid var(--line); color:var(--txt);
  border-radius:9px; padding:9px 10px; font-size:14px; }}
.controls .res {{ color:var(--muted); font-size:13px; margin-left:auto; }}
.source-section {{ margin-bottom:30px; }}
.source-header {{ display:flex; align-items:center; gap:12px; margin:26px 0 6px;
  padding-bottom:8px; border-bottom:2px solid var(--line); }}
.source-header h2 {{ margin:0; font-size:20px; }}
.count-pill {{ background:var(--accent); color:#04101f; font-weight:600; font-size:12px;
  border-radius:20px; padding:3px 11px; }}
.source-meta {{ display:grid; grid-template-columns:1fr; gap:6px; background:var(--card2);
  border:1px solid var(--line); border-radius:11px; padding:12px 15px; margin:10px 0 16px; }}
.source-meta .k {{ color:var(--muted); font-size:12px; display:block; text-transform:uppercase; letter-spacing:.03em; }}
.source-meta .v {{ font-size:13.5px; }}
.card {{ background:var(--card); border:1px solid var(--line); border-radius:13px;
  margin-bottom:12px; overflow:hidden; }}
.card-head {{ display:flex; justify-content:space-between; align-items:center;
  padding:14px 17px; cursor:pointer; gap:12px; }}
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
.chevron {{ color:var(--muted); transition:transform .18s; }}
.card.open .chevron {{ transform:rotate(180deg); }}
.card-body {{ display:none; padding:4px 17px 18px; border-top:1px solid var(--line); }}
.card.open .card-body {{ display:block; }}
.meta-grid {{ display:grid; grid-template-columns:repeat(3,1fr); gap:10px 18px; margin:14px 0; }}
.meta-grid .wide {{ grid-column:1 / -1; }}
.meta-grid .k {{ display:block; color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.03em; }}
.meta-grid .v {{ font-size:13.5px; }}
.mono {{ font-family:ui-monospace,Consolas,monospace; font-size:12.5px; }}
.desc {{ color:#c7d2e6; font-size:14px; margin:6px 0 14px; }}
.kql-block {{ border:1px solid var(--line); border-radius:10px; overflow:hidden; margin-bottom:14px; }}
.kql-head {{ display:flex; justify-content:space-between; align-items:center;
  background:var(--bg2); padding:7px 12px; font-size:12px; color:var(--muted); }}
.copy-btn {{ background:var(--accent); color:#04101f; border:none; border-radius:6px;
  padding:4px 12px; font-size:12px; font-weight:600; cursor:pointer; }}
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
    <h1>Detection use cases — New data sources for Microsoft Sentinel</h1>
    <div class="sub">{total} detections ({n_sources} sources × 6) with validated KQL, rule frequency,
      severity, MITRE ATT&amp;CK, entities and recommended response (R1–R4).</div>
    <div class="badges">
      <span class="badge">Workspace: <b>{esc(WORKSPACE_NAME)}</b></span>
      <span class="badge"><b>{total}</b> detections</span>
      <span class="badge"><b>{n_sources}</b> sources/connectors</span>
      <span class="badge">Dataverse: <b>real data</b></span>
    </div>
  </header>

  <div class="grid2">
    <div class="panel">
      <h2>Sources</h2>
      {render_toc()}
    </div>
    <div class="panel">
      <h2>Response levels</h2>
      {render_legend()}
    </div>
  </div>

  <div class="controls">
    <input type="search" id="search" placeholder="Search by ID, title, MITRE technique or table…"
           oninput="applyFilters()">
    <select id="fSource" onchange="applyFilters()"><option value="">All sources</option>{"".join(f'<option value="{esc(k)}">{esc(k)} — {esc(v["name"])}</option>' for k,v in SOURCES.items())}</select>
    <select id="fSev" onchange="applyFilters()">
      <option value="">Any severity</option><option>Critical</option><option>High</option>
      <option>Medium</option><option>Low</option>
    </select>
    <select id="fResp" onchange="applyFilters()">
      <option value="">Any response</option><option>R1</option><option>R2</option>
      <option>R3</option><option>R4</option>
    </select>
    <span class="res" id="resCount"></span>
  </div>

  {sections}

  <div class="notes-section">
    <div class="source-header"><h2>Implementation notes and recommendations</h2></div>
    {render_notes()}
  </div>

  <footer>
    {total} detections validated in the Sentinel data lake KQL engine ·
    Dataverse against real data; the rest with a schema-accurate harness of the Azure Monitor tables.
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
  var sev = document.getElementById('fSev').value;
  var resp = document.getElementById('fResp').value;
  var cards = document.querySelectorAll('.card');
  var visible = 0;
  cards.forEach(function(c) {{
    var ok = true;
    if (src && c.dataset.source !== src) ok = false;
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
    out_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "detection-use-cases.html")
    html_str = build_html()
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html_str)
    print("OK -> " + out_path)
    print("Total cases:", len(CASES))
    by_src = {}
    for c in CASES:
        by_src[c["source"]] = by_src.get(c["source"], 0) + 1
    print("By source:", by_src)


if __name__ == "__main__":
    main()
