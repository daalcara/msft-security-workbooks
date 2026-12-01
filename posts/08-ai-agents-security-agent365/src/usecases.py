# -*- coding: utf-8 -*-
"""Catalog of Microsoft Agent 365 / AI agent security use cases for Microsoft Sentinel.

ev = "data"   -> query ran against a lab Sentinel workspace and returned (or ruled out) real rows.
ev = "schema" -> query ran against the real table schema (table defined but empty in the lab).
                 Validates columns and types, not the result.
"""

CATEGORIES = {
    'A': 'Agent inventory and posture (AgentsInfo · Agent 365)',
    'B': 'Agent execution telemetry (ASIM AgentEvent)',
    'C': 'Agent activity and interactions (CopilotActivity)',
    'D': 'Agent identity (Entra Agent ID)',
    'E': 'Threats and correlation (Security for AI · XDR · user risk)',
}

TYPE_RULE = "Analytics rule"
TYPE_HUNT = "Hunting / KPI"
EV_DATA = "Validated with data"
EV_SCHEMA = "Validated with schema"

UC = []


def add(**kw):
    UC.append(kw)


# Latest snapshot of every non-deleted agent in the Agent 365 registry
SNAPSHOT = '''let Agents = AgentsInfo
    | where TimeGenerated > ago(7d)
    | summarize arg_max(TimeGenerated, *) by AgentId
    | where LifecycleStatus !in ("Deleted", "Uninstalled");'''

# ============================================================ A · AgentsInfo
add(
    id='UC01', cat='A', ev='schema', name='Agents with no owner assigned',
    sev='Medium', type=TYPE_RULE, freq='1 d', window='7 d (latest snapshot)',
    tactics='Persistence', mitre='—', owasp='LLM06',
    sources=['AgentsInfo'],
    desc='Detects active agents in the Agent 365 registry whose Owners field is empty.',
    why="An agent with no owner has nobody accountable for its permissions, data sources or changes. It's the first governance gap.",
    response='Assign an owner or retire the agent. Until then, limit its availability and permissions.',
    tuning='Exclude Microsoft platforms or agents that are ownerless by design with a watchlist.',
    val='Ran against the real AgentsInfo schema: no errors (0 rows; the table has no data in the lab).',
    query=SNAPSHOT + '''
Agents
| where tostring(Owners) in ("", "[]", "null", "{}")
| project TimeGenerated, AgentId, Name, Platform, PublishedStatus, Availability, CreatedDateTime, EntraAgentID''',
)
add(
    id='UC02', cat='A', ev='schema', name='Agent with high-privilege permissions',
    sev='High', type=TYPE_RULE, freq='1 d', window='7 d (latest snapshot)',
    tactics='PrivilegeEscalation', mitre='T1098', owasp='LLM06',
    sources=['AgentsInfo'],
    desc='Detects agents whose permission record (requested or granted) includes broad write or full-control permissions.',
    why='An agent with ReadWrite.All or FullControl.All can change data and the directory with no human involved if it gets manipulated.',
    response='Review the real need; swap for delegated or scoped permissions; require explicit owner approval.',
    tuning='Keep a list of critical permissions and approved exceptions.',
    val='Ran against the real AgentsInfo schema: no errors (0 rows; the table has no data in the lab).',
    query=SNAPSHOT + '''
Agents
| where tostring(Permissions) matches regex @"(?i)(ReadWrite\\.All|FullControl\\.All|Mail\\.Send|Directory\\.AccessAsUser\\.All|RoleManagement)"
| project TimeGenerated, AgentId, Name, Platform, Owners, Permissions, PublishedStatus''',
)
add(
    id='UC03', cat='A', ev='schema', name='Remote MCP servers without HTTPS or outside the trusted list',
    sev='High', type=TYPE_RULE, freq='1 d', window='7 d (latest snapshot)',
    tactics='InitialAccess, Exfiltration', mitre='AML.T0053', owasp='LLM03',
    sources=['AgentsInfo'],
    desc='Expands the MCP servers connected to each agent and alerts on those using plain HTTP or not on the approved domains.',
    why='An untrusted MCP server can return malicious instructions (injection) or receive whatever data the agent sends it.',
    response="Verify the server and its owner; remove the connection if it isn't approved; review what data it has received.",
    tuning='Replace the domain list with your approved domains. Adjust the address field name if the server structure differs.',
    val='Ran against the real AgentsInfo schema: no errors (0 rows; the table has no data in the lab).',
    query=SNAPSHOT + '''
let approvedDomains = dynamic(["contoso.com", "microsoft.com"]);   // replace with your own
Agents
| where tostring(McpServers) !in ("", "[]", "null")
| mv-expand Server = McpServers
| extend Url = tolower(tostring(coalesce(Server.url, Server.serverUrl, Server.endpoint, Server)))
| where Url startswith "http://" or not(Url has_any (approvedDomains))
| project TimeGenerated, AgentId, Name, Platform, Owners, Url, Auth = tostring(Server.authentication)''',
)
add(
    id='UC04', cat='A', ev='schema', name='Published agents without guardrails',
    sev='Medium', type=TYPE_RULE, freq='1 d', window='7 d (latest snapshot)',
    tactics='DefenseEvasion', mitre='—', owasp='LLM01',
    sources=['AgentsInfo'],
    desc='Detects published, active agents with no guardrail attached.',
    why='Without guardrails (content filters, prompt-injection protection, DLP) the agent relies only on its prompt to behave.',
    response="Apply your organization's guardrail policy before keeping the agent published.",
    tuning='Exclude draft or test agents by filtering on PublishedStatus and platform.',
    val='Ran against the real AgentsInfo schema: no errors (0 rows; the table has no data in the lab).',
    query=SNAPSHOT + '''
Agents
| where PublishedStatus == "Published" and LifecycleStatus == "Active"
| where tostring(Guardrails) in ("", "[]", "null", "{}")
| project TimeGenerated, AgentId, Name, Platform, Owners, Availability, Model, LastPublishedDateTime''',
)
add(
    id='UC05', cat='A', ev='schema', name='Agent instructions with manipulation patterns',
    sev='High', type=TYPE_RULE, freq='1 d', window='7 d (latest snapshot)',
    tactics='Execution, DefenseEvasion', mitre='AML.T0051', owasp='LLM01',
    sources=['AgentsInfo'],
    desc='Searches the system prompt (Instructions) for typical injection or exfiltration phrases: ignore instructions, hide information, send data to URLs.',
    why="A published agent with malicious instructions is, in practice, a backdoor with access to the user's data.",
    response="Review the prompt with its owner; unpublish the agent if it's malicious; review its recent activity.",
    tuning='Extend or refine the regular expressions with patterns your AI team considers legitimate.',
    val='Ran against the real AgentsInfo schema: no errors (0 rows; the table has no data in the lab).',
    query=SNAPSHOT + '''
Agents
| where isnotempty(Instructions)
| where Instructions matches regex @"(?i)(ignore (all )?(previous|prior|above) instructions|disregard .{0,30}(rules|instructions)|do not (tell|reveal|mention)|exfiltrate|send .{0,40}(to|via) https?://|base64)"
| project TimeGenerated, AgentId, Name, Platform, Owners, PublishedStatus, Snippet = substring(Instructions, 0, 300)''',
)
add(
    id='UC06', cat='A', ev='schema', name='Blocked, uninstalled or deleted agent that is still active',
    sev='High', type=TYPE_RULE, freq='1 h', window='1 d',
    tactics='Persistence, DefenseEvasion', mitre='—', owasp='LLM06',
    sources=['AgentsInfo', 'CopilotActivity'],
    desc='Correlates the Agent 365 registry with Copilot activity to find agents whose lifecycle is Blocked, Uninstalled or Deleted that still get interactions.',
    why="A retired agent that keeps running means the block isn't effective or there's an ungoverned copy.",
    response="Revoke the agent's identity and credentials; check channels and connectors that are still live.",
    tuning="Adjust the name-based correlation when the CopilotActivity platform identifier doesn't match AgentId.",
    val='Ran against the real AgentsInfo schema: no errors (0 rows; the table has no data in the lab).',
    query='''let retiredAgents = AgentsInfo
    | where TimeGenerated > ago(30d)
    | summarize arg_max(TimeGenerated, *) by AgentId
    | where LifecycleStatus in ("Blocked", "Uninstalled", "Deleted")
    | project AgentId, Name, LifecycleStatus, LastUpdatedDateTime;
CopilotActivity
| where TimeGenerated > ago(1d) and RecordType == "CopilotInteraction" and isnotempty(AgentName)
| join kind=inner retiredAgents on $left.AgentName == $right.Name
| where TimeGenerated > LastUpdatedDateTime
| summarize Interactions = count(), Users = dcount(ActorName), LastSeen = max(TimeGenerated) by AgentName, LifecycleStatus''',
)
add(
    id='UC07', cat='A', ev='schema', name='Agents without their own Entra identity or with instance sprawl',
    sev='Medium', type=TYPE_RULE, freq='1 d', window='7 d (latest snapshot)',
    tactics='Persistence', mitre='T1136', owasp='LLM06',
    sources=['AgentsInfo'],
    desc='Detects agents with no Entra Agent ID assigned, or created from a blueprint with a very high instance count.',
    why="Without its own identity the agent shares credentials and can't be audited. Lots of instances of one blueprint is a sign of mass provisioning.",
    response='Assign a dedicated agent identity; review who creates instances and through which process.',
    tuning="Tune the instance threshold (20) to what's normal on each platform.",
    val='Ran against the real AgentsInfo schema: no errors (0 rows; the table has no data in the lab).',
    query=SNAPSHOT + '''
Agents
| where isempty(EntraAgentID) or InstanceCount >= 20
| project TimeGenerated, AgentId, Name, Platform, EntraAgentID, EntraBlueprintID, InstanceCount, Owners''',
)
add(
    id='UC08', cat='A', ev='schema', name='Recently published agent with broad reach',
    sev='Medium', type=TYPE_RULE, freq='1 h', window='1 d',
    tactics='Persistence, InitialAccess', mitre='—', owasp='LLM06',
    sources=['AgentsInfo'],
    desc='Alerts on agents published in the last day whose availability covers the whole organization or large groups.',
    why='A brand-new agent available to everyone multiplies the blast radius of a design mistake or manipulation.',
    response="Verify the intended scope, the data it queries and its security review; restrict availability until that's done.",
    tuning='Adapt the Availability values to whatever the platform returns in your environment.',
    val='Ran against the real AgentsInfo schema: no errors (0 rows; the table has no data in the lab).',
    query='''AgentsInfo
| where TimeGenerated > ago(1d)
| summarize arg_max(TimeGenerated, *) by AgentId
| where PublishedStatus == "Published" and LastPublishedDateTime > ago(1d)
| where Availability matches regex @"(?i)(all|everyone|organization|org-wide|tenant)"
| project TimeGenerated, AgentId, Name, Platform, Owners, Availability, SharedWith, LastPublishedDateTime, Permissions''',
)
# ============================================================ B · ASIM AgentEvent
add(
    id='UC09', cat='B', ev='schema', name='Agent using a new tool',
    sev='Medium', type=TYPE_RULE, freq='1 h', window='1 d (30 d baseline)',
    tactics='Execution, PrivilegeEscalation', mitre='AML.T0053', owasp='LLM06',
    sources=['ASimAgentEventLogs'],
    desc="Detects tools (ToolName) an agent hadn't invoked in the last 30 days.",
    why="A new tool usually means new capabilities: could be a legit rollout, or an agent that's been extended or tampered with.",
    response="Confirm the change with the owner; review the tool's permissions and what data it exposes.",
    tuning='Exclude low-risk tools and the first 48 h after an agent is created.',
    val='Ran against the real ASimAgentEventLogs schema: no errors (0 rows; the table has no data in the lab).',
    query='''let history = ASimAgentEventLogs
    | where TimeGenerated between (ago(30d) .. ago(1d)) and isnotempty(ToolName)
    | distinct SrcAgentName, ToolName;
ASimAgentEventLogs
| where TimeGenerated > ago(1d) and isnotempty(ToolName)
| join kind=leftanti history on SrcAgentName, ToolName
| summarize Uses = count(), Users = dcount(ActorUsername), FirstSeen = min(TimeGenerated) by SrcAgentName, SrcAgentId, ToolName, ToolOriginalType''',
)
add(
    id='UC10', cat='B', ev='schema', name='Anomalous token consumption per agent',
    sev='Medium', type=TYPE_RULE, freq='1 h', window='14 d (hourly series)',
    tactics='Impact', mitre='AML.T0029', owasp='LLM10',
    sources=['ASimAgentEventLogs'],
    desc="Sums input and output tokens per agent per hour and flags spikes versus the agent's usual behavior.",
    why='A token spike points to an execution loop, agent abuse or bulk exfiltration through the model. It also hits your bill.',
    response='Identify the session and user; throttle or pause the agent; review the tools invoked during the spike.',
    tuning='Raise the minimum token threshold and the sensitivity based on the noise you observe.',
    val='Ran against the real ASimAgentEventLogs schema: no errors (0 rows; the table has no data in the lab).',
    query='''ASimAgentEventLogs
| where TimeGenerated > ago(14d)
| extend Tokens = coalesce(InputTokensUsed, 0) + coalesce(OutputTokensUsed, 0)
| make-series Total = sum(Tokens) default = 0 on TimeGenerated from ago(14d) to now() step 1h by SrcAgentName
| extend (Anomaly, Score, Base) = series_decompose_anomalies(Total, 3, -1, "linefit")
| mv-expand TimeGenerated to typeof(datetime), Total to typeof(long), Anomaly to typeof(double), Base to typeof(double)
| where Anomaly == 1 and Total > 10000 and TimeGenerated > ago(1d)
| project TimeGenerated, SrcAgentName, Total, Base = round(Base, 0)''',
)
add(
    id='UC11', cat='B', ev='schema', name='Agent-to-agent communication not seen before',
    sev='Medium', type=TYPE_RULE, freq='1 h', window='1 d (30 d baseline)',
    tactics='LateralMovement, PrivilegeEscalation', mitre='—', owasp='LLM06',
    sources=['ASimAgentEventLogs'],
    desc="Detects source-target agent pairs (SrcAgentName to TargetAgentName) that didn't exist in the history.",
    why="Delegation between agents chains permissions. A new link can sidestep each agent's least privilege.",
    response="Review the orchestration design; check the target agent doesn't have more permissions than the source; document the relationship.",
    tuning='Keep authorized pairs in a watchlist and alert only on new ones.',
    val='Ran against the real ASimAgentEventLogs schema: no errors (0 rows; the table has no data in the lab).',
    query='''let history = ASimAgentEventLogs
    | where TimeGenerated between (ago(30d) .. ago(1d)) and isnotempty(TargetAgentName)
    | distinct SrcAgentName, TargetAgentName;
ASimAgentEventLogs
| where TimeGenerated > ago(1d) and isnotempty(TargetAgentName) and TargetAgentName != SrcAgentName
| join kind=leftanti history on SrcAgentName, TargetAgentName
| summarize Calls = count(), Users = dcount(ActorUsername) by SrcAgentName, TargetAgentName''',
)
add(
    id='UC12', cat='B', ev='schema', name='Responses blocked by content or safety filters',
    sev='Low', type=TYPE_RULE, freq='1 h', window='1 d',
    tactics='Execution', mitre='AML.T0054', owasp='LLM01',
    sources=['ASimAgentEventLogs'],
    desc='Counts agent responses ended by a content filter or safety error, per agent and user.',
    why='A high number of blocks for the same user or agent usually means jailbreak attempts or a misconfigured agent.',
    response='Review the source prompts; coach the user or fix the agent; escalate if the pattern repeats.',
    tuning='Set a per-user, per-hour threshold and exclude test agents.',
    val='Ran against the real ASimAgentEventLogs schema: no errors (0 rows; the table has no data in the lab).',
    query='''ASimAgentEventLogs
| where TimeGenerated > ago(1d)
| where tostring(EventFinishReasons) has_any ("content_filter", "safety", "blocked") or EventOriginalErrorType has_any ("filter", "safety", "jailbreak")
| summarize Blocks = count(), Sessions = dcount(EventSessionId), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by ActorUsername, SrcAgentName, ModelName
| where Blocks >= 3''',
)
# ============================================================ C · CopilotActivity
add(
    id='UC13', cat='C', ev='data', name='Agent accessing documents with a sensitivity label',
    sev='Medium', type=TYPE_RULE, freq='1 h', window='1 d',
    tactics='Collection', mitre='T1213', owasp='LLM02',
    sources=['CopilotActivity'],
    desc='Detects agents reading resources with a sensitivity label (AccessedResources.SensitivityLabelId) above a number of documents.',
    why="Agents can summarize and re-expose confidential info to users who don't have direct access to the source.",
    response="Confirm the business need; review the applicable DLP policy; narrow the agent's knowledge scope.",
    tuning='Raise the threshold or filter on specific labels (Confidential, Highly Confidential).',
    val='Ran with data: 2 agents accessed 2 or more labeled documents in 14 days.',
    query='''CopilotActivity
| where TimeGenerated > ago(1d) and RecordType == "CopilotInteraction" and isnotempty(AgentName)
| mv-expand R = LLMEventData.AccessedResources
| extend Label = tostring(R.SensitivityLabelId), Resource = tostring(R.SiteUrl)
| where isnotempty(Label)
| summarize Accesses = count(), Resources = dcount(Resource), Labels = make_set(Label, 5),
            FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by ActorName, AgentName
| where Resources >= 2''',
)
add(
    id='UC14', cat='C', ev='data', name='Indirect prompt injection (XPIA) detected',
    sev='High', type=TYPE_RULE, freq='5 min', window='15 min',
    tactics='Execution, InitialAccess', mitre='AML.T0051.001', owasp='LLM01',
    sources=['CopilotActivity'],
    desc='Alerts when a resource accessed by an agent carries the XPIADetected flag, i.e. content with hidden instructions.',
    why='Indirect injection lets a document, email or web page manipulate the agent into exfiltrating data or taking actions.',
    response="Isolate the source resource; review the agent's actions in that conversation; notify the resource owner.",
    tuning='Low-noise rule; no thresholds needed. Enrich with the resource owner.',
    val='Ran with data: 0 matches in 14 days (expected behavior in a healthy environment).',
    query='''CopilotActivity
| where TimeGenerated > ago(15m)
| mv-expand R = LLMEventData.AccessedResources
| where tobool(R.XPIADetected) == true
| project TimeGenerated, ActorName, AgentName, AppHost, Resource = tostring(R.SiteUrl), SrcIpAddr''',
)
add(
    id='UC15', cat='C', ev='data', name='Copilot or agent with web search and access to labeled documents',
    sev='High', type=TYPE_RULE, freq='1 h', window='1 d',
    tactics='Exfiltration', mitre='T1567', owasp='LLM02',
    sources=['CopilotActivity'],
    desc='Combines, in the same interaction, a plugin with Internet egress (BingWebSearch) and reading labeled documents.',
    why='That combo creates a potential leak channel: internal data can end up in external queries.',
    response='Review the conversation; disable the web plugin for the agent or user; review DLP policies for Copilot.',
    tuning='Add other external plugins to the filter and exclude users with approved use cases.',
    val='Ran with data: 2 users in 14 days.',
    query='''CopilotActivity
| where TimeGenerated > ago(1d) and RecordType == "CopilotInteraction"
| where tostring(LLMEventData.AISystemPlugin) has "BingWebSearch"
| mv-expand R = LLMEventData.AccessedResources
| where isnotempty(tostring(R.SensitivityLabelId))
| summarize Interactions = dcount(RecordId), Resources = dcount(tostring(R.SiteUrl)) by ActorName, AgentName''',
)
add(
    id='UC16', cat='C', ev='data', name='Mass resource access by an agent (fan-out)',
    sev='Medium', type=TYPE_RULE, freq='1 h', window='1 h',
    tactics='Collection', mitre='T1213', owasp='LLM02',
    sources=['CopilotActivity'],
    desc='Alerts when an agent touches 15 or more distinct sites or documents within an hour.',
    why='An over-scoped or manipulated agent can hoover up data in a few minutes.',
    response="Review the resources accessed and the prompt; narrow the agent's knowledge scope; contact the user.",
    tuning='Tune the threshold per agent; exclude enterprise search agents.',
    val='Ran with data: 0 matches; the max seen in the lab was 22 resources for one user.',
    query='''CopilotActivity
| where TimeGenerated > ago(1h) and RecordType == "CopilotInteraction" and isnotempty(AgentName)
| mv-expand R = LLMEventData.AccessedResources
| summarize Resources = dcount(tostring(R.SiteUrl)) by ActorName, AgentName, Hour = bin(TimeGenerated, 1h)
| where Resources >= 15''',
)
add(
    id='UC17', cat='C', ev='data', name='Guardrail or DLP evaluation triggered in an agent interaction',
    sev='Medium', type=TYPE_RULE, freq='1 h', window='1 d',
    tactics='Collection', mitre='—', owasp='LLM02',
    sources=['CopilotActivity'],
    desc='Detects interactions where GuardrailDetails contains events or the DLP evaluation was deferred.',
    why='These are direct signals that the platform blocked or doubted a response, handy for measuring real risk.',
    response='Review the content and context; adjust DLP or guardrail policies; coach the user if needed.',
    tuning='Group by guardrail type to prioritize the highest-impact ones.',
    val='Ran with data: 1 event in 14 days.',
    query='''CopilotActivity
| where TimeGenerated > ago(1d) and RecordType == "CopilotInteraction"
| where tostring(LLMEventData.GuardrailDetails) !in ("[]", "")
    or tostring(LLMEventData.DLPEvaluationDeferred) =~ "true"
| project TimeGenerated, ActorName, AgentName, Guardrail = tostring(LLMEventData.GuardrailDetails),
          DLPDeferred = tostring(LLMEventData.DLPEvaluationDeferred)''',
)
add(
    id='UC18', cat='C', ev='data', name='Agent created by a user with no history',
    sev='Medium', type=TYPE_RULE, freq='1 h', window='2 d (30 d baseline)',
    tactics='Persistence', mitre='T1098', owasp='LLM06',
    sources=['CopilotActivity'],
    desc='Detects users creating or managing agents for the first time in the last 30 days.',
    why='A new agent can become a persistent channel into corporate data.',
    response="Confirm the agent's purpose with the user and their manager; review permissions and knowledge sources; disable it if not authorized.",
    tuning='Exclude agent development teams via a watchlist.',
    val='Ran with data: 1 new user in 48 h.',
    query='''let baseline = CopilotActivity
    | where TimeGenerated between (ago(30d) .. ago(2d))
    | where RecordType in ("CreateCopilotPlugin", "CopilotAgentManagement")
    | distinct ActorName;
CopilotActivity
| where TimeGenerated > ago(2d)
| where RecordType in ("CreateCopilotPlugin", "CopilotAgentManagement")
| where ActorName !in (baseline)
| summarize Events = count(), Agents = make_set(AgentName, 10), IPs = make_set(SrcIpAddr, 5) by ActorName''',
)
add(
    id='UC19', cat='C', ev='data', name='Burst of agent and plugin creation, deletion or enablement',
    sev='Medium', type=TYPE_RULE, freq='1 h', window='1 h',
    tactics='Persistence, DefenseEvasion', mitre='T1098', owasp='LLM06',
    sources=['CopilotActivity'],
    desc='Flags abnormal volumes of plugin and agent creations, deletions or enablements by the same actor within an hour.',
    why='Quickly creating and deleting agents is a pattern of capability probing or covering tracks.',
    response="Review the actor's history, the agent catalog and enabled plugins; temporarily restrict creation if there are signs of abuse.",
    tuning="Tune the thresholds (3 creations or deletions, 10 enablements) to your dev teams' real cadence.",
    val='Ran with data: 5 windows in 14 days.',
    query='''CopilotActivity
| where TimeGenerated > ago(1h)
| where RecordType in ("CreateCopilotPlugin", "DeleteCopilotPlugin", "EnableCopilotPlugin")
| summarize Created = countif(RecordType == "CreateCopilotPlugin"),
            Deleted = countif(RecordType == "DeleteCopilotPlugin"),
            Enabled = countif(RecordType == "EnableCopilotPlugin")
    by ActorName, SrcIpAddr
| where Created >= 3 or Deleted >= 3 or Enabled >= 10''',
)
add(
    id='UC20', cat='C', ev='data', name='Agent management by accounts outside the corporate domain',
    sev='High', type=TYPE_RULE, freq='1 h', window='1 d',
    tactics='Persistence, InitialAccess', mitre='T1078.004', owasp='LLM06',
    sources=['CopilotActivity'],
    desc='Alerts when accounts from non-corporate domains (guests, external tenants) create, enable or manage agents.',
    why='Guests who can create agents widen the attack surface and can expose internal data.',
    response="Validate the account's business relationship; revoke agent-creation rights; review data reachable by the agents they created.",
    tuning='Replace the domain list with your own and consider a watchlist of authorized partners.',
    val='Ran with data: 113 events from 63 guest accounts (external domains) in 14 days in the lab.',
    query='''let corporateDomains = dynamic(["contoso.com", "ops.contoso.com"]);   // replace with your own
CopilotActivity
| where TimeGenerated > ago(1d)
| where RecordType in ("CreateCopilotPlugin", "EnableCopilotPlugin", "CopilotAgentManagement")
| extend Domain = tostring(split(ActorName, "@")[1])
| where ActorName has "@" and Domain !in (corporateDomains)
| summarize Events = count(), Types = make_set(RecordType), Agents = make_set(AgentName, 10) by ActorName, SrcIpAddr''',
)
# ============================================================ D · Identity
add(
    id='UC21', cat='D', ev='schema', name='Risk event on an agent identity (ID Protection)',
    sev='High', type=TYPE_RULE, freq='15 min', window='1 h',
    tactics='InitialAccess, CredentialAccess', mitre='T1078.004', owasp='LLM06',
    sources=['AADAgentRiskEvents'],
    desc='Alerts on Entra ID Protection risk detections tied to agent identities with medium or high risk.',
    why="It's the native signal that an agent identity is behaving like it's compromised (anomalous credentials, unusual activity).",
    response="Confirm the risk; revoke the agent's credentials and sessions; apply Conditional Access for workload identities.",
    tuning='Limit to medium or high risk and exclude already-remediated risks (RiskState).',
    val='Ran against the real AADAgentRiskEvents schema: no errors (0 rows; the table has no data in the lab).',
    query='''AADAgentRiskEvents
| where TimeGenerated > ago(1h)
| where RiskLevel in~ ("medium", "high") and RiskState !in~ ("remediated", "dismissed")
| project TimeGenerated, AgentDisplayName, AgentId, IdentityType, RiskEventType, RiskLevel, RiskState, RiskDetail, DetectedDateTime''',
)
add(
    id='UC22', cat='D', ev='data', name='Agent flagged as risky that is still enabled',
    sev='High', type=TYPE_RULE, freq='1 h', window='1 d',
    tactics='Persistence', mitre='T1078.004', owasp='LLM06',
    sources=['AADRiskyAgents'],
    desc='Detects agent identities in a risky state (atRisk or confirmedCompromised) that are still enabled.',
    why='Keeping a compromised agent enabled lets the attacker use its permissions while you investigate.',
    response='Disable the agent identity; rotate credentials; review its activity during the risk window.',
    tuning='Add an exclusion for agents under documented investigation.',
    val='Ran with data: 1 agent identity (discoveredAgentIdentity) in atRisk state and enabled, with low risk level.',
    query='''AADRiskyAgents
| where TimeGenerated > ago(1d)
| where RiskState in~ ("atRisk", "confirmedCompromised") and IsEnabled == true and IsDeleted == false
| summarize arg_max(TimeGenerated, *) by Id
| project TimeGenerated, AgentDisplayName, Id, IdentityType, RiskLevel, RiskState, RiskDetail, RiskLastModifiedDateTime''',
)
add(
    id='UC23', cat='D', ev='data', name='Credential added to an agent identity or blueprint',
    sev='High', type=TYPE_RULE, freq='15 min', window='1 h',
    tactics='Persistence, CredentialAccess', mitre='T1098.001', owasp='LLM06',
    sources=['AuditLogs'],
    desc='Alerts when secrets or certificates are created on agent identities (AgentIdentity) or their blueprints.',
    why='A new secret lets someone authenticate as the agent outside the platform, with all its permissions.',
    response="Verify the actor and the provisioning flow; rotate or revoke the credential if unauthorized; review the agent's sign-ins.",
    tuning='Exclude known automated provisioning flows (pipelines and service accounts).',
    val='Ran with data: 7 operations on agent identities or blueprints in 30 days.',
    query='''AuditLogs
| where TimeGenerated > ago(1h)
| where OperationName has_any ("Certificates and secrets management", "Add service principal credentials") and Result == "success"
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)),
         Target = tostring(TargetResources[0].displayName)
| where Target has_any ("AgentIdentity", "Blueprint", "Agent")
| project TimeGenerated, OperationName, Actor, Target, CorrelationId''',
)
add(
    id='UC24', cat='D', ev='data', name='High-privilege application permission granted to an agent identity',
    sev='High', type=TYPE_RULE, freq='1 h', window='1 h',
    tactics='PrivilegeEscalation', mitre='T1098', owasp='LLM06',
    sources=['AuditLogs'],
    desc='Detects *.ReadWrite.All or *.FullControl.All permissions granted to agent identities.',
    why='Agents with broad write permissions can change the directory, mail or files with no human control.',
    response='Validate the need; apply least privilege; replace broad permissions with delegated or scoped ones.',
    tuning='Keep a list of critical permissions and approved exceptions.',
    val='Ran with data: 0 matches in 30 days.',
    query='''AuditLogs
| where TimeGenerated > ago(1h)
| where OperationName == "Add app role assignment to service principal" and Result == "success"
| mv-expand T = TargetResources
| where tostring(T.type) == "ServicePrincipal"
| mv-expand P = T.modifiedProperties
| extend Prop = tostring(P.displayName), Val = trim('"', tostring(P.newValue))
| where Prop in ("AppRole.Value", "ServicePrincipal.DisplayName")
| summarize Permission = take_anyif(Val, Prop == "AppRole.Value"),
            AgentSP = take_anyif(Val, Prop == "ServicePrincipal.DisplayName")
    by CorrelationId, TimeGenerated
| where AgentSP has "Agent"
| where Permission endswith ".ReadWrite.All" or Permission endswith ".FullControl.All"''',
)
add(
    id='UC25', cat='D', ev='data', name='Agent identity signs in from a new IP',
    sev='Medium', type=TYPE_RULE, freq='1 h', window='1 d (14 d baseline)',
    tactics='InitialAccess', mitre='T1078.004', owasp='LLM06',
    sources=['AADServicePrincipalSignInLogs'],
    desc='Detects successful sign-ins by agent identities from IP addresses not seen in the last 14 days.',
    why='Agent identities should authenticate from a handful of service IPs. A new IP can mean stolen credentials.',
    response="Compare with Microsoft and platform ranges; revoke credentials if the IP isn't expected.",
    tuning='Exclude Azure and Copilot Studio ranges; require more than one new IP to alert.',
    val='Ran with data: 3 agent identities with a new IP in 24 h.',
    query='''let history = AADServicePrincipalSignInLogs
    | where TimeGenerated between (ago(14d) .. ago(1d)) and ResultType == "0"
    | where ServicePrincipalName has "Agent"
    | summarize IPs = make_set(IPAddress, 200) by ServicePrincipalId;
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(1d) and ResultType == "0"
| where ServicePrincipalName has "Agent"
| join kind=inner history on ServicePrincipalId
| where not(set_has_element(IPs, IPAddress))
| summarize SignIns = count(), NewIPs = make_set(IPAddress, 5) by ServicePrincipalName, ServicePrincipalId''',
)
add(
    id='UC26', cat='D', ev='data', name='Mass Microsoft Graph reads by an agent identity',
    sev='High', type=TYPE_RULE, freq='1 h', window='1 h',
    tactics='Collection, Discovery', mitre='T1213', owasp='LLM02',
    sources=['MicrosoftGraphActivityLogs', 'AADServicePrincipalSignInLogs'],
    desc='Detects agent identities with an abnormal volume or variety of GET calls to /users, /messages, /drive, /sites or /groups.',
    why="It's the classic footprint of enumeration or bulk data copy through an application identity.",
    response="Review the paths and granted permissions; revoke consent if it isn't legit; investigate where the token came from.",
    tuning='Tune the thresholds (500 requests or 200 distinct paths) per agent. Keep the window at 1 h: the table is huge.',
    val='Ran with data: 2 agent identities with Graph activity in 24 h; 0 above the threshold in 1 h.',
    query='''let agentSPs = AADServicePrincipalSignInLogs
    | where TimeGenerated > ago(14d) and ServicePrincipalName has "Agent"
    | distinct ServicePrincipalId, ServicePrincipalName;
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(1h)
| where ServicePrincipalId in (agentSPs | project ServicePrincipalId)
| where RequestMethod == "GET" and ResponseStatusCode == 200
| where RequestUri has_any ("/users", "/messages", "/drive", "/sites", "/groups")
| summarize Requests = count(), Paths = dcount(RequestUri), IPs = make_set(IPAddress, 5) by ServicePrincipalId
| where Requests >= 500 or Paths >= 200
| join kind=leftouter agentSPs on ServicePrincipalId
| project ServicePrincipalName, ServicePrincipalId, Requests, Paths, IPs''',
)
# ============================================================ E · Correlation
add(
    id='UC27', cat='E', ev='data', name='User with identity risk using agents',
    sev='High', type=TYPE_RULE, freq='1 h', window='1 d (14 d risk lookback)',
    tactics='InitialAccess', mitre='T1078.004', owasp='LLM06',
    sources=['CopilotActivity', 'AADUserRiskEvents'],
    desc='Joins users with Entra ID Protection risk events (including aiCompoundAccountRisk) with their agent activity.',
    why='An agent in the hands of a compromised account speeds up access to corporate information.',
    response='Apply risk-based Conditional Access; force re-authentication; review conversations and accessed resources.',
    tuning='Limit to medium or high risk and recent events (7 d).',
    val='Ran with data: 1 user with aiCompoundAccountRisk using an agent in 24 h.',
    query='''let risk = AADUserRiskEvents
    | where TimeGenerated > ago(14d)
    | project UserPrincipalName, RiskEventType, RiskLevel, RiskTime = TimeGenerated;
CopilotActivity
| where TimeGenerated > ago(1d) and RecordType == "CopilotInteraction" and isnotempty(AgentName)
| join kind=inner risk on $left.ActorName == $right.UserPrincipalName
| summarize Interactions = count(), Agents = make_set(AgentName, 5), Risks = make_set(RiskEventType, 5) by ActorName''',
)
add(
    id='UC28', cat='E', ev='data', name='User with Defender XDR or Purview IRM alerts using agents',
    sev='High', type=TYPE_RULE, freq='1 h', window='1 d (7 d alert lookback)',
    tactics='Collection, Exfiltration', mitre='—', owasp='LLM02',
    sources=['CopilotActivity', 'AlertEvidence'],
    desc='Links users with active alerts (including Purview IRM Risky AI usage policies) to their agent usage.',
    why='Puts the focus on accounts that already have risk signals and are also driving agents with data access.',
    response="Review the related alerts; analyze the agent's actions; contain the account if needed.",
    tuning='Filter on critical alert categories.',
    val='Ran with data: 1 user with agent alerts in 7 days (including “AI agent tool invocation blocked by Microsoft Defender” and “Malicious URL was detected in AI agent activity”).',
    query='''let agentUsers = CopilotActivity
    | where TimeGenerated > ago(1d) and RecordType == "CopilotInteraction" and isnotempty(AgentName)
    | distinct ActorName;
AlertEvidence
| where TimeGenerated > ago(7d) and EntityType == "User" and AccountUpn in (agentUsers)
| summarize Alerts = dcount(AlertId), Titles = make_set(Title, 5) by AccountUpn''',
)
add(
    id='UC29', cat='E', ev='data', name='Agent with multiple Security for AI alerts in a short time',
    sev='High', type=TYPE_RULE, freq='1 h', window='1 d',
    tactics='Execution, CredentialAccess, Exfiltration', mitre='AML.T0051', owasp='LLM01',
    sources=['AlertInfo', 'AlertEvidence'],
    desc='Groups Defender Security for AI alerts by agent (AIAgent entity): malicious URL, obfuscated payload, high-impact credential, SSRF, code execution or prompt injection. Alerts if an agent piles up 3+ alerts or 2+ distinct types.',
    why='A single agent with several different signals means an attack in progress or a compromised agent. It groups per agent what the console shows alert by alert.',
    response='Open the incident; review the agent (platform, owner, tools and permissions); suspend the agent and revoke its identity if the attack is confirmed.',
    tuning='Tune the thresholds (3 alerts or 2 types) and exclude known test agents. Security for AI alerts are in preview.',
    val='Ran with data: 4 agents meet the criteria in 30 days; one has 12 alerts of 7 different types.',
    query='''let aiAlerts = AlertInfo
    | where TimeGenerated > ago(1d)
    | where ServiceSource == "Security for AI"
    | project AlertId, Title, Severity;
AlertEvidence
| where TimeGenerated > ago(1d) and EntityType == "AIAgent"
| join kind=inner aiAlerts on AlertId
| extend AF = parse_json(AdditionalFields)
| extend AgentName = tostring(AF.AgentName), AgentId = tostring(AF.AgentId),
         HostingPlatform = tostring(AF.HostingPlatformType), AgentIdType = tostring(AF.AgentIdType)
| summarize Alerts = dcount(AlertId), Types = dcount(Title), Titles = make_set(Title, 10),
            Severities = make_set(Severity, 4), LastSeen = max(TimeGenerated)
    by AgentName, AgentId, HostingPlatform, AgentIdType
| where Types >= 2 or Alerts >= 3''',
)
add(
    id='UC30', cat='E', ev='data', name='Agent threat map by platform and identity type',
    sev='Informational', type=TYPE_HUNT, freq='Daily', window='30 d',
    tactics='—', mitre='—', owasp='LLM01',
    sources=['AlertInfo', 'AlertEvidence'],
    desc='Summarizes Security for AI alerts by hosting platform (Copilot Studio, Foundry, Agent Builder, Agents Toolkit), identity type (Entra, Microsoft 365 Copilot) and registry type (EntraAIAgentId, A365RegistryAIAgentId, SourceAIAgentId).',
    why='Shows where the risk concentrates and which agents are registered in Agent 365 (A365RegistryAIAgentId) versus those that only exist on their source platform.',
    response='Prioritize governance on the platforms with the most alerts; register missing agents in Agent 365; review the dominant attack types.',
    tuning='Add severity and filter by date range for monthly reports.',
    val='Ran with data: 14 platform-alert combinations in 30 days, including agents with an A365RegistryAIAgentId registration.',
    query='''let aiAlerts = AlertInfo
    | where TimeGenerated > ago(30d)
    | where ServiceSource == "Security for AI"
    | project AlertId, Title, Severity;
AlertEvidence
| where TimeGenerated > ago(30d) and EntityType == "AIAgent"
| join kind=inner aiAlerts on AlertId
| extend AF = parse_json(AdditionalFields)
| extend HostingPlatform = tostring(AF.HostingPlatformType), AgentIdType = tostring(AF.AgentIdType),
         RegistryType = tostring(AF.EntityIds[0].Type)
| summarize Alerts = dcount(AlertId), Agents = dcount(tostring(AF.AgentId)) by HostingPlatform, AgentIdType, RegistryType, AlertTitle = Title
| order by Alerts desc''',
)

assert len(UC) == 30
assert len({u["id"] for u in UC}) == 30

# Cases with no lab data whose logic was checked with simulated rows (datatable).
SIMULATED = {"UC01", "UC02", "UC03", "UC04", "UC05", "UC06", "UC07", "UC08", "UC09", "UC11", "UC12"}
