import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import {
  tableStage, connectorStage, agentStage, originStage, expectedLet, workspaceQuery,
  TABLE_STATE, CONNECTOR_STATE, AGENT_STATE, CUSTOM_ORIGIN, OTHER_ORIGIN,
} from './build-sentinel-health.mjs';

// Workbook parameter defaults: 7-day window, 24 h freshness and 50 % volume drop
export const PARAMS = { WindowDays: 7, FreshnessHours: 24, DropPct: 50 };
const NULL = null;

const T = TABLE_STATE;
const C = CONNECTOR_STATE;
const A = AGENT_STATE;

// Each scenario is an already-summarized table (hours since its first and last hour with data, active hours, MB in the current and previous window)
const table = (id, firstSeen, lastSeen, activeHours, mbWindow, mbPrevious, expect) => ({ id, firstSeen, lastSeen, activeHours, mbWindow, mbPrevious, expect });

export const tableCases = [
  table('continuous-ok', 700, 3, 690, 100, 100, { cod: T.ok.cod, hoursSince: 2, frequency: 'Continuous', changePct: 0 }),
  table('current-hour', 700, 0, 700, 100, 100, { cod: T.ok.cod, hoursSince: 0, frequency: 'Continuous', changePct: 0 }),
  table('freshness-limit-24', 700, 25, 690, 100, 100, { cod: T.ok.cod, hoursSince: 24 }),
  table('freshness-25', 700, 26, 690, 100, 100, { cod: T.stale.cod, hoursSince: 25 }),
  table('window-limit-168', 700, 169, 690, 100, 100, { cod: T.stale.cod, hoursSince: 168 }),
  table('window-169', 700, 170, 690, 100, 100, { cod: T.silent.cod, hoursSince: 169 }),
  table('daily-no-false-alarm', 700, 31, 30, 100, 100, { cod: T.ok.cod, hoursSince: 30, frequency: 'Daily' }),
  table('daily-late', 700, 75, 30, 100, 100, { cod: T.stale.cod, hoursSince: 74, frequency: 'Daily' }),
  table('weekly-ok', 700, 200, 5, 100, 100, { cod: T.ok.cod, hoursSince: 199, frequency: 'Weekly' }),
  table('weekly-silent', 700, 400, 5, 100, 100, { cod: T.silent.cod, hoursSince: 399, frequency: 'Weekly' }),
  table('sporadic-two-hours', 700, 300, 2, 100, 100, { cod: T.silent.cod, hoursSince: 299, frequency: 'Sporadic' }),
  table('one-hour', 10, 10, 1, 5, 0, { cod: T.fresh.cod, hoursSince: 9, frequency: 'Sporadic' }),
  table('drop-60', 700, 3, 690, 40, 100, { cod: T.drop.cod, changePct: -60 }),
  table('drop-limit-50', 700, 3, 690, 50, 100, { cod: T.ok.cod, changePct: -50 }),
  table('drop-49-9', 700, 3, 690, 49.9, 100, { cod: T.drop.cod, changePct: -50 }),
  table('drop-total', 700, 3, 690, 0, 100, { cod: T.drop.cod, changePct: -100 }),
  table('drop-no-previous-volume', 700, 3, 690, 10, 0, { cod: T.ok.cod, changePct: NULL }),
  table('drop-below-minimum', 700, 3, 690, 0, 0.009, { cod: T.ok.cod, changePct: -100 }),
  table('drop-at-minimum', 700, 3, 690, 0, 0.01, { cod: T.drop.cod, changePct: -100 }),
  table('increase', 700, 3, 690, 300, 100, { cod: T.ok.cod, changePct: 200 }),
  table('new', 100, 2, 98, 50, 0, { cod: T.fresh.cod, hoursSince: 1 }),
  table('new-limit-336', 336, 2, 300, 50, 20, { cod: T.fresh.cod }),
  table('not-new-337', 337, 2, 300, 50, 20, { cod: T.ok.cod }),
  table('new-but-stale', 100, 40, 60, 50, 0, { cod: T.stale.cod, hoursSince: 39 }),
  table('new-drop-not-compared', 100, 2, 98, 10, 100, { cod: T.fresh.cod, changePct: -90 }),
  table('silent-and-drop', 700, 200, 690, 0, 100, { cod: T.silent.cod, hoursSince: 199 }),
];

// Each table name with the source it should get; includes every example table from the docs plus the easy-to-confuse ones
export const originCases = [
  ['SigninLogs', 'Entra ID'], ['AADNonInteractiveUserSignInLogs', 'Entra ID'], ['AADServicePrincipalSignInLogs', 'Entra ID'], ['AADManagedIdentitySignInLogs', 'Entra ID'],
  ['AuditLogs', 'Entra ID'], ['AADRiskyUsers', 'Entra ID'], ['AADGraphActivityLogs', 'Entra ID'], ['NetworkAccessTraffic', 'Entra ID'], ['MicrosoftGraphActivityLogs', 'Entra ID'],
  ['MicrosoftServicePrincipalSignInLogs', 'Entra ID'], ['GraphNotificationsActivityLogs', 'Entra ID'], ['ADFSSignInLogs', 'Entra ID'],
  ['DeviceProcessEvents', 'Defender XDR'], ['DeviceCustomFileEvents', 'Defender XDR'], ['EmailEvents', 'Defender XDR'], ['UrlClickEvents', 'Defender XDR'], ['AlertInfo', 'Defender XDR'],
  ['AlertEvidence', 'Defender XDR'], ['IdentityLogonEvents', 'Defender XDR'], ['IdentityDirectoryEvents', 'Defender XDR'], ['CloudAppEvents', 'Defender XDR'], ['BehaviorInfo', 'Defender XDR'],
  ['OfficeActivity', 'Microsoft 365 & Power Platform'], ['CopilotActivity', 'Microsoft 365 & Power Platform'], ['DataverseActivity', 'Microsoft 365 & Power Platform'],
  ['IntuneAuditLogs', 'Microsoft 365 & Power Platform'], ['MicrosoftPurviewInformationProtection', 'Microsoft 365 & Power Platform'], ['PowerAppsActivity', 'Microsoft 365 & Power Platform'],
  ['SecurityAlert', 'Alerts & Sentinel'], ['SecurityIncident', 'Alerts & Sentinel'], ['SentinelHealth', 'Alerts & Sentinel'], ['SentinelAudit', 'Alerts & Sentinel'],
  ['Watchlist', 'Alerts & Sentinel'], ['ThreatIntelIndicators', 'Alerts & Sentinel'], ['Anomalies', 'Alerts & Sentinel'], ['IdentityInfo', 'Alerts & Sentinel'], ['Alert', 'Alerts & Sentinel'],
  ['SecurityEvent', 'Servers & agents'], ['Syslog', 'Servers & agents'], ['Heartbeat', 'Servers & agents'], ['WindowsEvent', 'Servers & agents'], ['Event', 'Servers & agents'],
  ['Perf', 'Servers & agents'], ['ProtectionStatus', 'Servers & agents'], ['SecurityBaseline', 'Servers & agents'], ['VMConnection', 'Servers & agents'], ['MDCFileIntegrityMonitoringEvents', 'Servers & agents'],
  ['CommonSecurityLog', 'Network & firewalls'], ['AZFWNetworkRule', 'Network & firewalls'], ['AZFWThreatIntel', 'Network & firewalls'], ['NSPAccessLogs', 'Network & firewalls'], ['DnsEvents', 'Network & firewalls'],
  ['AWSCloudTrail', 'AWS'], ['AWSGuardDuty', 'AWS'], ['AWSVPCFlow', 'AWS'], ['GCPAuditLogs', 'GCP'], ['GoogleCloudSCC', 'GCP'],
  ['OktaSystemLogs', 'Third-party & SaaS'], ['ABAPAuditLog', 'Third-party & SaaS'], ['CiscoMerakiNativePoller', 'Third-party & SaaS'], ['ZscalerInternetAccess', 'Third-party & SaaS'],
  ['AzureActivity', 'Azure & platform'], ['AzureDiagnostics', 'Azure & platform'], ['AzureMetrics', 'Azure & platform'], ['StorageBlobLogs', 'Azure & platform'],
  ['AppRequests', 'Azure & platform'], ['ContainerRegistryLoginEvents', 'Azure & platform'], ['MicrosoftAzureBastionAuditLogs', 'Azure & platform'], ['AACAudit', 'Azure & platform'],
  ['ADXQuery', 'Azure & platform'], ['AmlRunEvent', 'Azure & platform'], ['DCRLogErrors', 'Azure & platform'], ['LAQueryLogs', 'Azure & platform'], ['Operation', 'Azure & platform'], ['Usage', 'Azure & platform'],
  ['SigninLogs_KQL_CL', CUSTOM_ORIGIN], ['DeviceProcessEvents_KQL_CL', CUSTOM_ORIGIN], ['SAPBTPAuditLog_CL', CUSTOM_ORIGIN], ['AADRiskyUsers_KQL_CL', CUSTOM_ORIGIN], ['SquidProxy_CL', CUSTOM_ORIGIN],
  ['UnknownTable', OTHER_ORIGIN], ['SigninLogsExtra', OTHER_ORIGIN], ['OwnEvent', OTHER_ORIGIN], ['SecurityEventsX', OTHER_ORIGIN],
];

// Connectors: health events (hours since the last event, success and failure; -1 if none) and destination table state (null if not in Usage)
const connector = (id, destination, failures, event, success, failure, destinationCode, expect) => ({ id, destination, failures, event, success, failure, destinationCode, expect });

export const connectorCases = [
  connector('healthy', 'T', 0, 1, 1, -1, T.ok.cod, C.ok.cod),
  connector('failing-last-is-failure', 'T', 3, 1, 10, 1, T.ok.cod, C.failing.cod),
  connector('failing-never-succeeded', 'T', 3, 1, -1, 1, T.ok.cod, C.failing.cod),
  connector('intermittent-last-is-success', 'T', 3, 1, 1, 10, T.ok.cod, C.intermittent.cod),
  connector('intermittent-tie', 'T', 3, 5, 5, 5, T.ok.cod, C.intermittent.cod),
  connector('no-events-limit-24', 'T', 0, 24, 24, -1, T.ok.cod, C.ok.cod),
  connector('no-events-25', 'T', 0, 25, 25, -1, T.ok.cod, C.silent.cod),
  connector('destination-no-data', 'T', 0, 1, 1, -1, T.silent.cod, C.noData.cod),
  connector('destination-stale', 'T', 0, 1, 1, -1, T.stale.cod, C.noData.cod),
  connector('destination-with-drop', 'T', 0, 1, 1, -1, T.drop.cod, C.ok.cod),
  connector('destination-new', 'T', 0, 1, 1, -1, T.fresh.cod, C.ok.cod),
  connector('destination-missing', 'T', 0, 1, 1, -1, NULL, C.noData.cod),
  connector('no-known-destination', '', 0, 1, 1, -1, NULL, C.ok.cod),
  connector('failure-before-no-events', 'T', 3, 30, -1, 30, T.ok.cod, C.failing.cod),
  connector('no-events-before-destination', 'T', 0, 30, 30, -1, T.silent.cod, C.silent.cod),
  connector('intermittent-before-destination', 'T', 1, 1, 1, 2, T.silent.cod, C.intermittent.cod),
];

// Agents: minutes since the last heartbeat
export const agentCases = [
  { id: 'active-now', minutes: 0, expect: A.ok.cod },
  { id: 'active-limit-15', minutes: 15, expect: A.ok.cod },
  { id: 'late-16', minutes: 16, expect: A.late.cod },
  { id: 'late-limit-24h', minutes: 1440, expect: A.late.cod },
  { id: 'no-heartbeat-1441', minutes: 1441, expect: A.down.cod },
  { id: 'no-heartbeat-weeks', minutes: 40000, expect: A.down.cod },
];

// Required tables: text typed by the user and the tables that should come out
export const expectedCases = [
  { id: 'commas-and-spaces', text: 'SecurityEvent, SigninLogs ,OfficeActivity', expect: ['OfficeActivity', 'SecurityEvent', 'SigninLogs'] },
  { id: 'mixed-separators', text: 'SecurityEvent;Syslog  CommonSecurityLog,,', expect: ['CommonSecurityLog', 'SecurityEvent', 'Syslog'] },
  { id: 'duplicates', text: 'Syslog, Syslog', expect: ['Syslog'] },
  { id: 'empty', text: '', expect: [] },
  { id: 'only-separators', text: ' , ;', expect: [] },
  { id: 'unresolved-token', text: '{ExpectedTables}', expect: [] },
  { id: 'custom-table', text: 'MyTable_CL', expect: ['MyTable_CL'] },
];

const WS = '/subscriptions/s1/resourceGroups';
const SOLUTION = 'microsoft.operationsmanagement/solutions';
const WORKSPACE = 'microsoft.operationalinsights/workspaces';

// Resources Resource Graph would return: five workspaces (two with Sentinel), a solution for a workspace the account cannot see and a non-Sentinel solution
export const workspaceResources = [
  [WORKSPACE, 'log-a', `${WS}/rg-a/providers/microsoft.operationalinsights/workspaces/log-a`, 'rg-a', { retentionInDays: 365 }],
  [WORKSPACE, 'soc-prod', `${WS}/rg-soc/providers/microsoft.operationalinsights/workspaces/soc-prod`, 'rg-soc', { retentionInDays: 90 }],
  [WORKSPACE, 'log-b', `${WS}/rg-b/providers/microsoft.operationalinsights/workspaces/log-b`, 'rg-b', { retentionInDays: 30 }],
  [WORKSPACE, 'log-d', `${WS}/rg-d/providers/microsoft.operationalinsights/workspaces/log-d`, 'rg-d', { retentionInDays: 30 }],
  [WORKSPACE, 'log-e', `${WS}/rg-e/providers/microsoft.operationalinsights/workspaces/log-e`, 'rg-e', { retentionInDays: 30 }],
  [SOLUTION, 'SecurityInsights(soc-prod)', `${WS}/rg-soc/providers/Microsoft.OperationsManagement/solutions/SecurityInsights(soc-prod)`, 'rg-soc', { workspaceResourceId: '/subscriptions/s1/resourcegroups/rg-soc/providers/microsoft.operationalinsights/workspaces/soc-prod' }],
  [SOLUTION, 'SecurityInsights(log-b)', `${WS}/rg-b/providers/Microsoft.OperationsManagement/solutions/SecurityInsights(log-b)`, 'rg-b', { workspaceResourceId: '/subscriptions/s1/resourcegroups/rg-b/providers/microsoft.operationalinsights/workspaces/log-b' }],
  [SOLUTION, 'SecurityInsights(ghost)', '/subscriptions/s9/resourceGroups/rg-x/providers/Microsoft.OperationsManagement/solutions/SecurityInsights(ghost)', 'rg-x', { workspaceResourceId: '/subscriptions/s9/resourcegroups/rg-x/providers/microsoft.operationalinsights/workspaces/ghost' }],
  [SOLUTION, 'Updates(log-a)', `${WS}/rg-a/providers/Microsoft.OperationsManagement/solutions/Updates(log-a)`, 'rg-a', { workspaceResourceId: '/subscriptions/s1/resourcegroups/rg-a/providers/microsoft.operationalinsights/workspaces/log-a' }],
];

// Sentinel first and preselected, then by retention and name; the orphan solution and the non-Sentinel one change nothing
export const workspaceExpected = [
  { value: `${WS}/rg-soc/providers/microsoft.operationalinsights/workspaces/soc-prod`, label: 'soc-prod · Sentinel · 90 days retention (rg-soc)', selected: true },
  { value: `${WS}/rg-b/providers/microsoft.operationalinsights/workspaces/log-b`, label: 'log-b · Sentinel · 30 days retention (rg-b)', selected: true },
  { value: `${WS}/rg-a/providers/microsoft.operationalinsights/workspaces/log-a`, label: 'log-a · 365 days retention (rg-a)', selected: false },
  { value: `${WS}/rg-d/providers/microsoft.operationalinsights/workspaces/log-d`, label: 'log-d · 30 days retention (rg-d)', selected: false },
  { value: `${WS}/rg-e/providers/microsoft.operationalinsights/workspaces/log-e`, label: 'log-e · 30 days retention (rg-e)', selected: false },
];

const literal = value => {
  if (value === NULL) return 'null';
  return typeof value === 'string' ? `'${value.replaceAll("'", "\\'")}'` : String(value);
};
const typed = (value, type) => (value === NULL ? `${type}(null)` : literal(value));
const rows = list => list.map(r => `    ${r.join(',')}`).join(',\n');

// Each query runs the real panel stage over synthetic rows and returns only how many scenarios there are and which ones fail
const summarizeChecks = detail => `| summarize Cases=count(), Failures=countif(not(Passed)), Details=strcat_array(make_list_if(${detail},not(Passed)),' ; ')`;

const variablesLet = `let WindowDays = ${PARAMS.WindowDays};
let FreshnessHours = ${PARAMS.FreshnessHours};
let DropPct = ${PARAMS.DropPct};`;

export const tableCaseQuery = `${variablesLet}
datatable(Id:string, FirstAgoH:long, LastAgoH:long, ActiveHours:long, MBWindow:real, MBPrevious:real, ECode:int, EHoursSince:long, EFrequency:string, EVarCheck:bool, EChangePct:real)[
${rows(tableCases.map(c => [literal(c.id), c.firstSeen, c.lastSeen, c.activeHours, c.mbWindow, c.mbPrevious, c.expect.cod, typed(c.expect.hoursSince ?? NULL, 'long'), literal(c.expect.frequency ?? ''), c.expect.changePct !== undefined, typed(c.expect.changePct ?? NULL, 'real')]))}
]
| extend FirstSeen=ago(FirstAgoH * 1h), LastSeen=ago(LastAgoH * 1h)
${tableStage}
| extend Passed=coalesce(Code == ECode and (isnull(EHoursSince) or HoursSince == EHoursSince) and (EFrequency == '' or Frequency == EFrequency) and (not(EVarCheck) or (isnull(EChangePct) and isnull(ChangePct)) or ChangePct == EChangePct),false)
${summarizeChecks("strcat(Id,': code ',Code,' (expected ',ECode,'), hours since ',HoursSince,' (',EHoursSince,'), frequency ',Frequency,' (',EFrequency,'), change ',ChangePct,' (',EChangePct,')')")}`;

export const originCaseQuery = `datatable(TableName:string, EOrigin:string)[
${rows(originCases.map(([name, origin]) => [literal(name), literal(origin)]))}
]
${originStage}
| extend Passed=Origin == EOrigin
${summarizeChecks("strcat(TableName,': ',Origin,' (expected ',EOrigin,')')")}`;

export const connectorCaseQuery = `${variablesLet}
datatable(Id:string, Destination:string, Failures:long, EventAgoH:long, SuccessAgoH:long, FailureAgoH:long, DestinationCode:int, ECode:int)[
${rows(connectorCases.map(c => [literal(c.id), literal(c.destination), c.failures, c.event, c.success, c.failure, typed(c.destinationCode, 'int'), c.expect]))}
]
| extend LastEvent=ago(EventAgoH * 1h), LastSuccess=iff(SuccessAgoH < 0,datetime(null),ago(SuccessAgoH * 1h)), LastFailure=iff(FailureAgoH < 0,datetime(null),ago(FailureAgoH * 1h)), Description='Test failure', DestinationHoursSince=long(null)
${connectorStage}
| extend Passed=coalesce(Code == ECode,false)
${summarizeChecks("strcat(Id,': code ',Code,' (expected ',ECode,')')")}`;

export const agentCaseQuery = `let FreshnessHours = ${PARAMS.FreshnessHours};
datatable(Id:string, MinutesAgo:long, ECode:int)[
${rows(agentCases.map(c => [literal(c.id), c.minutes, c.expect]))}
]
| extend LastHeartbeat=ago(MinutesAgo * 1m)
${agentStage}
| extend Passed=coalesce(Code == ECode and MinutesSince == MinutesAgo,false)
${summarizeChecks("strcat(Id,': code ',Code,' (expected ',ECode,'), minutes ',MinutesSince,' (',MinutesAgo,')')")}`;

// Converts each scenario's required-table list with the same panel code (only the input text changes)
export const expectedCaseQuery = `${expectedCases.map((c, i) => expectedLet.replace('let ExpectedTables =', `let E${i} =`).replace(/print Text='[^']*'/, `print Text=${literal(c.text)}`)).join('\n')}
union
${expectedCases.map((c, i) => `    (E${i} | summarize Joined=strcat_array(array_sort_asc(make_list(TableName)),',') | extend Id=${literal(c.id)}, ExpectedList=${literal([...c.expect].sort().join(','))})`).join(',\n')}
| extend Passed=Joined == ExpectedList or (isempty(Joined) and isempty(ExpectedList))
${summarizeChecks("strcat(Id,': [',Joined,'] (expected [',ExpectedList,'])')")}`;

// Runs the real workspace picker query over the sample resources (instead of the Resource Graph resources table)
export const workspaceCaseQuery = `datatable(type:string, name:string, id:string, resourceGroup:string, properties:dynamic)[
${rows(workspaceResources.map(([type, name, id, group, props]) => [literal(type), literal(name), literal(id), literal(group), `dynamic(${JSON.stringify(props)})`]))}
]
${workspaceQuery.replace(/^resources\n/, '')}
| serialize
| extend Pos=row_number()
| join kind=fullouter (datatable(Pos:long, EValue:string, ELabel:string, ESelected:bool)[
${rows(workspaceExpected.map((e, i) => [i + 1, literal(e.value), literal(e.label), e.selected]))}
]) on Pos
| extend Passed=coalesce(value == EValue and label == ELabel and selected == ESelected,false)
${summarizeChecks("strcat(coalesce(Pos,Pos1),': ',label,' (expected ',ELabel,')')")}`;

export const edgeCaseQueries = {
  tables: tableCaseQuery,
  origins: originCaseQuery,
  connectors: connectorCaseQuery,
  agents: agentCaseQuery,
  expected: expectedCaseQuery,
  workspaces: workspaceCaseQuery,
};

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const name = process.argv[2];
  console.log(edgeCaseQueries[name] ?? `Usage: node edge-cases-sentinel-health.mjs <${Object.keys(edgeCaseQueries).join('|')}>`);
}
