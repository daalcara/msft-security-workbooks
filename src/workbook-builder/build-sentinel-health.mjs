import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';

const directory = dirname(fileURLToPath(import.meta.url));

export const ICON = { ok: '✅', warn: '⚠️', off: '❌', fresh: '🆕' };

// Codes sort from worst to best; the last state of each list is the default value of the query
export const TABLE_STATE = {
  missing: { cod: 0, label: `${ICON.off} Expected, no data` },
  silent: { cod: 1, label: `${ICON.off} No data in the window` },
  stale: { cod: 2, label: `${ICON.warn} No recent data` },
  drop: { cod: 3, label: `${ICON.warn} Volume drop` },
  fresh: { cod: 4, label: `${ICON.fresh} New` },
  ok: { cod: 5, label: `${ICON.ok} Receiving` },
};

export const CONNECTOR_STATE = {
  failing: { cod: 1, label: `${ICON.off} Failing` },
  intermittent: { cod: 2, label: `${ICON.warn} Intermittent` },
  silent: { cod: 3, label: `${ICON.warn} No health events` },
  noData: { cod: 4, label: `${ICON.warn} No data in destination` },
  ok: { cod: 5, label: `${ICON.ok} Healthy` },
};

export const AGENT_STATE = {
  down: { cod: 1, label: `${ICON.off} No heartbeat` },
  late: { cod: 2, label: `${ICON.warn} Late heartbeat` },
  ok: { cod: 3, label: `${ICON.ok} Active` },
};

export const DAY_MS = 86_400_000;
// The history must cover at least two full windows (the current one and the previous one used to compare volume)
export const HISTORY_OPTIONS = [30, 60, 90];
export const DEFAULT_HISTORY_DAYS = 30;

export const WINDOW_OPTIONS = [
  { value: '1', label: '1 day' },
  { value: '3', label: '3 days' },
  { value: '7', label: '7 days (recommended)' },
  { value: '14', label: '14 days' },
];
export const DEFAULT_WINDOW = '7';

// Usage takes 1 to 3 hours to reflect new data: anything below 3 hours would raise false alarms
export const FRESHNESS_OPTIONS = [
  { value: '3', label: '3 hours' },
  { value: '6', label: '6 hours' },
  { value: '12', label: '12 hours' },
  { value: '24', label: '24 hours (recommended)' },
  { value: '48', label: '48 hours' },
  { value: '72', label: '72 hours' },
];
export const DEFAULT_FRESHNESS = '24';

export const DROP_OPTIONS = [
  { value: '30', label: '30 %' },
  { value: '50', label: '50 % (recommended)' },
  { value: '70', label: '70 %' },
];
export const DEFAULT_DROP = '50';

export const SHOW_OPTIONS = ['All', 'Only problems'];

export const AGENT_ACTIVE_MINUTES = 15;
// A table with periodic ingestion (daily, weekly) should not warn until it skips several cycles
export const CADENCE_FACTOR = 2.5;
export const MIN_ACTIVE_HOURS_FOR_CADENCE = 3;
// Below this volume (MB) in the previous window, a handful of records swings the percentage: no comparison
export const MIN_COMPARABLE_MB = 0.01;
export const ROW_LIMIT = 2000;

export const CUSTOM_ORIGIN = 'Custom (_CL)';
export const OTHER_ORIGIN = 'Other';

// Source of each table, inferred from its name; first match wins. _CL tables are grouped separately before these rules
export const ORIGINS = [
  { label: 'Entra ID', pattern: '^(?:AAD|ADFS|NetworkAccess|SigninLogs$|AuditLogs$|MicrosoftGraphActivityLogs$|GraphNotificationsActivityLogs$|MicrosoftServicePrincipalSignInLogs$)' },
  { label: 'Defender XDR', pattern: '^(?:Device|Email|Url|AlertInfo$|AlertEvidence$|Identity(?:Logon|Query|Directory|Account)|CloudAppEvents$|Campaign|Behavior(?:Info|Entities)$|ExposureGraph|FileMaliciousContentInfo$|Message(?:Events|PostDeliveryEvents|UrlInfo)$)' },
  { label: 'Microsoft 365 & Power Platform', pattern: '^(?:OfficeActivity$|Copilot|PowerApps|PowerAutomate|PowerPlatform|Dataverse|Dynamics|Purview|MicrosoftPurview|Intune|DataSecurityEvents$|Mcas|PowerBI|Fabric|Viva|Teams)' },
  { label: 'Alerts & Sentinel', pattern: '^(?:SecurityAlert$|SecurityIncident$|SecurityCaseEvent$|SecurityRecommendation$|SecurityRegulatoryCompliance$|SecureScore|Sentinel|Watchlist$|ThreatIntel|Anomalies$|BehaviorAnalytics$|UserPeerAnalytics$|IdentityInfo$|Alert$|ASim)' },
  { label: 'Servers & agents', pattern: '^(?:SecurityEvent$|WindowsEvent$|Event$|Syslog$|Heartbeat$|Perf$|InsightsMetrics$|Update|ConfigurationData$|ConfigurationChange$|ProtectionStatus$|SecurityBaseline|W3CIISLog$|VM[A-Z]|MDC|LinuxAudit|Sysmon|WireData$|AzureMonitor|SecurityDetection$)' },
  { label: 'Network & firewalls', pattern: '^(?:CommonSecurityLog$|AZFW|AGW|AGS|NSP|DnsEvents$|DnsInventory$|NTA|NetworkMonitoring$|F5)' },
  { label: 'AWS', pattern: '^AWS' },
  { label: 'GCP', pattern: '^(?:GCP|GoogleCloud)' },
  { label: 'Third-party & SaaS', pattern: '^(?:Okta|SAP|ABAP|Cisco|Zscaler|Cloudflare|Proofpoint|Mimecast|CrowdStrike|Salesforce|Slack|GitHub|Duo|Palo|Fortinet|Ping|SailPoint|CyberArk|Netskope|Symantec|Qualys|Tenable|Rapid7|Snowflake|ServiceNow|Jamf|Vectra|Darktrace|Imperva|Akamai|Barracuda|Infoblox|Sophos|Trend|Veeam|Armis|Wiz|Oracle|OCI|Workday|Auth0|OneLogin|Rubrik|Cohesity|Sysdig)' },
  { label: 'Azure & platform', pattern: '^(?:Azure|MicrosoftAzure|Storage|Container|Kube|AKS|App[A-Z]|ADX|Aml|AAC|DCR|LAQuery|LASummary|Usage$|Operation$|AVS|WVD|ApiManagement|Cosmos|Databricks|EventGrid|EventHub|ServiceBus|Redis|Synapse|SQL|ADF|Resource)' },
];

const indent = stage => stage.replaceAll('\n', '\n    ');

// case(Code == n,'label',...,'default label'): the last state of the list is the default value
const labelCase = (states, variable = 'Code') => {
  const entries = Object.values(states);
  return `case(${entries.slice(0, -1).map(s => `${variable} == ${s.cod},'${s.label}'`).join(',')},'${entries.at(-1).label}')`;
};

export const originStage = `| extend Origin=case(TableName endswith '_CL','${CUSTOM_ORIGIN}',
    ${ORIGINS.map(o => `TableName matches regex @'${o.pattern}','${o.label}'`).join(',\n    ')},
    '${OTHER_ORIGIN}')`;

const T = TABLE_STATE;
const C = CONNECTOR_STATE;
const A = AGENT_STATE;

// Workbook parameters turned into variables so the tokens are not repeated in every formula
export const variables = `let WindowDays = {Window};
let FreshnessHours = {Freshness};
let DropPct = {VolumeDrop};`;

// Classifies each table from its first and last hour with data and the volume of the current and previous window.
// The tolerance grows with the table cadence (average hours between hours with data) so daily or weekly feeds don't warn
export const tableStage = `| extend Cadence=iff(ActiveHours >= ${MIN_ACTIVE_HOURS_FOR_CADENCE},(LastSeen - FirstSeen) / 1h / (ActiveHours - 1),0.0)
| extend HoursSince=max_of(tolong((now() - (LastSeen + 1h)) / 1h),tolong(0))
| extend Tolerance=max_of(todouble(FreshnessHours),${CADENCE_FACTOR} * Cadence), SilentLimit=max_of(todouble(WindowDays * 24),${CADENCE_FACTOR} * Cadence)
| extend Code=case(HoursSince > SilentLimit,${T.silent.cod},HoursSince > Tolerance,${T.stale.cod},FirstSeen >= ago(2 * WindowDays * 1d),${T.fresh.cod},MBPrevious >= ${MIN_COMPARABLE_MB} and MBWindow < MBPrevious * (1 - DropPct / 100.0),${T.drop.cod},${T.ok.cod})
| extend ChangePct=iff(MBPrevious > 0,round(100.0 * (MBWindow - MBPrevious) / MBPrevious,0),real(null))
| extend Frequency=case(ActiveHours < ${MIN_ACTIVE_HOURS_FOR_CADENCE},'Sporadic',Cadence <= 3,'Continuous',Cadence <= 36,'Daily',Cadence <= 240,'Weekly','Sporadic')`;

export const tableLabelStage = `| extend State=${labelCase(TABLE_STATE)}
| extend Note=case(Code == ${T.missing.cod},'Marked as required, but no data in the analyzed history',Code == ${T.silent.cod},strcat('Last data ',HoursSince,' h ago; the limit was ',tolong(SilentLimit),' h'),Code == ${T.stale.cod},strcat('Last data ',HoursSince,' h ago; tolerance is ',tolong(Tolerance),' h'),Code == ${T.drop.cod},strcat('Volume ',tolong(ChangePct),' % vs the previous ',WindowDays,' days'),Code == ${T.fresh.cod},strcat('First data ',tolong((now() - FirstSeen) / 1d),' days ago: no history to compare yet'),'')`;

const usageLet = `let UsageByTable = materialize(Usage
    | where TimeGenerated {TimeRange}
    | summarize FirstSeen=min(StartTime), LastSeen=max(StartTime), ActiveHours=dcount(StartTime), MBWindow=sumif(Quantity,StartTime >= ago(WindowDays * 1d)), MBPrevious=sumif(Quantity,StartTime >= ago(2 * WindowDays * 1d) and StartTime < ago(WindowDays * 1d)) by TableName=DataType);`;

// Required tables typed by the user; with no value (or an unresolved token) the list is empty
export const expectedLet = `let ExpectedTables = print Text='{ExpectedTables}'
    | where Text !contains '{'
    | extend Parts=split(replace_regex(Text,@'[^A-Za-z0-9_]+',','),',')
    | mv-expand TableName=Parts to typeof(string)
    | where isnotempty(TableName)
    | distinct TableName;`;

export const tablesLet = `let Tables = union
    (TableStates),
    (ExpectedTables
    | extend Key=tolower(TableName)
    | join kind=leftanti (UsageByTable | project Key=tolower(TableName)) on Key
    | project TableName,Code=${T.missing.cod})
    ${indent(originStage)}
    ${indent(tableLabelStage)};`;

// TableStates is the single definition of "the table receives data": both the tables and the connectors panels use it so they never contradict each other
export const statesLet = `let TableStates = UsageByTable
    ${indent(tableStage)};`;

export const tablesPreamble = `${variables}
${usageLet}
${statesLet}
${expectedLet}
${tablesLet}`;

const tableKpiQuery = `${tablesPreamble}
Tables
| summarize Total=count(), Receiving=countif(Code == ${T.ok.cod}), Warnings=countif(Code in (${T.stale.cod},${T.drop.cod})), NoData=countif(Code in (${T.missing.cod},${T.silent.cod})), NewTables=countif(Code == ${T.fresh.cod})
| extend Tiles=pack_array(pack('Metric','Tables analyzed','Value',Total),pack('Metric','${ICON.ok} Receiving data normally','Value',Receiving),pack('Metric','${ICON.warn} Warnings: stale data or volume drop','Value',Warnings),pack('Metric','${ICON.off} No data ({Window} d) or missing','Value',NoData),pack('Metric','${ICON.fresh} New','Value',NewTables))
| mv-expand Tiles
| project Metric=tostring(Tiles.Metric), Value=toreal(Tiles.Value)`;

export const ORIGIN_SERIES = {
  Receiving: { label: `${ICON.ok} Receiving`, color: 'green' },
  WithWarnings: { label: `${ICON.warn} Warnings`, color: 'orange' },
  NoData: { label: `${ICON.off} No data`, color: 'redBright' },
  NewTables: { label: `${ICON.fresh} New`, color: 'blue' },
};

const byOriginQuery = `${tablesPreamble}
Tables
| summarize Receiving=countif(Code == ${T.ok.cod}), WithWarnings=countif(Code in (${T.stale.cod},${T.drop.cod})), NoData=countif(Code in (${T.missing.cod},${T.silent.cod})), NewTables=countif(Code == ${T.fresh.cod}) by Origin
| extend Total=Receiving + WithWarnings + NoData + NewTables
| order by Total desc, Origin asc
| project Origin, Receiving, WithWarnings, NoData, NewTables`;

// Number of distinct tables with data each day: a step down means a source stopped sending
const dailyQuery = `Usage
| where TimeGenerated {TimeRange}
| extend TableName=DataType
${originStage}
| summarize Tables=dcount(TableName) by Day=bin(StartTime,1d), Origin
| order by Day asc`;

const tablesQuery = `${tablesPreamble}
Tables
| where '{Show}' == 'All' or Code <= ${T.drop.cod}
| order by Code asc, HoursSince desc, TableName asc
| take ${ROW_LIMIT}
| project State, TableName, Origin, LastData=format_datetime(LastSeen,'yyyy-MM-dd HH:mm'), HoursSince, Frequency, MBWindow=iff(MBWindow < 1,round(MBWindow,3),round(MBWindow,1)), MBPrevious=iff(MBPrevious < 1,round(MBPrevious,3),round(MBPrevious,1)), ChangePct, FirstData=format_datetime(FirstSeen,'yyyy-MM-dd'), Note`;

// Connectors: SentinelHealth events joined with the state of their destination table (same classification as the tables panel)
export const connectorStage = `| extend HoursSinceEvent=max_of(tolong((now() - LastEvent) / 1h),tolong(0))
| extend DestinationNoData=isnotempty(Destination) and (isnull(DestinationCode) or DestinationCode in (${T.silent.cod},${T.stale.cod}))
| extend Code=case(Failures > 0 and (isnull(LastSuccess) or LastSuccess < LastFailure),${C.failing.cod},Failures > 0,${C.intermittent.cod},HoursSinceEvent > FreshnessHours,${C.silent.cod},DestinationNoData,${C.noData.cod},${C.ok.cod})
| extend State=${labelCase(CONNECTOR_STATE)}
| extend Message=case(Code in (${C.failing.cod},${C.intermittent.cod}),substring(Description,0,160),Code == ${C.silent.cod},strcat('No SentinelHealth events for this connector in the last ',HoursSinceEvent,' h'),Code == ${C.noData.cod},strcat('No errors, but table ',Destination,iff(isnull(DestinationHoursSince),' has no data in the history',strcat(' has received no data for ',DestinationHoursSince,' h'))),'')`;

// The empty branch keeps the schema when SentinelHealth does not exist (health monitoring is not enabled)
const connectorsLet = `let Connectors = union isfuzzy=true
    (SentinelHealth
    | where TimeGenerated {TimeRange} and SentinelResourceType =~ 'Data connector'
    | extend InWindow=TimeGenerated >= ago(WindowDays * 1d), Destination=tostring(ExtendedProperties.DestinationTable), FailureTime=iff(Status =~ 'Failure',TimeGenerated,datetime(null)), SuccessTime=iff(Status =~ 'Success',TimeGenerated,datetime(null))
    | summarize Checks=countif(InWindow), Failures=countif(InWindow and Status =~ 'Failure'), LastEvent=max(TimeGenerated), LastSuccess=max(SuccessTime), arg_max(FailureTime,Description), Destination=take_anyif(Destination,isnotempty(Destination)), ConnectorKind=take_any(SentinelResourceKind) by Connector=SentinelResourceName
    | extend LastFailure=FailureTime),
    (datatable(Connector:string, ConnectorKind:string, Destination:string, Checks:long, Failures:long, LastEvent:datetime, LastSuccess:datetime, LastFailure:datetime, FailureTime:datetime, Description:string)[])
    | extend Key=tolower(Destination)
    | lookup kind=leftouter (TableStates | project Key=tolower(TableName), DestinationCode=Code, DestinationHoursSince=HoursSince, DestinationMB=MBWindow) on Key
    ${indent(connectorStage)};`;

export const connectorsPreamble = `${variables}
${usageLet}
${statesLet}
${connectorsLet}`;

const connectorKpiQuery = `${connectorsPreamble}
Connectors
| summarize Total=count(), Healthy=countif(Code == ${C.ok.cod}), Warnings=countif(Code in (${C.intermittent.cod},${C.silent.cod},${C.noData.cod})), Failing=countif(Code == ${C.failing.cod})
| extend Tiles=pack_array(pack('Metric','Connectors with health events','Value',Total),pack('Metric','${ICON.ok} Healthy','Value',Healthy),pack('Metric','${ICON.warn} Warnings','Value',Warnings),pack('Metric','${ICON.off} Failing','Value',Failing))
| mv-expand Tiles
| project Metric=tostring(Tiles.Metric), Value=toreal(Tiles.Value)`;

const connectorsQuery = `${connectorsPreamble}
Connectors
| where '{Show}' == 'All' or Code <= ${C.noData.cod}
| order by Code asc, Failures desc, Connector asc
| take ${ROW_LIMIT}
| project State, Connector, ConnectorKind, Destination, Checks, Failures, LastSuccess=format_datetime(LastSuccess,'yyyy-MM-dd HH:mm'), LastFailure=format_datetime(LastFailure,'yyyy-MM-dd HH:mm'), DestinationHoursSince, DestinationMB=iff(DestinationMB < 1,round(DestinationMB,3),round(DestinationMB,1)), Message`;

// Agents: last heartbeat of each computer; the empty branch keeps the schema when there is no Heartbeat table
export const agentStage = `| extend MinutesSince=max_of(tolong((now() - LastHeartbeat) / 1m),tolong(0))
| extend Code=case(MinutesSince <= ${AGENT_ACTIVE_MINUTES},${A.ok.cod},MinutesSince <= FreshnessHours * 60,${A.late.cod},${A.down.cod})
| extend State=${labelCase(AGENT_STATE)}`;

const agentsLet = `let Agents = union isfuzzy=true
    (Heartbeat
    | where TimeGenerated {TimeRange}
    | summarize arg_max(TimeGenerated,Category,OSType,Version), Heartbeats=count() by Machine=Computer
    | project Machine, LastHeartbeat=TimeGenerated, Agent=Category, OS=OSType, Version, Heartbeats),
    (datatable(Machine:string, LastHeartbeat:datetime, Agent:string, OS:string, Version:string, Heartbeats:long)[])
    ${indent(agentStage)};`;

export const agentsPreamble = `let FreshnessHours = {Freshness};
${agentsLet}`;

const agentKpiQuery = `${agentsPreamble}
Agents
| summarize Total=count(), Active=countif(Code == ${A.ok.cod}), Late=countif(Code == ${A.late.cod}), NoHeartbeat=countif(Code == ${A.down.cod})
| extend Tiles=pack_array(pack('Metric','Computers with an agent','Value',Total),pack('Metric','${ICON.ok} Active (heartbeat in the last ${AGENT_ACTIVE_MINUTES} min)','Value',Active),pack('Metric','${ICON.warn} Late heartbeat','Value',Late),pack('Metric','${ICON.off} No heartbeat ({Freshness} h or more)','Value',NoHeartbeat))
| mv-expand Tiles
| project Metric=tostring(Tiles.Metric), Value=toreal(Tiles.Value)`;

const agentsQuery = `${agentsPreamble}
Agents
| where '{Show}' == 'All' or Code <= ${A.late.cod}
| order by Code asc, MinutesSince desc, Machine asc
| take ${ROW_LIMIT}
| project State, Machine, Agent, OS, Version, LastHeartbeat=format_datetime(LastHeartbeat,'yyyy-MM-dd HH:mm'), HoursSince=round(MinutesSince / 60.0,1), Heartbeats`;

const stateThresholds = {
  thresholdsOptions: 'colors',
  thresholdsGrid: [
    { operator: 'startsWith', thresholdValue: ICON.ok, representation: 'green', text: '{0}{1}' },
    { operator: 'startsWith', thresholdValue: ICON.warn, representation: 'orange', text: '{0}{1}' },
    { operator: 'startsWith', thresholdValue: ICON.off, representation: 'redBright', text: '{0}{1}' },
    { operator: 'startsWith', thresholdValue: ICON.fresh, representation: 'blue', text: '{0}{1}' },
    { operator: 'Default', thresholdValue: null, representation: 'gray', text: '{0}{1}' },
  ],
};

const failureThresholds = {
  thresholdsOptions: 'colors',
  thresholdsGrid: [
    { operator: '>', thresholdValue: '0', representation: 'redBright', text: '{0}{1}' },
    { operator: 'Default', thresholdValue: null, representation: 'green', text: '{0}{1}' },
  ],
};

export const tileSettings = {
  showBorder: false,
  titleContent: { columnMatch: 'Metric', formatter: 1 },
  leftContent: { columnMatch: 'Value', formatter: 12, formatOptions: { palette: 'auto' }, numberFormat: { unit: 17, options: { style: 'decimal', maximumFractionDigits: 0 } } },
};

const seriesLabelSettings = Object.entries(ORIGIN_SERIES).map(([seriesName, v]) => ({ seriesName, ...v }));

export const queryDefinitions = [
  { name: 'table-kpis', title: 'Tables summary', query: tableKpiQuery, visualization: 'tiles', tileSettings },
  {
    name: 'by-origin', title: 'Table status by source', query: byOriginQuery, visualization: 'barchart', customWidth: '50',
    chartSettings: { xAxis: 'Origin', yAxis: Object.keys(ORIGIN_SERIES), showLegend: true, seriesLabelSettings },
  },
  {
    name: 'daily', title: 'Tables with data per day and source', query: dailyQuery, visualization: 'timechart', customWidth: '50',
    chartSettings: { showLegend: true, ymin: 0 },
  },
  {
    name: 'tables', title: 'Tables: are they receiving data?', query: tablesQuery, visualization: 'table',
    noDataMessage: 'No usage data (Usage table) for this workspace and history. Check the selected workspace and that your account can read it.',
    gridSettings: {
      filter: true,
      formatters: [
        { columnMatch: 'State', formatter: 18, formatOptions: { ...stateThresholds, customColumnWidthSetting: '28ch' } },
        { columnMatch: 'TableName', formatter: 1, formatOptions: { customColumnWidthSetting: '38ch' } },
        { columnMatch: 'Origin', formatter: 1, formatOptions: { customColumnWidthSetting: '30ch' } },
        { columnMatch: 'Note', formatter: 1, formatOptions: { customColumnWidthSetting: '70ch' } },
      ],
      labelSettings: [
        { columnId: 'TableName', label: 'Table' },
        { columnId: 'Origin', label: 'Source' },
        { columnId: 'LastData', label: 'Last hour with data (UTC)' },
        { columnId: 'HoursSince', label: 'Hours without data' },
        { columnId: 'Frequency', label: 'Cadence' },
        { columnId: 'MBWindow', label: 'MB in the window' },
        { columnId: 'MBPrevious', label: 'MB in the previous window' },
        { columnId: 'ChangePct', label: 'Change (%)' },
        { columnId: 'FirstData', label: 'First data in history' },
      ],
    },
  },
  { name: 'connector-kpis', title: 'Connectors summary', query: connectorKpiQuery, visualization: 'tiles', tileSettings },
  {
    name: 'connectors', title: 'Sentinel connectors (SentinelHealth) and their destination table', query: connectorsQuery, visualization: 'table',
    noDataMessage: 'ℹ️ SentinelHealth has no connector events in the history. Turn on health monitoring in Sentinel (Configuration > Settings > Auditing and health monitoring); also, only some connectors report.',
    gridSettings: {
      filter: true,
      formatters: [
        { columnMatch: 'State', formatter: 18, formatOptions: { ...stateThresholds, customColumnWidthSetting: '28ch' } },
        { columnMatch: 'Connector', formatter: 1, formatOptions: { customColumnWidthSetting: '50ch' } },
        { columnMatch: 'ConnectorKind', formatter: 1, formatOptions: { customColumnWidthSetting: '30ch' } },
        { columnMatch: 'Destination', formatter: 1, formatOptions: { customColumnWidthSetting: '30ch' } },
        { columnMatch: 'Failures', formatter: 18, formatOptions: { ...failureThresholds, customColumnWidthSetting: '10ch' } },
        { columnMatch: 'Message', formatter: 1, formatOptions: { customColumnWidthSetting: '80ch' } },
      ],
      labelSettings: [
        { columnId: 'ConnectorKind', label: 'Connector kind' },
        { columnId: 'Destination', label: 'Destination table' },
        { columnId: 'Checks', label: 'Health events (window)' },
        { columnId: 'Failures', label: 'Failures (window)' },
        { columnId: 'LastSuccess', label: 'Last success (UTC)' },
        { columnId: 'LastFailure', label: 'Last failure (UTC)' },
        { columnId: 'DestinationHoursSince', label: 'Hours without data in destination' },
        { columnId: 'DestinationMB', label: 'MB in destination (window)' },
      ],
    },
  },
  { name: 'agent-kpis', title: 'Agents summary', query: agentKpiQuery, visualization: 'tiles', tileSettings },
  {
    name: 'agents', title: 'Azure Monitor / Log Analytics agents (Heartbeat)', query: agentsQuery, visualization: 'table',
    noDataMessage: 'ℹ️ No Heartbeat records in this workspace and history: it is not receiving data from agents (AMA or MMA).',
    gridSettings: {
      filter: true,
      formatters: [
        { columnMatch: 'State', formatter: 18, formatOptions: { ...stateThresholds, customColumnWidthSetting: '24ch' } },
        { columnMatch: 'Machine', formatter: 1, formatOptions: { customColumnWidthSetting: '44ch' } },
        { columnMatch: 'Agent', formatter: 1, formatOptions: { customColumnWidthSetting: '24ch' } },
      ],
      labelSettings: [
        { columnId: 'Machine', label: 'Computer' },
        { columnId: 'OS', label: 'OS' },
        { columnId: 'LastHeartbeat', label: 'Last heartbeat (UTC)' },
        { columnId: 'HoursSince', label: 'Hours without heartbeat' },
        { columnId: 'Heartbeats', label: 'Heartbeats in history' },
      ],
    },
  },
];

const text = (name, json) => ({ type: 1, name, content: { json } });

const header = `# Microsoft Sentinel | Ingestion health check
### Are my connectors and tables still sending data?
Checks every **table** in the workspace with \`Usage\`, every **connector** with \`SentinelHealth\` and every **agent** with \`Heartbeat\`. Everything is read-only: it doesn't create rules or change any settings.

**How to use it**
1. Pick the **Sentinel workspace** and the **reference history** (30 days recommended).
2. Set how many days without data count as a problem (**7 days** recommended), after how many hours stale data should warn (**24 h**) and which volume drop matters (**50 %**).
3. Optional: type your SOC's **required tables** to catch the ones that never showed up.
4. Review the summaries and the lists, sorted from worst to best.

| Icon | Meaning |
|---|---|
| ${ICON.ok} | Receiving data normally |
| ${ICON.warn} | Warning: stale data, volume drop, intermittent connector or no data in destination, late heartbeat |
| ${ICON.off} | No data in the window, required table missing, failing connector or agent without heartbeat |
| ${ICON.fresh} | New table: not enough history yet to compare its volume |`;

const sectionTables = `## 1. Log Analytics tables
A table is considered down if it gets no data during the selected window. Before that point you get a warning if the last data is older than the freshness threshold or if the volume drops compared to the previous window.`;

const sectionConnectors = `## 2. Sentinel connectors
Status of each connector's last attempt according to \`SentinelHealth\`, cross-checked with the data that actually lands in its destination table.`;

const sectionAgents = `## 3. Agents
Last heartbeat of each computer with the Azure Monitor Agent (AMA) or the Log Analytics agent (MMA).`;

const notes = `## How to read it and limits
- **Tables**: computed from \`Usage\`, which summarizes volume per hour and table (billable or not). It takes between 1 and 3 hours to reflect new data and has one-hour granularity; that's why the freshness threshold starts at 3 hours.
- **Cadence**: to avoid warnings on tables with periodic ingestion, the freshness threshold is stretched to ${CADENCE_FACTOR} times each table's usual interval (*Daily*, *Weekly*...). Tables that only see activity during business hours may warn on weekends: raise the freshness threshold to 72 hours.
- **Volume**: compares the current window with the previous one of the same length. New tables (first data within the last two windows) and tables with less than ${Math.round(MIN_COMPARABLE_MB * 1000)} KB in the previous window are not compared.
- **Tables that never sent data** don't show up in \`Usage\`: list them under *required tables* so they get flagged as ${TABLE_STATE.missing.label}.
- **Source**: inferred from the table name (Entra ID, Defender XDR, Microsoft 365, AWS, GCP...). \`_CL\` tables are grouped separately and anything that doesn't match shows as *${OTHER_ORIGIN}*.
- **Connectors**: only those that write to \`SentinelHealth\` report (requires turning on *Auditing and health monitoring*). A connector in *${CONNECTOR_STATE.noData.label.replace(/^\S+ /, '')}* answers without errors but its table gets no data: that's normal for sources that only log when they find something.
- **Agents**: decommissioned computers keep showing as *${AGENT_STATE.down.label.replace(/^\S+ /, '')}* until their last heartbeat falls out of the history.
- **Notifications**: this workbook doesn't alert on its own. To get alerts, turn the same logic into an analytics rule or a log search alert.
- **More analysis**: the *Data collection health monitoring* template in the Sentinel Content hub adds ingestion latency and anomaly detection.
- **Limits**: current snapshot, times in UTC, up to ${ROW_LIMIT} rows per list and only what your account can see in the workspace.`;

const dropdown = ({ id, name, label, options, value }) => ({
  id, version: 'KqlParameterItem/1.0', name, label, type: 2, isRequired: true,
  typeSettings: { additionalResourceOptions: [], showDefault: false },
  jsonData: JSON.stringify(options.map(o => (typeof o === 'string' ? { value: o, label: o } : o)).map(o => ({ ...o, ...(o.value === value ? { selected: true } : {}) }))),
  value,
});

const WORKSPACE_TYPE = 'microsoft.operationalinsights/workspaces';
const SOLUTION_TYPE = 'microsoft.operationsmanagement/solutions';

// Lists workspaces with Microsoft Sentinel (SecurityInsights solution) first and preselected; the rest by retention.
// A single read of resources and no join: the solution is matched to its workspace by the lowercase resource ID
export const workspaceQuery = `resources
| where type =~ '${WORKSPACE_TYPE}' or (type =~ '${SOLUTION_TYPE}' and name matches regex '^SecurityInsights')
| extend Key=tolower(iff(type =~ '${SOLUTION_TYPE}',tostring(properties.workspaceResourceId),id))
| summarize Solutions=countif(type =~ '${SOLUTION_TYPE}'), Retention=max(toint(properties.retentionInDays)), Id=take_anyif(id,type =~ '${WORKSPACE_TYPE}'), WorkspaceName=take_anyif(name,type =~ '${WORKSPACE_TYPE}'), RgName=take_anyif(resourceGroup,type =~ '${WORKSPACE_TYPE}') by Key
| where isnotempty(Id)
| extend Sentinel=Solutions > 0
| order by Sentinel desc, Retention desc, WorkspaceName asc
| project value=Id, label=strcat(WorkspaceName,iff(Sentinel,' · Sentinel',''),' · ',tostring(Retention),' days retention (',RgName,')'), selected=Sentinel`;

export const parameters = {
  type: 9, name: 'parameters',
  content: {
    version: 'KqlParameterItem/1.0', style: 'pills',
    parameters: [
      {
        id: 'subscription', version: 'KqlParameterItem/1.0', name: 'Subscription', label: 'Subscriptions to search for the workspace', type: 6, isRequired: true, multiSelect: true, quote: "'", delimiter: ',',
        typeSettings: { additionalResourceOptions: ['value::all'], includeAll: true, showDefault: false },
        value: ['value::all'],
      },
      {
        id: 'workspace', version: 'KqlParameterItem/1.0', name: 'Workspace', label: 'Microsoft Sentinel workspace (Log Analytics)', type: 2, isRequired: true, multiSelect: false,
        query: workspaceQuery,
        crossComponentResources: ['{Subscription}'], typeSettings: { additionalResourceOptions: [], showDefault: false },
        queryType: 1, resourceType: 'microsoft.resourcegraph/resources',
      },
      {
        id: 'timerange', version: 'KqlParameterItem/1.0', name: 'TimeRange', label: 'Reference history', type: 4, isRequired: true,
        typeSettings: { selectableValues: HISTORY_OPTIONS.map(days => ({ durationMs: days * DAY_MS })), allowCustom: false },
        value: { durationMs: DEFAULT_HISTORY_DAYS * DAY_MS },
      },
      dropdown({ id: 'ventana', name: 'Window', label: 'Must have data in the last', options: WINDOW_OPTIONS, value: DEFAULT_WINDOW }),
      dropdown({ id: 'frescura', name: 'Freshness', label: 'Warn if the last data is older than', options: FRESHNESS_OPTIONS, value: DEFAULT_FRESHNESS }),
      dropdown({ id: 'caida', name: 'VolumeDrop', label: 'Warn if volume drops more than', options: DROP_OPTIONS, value: DEFAULT_DROP }),
      { id: 'esperadas', version: 'KqlParameterItem/1.0', name: 'ExpectedTables', label: 'Required tables (optional, comma-separated)', type: 1, isRequired: false, value: '' },
      dropdown({ id: 'mostrar', name: 'Show', label: 'Show', options: SHOW_OPTIONS, value: SHOW_OPTIONS[0] }),
    ],
  },
};

export const panel = ({ name, title, query, visualization, customWidth, ...rest }) => ({
  type: 3, name,
  ...(customWidth ? { customWidth } : {}),
  content: {
    version: 'KqlItem/1.0', title, query, size: 0, timeContextFromParameter: 'TimeRange',
    queryType: 0, resourceType: 'microsoft.operationalinsights/workspaces', crossComponentResources: ['{Workspace}'],
    visualization,
    noDataMessage: 'No records for the current scope. Check the workspace and the history.',
    ...rest,
  },
});

export function buildWorkbook() {
  const byName = Object.fromEntries(queryDefinitions.map(d => [d.name, panel(d)]));
  return {
    version: 'Notebook/1.0',
    items: [
      text('header', header),
      parameters,
      text('section-tables', sectionTables),
      byName['table-kpis'],
      byName['by-origin'],
      byName.daily,
      byName.tables,
      text('section-connectors', sectionConnectors),
      byName['connector-kpis'],
      byName.connectors,
      text('section-agents', sectionAgents),
      byName['agent-kpis'],
      byName.agents,
      text('notes', notes),
    ],
    isLocked: true,
    fallbackResourceIds: ['Azure Monitor'],
  };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const serialized = `${JSON.stringify(buildWorkbook(), null, 2)}\n`;
  for (const extension of ['workbook', 'json']) {
    writeFileSync(join(directory, `SentinelHealthCheck.${extension}`), serialized);
  }
  console.log(`Generated Sentinel health check workbook: ${queryDefinitions.length} Log Analytics panels.`);
}
