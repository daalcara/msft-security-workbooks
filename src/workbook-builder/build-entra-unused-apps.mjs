import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';

const directory = dirname(fileURLToPath(import.meta.url));

export const ICON = { active: '🟢', recent: '🟡', stale: '🟠', old: '🔴', ok: '✅', warn: '⚠️', off: '❌', optional: '➖' };

// Public owner tenants of Microsoft first-party applications (Microsoft Services and Microsoft corp)
export const MICROSOFT_TENANTS = ['f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47'];

// Every table where Entra records application activity. required = without it, apps that only use that flow would wrongly show as inactive
export const SIGNIN_TABLES = [
  { table: 'SigninLogs', type: 'Interactive user', description: 'User sign-ins', required: true },
  { table: 'AADNonInteractiveUserSignInLogs', type: 'Non-interactive user', description: 'Tokens refreshed on behalf of users', required: true },
  { table: 'AADServicePrincipalSignInLogs', type: 'Service principal', description: 'Apps that authenticate with their own credentials (client credentials)', required: true },
  { table: 'AADManagedIdentitySignInLogs', type: 'Managed identity', description: 'Managed identities of Azure resources', required: true },
  { table: 'MicrosoftServicePrincipalSignInLogs', type: 'Microsoft service principal', description: 'Microsoft first-party apps accessing your tenant', required: false },
];

export const THRESHOLD_OPTIONS = [
  { value: '30', label: '30 days' },
  { value: '60', label: '60 days' },
  { value: '90', label: '90 days (3 months)' },
  { value: '180', label: '180 days (6 months)' },
  { value: '365', label: '365 days (1 year)' },
  { value: '730', label: '730 days (2 years)' },
];
export const DEFAULT_THRESHOLD = '365';

export const OWNER_OPTIONS = ['Own and third-party', 'Own', 'Third-party', 'Microsoft', 'All'];
export const DEFAULT_OWNER = 'Own and third-party';

export const SHOW_OPTIONS = ['Inactive only', 'All'];

export const DAY_MS = 86_400_000;
export const HISTORY_OPTIONS = [90, 180, 365, 730];
export const DEFAULT_HISTORY_DAYS = 730;

export const ROW_LIMIT = 2000;
// After three days without new records the table's ingestion is considered stopped
export const STALE_INGESTION_DAYS = 3;

const quoted = values => values.map(v => `'${v}'`).join(',');

// Each branch summarizes its table before the union to cut volume; column_ifexists avoids errors if a table lacks a column
const branch = ({ table, type }) => `(${table}
    | where TimeGenerated {TimeRange}
    | summarize LastSeen=max(TimeGenerated), FirstSeen=min(TimeGenerated), SignIns=count(), Succeeded=countif(tostring(column_ifexists('ResultType','')) == '0') by Tenant=tostring(column_ifexists('AADTenantId','')), AppId=tolower(tostring(column_ifexists('AppId',''))), App=tostring(coalesce(column_ifexists('AppDisplayName',''),column_ifexists('ServicePrincipalName',''))), AppOwner=tolower(tostring(column_ifexists('AppOwnerTenantId',''))), ResId=tolower(tostring(column_ifexists('ResourceIdentity',''))), ResName=tostring(column_ifexists('ResourceDisplayName','')), ResOwner=tolower(tostring(column_ifexists('ResourceOwnerTenantId','')))
    | extend SignInType='${type}')`;

const usageLet = `let SignInUsage = materialize(union isfuzzy=true
    ${SIGNIN_TABLES.map(branch).join(',\n    ')});`;

// An application is in use whether it acts as the client (AppId) or as the resource or API (ResourceIdentity)
const activityLet = `let Activity = union
    (SignInUsage | project Tenant, Id=AppId, AppName=App, OwnerTenant=AppOwner, Role='Client', SignInType, LastSeen, FirstSeen, SignIns, Succeeded),
    (SignInUsage | project Tenant, Id=ResId, AppName=ResName, OwnerTenant=ResOwner, Role='Resource', SignInType, LastSeen, FirstSeen, SignIns, Succeeded)
    | where isnotempty(Id);`;

export const ownerPredicate = value => `case(${value} == 'All',true,${value} == 'Own and third-party',Owner != 'Microsoft',${value} == 'Own',Owner == 'Own',Owner == ${value})`;

// Merges the activity rows (client and resource, all tables) into one row per application: last activity, types used and totals
export const aggregateStage = `| summarize arg_max(LastSeen, SignInType, Role), FirstSeen=min(FirstSeen), SignIns=sum(SignIns), Succeeded=sum(Succeeded), SignInTypes=make_set(SignInType), AppName=take_anyif(AppName,isnotempty(AppName)), OwnerTenant=take_anyif(OwnerTenant,isnotempty(OwnerTenant)), Tenant=take_any(Tenant) by Id`;

// Classifies each application by owner and by the age of its last activity
export const classifyStage = `| extend Owner=case(isempty(OwnerTenant),'Unknown',OwnerTenant == tolower(Tenant),'Own',OwnerTenant in (${quoted(MICROSOFT_TENANTS)}),'Microsoft','Third-party')
| extend DaysIdle=max_of(tolong((now() - LastSeen) / 1d),tolong(0))
| extend Inactive=DaysIdle >= {Days}
| extend State=iff(Inactive,case(DaysIdle >= 365,'${ICON.old} Inactive ≥ 1 year',DaysIdle >= 180,'${ICON.stale} Inactive 6-12 months','${ICON.recent} Inactive < 6 months'),'${ICON.active} Active')
| extend AgeBucket=case(DaysIdle < 30,'< 30 days',DaysIdle < 90,'30-89 days',DaysIdle < 180,'90-179 days',DaysIdle < 365,'180-364 days','≥ 365 days')
| extend BucketOrder=case(DaysIdle < 30,1,DaysIdle < 90,2,DaysIdle < 180,3,DaysIdle < 365,4,5)`;

const indent = stage => stage.replaceAll('\n', '\n    ');

const appsLet = `let Apps = Activity
    ${indent(aggregateStage)}
    ${indent(classifyStage)}
    | where ${ownerPredicate("'{OwnerFilter}'")};`;

export const preamble = `${usageLet}
${activityLet}
${appsLet}`;

const kpiQuery = `${preamble}
Apps
| summarize Total=count(), InactiveApps=countif(Inactive)
| extend ActiveApps=Total - InactiveApps, Percent=iff(Total == 0,0.0,round(100.0 * InactiveApps / Total,0))
| extend Tiles=pack_array(pack('Metric','Apps with recorded activity','Value',Total),pack('Metric','${ICON.active} Active in the last {Days} days','Value',ActiveApps),pack('Metric','${ICON.old} No activity for {Days} days or more','Value',InactiveApps),pack('Metric','% of apps with no activity','Value',Percent))
| mv-expand Tiles
| project Metric=tostring(Tiles.Metric), Value=toreal(Tiles.Value)`;

const agingQuery = `${preamble}
Apps
| summarize AppCount=count() by AgeBucket, BucketOrder
| order by BucketOrder asc
| project AgeBucket, AppCount`;

const listQuery = `${preamble}
Apps
| where '{Show}' == 'All' or Inactive
| order by DaysIdle desc, AppName asc
| take ${ROW_LIMIT}
| project State, Application=coalesce(AppName,'(no name)'), AppId=Id, Owner, LastActivity=format_datetime(LastSeen,'yyyy-MM-dd HH:mm'), DaysIdle, LastSeenAs=strcat(Role,' · ',SignInType), SignInTypes=strcat_array(SignInTypes,', '), SignIns, Succeeded, FirstRecord=format_datetime(FirstSeen,'yyyy-MM-dd')`;

const expectedTables = `let Expected = datatable(SignInType:string, TableName:string, Details:string, Required:bool, SortOrder:int)[
    ${SIGNIN_TABLES.map((t, i) => `'${t.type}','${t.table}','${t.description}',${t.required},${i + 1}`).join(',\n    ')}
];`;

export const coverageQuery = `${usageLet}
${expectedTables}
Expected
| lookup kind=leftouter (SignInUsage | summarize Records=sum(SignIns), AppCount=dcount(AppId), FirstSeen=min(FirstSeen), LastSeen=max(LastSeen) by SignInType) on SignInType
| extend Records=coalesce(Records,tolong(0)), AppCount=coalesce(AppCount,tolong(0))
| extend HistoryDays=max_of(tolong((now() - FirstSeen) / 1d),tolong(0)), DaysSinceLast=max_of(tolong((now() - LastSeen) / 1d),tolong(0))
| extend State=case(Records == 0 and Required,'${ICON.off} No data',Records == 0,'${ICON.optional} No data (optional)',DaysSinceLast >= ${STALE_INGESTION_DAYS},'${ICON.warn} Ingestion stopped',HistoryDays < {Days},'${ICON.warn} Not enough history','${ICON.ok} Enough')
| extend Note=case(Records == 0 and Required,'No records in this workspace: pick the one receiving Entra logs or enable this category in the diagnostic settings',Records == 0,'Only shows up if the Entra diagnostic setting sends this category',DaysSinceLast >= ${STALE_INGESTION_DAYS},strcat('Last record ',DaysSinceLast,' days ago: apps used since then will look inactive'),HistoryDays < {Days},strcat('Only ',HistoryDays,' days of history vs the {Days}-day threshold: you cannot claim {Days} days of inactivity'),'Covers the selected threshold')
| order by SortOrder asc
| project State, Source=SignInType, TableName, Details, Records, AppCount, FirstRecord=format_datetime(FirstSeen,'yyyy-MM-dd'), LastRecord=format_datetime(LastSeen,'yyyy-MM-dd HH:mm'), HistoryDays, Note`;

const coverageThresholds = {
  thresholdsOptions: 'colors',
  thresholdsGrid: [
    { operator: 'startsWith', thresholdValue: ICON.ok, representation: 'green', text: '{0}{1}' },
    { operator: 'startsWith', thresholdValue: ICON.warn, representation: 'orange', text: '{0}{1}' },
    { operator: 'startsWith', thresholdValue: ICON.off, representation: 'redBright', text: '{0}{1}' },
    { operator: 'Default', thresholdValue: null, representation: 'gray', text: '{0}{1}' },
  ],
};

const stateThresholds = {
  thresholdsOptions: 'colors',
  thresholdsGrid: [
    { operator: 'startsWith', thresholdValue: ICON.active, representation: 'green', text: '{0}{1}' },
    { operator: 'startsWith', thresholdValue: ICON.recent, representation: 'yellow', text: '{0}{1}' },
    { operator: 'startsWith', thresholdValue: ICON.stale, representation: 'orange', text: '{0}{1}' },
    { operator: 'startsWith', thresholdValue: ICON.old, representation: 'redBright', text: '{0}{1}' },
    { operator: 'Default', thresholdValue: null, representation: 'gray', text: '{0}{1}' },
  ],
};

const daysThresholds = {
  thresholdsOptions: 'colors',
  thresholdsGrid: [
    { operator: '>=', thresholdValue: '365', representation: 'redBright', text: '{0}{1}' },
    { operator: '>=', thresholdValue: '180', representation: 'orange', text: '{0}{1}' },
    { operator: '>=', thresholdValue: '90', representation: 'yellow', text: '{0}{1}' },
    { operator: 'Default', thresholdValue: null, representation: 'green', text: '{0}{1}' },
  ],
};

export const tileSettings = {
  showBorder: false,
  titleContent: { columnMatch: 'Metric', formatter: 1 },
  leftContent: { columnMatch: 'Value', formatter: 12, formatOptions: { palette: 'auto' }, numberFormat: { unit: 17, options: { style: 'decimal', maximumFractionDigits: 0 } } },
};

export const AGING_COLORS = [
  { seriesName: '< 30 days', color: 'green' },
  { seriesName: '30-89 days', color: 'yellow' },
  { seriesName: '90-179 days', color: 'orange' },
  { seriesName: '180-364 days', color: 'redBright' },
  { seriesName: '≥ 365 days', color: 'red' },
];

export const queryDefinitions = [
  {
    name: 'coverage', title: 'Data coverage: which sign-ins are there and since when', query: coverageQuery, visualization: 'table',
    noDataMessage: 'No records: pick the Log Analytics workspace that receives the Entra sign-in logs.',
    gridSettings: {
      formatters: [
        { columnMatch: 'State', formatter: 18, formatOptions: { ...coverageThresholds, customColumnWidthSetting: '26ch' } },
        { columnMatch: 'Source', formatter: 1, formatOptions: { customColumnWidthSetting: '26ch' } },
        { columnMatch: 'TableName', formatter: 1, formatOptions: { customColumnWidthSetting: '38ch' } },
        { columnMatch: 'Details', formatter: 1, formatOptions: { customColumnWidthSetting: '60ch' } },
      ],
      labelSettings: [
        { columnId: 'TableName', label: 'Table' },
        { columnId: 'Details', label: 'What it records' },
        { columnId: 'AppCount', label: 'Apps' },
        { columnId: 'FirstRecord', label: 'First record' },
        { columnId: 'LastRecord', label: 'Last record (UTC)' },
        { columnId: 'HistoryDays', label: 'Days of history' },
      ],
    },
  },
  { name: 'kpis', title: 'Summary', query: kpiQuery, visualization: 'tiles', tileSettings },
  {
    name: 'aging', title: 'Apps by age of their last activity', query: agingQuery, visualization: 'piechart', customWidth: '35',
    chartSettings: { showLegend: true, seriesLabelSettings: AGING_COLORS },
  },
  {
    name: 'list', title: 'Apps with no activity (last recorded activity)', query: listQuery, visualization: 'table', customWidth: '65',
    noDataMessage: `ℹ️ No app goes over the threshold in the analyzed logs. Check the data coverage first: with not enough history this result does not prove every app is in use.`,
    gridSettings: {
      filter: true,
      formatters: [
        { columnMatch: 'State', formatter: 18, formatOptions: { ...stateThresholds, customColumnWidthSetting: '24ch' } },
        { columnMatch: 'Application', formatter: 1, formatOptions: { customColumnWidthSetting: '34ch' } },
        { columnMatch: 'AppId', formatter: 1, formatOptions: { customColumnWidthSetting: '38ch' } },
        { columnMatch: 'DaysIdle', formatter: 18, formatOptions: { ...daysThresholds, customColumnWidthSetting: '12ch' } },
        { columnMatch: 'LastSeenAs', formatter: 1, formatOptions: { customColumnWidthSetting: '34ch' } },
        { columnMatch: 'SignInTypes', formatter: 1, formatOptions: { customColumnWidthSetting: '50ch' } },
      ],
      labelSettings: [
        { columnId: 'AppId', label: 'AppId (client ID)' },
        { columnId: 'Owner', label: 'App owner' },
        { columnId: 'LastActivity', label: 'Last activity (UTC)' },
        { columnId: 'DaysIdle', label: 'Days idle' },
        { columnId: 'LastSeenAs', label: 'Last seen as' },
        { columnId: 'SignInTypes', label: 'Activity types (history)' },
        { columnId: 'SignIns', label: 'Sign-ins (history)' },
        { columnId: 'FirstRecord', label: 'First record' },
      ],
    },
  },
];

const text = (name, json) => ({ type: 1, name, content: { json } });

const header = `# Entra ID | Apps with no sign-ins
### Applications whose last recorded activity is older than a threshold (30 days, 6 months, 1 year...)
Uses the Microsoft Entra sign-in logs sent to Log Analytics. An app counts as **active** if it shows up as the client or as the resource (API) in any sign-in: interactive user, non-interactive user, service principal or managed identity, successful or failed.

**How to use it**
1. Pick the **workspace** that receives the Entra logs and the **history to analyze**.
2. Pick the **inactivity threshold** and the app **owner** (Microsoft apps are excluded by default).
3. Check the **data coverage** first: "unused for 1 year" only holds if every table has at least 1 year of history and ingestion is still running.

| Icon | Meaning |
|---|---|
| ${ICON.active} | Active: there is activity within the threshold |
| ${ICON.recent} ${ICON.stale} ${ICON.old} | Inactive: no activity for the threshold or longer (${ICON.recent} under 6 months, ${ICON.stale} 6-12 months, ${ICON.old} 1 year or more) |
| ${ICON.ok} ${ICON.warn} ${ICON.off} | Data coverage: enough, limited or no data |`;

const notes = `## How to read it
- **No sign-ins doesn't always mean unused**: apps that authenticate with their own credentials (client credentials) only show up in \`AADServicePrincipalSignInLogs\`. If that category isn't exported, they look inactive even though they run every night. Check the coverage and, before deleting anything, disable the app and wait a full usage cycle.
- **What counts as activity**: any sign-in where the app is the client (\`AppId\`) or the resource (\`ResourceIdentity\`), successful or failed. A failed attempt still means something is using it.
- **Owner**: *Own* = registered in your tenant; *Microsoft* = Microsoft first-party apps; *Third-party* = everything else (multitenant). It comes from \`AppOwnerTenantId\` and \`ResourceOwnerTenantId\`.
- **Apps that never signed in**: they don't show up, because the logs only know apps that had activity. To list them use **Entra > Usage & insights > Service principal sign-in activity (preview)** or Microsoft Graph \`reports/servicePrincipalSignInActivities\` (beta), which report each service principal's last activity beyond the log retention.
- **History**: depends on the workspace retention and on when log export was turned on. Entra itself keeps sign-ins for 30 days (7 on Free).
- **Limits**: current snapshot, times in UTC, up to ${ROW_LIMIT} rows (oldest first) and only what your account can see in the workspace.`;

const dropdown = ({ id, name, label, options, value }) => ({
  id, version: 'KqlParameterItem/1.0', name, label, type: 2, isRequired: true,
  typeSettings: { additionalResourceOptions: [], showDefault: false },
  jsonData: JSON.stringify(options.map(o => (typeof o === 'string' ? { value: o, label: o } : o)).map(o => ({ ...o, ...(o.value === value ? { selected: true } : {}) }))),
  value,
});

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
        id: 'workspace', version: 'KqlParameterItem/1.0', name: 'Workspace', label: 'Log Analytics workspace (Entra logs)', type: 2, isRequired: true, multiSelect: false,
        query: "resources\n| where type =~ 'microsoft.operationalinsights/workspaces'\n| extend Retention=toint(properties.retentionInDays), JoinKey=1\n| join kind=inner (resources | where type =~ 'microsoft.operationalinsights/workspaces' | summarize MaxRetention=max(toint(properties.retentionInDays)) | extend JoinKey=1) on JoinKey\n| order by Retention desc, name asc\n| project value=id, label=strcat(name,' · ',tostring(Retention),' days of retention (',resourceGroup,')'), selected=(Retention == MaxRetention)",
        crossComponentResources: ['{Subscription}'], typeSettings: { additionalResourceOptions: [], showDefault: false },
        queryType: 1, resourceType: 'microsoft.resourcegraph/resources',
      },
      {
        id: 'timerange', version: 'KqlParameterItem/1.0', name: 'TimeRange', label: 'History to analyze', type: 4, isRequired: true,
        typeSettings: { selectableValues: HISTORY_OPTIONS.map(days => ({ durationMs: days * DAY_MS })), allowCustom: true },
        value: { durationMs: DEFAULT_HISTORY_DAYS * DAY_MS },
      },
      dropdown({ id: 'days', name: 'Days', label: 'No activity for', options: THRESHOLD_OPTIONS, value: DEFAULT_THRESHOLD }),
      dropdown({ id: 'owner', name: 'OwnerFilter', label: 'App owner', options: OWNER_OPTIONS, value: DEFAULT_OWNER }),
      dropdown({ id: 'show', name: 'Show', label: 'Show', options: SHOW_OPTIONS, value: SHOW_OPTIONS[0] }),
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
    noDataMessage: 'No records for the current scope. Check the workspace and the history; missing data does not mean the apps are unused.',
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
      byName.coverage,
      byName.kpis,
      byName.aging,
      byName.list,
      text('notes', notes),
    ],
    isLocked: true,
    fallbackResourceIds: ['Azure Active Directory'],
  };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const serialized = `${JSON.stringify(buildWorkbook(), null, 2)}\n`;
  for (const extension of ['workbook', 'json']) {
    writeFileSync(join(directory, `EntraID-UnusedApps.${extension}`), serialized);
  }
  console.log(`Generated Entra unused apps workbook: ${queryDefinitions.length} Log Analytics panels.`);
}
