import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';
import { workspaceQuery } from './build-sentinel-health.mjs';

const directory = dirname(fileURLToPath(import.meta.url));

export const ICON = { ok: '✅', warn: '⚠️', off: '❌', info: 'ℹ️' };
export const ICON_COLOR = { [ICON.ok]: 'green', [ICON.warn]: 'orange', [ICON.off]: 'redBright', [ICON.info]: 'blue' };

// Codes sort from worst to best; the last state of each list is the default value of the query
export const TABLE_STATE = {
  blind: { cod: 1, label: `${ICON.off} Used by rules, no data` },
  unused: { cod: 2, label: `${ICON.warn} Billable ingestion, no rules` },
  disabledOnly: { cod: 3, label: `${ICON.warn} Only in disabled rules` },
  free: { cod: 4, label: `${ICON.info} Free, no rules` },
  used: { cod: 5, label: `${ICON.ok} Used in detection` },
};

export const RULE_STATE = {
  blind: { cod: 1, label: `${ICON.off} Its tables have no data` },
  partial: { cod: 2, label: `${ICON.warn} Some table without data` },
  undetected: { cod: 3, label: `${ICON.warn} No table detected` },
  functions: { cod: 4, label: `${ICON.info} Functions or parsers only` },
  ok: { cod: 5, label: `${ICON.ok} Has data` },
};

export const DAY_MS = 86_400_000;
export const HISTORY_OPTIONS = [7, 30, 90];
export const DEFAULT_HISTORY_DAYS = 30;

// Reading the rows of a big table is expensive: the last day is enough by default
export const SOURCE_WINDOW_OPTIONS = [
  { value: '1', label: '1 day (recommended)' },
  { value: '7', label: '7 days' },
  { value: '30', label: '30 days' },
];
export const DEFAULT_SOURCE_WINDOW = '1';

export const GROUP_OPTIONS = [
  { value: 'both', label: 'Computer, resource or identity + event type' },
  { value: 'source', label: 'Computer, resource or identity only' },
  { value: 'detail', label: 'Event type or product only' },
];
export const DEFAULT_GROUP = 'both';

// The value is inserted into the JSONPath filter of the ARM call: with "Enabled and disabled" the condition always holds
export const RULE_SCOPE_OPTIONS = [
  { value: '@.properties.enabled==true && ', label: 'Enabled only (recommended)' },
  { value: 'true && ', label: 'Enabled and disabled' },
];
export const DEFAULT_RULE_SCOPE = RULE_SCOPE_OPTIONS[0].value;

export const SHOW_OPTIONS = ['All', 'Only warnings'];

export const ROW_LIMIT = 2000;
export const SOURCE_ROW_LIMIT = 500;
// Charts allow 10 series before grouping the rest into "Other": 9 plus the "Other" series
export const TOP_SERIES = 9;
export const RULE_NAMES_SHOWN = 8;
export const TABLE_PICKER_LIMIT = 100;

export const RULES_API = '2024-09-01';
export const TABLES_API = '2022-10-01';
// Rules travel raw inside a multi-line KQL literal: no escapes allowed and no base64 needed (33 % bigger)
export const RULES_LITERAL = '```{Rules}```';

const indent = stage => stage.replaceAll('\n', '\n    ');
// KQL verbatim literal: the single quote is written twice
export const verbatim = value => `@'${value.replaceAll("'", "''")}'`;

const labelCase = (states, variable = 'Code') => {
  const entries = Object.values(states);
  return `case(${entries.slice(0, -1).map(s => `${variable} == ${s.cod},'${s.label}'`).join(',')},'${entries.at(-1).label}')`;
};

const T = TABLE_STATE;
const R = RULE_STATE;

export const armQuery = (path, apiVersion, columnPath) => JSON.stringify({
  version: 'ARMEndpoint/1.0', data: null, headers: [], method: 'GET', path,
  urlParams: [{ key: 'api-version', value: apiVersion }], batchDisabled: false,
  transformers: [{ type: 'jsonpath', settings: { tablePath: '$', columns: [{ path: columnPath, columnid: 'Value' }] } }],
});

// Only scheduled and NRT rules, the ones with a KQL query; only their properties are sent (no id, etag or kind) to save size
export const RULES_PATH = "$.value[?({RuleScope}(@.kind=='Scheduled' || @.kind=='NRT'))].properties";
export const rulesArmQuery = armQuery('{Workspace}/providers/Microsoft.SecurityInsights/alertRules', RULES_API, RULES_PATH);
export const tableNamesArmQuery = armQuery('{Workspace}/tables', TABLES_API, '$.value[*].name');
export const tablePlansArmQuery = armQuery('{Workspace}/tables', TABLES_API, '$.value[*].properties.plan');

// With several matches the workbook joins the values with ", ": objects become a JSON array and names get separated
export const rulesSourceLet = `let RulesRaw = print Payload=parse_json(strcat('[',${RULES_LITERAL},']'))
    | mv-expand with_itemindex=Id R=Payload
    | project Id, RuleName=tostring(R.displayName), Enabled=tobool(R.enabled), Severity=tostring(R.severity), RuleKind=iff(isempty(tostring(R.queryFrequency)),'NRT','Scheduled'), RuleQuery=tostring(R.query)
    | where isnotempty(RuleName);`;

// Names and plans come from two calls in the same order; if they don't line up the plan is dropped. Usage fills the catalog if the call fails
export const catalogLet = `let Catalog = union
    (print Names=split('{TableNames}',', '), Plans=split('{TablePlans}',', ')
    | extend Aligned=array_length(Names) == array_length(Plans)
    | mv-expand with_itemindex=i TableName=Names to typeof(string)
    | project TableName, Plan=iff(Aligned,tostring(Plans[i]),'')),
    (Usage
    | where TimeGenerated {TimeRange}
    | distinct TableName=DataType
    | extend Plan='')
    | where TableName matches regex @'^[A-Za-z_][A-Za-z0-9_]*$'
    | summarize Plan=max(Plan) by TableName;`;

// Positions where KQL expects a table: start of the query, after ( { = ; (even across line breaks) and after join, lookup or union with their options (kind=, hint.x=...)
export const TABLE_POSITION_REGEX = String.raw`(?:\A|[;({=]|\bjoin\b|\blookup\b|\bunion\b)(?:\s*(?:kind|isfuzzy|withsource|hint\.[A-Za-z]+)\s*=\s*[A-Za-z0-9_]+)*\s*\(?\s*([A-Za-z_][A-Za-z0-9_]*)`;
// Remaining tables of a union (union A, B, C) up to the first pipe
export const UNION_LIST_REGEX = String.raw`\bunion\b([^|;]*)`;
export const IDENTIFIER_REGEX = String.raw`([A-Za-z_][A-Za-z0-9_]*)`;
// workspace('x').TableName and table('TableName')
export const QUALIFIED_REGEX = String.raw`\)\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)`;
export const TABLE_FUNCTION_REGEX = String.raw`\btable\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)`;
// ASIM parsers, im*/ASim* functions and watchlists: not tables, and the workbook doesn't resolve which tables they read
export const FUNCTION_REGEX = String.raw`\b(_Im_[A-Za-z0-9_]+|_ASim_[A-Za-z0-9_]+|_GetWatchlist|im[A-Z][A-Za-z0-9_]*|ASim[A-Z][A-Za-z0-9_]*)\b`;
// Tabular source of each statement (start, after ;, let x =, union, join/lookup with parentheses) and what follows: ( or : means a scalar function or a parameter
export const SOURCE_REGEX = String.raw`(?:\A|;|\blet\s+[A-Za-z_][A-Za-z0-9_]*\s*=|\bunion\b|\bjoin\b[^(|]*\(|\blookup\b[^(|]*\()\s*\(?\s*([A-Za-z_][A-Za-z0-9_]*)(\s*[(:]?)`;
export const LET_NAME_REGEX = String.raw`\blet\s+([A-Za-z_][A-Za-z0-9_]*)`;
export const KQL_KEYWORDS = ['let', 'print', 'range', 'union', 'join', 'lookup', 'kind', 'isfuzzy', 'withsource', 'view', 'set', 'declare', 'pattern', 'alias', 'restrict', 'evaluate', 'find', 'search', 'true', 'false', 'datatable', 'externaldata', 'materialize', 'toscalar', 'on', 'with'];
export const COMMENT_REGEX = String.raw`//[^\n]*`;

const all = (regex, source) => `coalesce(extract_all(${verbatim(regex)},${source}),dynamic([]))`;

// Per rule: catalog tables in table position and sources that are not tables (saved functions, parsers, watchlists).
// Comments are dropped first and names defined with let don't count as sources
export const referencesStage = `| extend CleanQuery=replace_regex(RuleQuery,${verbatim(COMMENT_REGEX)},'')
| extend Lets=${all(LET_NAME_REGEX, 'CleanQuery')}
| mv-apply F=${all(SOURCE_REGEX, 'CleanQuery')} to typeof(dynamic) on (
    where tostring(F[1]) !contains '(' and tostring(F[1]) !contains ':'
    | summarize Sources=make_set(tostring(F[0])))
| extend NonTableSources=set_difference(set_union(${all(FUNCTION_REGEX, 'CleanQuery')},Sources),Lets,dynamic(${JSON.stringify(KQL_KEYWORDS)}))
| extend Candidates=set_union(${all(TABLE_POSITION_REGEX, 'CleanQuery')},${all(QUALIFIED_REGEX, 'CleanQuery')},${all(TABLE_FUNCTION_REGEX, 'CleanQuery')},${all(IDENTIFIER_REGEX, `strcat_array(${all(UNION_LIST_REGEX, 'CleanQuery')},' ')`)},NonTableSources,dynamic(['']))
| mv-expand Candidate=Candidates to typeof(string)
| join kind=leftouter (Catalog) on $left.Candidate == $right.TableName
| summarize Tables=make_set_if(TableName,isnotempty(TableName)), Others=make_set_if(Candidate,isempty(TableName) and set_has_element(NonTableSources,Candidate)) by Id, RuleName, Enabled, Severity, RuleKind
| extend Functions=strcat_array(array_sort_asc(Others),', ')
| project-away Others`;

export const SEVERITY_CASE = "Severity";

export const usageLet = `let Days = max_of(({TimeRange:end} - {TimeRange:start}) / 1d,1.0);
let Ingestion = materialize(Usage
    | where TimeGenerated {TimeRange}
    | summarize GBTotal=sum(Quantity) / 1024.0, GBBillable=sumif(Quantity,IsBillable == true) / 1024.0, Solutions=make_set(Solution,5) by TableName=DataType);`;

export const rulesLet = `let RuleTables = materialize(RulesRaw
    ${indent(referencesStage)});`;

// State of each table from its ingestion and the number of enabled and disabled rules that read it
export const tableStage = `| extend Code=case(EnabledRules > 0 and GBTotal == 0,${T.blind.cod},EnabledRules > 0,${T.used.cod},DisabledRules > 0,${T.disabledOnly.cod},GBBillable > 0,${T.unused.cod},${T.free.cod})
| extend State=${labelCase(TABLE_STATE)}`;

export const tablesLet = `let ByTable = RuleTables
    | mv-expand TableName=Tables to typeof(string)
    | summarize EnabledRules=countif(Enabled), DisabledRules=countif(not(Enabled)), Names=make_set_if(RuleName,Enabled,${RULE_NAMES_SHOWN + 1}), DisabledNames=make_set_if(RuleName,not(Enabled),${RULE_NAMES_SHOWN + 1}) by TableName;
let Tables = materialize(Ingestion
    | join kind=fullouter ByTable on TableName
    | extend TableName=coalesce(TableName,TableName1)
    | join kind=leftouter (Catalog | project TableName, Plan) on TableName
    | extend GBTotal=coalesce(GBTotal,0.0), GBBillable=coalesce(GBBillable,0.0), EnabledRules=coalesce(EnabledRules,0), DisabledRules=coalesce(DisabledRules,0)
    ${indent(tableStage)}
    | extend RuleList=iff(EnabledRules > 0,Names,DisabledNames)
    | extend Rules=strcat(strcat_array(array_slice(RuleList,0,${RULE_NAMES_SHOWN - 1}),' · '),iff(array_length(RuleList) > ${RULE_NAMES_SHOWN},' · …',''))
    | project TableName, Plan, Solutions=strcat_array(Solutions,', '), GBTotal, GBBillable, EnabledRules, DisabledRules, Rules, Code, State);`;

export const tablesPreamble = `${rulesSourceLet}
${catalogLet}
${usageLet}
${rulesLet}
${tablesLet}`;

// Small volumes keep decimals so tables that do bill never show 0
const GB = value => `case(${value} < 0.001,round(${value},6),${value} < 1,round(${value},3),round(${value},2))`;

const tableKpiQuery = `${tablesPreamble}
let Total = toscalar(Tables | summarize sum(GBBillable));
Tables
| summarize Billable=sum(GBBillable), WithData=countif(GBTotal > 0), NoRulesGB=sumif(GBBillable,Code in (${T.unused.cod},${T.disabledOnly.cod})), Blind=countif(Code == ${T.blind.cod})
| extend Tiles=pack_array(pack('Metric','Billable GB in the period','Value',round(Billable,2)),pack('Metric','Billable GB per day (average)','Value',round(Billable / Days,2)),pack('Metric','Tables with ingestion','Value',WithData),pack('Metric','${ICON.warn} % of billable volume with no enabled rules','Value',iff(Total > 0,round(100.0 * NoRulesGB / Total,1),0.0)),pack('Metric','${ICON.off} Tables used by rules with no data','Value',Blind))
| mv-expand Tiles
| project Metric=tostring(Tiles.Metric), Value=toreal(Tiles.Value)`;

const byStateQuery = `${tablesPreamble}
Tables
| where GBBillable > 0
| summarize GB=round(sum(GBBillable),2) by State, Code
| order by Code asc
| project State, GB`;

const dailyQuery = `let Top = Usage
    | where TimeGenerated {TimeRange} and IsBillable == true
    | summarize GB=sum(Quantity) by DataType
    | top ${TOP_SERIES} by GB
    | project DataType;
Usage
| where TimeGenerated {TimeRange} and IsBillable == true
| extend TableName=iff(DataType in (Top),DataType,'Other')
| summarize GB=round(sum(Quantity) / 1024.0,3) by TableName, Day=bin(StartTime,1d)
| order by Day asc`;

const tablesQuery = `${tablesPreamble}
let Total = toscalar(Tables | summarize sum(GBBillable));
Tables
| where '{Show}' == 'All' or Code < ${T.free.cod}
| order by Code asc, GBBillable desc, TableName asc
| take ${ROW_LIMIT}
| project State, TableName, Plan, GBBillable=${GB('GBBillable')}, GBPerDay=${GB('GBBillable / Days')}, Percent=iff(Total > 0,round(100.0 * GBBillable / Total,2),0.0), GBTotal=${GB('GBTotal')}, EnabledRules, DisabledRules, Rules, Solutions`;

// Rules: state based on the data of their tables in the period
export const ruleStage = `| extend TableCount=array_length(Tables), NoDataCount=array_length(NoDataTables)
| extend Code=case(TableCount == 0 and isnotempty(Functions),${R.functions.cod},TableCount == 0,${R.undetected.cod},NoDataCount == TableCount,${R.blind.cod},NoDataCount > 0,${R.partial.cod},${R.ok.cod})
| extend State=${labelCase(RULE_STATE)}`;

// mv-expand drops rows with an empty array: rules with no recognized tables expand with an empty value so they are not lost
export const rulesStateLet = `let RuleStates = materialize(RuleTables
    | mv-expand TableName=iff(array_length(Tables) == 0,dynamic(['']),Tables) to typeof(string)
    | join kind=leftouter (Ingestion | project TableName, GBTotal, GBBillable) on TableName
    | summarize Tables=make_set_if(TableName,isnotempty(TableName)), NoDataTables=make_set_if(TableName,isnotempty(TableName) and coalesce(GBTotal,0.0) == 0), GBBillable=sum(coalesce(GBBillable,0.0)) by Id, RuleName, Enabled, Severity, RuleKind, Functions
    ${indent(ruleStage)});`;

export const rulesPreamble = `${rulesSourceLet}
${catalogLet}
${usageLet}
${rulesLet}
${rulesStateLet}`;

const ruleKpiQuery = `${rulesPreamble}
RuleStates
| summarize Total=count(), WithData=countif(Code == ${R.ok.cod}), NoDataTables=countif(Code in (${R.blind.cod},${R.partial.cod})), NoTable=countif(Code in (${R.undetected.cod},${R.functions.cod}))
| extend DistinctTables=toscalar(RuleStates | mv-expand Tables to typeof(string) | summarize dcount(Tables))
| extend Tiles=pack_array(pack('Metric','Rules analyzed (scheduled and NRT)','Value',Total),pack('Metric','${ICON.ok} Data in all their tables','Value',WithData),pack('Metric','${ICON.off} Some table without data','Value',NoDataTables),pack('Metric','${ICON.warn} No table detected (functions, parsers...)','Value',NoTable),pack('Metric','Distinct tables used','Value',DistinctTables))
| mv-expand Tiles
| project Metric=tostring(Tiles.Metric), Value=toreal(Tiles.Value)`;

const rulesQuery = `${rulesPreamble}
RuleStates
| where '{Show}' == 'All' or Code < ${R.ok.cod}
| order by Code asc, Enabled desc, RuleName asc
| take ${ROW_LIMIT}
| project State, RuleName, Enabled=iff(Enabled,'Yes','No'), Severity=${SEVERITY_CASE}, RuleKind, Tables=strcat_array(Tables,', '), NoDataTables=strcat_array(NoDataTables,', '), Functions, GBBillable=${GB('GBBillable')}`;

// Source of each row of the selected table: the first computer or resource field that exists and has a value, plus the event type or product
const field = name => `tostring(column_ifexists('${name}',''))`;
// Computer or resource first; for identity tables (Entra ID, Graph, Defender for Cloud Apps), the account or app generating the records
export const SOURCE_FIELDS = ['Computer', 'DeviceName', 'HostName', 'Hostname', 'DvcHostname', '_ResourceId', 'UserPrincipalName', 'AccountUpn', 'AccountDisplayName', 'AppId'];
export const DETAIL_FIELDS = ['Facility', 'EventID', 'ActionType', 'AppDisplayName', 'Application', 'Category', 'OperationName', 'Operation', 'EventType', 'Activity'];

export const sourceStage = `| extend Product=trim(@'\\s+',strcat(${field('DeviceVendor')},' ',${field('DeviceProduct')}))
| extend SourceName=coalesce(${SOURCE_FIELDS.map(field).join(',')},'(no computer, resource or identity)'), Detail=coalesce(Product,${DETAIL_FIELDS.map(field).join(',')},'(no type)')
| extend SourceName=iff(SourceName startswith '/subscriptions/',tolower(SourceName),SourceName)
| extend SourceName=iff('{GroupBy}' == 'detail','',SourceName), Detail=iff('{GroupBy}' == 'source','',Detail)`;

const sourceBase = `let SourceDays = {SourceWindow};
let Rows = table('{SourceTable}')
    | where TimeGenerated > ago(SourceDays * 1d)
    ${indent(sourceStage)};`;

const sourceQuery = `${sourceBase}
let Total = toscalar(Rows | summarize sum(_BilledSize));
Rows
| summarize Events=count(), MBTotal=sum(_BilledSize) / 1048576.0, MBBillable=sumif(_BilledSize,_IsBillable == true) / 1048576.0 by SourceName, Detail
| top ${SOURCE_ROW_LIMIT} by MBTotal desc
| project SourceName, Detail, Events, MBBillable=round(MBBillable,3), MBPerDay=round(MBBillable / SourceDays,3), Percent=iff(Total > 0,round(100.0 * MBTotal * 1048576.0 / Total,2),0.0), MBTotal=round(MBTotal,3)`;

const sourceTimeQuery = `${sourceBase}
let Top = Rows
    | summarize MB=sum(_BilledSize) by SourceName, Detail
    | top ${TOP_SERIES} by MB
    | project Key=strcat(SourceName,iff(isnotempty(SourceName) and isnotempty(Detail),' · ',''),Detail);
Rows
| extend Key=strcat(SourceName,iff(isnotempty(SourceName) and isnotempty(Detail),' · ',''),Detail)
| extend Series=iff(Key in (Top),Key,'Other')
| summarize MB=round(sum(_BilledSize) / 1048576.0,3) by Series, TimeBucket=bin(TimeGenerated,iff(SourceDays <= 1,1h,1d))
| order by TimeBucket asc`;

export const tablePickerQuery = `Usage
| where TimeGenerated {TimeRange}
| summarize GB=sum(Quantity) / 1024.0 by DataType
| top ${TABLE_PICKER_LIMIT} by GB desc
| serialize
| project value=DataType, label=strcat(DataType,' · ',tostring(round(GB,2)),' GB'), selected=row_number() == 1`;

const stateThresholds = {
  thresholdsOptions: 'colors',
  thresholdsGrid: [
    ...Object.entries(ICON_COLOR).map(([icon, representation]) => ({ operator: 'startsWith', thresholdValue: icon, representation, text: '{0}{1}' })),
    { operator: 'Default', thresholdValue: null, representation: 'gray', text: '{0}{1}' },
  ],
};

const bar = (palette, width = '14ch') => ({ formatter: 4, formatOptions: { palette, customColumnWidthSetting: width }, numberFormat: { unit: 0, options: { style: 'decimal', maximumFractionDigits: 6 } } });

export const tileSettings = {
  showBorder: false,
  titleContent: { columnMatch: 'Metric', formatter: 1 },
  leftContent: { columnMatch: 'Value', formatter: 12, formatOptions: { palette: 'auto' }, numberFormat: { unit: 17, options: { style: 'decimal', maximumFractionDigits: 2 } } },
};

export const STATE_SERIES = Object.fromEntries(Object.values(TABLE_STATE).map(s => [s.label, ICON_COLOR[s.label.split(' ')[0]]]));

export const queryDefinitions = [
  { name: 'table-kpis', title: 'Ingestion and detection summary', query: tableKpiQuery, visualization: 'tiles', tileSettings, usesRules: true },
  {
    name: 'by-state', title: 'Billable GB by usage in rules', query: byStateQuery, visualization: 'piechart', customWidth: '40', usesRules: true,
    chartSettings: { seriesLabelSettings: Object.entries(STATE_SERIES).map(([seriesName, color]) => ({ seriesName, color })) },
  },
  {
    name: 'daily', title: `Billable GB per day (top ${TOP_SERIES} tables by volume and the rest)`, query: dailyQuery, visualization: 'timechart', customWidth: '60',
    chartSettings: { showLegend: true, ymin: 0 },
  },
  {
    name: 'tables', title: 'Tables: ingested volume and the rules that read them', query: tablesQuery, visualization: 'table', usesRules: true,
    noDataMessage: 'No usage data (Usage table) or rules for this workspace and period. Check the selected workspace and that your account can read it.',
    gridSettings: {
      filter: true,
      formatters: [
        { columnMatch: 'State', formatter: 18, formatOptions: { ...stateThresholds, customColumnWidthSetting: '32ch' } },
        { columnMatch: 'TableName', formatter: 1, formatOptions: { customColumnWidthSetting: '34ch' } },
        { columnMatch: 'GBBillable', ...bar('blue') },
        { columnMatch: 'Percent', ...bar('purple', '12ch') },
        { columnMatch: 'Rules', formatter: 1, formatOptions: { customColumnWidthSetting: '80ch' } },
        { columnMatch: 'Solutions', formatter: 1, formatOptions: { customColumnWidthSetting: '40ch' } },
      ],
      labelSettings: [
        { columnId: 'TableName', label: 'Table' },
        { columnId: 'GBBillable', label: 'Billable GB' },
        { columnId: 'GBPerDay', label: 'Billable GB / day' },
        { columnId: 'Percent', label: '% of billable' },
        { columnId: 'GBTotal', label: 'Total GB' },
        { columnId: 'EnabledRules', label: 'Enabled rules' },
        { columnId: 'DisabledRules', label: 'Disabled rules' },
        { columnId: 'Rules', label: 'Rules that read it' },
      ],
    },
  },
  {
    name: 'sources', title: '{SourceTable} volume by source (last {SourceWindow} days)', query: sourceQuery, visualization: 'table', scope: 'source',
    noDataMessage: 'The selected table has no rows in that window.',
    gridSettings: {
      filter: true,
      formatters: [
        { columnMatch: 'SourceName', formatter: 1, formatOptions: { customColumnWidthSetting: '60ch' } },
        { columnMatch: 'Detail', formatter: 1, formatOptions: { customColumnWidthSetting: '40ch' } },
        { columnMatch: 'MBBillable', ...bar('blue') },
        { columnMatch: 'Percent', ...bar('purple', '12ch') },
      ],
      labelSettings: [
        { columnId: 'SourceName', label: 'Computer, resource or identity' },
        { columnId: 'Detail', label: 'Event type or product' },
        { columnId: 'MBBillable', label: 'Billable MB' },
        { columnId: 'MBPerDay', label: 'Billable MB / day' },
        { columnId: 'Percent', label: '% of the table' },
        { columnId: 'MBTotal', label: 'Total MB' },
      ],
    },
  },
  {
    name: 'sources-time', title: 'Top sources over time (MB)', query: sourceTimeQuery, visualization: 'timechart', scope: 'source',
    chartSettings: { showLegend: true, ymin: 0 },
  },
  { name: 'rule-kpis', title: 'Rules summary', query: ruleKpiQuery, visualization: 'tiles', tileSettings, usesRules: true },
  {
    name: 'rules', title: 'Analytics rules and the tables they read', query: rulesQuery, visualization: 'table', usesRules: true,
    noDataMessage: 'ℹ️ No scheduled or NRT rules were read. Check that your account has Microsoft Sentinel Reader on the workspace and the selected scope.',
    gridSettings: {
      filter: true,
      formatters: [
        { columnMatch: 'State', formatter: 18, formatOptions: { ...stateThresholds, customColumnWidthSetting: '30ch' } },
        { columnMatch: 'RuleName', formatter: 1, formatOptions: { customColumnWidthSetting: '60ch' } },
        { columnMatch: 'Tables', formatter: 1, formatOptions: { customColumnWidthSetting: '50ch' } },
        { columnMatch: 'NoDataTables', formatter: 1, formatOptions: { customColumnWidthSetting: '40ch' } },
        { columnMatch: 'Functions', formatter: 1, formatOptions: { customColumnWidthSetting: '40ch' } },
      ],
      labelSettings: [
        { columnId: 'RuleName', label: 'Rule' },
        { columnId: 'RuleKind', label: 'Kind' },
        { columnId: 'NoDataTables', label: 'Tables with no data in the period' },
        { columnId: 'Functions', label: 'Functions or parsers' },
        { columnId: 'GBBillable', label: 'Billable GB of its tables' },
      ],
    },
  },
];

const text = (name, json) => ({ type: 1, name, content: { json } });

const header = `# Microsoft Sentinel | Ingestion by source vs detection usage
### What am I ingesting, how much does each source weigh and which tables do my rules actually use?
Cross-checks the volume of every **table** (\`Usage\`) with the workspace's scheduled and NRT **analytics rules**, and breaks a table down by **computer, resource, identity or event type**. Everything is read-only: it doesn't change rules or settings.

**How to use it**
1. Pick the **Sentinel workspace** and the **period** (30 days recommended).
2. Choose which rules to analyze: **enabled only** (recommended) or disabled ones too.
3. Review the tables by state and, in section 2, pick a table to see which sources fill it.

| Icon | Meaning |
|---|---|
| ${ICON.ok} | The table has data and enabled rules read it |
| ${ICON.warn} | You pay for the ingestion but no enabled rule uses it, or the rule has no recognizable table |
| ${ICON.off} | Some rules read tables with no data in the period: they can't detect anything |
| ${ICON.info} | Free ingestion, or a rule based only on functions or parsers (ASIM, watchlists) |`;

const sectionTables = `## 1. Ingestion per table and usage in rules
Volume of each table in the period (\`Usage\`) and the number of rules that read it. Tables in ${TABLE_STATE.unused.label} are candidates to filter at the source, move to the **Basic/Auxiliary (data lake)** plan or cover with new detections.`;

const sectionSources = `## 2. Ingestion by source
Pick a table to split its volume (\`_BilledSize\`) by **computer, resource or identity** (\`Computer\`, \`DeviceName\`, \`HostName\`, \`_ResourceId\`, \`UserPrincipalName\`...) and by **event type or product** (\`DeviceVendor\`/\`DeviceProduct\`, \`Facility\`, \`EventID\`, \`ActionType\`, \`Category\`, \`OperationName\`...). It reads the table rows: start with 1 day on big tables.`;

const sectionRules = `## 3. Detection rules and the tables they read
Every scheduled or NRT rule with the tables it queries and the ones that got no data in the period.`;

const notes = `## How to read it and limits
- **Volume**: \`Usage\` summarizes per hour and table in GB; *billable* excludes free tables. It can lag 1-3 hours behind.
- **Rules**: only Microsoft Sentinel **scheduled and NRT** rules (the ones with a KQL query), read through the analytics rules API. Fusion, ML, Microsoft Security and **Defender XDR custom detections** are not included.
- **Table detection**: the text of each query is parsed and workspace table names are recognized in table positions (start of a statement, \`let x =\`, \`union\`, \`join\`, \`lookup\`, \`workspace().\`, \`table()\`). Comments are ignored. **ASIM parsers, functions and watchlists** are not resolved: they show up under *Functions or parsers*. Expect the odd false positive if a column is named like a table and comes right after \`(\` or \`=\`.
- **Ingestion without rules doesn't mean useless**: hunting, UEBA, workbooks, Defender XDR, retention or compliance may use it. Treat it as a starting point to decide on filtering or the table plan.
- **Size**: the rules travel inside each query and Log Analytics accepts about **1 MB** per request (roughly 250-300 rules). If a panel shows *Request entity too large*, analyze enabled rules only or use the \`02-tables-in-rules.ps1\` script.
- If a rule has three backticks in a row in its query or description, the rule panels fail with a syntax error: use the script.
- **By source**: reads the rows of the selected table. On tables with tens of GB per day, 7 or 30 days may be slow or time out.
- **Permissions**: Microsoft Sentinel Reader (rules) and Log Analytics Reader (data). Current snapshot, times in UTC and up to ${ROW_LIMIT} rows per list.`;

const dropdown = ({ id, name, label, options, value }) => ({
  id, version: 'KqlParameterItem/1.0', name, label, type: 2, isRequired: true,
  typeSettings: { additionalResourceOptions: [], showDefault: false },
  jsonData: JSON.stringify(options.map(o => (typeof o === 'string' ? { value: o, label: o } : o)).map(o => ({ ...o, ...(o.value === value ? { selected: true } : {}) }))),
  value,
});

const hiddenArm = (id, name, query) => ({
  id, version: 'KqlParameterItem/1.0', name, type: 1, isRequired: false, isHiddenWhenLocked: true,
  query, queryType: 12,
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
        id: 'workspace', version: 'KqlParameterItem/1.0', name: 'Workspace', label: 'Microsoft Sentinel workspace (Log Analytics)', type: 2, isRequired: true, multiSelect: false,
        query: workspaceQuery,
        crossComponentResources: ['{Subscription}'], typeSettings: { additionalResourceOptions: [], showDefault: false },
        queryType: 1, resourceType: 'microsoft.resourcegraph/resources',
      },
      {
        id: 'timerange', version: 'KqlParameterItem/1.0', name: 'TimeRange', label: 'Period', type: 4, isRequired: true,
        typeSettings: { selectableValues: HISTORY_OPTIONS.map(days => ({ durationMs: days * DAY_MS })), allowCustom: false },
        value: { durationMs: DEFAULT_HISTORY_DAYS * DAY_MS },
      },
      dropdown({ id: 'rulescope', name: 'RuleScope', label: 'Rules to analyze', options: RULE_SCOPE_OPTIONS, value: DEFAULT_RULE_SCOPE }),
      dropdown({ id: 'show', name: 'Show', label: 'Show', options: SHOW_OPTIONS, value: SHOW_OPTIONS[0] }),
      hiddenArm('rules', 'Rules', rulesArmQuery),
      hiddenArm('tablenames', 'TableNames', tableNamesArmQuery),
      hiddenArm('tableplans', 'TablePlans', tablePlansArmQuery),
    ],
  },
};

export const sourceParameters = {
  type: 9, name: 'source-parameters',
  content: {
    version: 'KqlParameterItem/1.0', style: 'pills',
    parameters: [
      {
        id: 'sourcetable', version: 'KqlParameterItem/1.0', name: 'SourceTable', label: 'Table', type: 2, isRequired: true, multiSelect: false,
        query: tablePickerQuery, timeContextFromParameter: 'TimeRange',
        crossComponentResources: ['{Workspace}'], typeSettings: { additionalResourceOptions: [], showDefault: false },
        queryType: 0, resourceType: 'microsoft.operationalinsights/workspaces',
      },
      dropdown({ id: 'sourcewindow', name: 'SourceWindow', label: 'Last', options: SOURCE_WINDOW_OPTIONS, value: DEFAULT_SOURCE_WINDOW }),
      dropdown({ id: 'groupby', name: 'GroupBy', label: 'Group by', options: GROUP_OPTIONS, value: DEFAULT_GROUP }),
    ],
  },
};

export const panel = ({ name, title, query, visualization, customWidth, usesRules, scope, ...rest }) => ({
  type: 3, name,
  ...(customWidth ? { customWidth } : {}),
  content: {
    version: 'KqlItem/1.0', title, query, size: 0, timeContextFromParameter: 'TimeRange',
    queryType: 0, resourceType: 'microsoft.operationalinsights/workspaces', crossComponentResources: ['{Workspace}'],
    visualization,
    noDataMessage: 'No records for the current scope. Check the workspace and the period.',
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
      byName['by-state'],
      byName.daily,
      byName.tables,
      text('section-sources', sectionSources),
      sourceParameters,
      byName.sources,
      byName['sources-time'],
      text('section-rules', sectionRules),
      byName['rule-kpis'],
      byName.rules,
      text('notes', notes),
    ],
    isLocked: true,
    fallbackResourceIds: ['Azure Monitor'],
  };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const serialized = `${JSON.stringify(buildWorkbook(), null, 2)}\n`;
  for (const extension of ['workbook', 'json']) {
    writeFileSync(join(directory, `SentinelIngestionDetection.${extension}`), serialized);
  }
  console.log(`Generated Sentinel ingestion and detection workbook: ${queryDefinitions.length} Log Analytics panels.`);
}
