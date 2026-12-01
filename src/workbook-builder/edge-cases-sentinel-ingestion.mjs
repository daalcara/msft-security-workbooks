import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { referencesStage, tableStage, ruleStage, sourceStage, TABLE_STATE, RULE_STATE } from './build-sentinel-ingestion.mjs';

const T = TABLE_STATE;
const R = RULE_STATE;

// Synthetic workspace table catalog; includes tables whose name matches common columns (Operation, Event)
export const CATALOG = [
  'SigninLogs', 'AuditLogs', 'SecurityEvent', 'Syslog', 'CommonSecurityLog', 'DeviceProcessEvents', 'DeviceNetworkEvents', 'OfficeActivity',
  'Operation', 'Event', 'AWSCloudTrail', 'ThreatIntelIndicators', 'SAPBTPAuditLog_CL', 'Heartbeat', 'IdentityInfo', 'AzureActivity',
];

const ref = (id, query, tables, functions = []) => ({ id, query, tables: [...tables].sort(), functions: [...functions].sort() });

export const referenceCases = [
  ref('simple', 'SigninLogs\n| where ResultType == 0', ['SigninLogs']),
  ref('let-and-comment', '// AuditLogs must not count\nlet lookback = 1d;\nSigninLogs\n| where TimeGenerated > ago(lookback)', ['SigninLogs']),
  ref('union-list', 'union SecurityEvent, WindowsEvent, Syslog\n| where TimeGenerated > ago(1h)', ['SecurityEvent', 'Syslog']),
  ref('union-options', 'union isfuzzy=true withsource=TableName\n    (SigninLogs | where ResultType != 0),\n    (AuditLogs | where Result == "failure")', ['SigninLogs', 'AuditLogs']),
  ref('join-hint', 'SigninLogs\n| join kind=inner hint.strategy=broadcast (AuditLogs | project CorrelationId) on CorrelationId', ['SigninLogs', 'AuditLogs']),
  ref('lookup', 'DeviceProcessEvents\n| lookup kind=leftouter (IdentityInfo | project AccountUPN) on $left.AccountUpn == $right.AccountUPN', ['DeviceProcessEvents', 'IdentityInfo']),
  ref('let-table', 'let ti = ThreatIntelIndicators | where IsActive;\nDeviceNetworkEvents\n| join kind=inner ti on $left.RemoteUrl == $right.ObservableValue', ['ThreatIntelIndicators', 'DeviceNetworkEvents']),
  ref('asim', '_Im_Dns(starttime=ago(1h))\n| where DnsResponseCodeName == "NXDOMAIN"', [], ['_Im_Dns']),
  ref('asim-no-parameters', 'imAuthentication\n| where EventResult == "Failure"', [], ['imAuthentication']),
  ref('watchlist', 'let vip = _GetWatchlist(\'VIP\') | project SearchKey;\nSigninLogs\n| where UserPrincipalName in (vip)', ['SigninLogs'], ['_GetWatchlist']),
  ref('saved-function', 'SquidProxyParser\n| where TimeGenerated > ago(1h)', [], ['SquidProxyParser']),
  ref('function-and-table', 'SquidProxyParser\n| join kind=inner (ThreatIntelIndicators | where IsActive) on $left.Domain == $right.ObservableValue', ['ThreatIntelIndicators'], ['SquidProxyParser']),
  ref('column-named-like-table', 'OfficeActivity\n| where Operation == "FileDownloaded"\n| summarize count() by\n    Operation,\n    UserId', ['OfficeActivity']),
  ref('column-event', 'Syslog\n| extend Msg = SyslogMessage\n| project TimeGenerated, Event = Msg', ['Syslog']),
  ref('workspace', 'workspace(\'other\').SecurityEvent\n| take 1', ['SecurityEvent']),
  ref('table-function', 'table(\'Syslog\')\n| take 1', ['Syslog']),
  ref('table-double-quotes', 'table("SecurityEvent")\n| take 1', ['SecurityEvent']),
  ref('names-in-strings', 'SigninLogs\n| where AppDisplayName == "AuditLogs" // SecurityEvent', ['SigninLogs']),
  ref('toscalar-materialize', 'let n = toscalar(Heartbeat | count);\nlet m = materialize(Syslog | take 10);\nm\n| extend Total = n', ['Heartbeat', 'Syslog']),
  ref('custom-log', 'SAPBTPAuditLog_CL\n| where Message has "malware"', ['SAPBTPAuditLog_CL']),
  ref('function-with-parameters', 'let f = (user:string) { SigninLogs | where UserPrincipalName == user };\nf(\'ana@contoso.com\')', ['SigninLogs']),
  ref('let-scalars', 'let threshold = 5;\nlet startTime = ago(14d);\nlet items = dynamic(["a","b"]);\nlet active = true;\nAzureActivity\n| where TimeGenerated > startTime', ['AzureActivity']),
  ref('union-star', 'union *\n| where TimeGenerated > ago(1h)', []),
  ref('let-view', 'let base = view () { CommonSecurityLog | where DeviceVendor == "Fortinet" };\nbase\n| take 1', ['CommonSecurityLog']),
  ref('aws', 'AWSCloudTrail\n| where EventName == "ConsoleLogin"', ['AWSCloudTrail']),
];

// State of each table: total GB, billable GB, enabled and disabled rules that read it
const tableCase = (id, gbTotal, gbBillable, enabled, disabled, cod) => ({ id, gbTotal, gbBillable, enabled, disabled, cod });
export const tableCases = [
  tableCase('used', 10, 10, 2, 0, T.used.cod),
  tableCase('used-free', 5, 0, 1, 0, T.used.cod),
  tableCase('used-plus-disabled', 10, 10, 1, 4, T.used.cod),
  tableCase('blind', 0, 0, 1, 0, T.blind.cod),
  tableCase('blind-plus-disabled', 0, 0, 1, 3, T.blind.cod),
  tableCase('no-rules', 10, 10, 0, 0, T.unused.cod),
  tableCase('no-rules-low-volume', 0.001, 0.001, 0, 0, T.unused.cod),
  tableCase('disabled-only', 10, 10, 0, 2, T.disabledOnly.cod),
  tableCase('disabled-only-no-data', 0, 0, 0, 1, T.disabledOnly.cod),
  tableCase('free', 3, 0, 0, 0, T.free.cod),
];

// State of each rule: recognized tables, how many have no data, and functions or parsers
const ruleCase = (id, tables, noData, functions, cod) => ({ id, tables, noData, functions, cod });
export const ruleCases = [
  ruleCase('has-data', ['SigninLogs'], [], '', R.ok.cod),
  ruleCase('has-data-and-parser', ['SigninLogs'], [], '_Im_Dns', R.ok.cod),
  ruleCase('blind', ['SigninLogs'], ['SigninLogs'], '', R.blind.cod),
  ruleCase('blind-two', ['A', 'B'], ['A', 'B'], '', R.blind.cod),
  ruleCase('partial', ['A', 'B'], ['B'], '', R.partial.cod),
  ruleCase('functions-only', [], [], 'imAuthentication', R.functions.cod),
  ruleCase('no-table', [], [], '', R.undetected.cod),
];

// One row per sample table with the columns it would have in Log Analytics (with their real type) and the expected source and detail
const sourceCase = (id, columns, source, detail) => ({ id, columns, source, detail });
export const sourceCases = [
  sourceCase('security-event', { Computer: ['string', 'DC01.contoso.com'], EventID: ['int', 4624] }, 'DC01.contoso.com', '4624'),
  sourceCase('common-security-log', { Computer: ['string', 'fwd01'], DeviceVendor: ['string', 'Palo Alto Networks'], DeviceProduct: ['string', 'PAN-OS'], Activity: ['string', 'TRAFFIC'] }, 'fwd01', 'Palo Alto Networks PAN-OS'),
  sourceCase('cef-vendor-only', { Computer: ['string', 'fwd01'], DeviceVendor: ['string', 'Fortinet'], DeviceProduct: ['string', ''] }, 'fwd01', 'Fortinet'),
  sourceCase('syslog', { Computer: ['string', 'lnx01'], HostName: ['string', 'lnx01'], Facility: ['string', 'authpriv'] }, 'lnx01', 'authpriv'),
  sourceCase('signin', { UserPrincipalName: ['string', 'ana@contoso.com'], AppDisplayName: ['string', 'Microsoft Teams'], Category: ['string', 'SignInLogs'], _ResourceId: ['string', ''] }, 'ana@contoso.com', 'Microsoft Teams'),
  sourceCase('azure-diagnostics', { _ResourceId: ['string', '/SUBSCRIPTIONS/S1/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.NETWORK/AZUREFIREWALLS/FW'], Category: ['string', 'AzureFirewallNetworkRule'], OperationName: ['string', 'AzureFirewallNetworkRuleLog'] }, '/subscriptions/s1/resourcegroups/rg/providers/microsoft.network/azurefirewalls/fw', 'AzureFirewallNetworkRule'),
  sourceCase('defender-xdr', { DeviceName: ['string', 'pc-01'], ActionType: ['string', 'ProcessCreated'], Computer: ['string', ''] }, 'pc-01', 'ProcessCreated'),
  sourceCase('cloud-app-events', { AccountDisplayName: ['string', 'Ana'], Application: ['string', 'Microsoft SharePoint Online'], ActionType: ['string', ''] }, 'Ana', 'Microsoft SharePoint Online'),
  sourceCase('office-activity', { UserId: ['string', 'ana@contoso.com'], Operation: ['string', 'FileAccessed'] }, '(no computer, resource or identity)', 'FileAccessed'),
  sourceCase('empty', { OtherColumn: ['string', 'x'] }, '(no computer, resource or identity)', '(no type)'),
];

const kqlString = value => JSON.stringify(value);
const dyn = list => `dynamic(${JSON.stringify(list)})`;
const summarizeChecks = detail => `| summarize Cases=count(), Fallos=countif(not(Passed)), Detail=strcat_array(make_list_if(${detail},not(Passed)),' ; ')`;

const catalogLet = `let Catalog = datatable(TableName:string, Plan:string)[
${CATALOG.map(t => `    ${kqlString(t)},'Analytics'`).join(',\n')}
];`;

export const referenceCaseQuery = `${catalogLet}
let Cases = datatable(Id:long, CaseName:string, RuleQuery:string, ETables:string, EFunctions:string)[
${referenceCases.map((c, i) => `    ${i},${kqlString(c.id)},${kqlString(c.query)},${kqlString(JSON.stringify(c.tables))},${kqlString(c.functions.join(', '))}`).join(',\n')}
];
Cases
| project Id, RuleName=CaseName, Enabled=true, Severity='Medium', RuleKind='Scheduled', RuleQuery
${referencesStage}
| join kind=inner (Cases | project Id, ETables, EFunctions) on Id
| extend Actual=tostring(array_sort_asc(Tables))
| extend Passed=Actual == ETables and Functions == EFunctions
${summarizeChecks("strcat(RuleName,': tables ',Actual,' (expected ',ETables,'), functions [',Functions,'] (expected [',EFunctions,'])')")}`;

export const tableCaseQuery = `datatable(CaseName:string, GBTotal:real, GBBillable:real, EnabledRules:long, DisabledRules:long, ECode:long)[
${tableCases.map(c => `    ${kqlString(c.id)},${c.gbTotal},${c.gbBillable},${c.enabled},${c.disabled},${c.cod}`).join(',\n')}
]
${tableStage}
| extend Passed=Code == ECode
${summarizeChecks("strcat(CaseName,': ',Code,' (expected ',ECode,')')")}`;

export const ruleCaseQuery = `${ruleCases.map((c, i) => `let R${i} = print CaseName=${kqlString(c.id)}, Tables=${dyn(c.tables)}, NoDataTables=${dyn(c.noData)}, Functions=${kqlString(c.functions)}, ECode=${c.cod};`).join('\n')}
union ${ruleCases.map((_, i) => `R${i}`).join(', ')}
${ruleStage}
| extend Passed=Code == ECode
${summarizeChecks("strcat(CaseName,': ',Code,' (expected ',ECode,')')")}`;

const sourceRow = c => {
  const names = Object.keys(c.columns);
  const schema = names.map(n => `${n}:${c.columns[n][0]}`).join(', ');
  const values = names.map(n => (c.columns[n][0] === 'string' ? kqlString(c.columns[n][1]) : c.columns[n][1])).join(',');
  return `(datatable(${schema})[${values}]
    ${sourceStage.replaceAll('{GroupBy}', 'both').replaceAll('\n', '\n    ')}
    | project CaseName=${kqlString(c.id)}, SourceName, Detail, ESource=${kqlString(c.source)}, EDetail=${kqlString(c.detail)})`;
};

export const sourceCaseQuery = `union
${sourceCases.map(sourceRow).join(',\n')}
| extend Passed=SourceName == ESource and Detail == EDetail
${summarizeChecks("strcat(CaseName,': ',SourceName,' / ',Detail,' (expected ',ESource,' / ',EDetail,')')")}`;

export const edgeCaseQueries = {
  references: referenceCaseQuery,
  tables: tableCaseQuery,
  rules: ruleCaseQuery,
  sources: sourceCaseQuery,
};

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const name = process.argv[2];
  if (!edgeCaseQueries[name]) {
    console.error(`Usage: node edge-cases-sentinel-ingestion.mjs ${Object.keys(edgeCaseQueries).join('|')}`);
    process.exit(1);
  }
  console.log(edgeCaseQueries[name]);
}
