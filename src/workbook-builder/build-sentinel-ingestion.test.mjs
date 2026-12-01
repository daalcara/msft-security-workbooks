import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  buildWorkbook, queryDefinitions, parameters, sourceParameters, panel, verbatim,
  rulesArmQuery, tableNamesArmQuery, tablePlansArmQuery, RULES_PATH, RULES_LITERAL, RULES_API, TABLES_API,
  rulesSourceLet, catalogLet, referencesStage, tableStage, ruleStage, sourceStage, tablePickerQuery,
  TABLE_POSITION_REGEX, UNION_LIST_REGEX, IDENTIFIER_REGEX, QUALIFIED_REGEX, TABLE_FUNCTION_REGEX, FUNCTION_REGEX, SOURCE_REGEX, LET_NAME_REGEX, COMMENT_REGEX,
  SOURCE_FIELDS, DETAIL_FIELDS, KQL_KEYWORDS,
  ICON, ICON_COLOR, TABLE_STATE, RULE_STATE, STATE_SERIES,
  DAY_MS, HISTORY_OPTIONS, DEFAULT_HISTORY_DAYS, SOURCE_WINDOW_OPTIONS, DEFAULT_SOURCE_WINDOW, GROUP_OPTIONS, DEFAULT_GROUP,
  RULE_SCOPE_OPTIONS, DEFAULT_RULE_SCOPE, SHOW_OPTIONS, ROW_LIMIT, SOURCE_ROW_LIMIT, TOP_SERIES,
} from './build-sentinel-ingestion.mjs';
import { workspaceQuery } from './build-sentinel-health.mjs';
import { edgeCaseQueries, referenceCases, tableCases, ruleCases, sourceCases, CATALOG } from './edge-cases-sentinel-ingestion.mjs';

const panels = () => buildWorkbook().items.filter(i => i.type === 3);
const allParameters = () => [...parameters.content.parameters, ...sourceParameters.content.parameters];
const declared = () => new Set(allParameters().map(p => p.name));
const tokens = query => [...query.matchAll(/\{([A-Za-z]+)(?::[^}]*)?\}/g)].map(m => m[1]);
const codes = states => Object.values(states).map(s => s.cod);

test('every panel is a read-only Log Analytics query scoped by the workspace and the period', () => {
  assert.equal(panels().length, queryDefinitions.length);
  assert.equal(queryDefinitions.length, 8);
  for (const { name, content } of panels()) {
    assert.equal(content.queryType, 0, name);
    assert.equal(content.resourceType, 'microsoft.operationalinsights/workspaces', name);
    assert.deepEqual(content.crossComponentResources, ['{Workspace}'], name);
    assert.equal(content.timeContextFromParameter, 'TimeRange', name);
    assert.ok(!/\.(set|append|ingest|drop|alter|create)\b/i.test(content.query), name);
    assert.ok(!/union\s+(withsource|\*)|\bsearch\s+\*/i.test(content.query), `${name} must not scan every table`);
  }
  // Queries that read Usage filter by the period; source queries read a single table with their own window
  for (const { name, query, scope } of queryDefinitions) {
    if (scope === 'source') assert.match(query, /table\('\{SourceTable\}'\)\n\s+\| where TimeGenerated > ago\(SourceDays \* 1d\)/, name);
    else assert.ok(query.includes('Usage\n') && query.includes('{TimeRange}'), name);
  }
});

test('every parameter used in a query is declared and no workspace or tenant identifier is hard-coded', () => {
  const known = declared();
  const queries = [...queryDefinitions.map(q => [q.name, q.query]), ...allParameters().filter(p => p.query).map(p => [p.name, p.query])];
  for (const [name, query] of queries) {
    for (const token of tokens(query)) assert.ok(known.has(token), `${name}: {${token}}`);
    assert.equal((query.match(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi) ?? []).length, 0, name);
  }
  // Regexes cannot contain {Name}: the workbook would substitute it as a parameter
  for (const regex of [TABLE_POSITION_REGEX, UNION_LIST_REGEX, IDENTIFIER_REGEX, QUALIFIED_REGEX, TABLE_FUNCTION_REGEX, FUNCTION_REGEX, SOURCE_REGEX, LET_NAME_REGEX, COMMENT_REGEX]) {
    assert.equal(tokens(regex).length, 0, regex);
  }
});

test('parameters: workspace picker shared with the health check, period, rule scope, list filter and hidden ARM reads', () => {
  const byName = Object.fromEntries(parameters.content.parameters.map(p => [p.name, p]));
  assert.deepEqual(Object.keys(byName), ['Subscription', 'Workspace', 'TimeRange', 'RuleScope', 'Show', 'Rules', 'TableNames', 'TablePlans']);
  assert.deepEqual(byName.Subscription.value, ['value::all']);
  assert.equal(byName.Workspace.query, workspaceQuery);
  assert.equal(byName.Workspace.resourceType, 'microsoft.resourcegraph/resources');
  assert.deepEqual(byName.TimeRange.typeSettings.selectableValues.map(v => v.durationMs), HISTORY_OPTIONS.map(d => d * DAY_MS));
  assert.equal(byName.TimeRange.value.durationMs, DEFAULT_HISTORY_DAYS * DAY_MS);
  assert.equal(DEFAULT_HISTORY_DAYS, 30);
  for (const [name, options, value] of [['RuleScope', RULE_SCOPE_OPTIONS.map(o => o.value), DEFAULT_RULE_SCOPE], ['Show', SHOW_OPTIONS, SHOW_OPTIONS[0]]]) {
    const listed = JSON.parse(byName[name].jsonData);
    assert.deepEqual(listed.map(o => o.value), options, name);
    assert.deepEqual(listed.filter(o => o.selected).map(o => o.value), [value], name);
    assert.equal(byName[name].value, value, name);
  }
  // Enabled rules only by default: that is what detects today and it keeps each query smaller
  assert.equal(DEFAULT_RULE_SCOPE, '@.properties.enabled==true && ');
  for (const name of ['Rules', 'TableNames', 'TablePlans']) {
    assert.equal(byName[name].type, 1, name);
    assert.equal(byName[name].queryType, 12, name);
    assert.equal(byName[name].isHiddenWhenLocked, true, name);
    assert.equal(byName[name].isRequired, false, name);
  }
  assert.equal(byName.Rules.query, rulesArmQuery);
  assert.equal(byName.TableNames.query, tableNamesArmQuery);
  assert.equal(byName.TablePlans.query, tablePlansArmQuery);
});

test('ARM reads: Sentinel alert rules filtered to scheduled and NRT, and the workspace table catalog', () => {
  const rules = JSON.parse(rulesArmQuery);
  assert.equal(rules.version, 'ARMEndpoint/1.0');
  assert.equal(rules.method, 'GET');
  assert.equal(rules.path, '{Workspace}/providers/Microsoft.SecurityInsights/alertRules');
  assert.deepEqual(rules.urlParams, [{ key: 'api-version', value: RULES_API }]);
  assert.deepEqual(rules.transformers[0].settings, { tablePath: '$', columns: [{ path: RULES_PATH, columnid: 'Value' }] });
  assert.equal(RULES_PATH, "$.value[?({RuleScope}(@.kind=='Scheduled' || @.kind=='NRT'))].properties");
  // Every scope option forms a valid expression when inserted before the kind condition
  for (const { value } of RULE_SCOPE_OPTIONS) assert.match(`${value}(x)`, /&& \(x\)$/);
  for (const [query, path] of [[tableNamesArmQuery, '$.value[*].name'], [tablePlansArmQuery, '$.value[*].properties.plan']]) {
    const parsed = JSON.parse(query);
    assert.equal(parsed.path, '{Workspace}/tables');
    assert.deepEqual(parsed.urlParams, [{ key: 'api-version', value: TABLES_API }]);
    assert.equal(parsed.transformers[0].settings.columns[0].path, path);
  }
});

test('the rule payload travels once per query (Log Analytics rejects requests above ~1 MB) inside a raw multi-line literal', () => {
  assert.equal(RULES_LITERAL, '```{Rules}```');
  assert.match(rulesSourceLet, /parse_json\(strcat\('\[',```\{Rules\}```,'\]'\)\)/);
  assert.match(rulesSourceLet, /mv-expand with_itemindex=Id R=Payload/);
  for (const { name, query, usesRules } of queryDefinitions) {
    const count = (query.match(/\{Rules(?::[^}]*)?\}/g) ?? []).length;
    assert.equal(count, usesRules ? 1 : 0, name);
    assert.ok(!query.includes('base64'), `${name}: base64 grows the payload a third`);
  }
  // The catalog merges the API names with the Usage tables in case the ARM call fails
  assert.match(catalogLet, /split\('\{TableNames\}',', '\)/);
  assert.match(catalogLet, /Plan=iff\(Aligned,tostring\(Plans\[i\]\),''\)/);
  assert.match(catalogLet, /\(Usage\n\s+\| where TimeGenerated \{TimeRange\}\n\s+\| distinct TableName=DataType/);
});

test('KQL verbatim literals double the single quote and every regex is embedded through them', () => {
  assert.equal(verbatim(String.raw`['"]x`), String.raw`@'[''"]x'`);
  for (const regex of [TABLE_POSITION_REGEX, QUALIFIED_REGEX, TABLE_FUNCTION_REGEX, FUNCTION_REGEX, SOURCE_REGEX, LET_NAME_REGEX, COMMENT_REGEX, IDENTIFIER_REGEX, UNION_LIST_REGEX]) {
    assert.ok(referencesStage.includes(verbatim(regex)), regex);
  }
  // No line anchors: a column at the start of a line in a list is not a table
  assert.ok(!TABLE_POSITION_REGEX.includes('(?m)'));
  assert.ok(TABLE_POSITION_REGEX.startsWith(String.raw`(?:\A|`));
  assert.match(referencesStage, /set_difference\(.*,Lets,dynamic\(\[/);
  for (const keyword of ['let', 'union', 'join', 'lookup', 'kind', 'view', 'true', 'false']) assert.ok(KQL_KEYWORDS.includes(keyword), keyword);
  // Rules with no recognized tables are not lost when expanding
  assert.match(referencesStage, /dynamic\(\['']\)\)\n\| mv-expand Candidate=Candidates/);
  assert.ok(queryDefinitions.find(q => q.name === 'rules').query.includes("mv-expand TableName=iff(array_length(Tables) == 0,dynamic(['']),Tables)"));
});

test('states: unique codes ordered from worst to best, one known icon each and the best state last', () => {
  for (const [name, states] of [['tables', TABLE_STATE], ['rules', RULE_STATE]]) {
    const list = codes(states);
    assert.equal(new Set(list).size, list.length, name);
    assert.deepEqual(list, [...list].sort((a, b) => a - b), name);
    for (const { label } of Object.values(states)) assert.ok(Object.keys(ICON_COLOR).some(icon => label.startsWith(`${icon} `)), label);
    assert.ok(Object.values(states).at(-1).label.startsWith(ICON.ok), name);
  }
  assert.match(tableStage, /Code=case\(EnabledRules > 0 and GBTotal == 0,1,EnabledRules > 0,5,DisabledRules > 0,3,GBBillable > 0,2,4\)/);
  assert.match(ruleStage, /Code=case\(TableCount == 0 and isnotempty\(Functions\),4,TableCount == 0,3,NoDataCount == TableCount,1,NoDataCount > 0,2,5\)/);
  assert.deepEqual(Object.keys(STATE_SERIES), Object.values(TABLE_STATE).map(s => s.label));
});

test('edge cases cover every state, the reference patterns and the source fields', () => {
  assert.deepEqual([...new Set(tableCases.map(c => c.cod))].sort(), codes(TABLE_STATE).sort());
  assert.deepEqual([...new Set(ruleCases.map(c => c.cod))].sort(), codes(RULE_STATE).sort());
  const queries = referenceCases.map(c => c.query).join('\n');
  for (const pattern of [/^union /m, /isfuzzy=true/, /join kind=inner hint\./, /lookup kind=/, /workspace\('/, /table\('/, /table\("/, /_Im_/, /^im[A-Z]/m, /_GetWatchlist/, /\/\//, /toscalar\(/, /materialize\(/, /view \(\)/, /\(user:string\)/]) {
    assert.match(queries, pattern);
  }
  for (const c of referenceCases) for (const t of c.tables) assert.ok(CATALOG.includes(t), `${c.id}: ${t}`);
  const used = new Set(sourceCases.flatMap(c => Object.keys(c.columns)));
  for (const f of ['Computer', 'DeviceName', 'HostName', '_ResourceId', 'UserPrincipalName', 'AccountDisplayName']) assert.ok(used.has(f), f);
  for (const f of ['EventID', 'Facility', 'ActionType', 'AppDisplayName', 'Application', 'Category', 'Operation', 'DeviceVendor']) assert.ok(used.has(f), f);
  assert.ok(sourceCases.some(c => c.columns.EventID?.[0] === 'int'), 'numeric columns go through column_ifexists');
  for (const [name, query] of Object.entries(edgeCaseQueries)) {
    assert.match(query, /\| summarize Cases=count\(\), Fallos=countif\(not\(Passed\)\), Detail=/, name);
    assert.equal(tokens(query.replaceAll('```', '')).length, 0, `${name} must run outside the workbook`);
  }
  assert.ok(edgeCaseQueries.references.includes(referencesStage));
  assert.ok(edgeCaseQueries.tables.includes(tableStage));
  assert.ok(edgeCaseQueries.rules.includes(ruleStage));
});

test('sources: one table at a time, identity fields after devices and resources, configurable grouping', () => {
  const byName = Object.fromEntries(sourceParameters.content.parameters.map(p => [p.name, p]));
  assert.deepEqual(Object.keys(byName), ['SourceTable', 'SourceWindow', 'GroupBy']);
  assert.equal(byName.SourceTable.query, tablePickerQuery);
  assert.equal(byName.SourceTable.timeContextFromParameter, 'TimeRange');
  assert.match(tablePickerQuery, /\| serialize\n\| project value=DataType, label=.*selected=row_number\(\) == 1$/);
  assert.equal(DEFAULT_SOURCE_WINDOW, '1');
  assert.deepEqual(JSON.parse(byName.SourceWindow.jsonData).map(o => o.value), SOURCE_WINDOW_OPTIONS.map(o => o.value));
  assert.deepEqual(JSON.parse(byName.GroupBy.jsonData).map(o => o.value), GROUP_OPTIONS.map(o => o.value));
  assert.equal(DEFAULT_GROUP, 'both');
  assert.ok(SOURCE_FIELDS.indexOf('_ResourceId') < SOURCE_FIELDS.indexOf('UserPrincipalName'));
  for (const f of [...SOURCE_FIELDS, ...DETAIL_FIELDS, 'DeviceVendor', 'DeviceProduct']) assert.ok(sourceStage.includes(`column_ifexists('${f}','')`), f);
  const sources = queryDefinitions.find(q => q.name === 'sources');
  assert.match(sources.query, new RegExp(`\\| top ${SOURCE_ROW_LIMIT} by MBTotal desc`));
});

test('lists are limited, sorted from worst to best and charts stay under the 10-series limit', () => {
  for (const name of ['tables', 'rules']) {
    const { query } = queryDefinitions.find(q => q.name === name);
    assert.match(query, new RegExp(`\\| take ${ROW_LIMIT}\\n`), name);
    assert.match(query, /\| order by Code asc/, name);
    assert.match(query, /'\{Show\}' == 'All' or Code </, name);
  }
  assert.ok(TOP_SERIES + 1 <= 10, 'top series plus "Other"');
  for (const name of ['daily', 'sources-time']) assert.match(queryDefinitions.find(q => q.name === name).query, new RegExp(`top ${TOP_SERIES} by`), name);
});

test('the generated workbook files match the source', () => {
  const expected = `${JSON.stringify(buildWorkbook(), null, 2)}\n`;
  for (const extension of ['workbook', 'json']) {
    assert.equal(readFileSync(new URL(`./SentinelIngestionDetection.${extension}`, import.meta.url), 'utf8'), expected, extension);
  }
  const wb = buildWorkbook();
  assert.equal(wb.version, 'Notebook/1.0');
  assert.equal(wb.isLocked, true);
  assert.deepEqual(wb.items.filter(i => i.type === 9).map(i => i.name), ['parameters', 'source-parameters']);
  assert.deepEqual(panel(queryDefinitions[0]).content.crossComponentResources, ['{Workspace}']);
});
