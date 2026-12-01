import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  buildWorkbook, queryDefinitions, parameters, preamble, coverageQuery, aggregateStage, classifyStage, ownerPredicate,
  SIGNIN_TABLES, MICROSOFT_TENANTS, THRESHOLD_OPTIONS, DEFAULT_THRESHOLD, OWNER_OPTIONS, SHOW_OPTIONS, ICON, AGING_COLORS,
  ROW_LIMIT, STALE_INGESTION_DAYS, DAY_MS,
} from './build-entra-unused-apps.mjs';
import { edgeCases, edgeCaseQuery, compareEdgeCases, THRESHOLD } from './edge-cases-entra-unused-apps.mjs';

const panels = () => buildWorkbook().items.filter(i => i.type === 3);
const definition = name => queryDefinitions.find(q => q.name === name);
const declared = () => new Set(parameters.content.parameters.map(p => p.name));

test('every panel is a read-only Log Analytics query scoped by the workspace and time range parameters', () => {
  assert.equal(panels().length, queryDefinitions.length);
  for (const { name, content } of panels()) {
    assert.equal(content.queryType, 0, name);
    assert.equal(content.resourceType, 'microsoft.operationalinsights/workspaces', name);
    assert.deepEqual(content.crossComponentResources, ['{Workspace}'], name);
    assert.equal(content.timeContextFromParameter, 'TimeRange', name);
    assert.ok(!/\.(set|append|ingest|drop|alter|create)\b/i.test(content.query), name);
    assert.ok(content.query.includes('{TimeRange}'), `${name} does not filter by the time range`);
  }
});

test('every parameter used in a query is declared and no workspace or tenant identifier is hard-coded', () => {
  const known = new Set([...declared(), 'TimeRange']);
  for (const { name, query } of queryDefinitions) {
    for (const [, token] of query.matchAll(/\{([A-Za-z]+)(?::[a-z]+)?\}/g)) assert.ok(known.has(token), `${name}: {${token}}`);
    const guids = query.match(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi) ?? [];
    for (const guid of guids) assert.ok(MICROSOFT_TENANTS.includes(guid.toLowerCase()), `${name}: ${guid}`);
  }
});

test('parameters: subscription and workspace pickers, time range and three dropdowns with their default selected', () => {
  const byName = Object.fromEntries(parameters.content.parameters.map(p => [p.name, p]));
  assert.deepEqual(Object.keys(byName), ['Subscription', 'Workspace', 'TimeRange', 'Days', 'OwnerFilter', 'Show']);
  assert.equal(byName.Subscription.type, 6);
  assert.deepEqual(byName.Workspace.crossComponentResources, ['{Subscription}']);
  assert.equal(byName.Workspace.type, 2);
  assert.equal(byName.Workspace.queryType, 1);
  assert.match(byName.Workspace.query, /type =~ 'microsoft\.operationalinsights\/workspaces'/);
  assert.match(byName.Workspace.query, /project value=id, label=strcat\(name,' · ',tostring\(Retention\),' days of retention \(',resourceGroup,'\)'\)/);
  assert.match(byName.Workspace.query, /order by Retention desc/);
  assert.match(byName.Workspace.query, /selected=\(Retention == MaxRetention\)/);
  assert.ok(!/serialize|row_number/.test(byName.Workspace.query), 'Resource Graph does not parse row_number()');
  // Resource Graph allows each table as the right side of a join only once
  assert.equal((byName.Workspace.query.match(/\(resources /g) ?? []).length, 1);
  assert.equal(byName.TimeRange.type, 4);
  assert.ok(byName.TimeRange.value.durationMs >= 365 * DAY_MS, 'the default history must cover one year');
  assert.ok(byName.TimeRange.typeSettings.selectableValues.some(v => v.durationMs === 365 * DAY_MS));
  for (const [name, expectedValues, defaultValue] of [
    ['Days', THRESHOLD_OPTIONS.map(o => o.value), DEFAULT_THRESHOLD],
    ['OwnerFilter', OWNER_OPTIONS, 'Own and third-party'],
    ['Show', SHOW_OPTIONS, 'Inactive only'],
  ]) {
    const options = JSON.parse(byName[name].jsonData);
    assert.deepEqual(options.map(o => o.value), expectedValues, name);
    assert.equal(byName[name].value, defaultValue, name);
    assert.deepEqual(options.filter(o => o.selected).map(o => o.value), [defaultValue], name);
  }
  assert.ok(THRESHOLD_OPTIONS.some(o => o.value === '365' && /1 year/.test(o.label)));
});

test('all sign-in tables are read, tolerate missing tables and keep their activity type', () => {
  assert.match(preamble, /union isfuzzy=true/);
  assert.match(preamble, /materialize\(/);
  assert.equal(new Set(SIGNIN_TABLES.map(t => t.table)).size, SIGNIN_TABLES.length);
  assert.equal(new Set(SIGNIN_TABLES.map(t => t.type)).size, SIGNIN_TABLES.length);
  for (const { table, type } of SIGNIN_TABLES) {
    assert.ok(preamble.includes(`(${table}\n`), table);
    assert.ok(preamble.includes(`extend SignInType='${type}'`), table);
    assert.ok(coverageQuery.includes(`'${table}'`), `coverage: ${table}`);
  }
  for (const required of ['SigninLogs', 'AADNonInteractiveUserSignInLogs', 'AADServicePrincipalSignInLogs', 'AADManagedIdentitySignInLogs']) {
    assert.equal(SIGNIN_TABLES.find(t => t.table === required).required, true, required);
  }
  assert.equal(SIGNIN_TABLES.find(t => t.table === 'MicrosoftServicePrincipalSignInLogs').required, false);
  assert.equal((preamble.match(/where TimeGenerated \{TimeRange\}/g) ?? []).length, SIGNIN_TABLES.length);
  assert.ok(!/\bAppDisplayName\b(?!',)/.test(preamble.replace(/column_ifexists\('[A-Za-z]+',''\)/g, '')), 'columns must be read with column_ifexists');
});

test('an application counts as active when it is the client or the resource of any sign-in, successful or not', () => {
  assert.match(preamble, /Id=AppId[^)]*Role='Client'/);
  assert.match(preamble, /Id=ResId[^)]*Role='Resource'/);
  assert.match(preamble, /where isnotempty\(Id\)/);
  assert.ok(!/where[^\n]*ResultType/.test(preamble.replace(/countif\([^)]*\)/g, '')), 'failed sign-ins must not be filtered out');
  assert.match(aggregateStage, /arg_max\(LastSeen, SignInType, Role\)/);
  assert.match(aggregateStage, /SignInTypes=make_set\(SignInType\)/);
});

test('classification: inactive means the last activity is at least the threshold old, owner comes from the app owner tenant', () => {
  assert.match(classifyStage, /Inactive=DaysIdle >= \{Days\}/);
  assert.match(classifyStage, /DaysIdle=max_of\(tolong\(\(now\(\) - LastSeen\) \/ 1d\),tolong\(0\)\)/);
  assert.ok(!/\bfloor\(/.test(classifyStage + coverageQuery), 'floor() is an alias of bin() and needs two arguments in KQL');
  assert.match(classifyStage, /OwnerTenant == tolower\(Tenant\),'Own'/);
  for (const tenant of MICROSOFT_TENANTS) assert.ok(classifyStage.includes(`'${tenant}'`), tenant);
  assert.match(ownerPredicate("'{OwnerFilter}'"), /Owner != 'Microsoft'/);
  assert.match(ownerPredicate("'{OwnerFilter}'"), /'\{OwnerFilter\}' == 'Own',Owner == 'Own'/);
  for (const query of queryDefinitions.filter(q => ['kpis', 'aging', 'list'].includes(q.name)).map(q => q.query)) {
    assert.ok(query.includes(ownerPredicate("'{OwnerFilter}'")));
    assert.ok(query.includes(classifyStage.replaceAll('\n', '\n    ')));
  }
});

test('the list is capped after sorting by age and shows every column the user needs', () => {
  const { query, gridSettings } = definition('list');
  assert.match(query, /\| where '\{Show\}' == 'All' or Inactive/);
  assert.match(query, new RegExp(`\\| order by DaysIdle desc, AppName asc\\n\\| take ${ROW_LIMIT}\\n\\| project `));
  for (const column of ['State', 'Application', 'AppId', 'Owner', 'LastActivity', 'DaysIdle', 'LastSeenAs', 'SignInTypes', 'SignIns', 'Succeeded', 'FirstRecord']) {
    assert.ok(new RegExp(`(^|[ ,])${column}([,=]|$)`).test(query.split('| project ').at(-1)), column);
  }
  assert.equal(definition('list').gridSettings.filter, true);
  assert.equal(gridSettings.filter, true);
  assert.ok(gridSettings.formatters.some(f => f.columnMatch === 'DaysIdle' && f.formatter === 18));
  for (const id of ['AppId', 'DaysIdle', 'LastActivity']) assert.ok(gridSettings.labelSettings.some(l => l.columnId === id), id);
  for (const name of ['kpis', 'aging', 'coverage']) assert.ok(!/\| take \d+/.test(definition(name).query), name);
});

test('coverage flags missing tables, stopped ingestion and histories shorter than the threshold', () => {
  assert.match(coverageQuery, /datatable\(SignInType:string, TableName:string, Details:string, Required:bool, SortOrder:int\)/);
  assert.match(coverageQuery, /lookup kind=leftouter/);
  assert.match(coverageQuery, new RegExp(`Records == 0 and Required,'${ICON.off} No data'`));
  assert.match(coverageQuery, new RegExp(`DaysSinceLast >= ${STALE_INGESTION_DAYS},'${ICON.warn} Ingestion stopped'`));
  assert.match(coverageQuery, new RegExp(`HistoryDays < \\{Days\\},'${ICON.warn} Not enough history'`));
  assert.match(coverageQuery, new RegExp(`'${ICON.ok} Enough'`));
  const formatter = definition('coverage').gridSettings.formatters.find(f => f.columnMatch === 'State');
  assert.deepEqual(formatter.formatOptions.thresholdsGrid.map(t => t.thresholdValue), [ICON.ok, ICON.warn, ICON.off, null]);
});

test('charts and tiles: five age buckets in one color each, tiles use the shared Metric/Value shape', () => {
  const aging = definition('aging');
  assert.equal(aging.visualization, 'piechart');
  assert.deepEqual(aging.chartSettings.seriesLabelSettings.map(s => s.seriesName), AGING_COLORS.map(s => s.seriesName));
  for (const { seriesName } of AGING_COLORS) assert.ok(aging.query.includes(`'${seriesName}'`), seriesName);
  assert.match(aging.query, /project AgeBucket, AppCount$/);
  const kpis = definition('kpis');
  assert.equal(kpis.visualization, 'tiles');
  assert.match(kpis.query, /project Metric=tostring\(Tiles\.Metric\), Value=toreal\(Tiles\.Value\)$/);
  assert.equal((kpis.query.match(/pack\('Metric'/g) ?? []).length, 4);
});

test('edge-case scenarios cover every boundary and match the shared classification stages', () => {
  assert.equal(new Set(edgeCases.map(c => c.id)).size, edgeCases.length);
  assert.ok(edgeCaseQuery.includes(aggregateStage));
  assert.ok(edgeCaseQuery.includes(classifyStage.replaceAll('{Days}', String(THRESHOLD))));
  assert.match(edgeCaseQuery, /I30=DaysIdle >= 30, I365=DaysIdle >= 365/);
  const days = new Set(edgeCases.flatMap(c => (c.expect.DaysIdle !== undefined ? [c.expect.DaysIdle] : [])));
  for (const boundary of [29, 30, 89, 90, 179, 180, 364, 365, 366]) assert.ok(days.has(boundary), `missing boundary ${boundary}`);
  const owners = new Set(edgeCases.flatMap(c => (c.expect.Owner ? [c.expect.Owner] : [])));
  for (const owner of ['Own', 'Microsoft', 'Third-party', 'Unknown']) assert.ok(owners.has(owner), owner);
  const states = new Set(edgeCases.flatMap(c => (c.expect.State ? [c.expect.State] : [])));
  for (const state of ['🟢 Active', '🟡 Inactive < 6 months', '🟠 Inactive 6-12 months', '🔴 Inactive ≥ 1 year']) assert.ok(states.has(state), state);
  const observed = edgeCases.map(c => ({ Id: c.id, ...c.expect }));
  assert.deepEqual(compareEdgeCases(observed), []);
  assert.equal(compareEdgeCases(observed.map((r, i) => (i === 0 ? { ...r, DaysIdle: 99 } : r))).length, 1);
});

test('the guide explains how to read the result and the limits', () => {
  const { items } = buildWorkbook();
  const header = items.find(i => i.name === 'header').content.json;
  const notes = items.find(i => i.name === 'notes').content.json;
  for (const icon of [ICON.active, ICON.recent, ICON.stale, ICON.old, ICON.ok, ICON.warn, ICON.off]) assert.ok(header.includes(icon), icon);
  for (const topic of ['client credentials', 'AADServicePrincipalSignInLogs', 'AppOwnerTenantId', 'Service principal sign-in activity', 'servicePrincipalSignInActivities', 'retention', 'UTC', String(ROW_LIMIT), 'disable the app']) {
    assert.ok(notes.includes(topic), topic);
  }
  assert.match(header, /data coverage/i);
  for (const message of panels().map(p => p.content.noDataMessage)) assert.ok(/does not mean|Check the data coverage first|No records/.test(message), message);
});

test('generated deliverables are current and identical', () => {
  const workbook = readFileSync(new URL('./EntraID-UnusedApps.workbook', import.meta.url), 'utf8');
  const json = readFileSync(new URL('./EntraID-UnusedApps.json', import.meta.url), 'utf8');
  assert.equal(workbook, json);
  assert.deepEqual(JSON.parse(workbook), buildWorkbook());
});
