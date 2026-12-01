import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  buildWorkbook, queryDefinitions, parameters, panel, tileSettings, originStage, tableStage, tableLabelStage, statesLet, tablesPreamble, connectorsPreamble, agentsPreamble,
  connectorStage, agentStage, expectedLet, variables, workspaceQuery,
  ICON, TABLE_STATE, CONNECTOR_STATE, AGENT_STATE, ORIGINS, CUSTOM_ORIGIN, OTHER_ORIGIN, ORIGIN_SERIES,
  DAY_MS, HISTORY_OPTIONS, DEFAULT_HISTORY_DAYS, WINDOW_OPTIONS, DEFAULT_WINDOW, FRESHNESS_OPTIONS, DEFAULT_FRESHNESS, DROP_OPTIONS, DEFAULT_DROP, SHOW_OPTIONS,
  AGENT_ACTIVE_MINUTES, CADENCE_FACTOR, MIN_COMPARABLE_MB, MIN_ACTIVE_HOURS_FOR_CADENCE, ROW_LIMIT,
} from './build-sentinel-health.mjs';
import {
  edgeCaseQueries, tableCases, originCases, connectorCases, agentCases, expectedCases, workspaceResources, workspaceExpected, PARAMS,
} from './edge-cases-sentinel-health.mjs';

const panels = () => buildWorkbook().items.filter(i => i.type === 3);
const definition = name => queryDefinitions.find(q => q.name === name);
const declared = () => new Set(parameters.content.parameters.map(p => p.name));
const codes = states => Object.values(states).map(s => s.cod);

// Set of state codes grouped by each countif of a summary (countif(Code == 5), countif(Code in (2,3))...)
const groupedCodes = query => [...query.matchAll(/countif\(Code (?:== (\d+)|in \(([\d,]+)\))\)/g)].map(m => (m[1] !== undefined ? [Number(m[1])] : m[2].split(',').map(Number)));

test('every panel is a read-only Log Analytics query scoped by the workspace and time range parameters', () => {
  assert.equal(panels().length, queryDefinitions.length);
  assert.equal(queryDefinitions.length, 8);
  for (const { name, content } of panels()) {
    assert.equal(content.queryType, 0, name);
    assert.equal(content.resourceType, 'microsoft.operationalinsights/workspaces', name);
    assert.deepEqual(content.crossComponentResources, ['{Workspace}'], name);
    assert.equal(content.timeContextFromParameter, 'TimeRange', name);
    assert.ok(!/\.(set|append|ingest|drop|alter|create)\b/i.test(content.query), name);
    assert.ok(content.query.includes('{TimeRange}'), `${name} does not filter by the time range`);
    assert.ok(!/union\s+(withsource|\*)|\bsearch\s+\*/i.test(content.query), `${name} must not scan every table`);
  }
});

test('every parameter used in a query is declared and no workspace or tenant identifier is hard-coded', () => {
  const known = declared();
  for (const { name, query } of queryDefinitions) {
    for (const [, token] of query.matchAll(/\{([A-Za-z]+)(?::[a-z]+)?\}/g)) assert.ok(known.has(token), `${name}: {${token}}`);
    assert.equal((query.match(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi) ?? []).length, 0, name);
  }
  // Origin patterns can't contain braces: the workbook would treat them as parameters
  for (const { label, pattern } of ORIGINS) assert.ok(!/[{}'\\]/.test(pattern), label);
});

test('parameters: subscription and workspace pickers, history, three thresholds, optional expected tables and list filter', () => {
  const byName = Object.fromEntries(parameters.content.parameters.map(p => [p.name, p]));
  assert.deepEqual(Object.keys(byName), ['Subscription', 'Workspace', 'TimeRange', 'Window', 'Freshness', 'VolumeDrop', 'ExpectedTables', 'Show']);
  assert.equal(byName.Subscription.type, 6);
  assert.deepEqual(byName.Subscription.value, ['value::all']);
  assert.deepEqual(byName.Workspace.crossComponentResources, ['{Subscription}']);
  assert.equal(byName.Workspace.type, 2);
  assert.equal(byName.Workspace.queryType, 1);
  assert.equal(byName.Workspace.resourceType, 'microsoft.resourcegraph/resources');
  assert.equal(byName.Workspace.query, workspaceQuery);
  // Workspaces with Sentinel (SecurityInsights solution) come first and preselected; a single read of resources and no join
  assert.match(workspaceQuery, /^resources\n\| where type =~ 'microsoft\.operationalinsights\/workspaces' or \(type =~ 'microsoft\.operationsmanagement\/solutions' and name matches regex '\^SecurityInsights'\)\n/);
  assert.match(workspaceQuery, /Key=tolower\(iff\(type =~ 'microsoft\.operationsmanagement\/solutions',tostring\(properties\.workspaceResourceId\),id\)\)/);
  assert.match(workspaceQuery, /\| order by Sentinel desc, Retention desc, WorkspaceName asc\n\| project value=Id, label=strcat\(WorkspaceName,iff\(Sentinel,' · Sentinel',''\),' · ',tostring\(Retention\),' days retention \(',RgName,'\)'\), selected=Sentinel$/);
  assert.ok(!/serialize|row_number|\bjoin\b|\bunion\b/.test(workspaceQuery), 'Resource Graph does not parse row_number() and admits each table once as right table');
  assert.equal((workspaceQuery.match(/\bresources\b/g) ?? []).length, 1);
  assert.equal(byName.TimeRange.type, 4);
  assert.deepEqual(byName.TimeRange.typeSettings.selectableValues.map(v => v.durationMs), HISTORY_OPTIONS.map(d => d * DAY_MS));
  assert.equal(byName.TimeRange.typeSettings.allowCustom, false);
  assert.equal(byName.TimeRange.value.durationMs, DEFAULT_HISTORY_DAYS * DAY_MS);
  // The history must hold two full windows of the longest selectable length
  const maxWindow = Math.max(...WINDOW_OPTIONS.map(o => Number(o.value)));
  assert.ok(Math.min(...HISTORY_OPTIONS) >= 2 * maxWindow, 'history must cover the current and the previous window');
  for (const [name, options, defaultValue] of [
    ['Window', WINDOW_OPTIONS.map(o => o.value), DEFAULT_WINDOW],
    ['Freshness', FRESHNESS_OPTIONS.map(o => o.value), DEFAULT_FRESHNESS],
    ['VolumeDrop', DROP_OPTIONS.map(o => o.value), DEFAULT_DROP],
    ['Show', SHOW_OPTIONS, SHOW_OPTIONS[0]],
  ]) {
    const listed = JSON.parse(byName[name].jsonData);
    assert.deepEqual(listed.map(o => o.value), options, name);
    assert.equal(byName[name].value, defaultValue, name);
    assert.deepEqual(listed.filter(o => o.selected).map(o => o.value), [defaultValue], name);
    assert.equal(byName[name].isRequired, true, name);
  }
  assert.equal(DEFAULT_WINDOW, '7');
  assert.equal(DEFAULT_FRESHNESS, '24');
  assert.equal(DEFAULT_DROP, '50');
  assert.ok(Math.min(...FRESHNESS_OPTIONS.map(o => Number(o.value))) >= 3, 'Usage lags 1-3 hours behind ingestion');
  assert.equal(byName.ExpectedTables.type, 1);
  assert.equal(byName.ExpectedTables.isRequired, false);
  assert.equal(byName.ExpectedTables.value, '');
});

test('states: unique codes ordered from worst to best, one icon each, and the last state is the default of the label case', () => {
  for (const [name, states] of [['tables', TABLE_STATE], ['connectors', CONNECTOR_STATE], ['agents', AGENT_STATE]]) {
    const list = codes(states);
    assert.equal(new Set(list).size, list.length, name);
    assert.deepEqual(list, [...list].sort((a, b) => a - b), `${name} must be ordered by severity`);
    for (const { label } of Object.values(states)) assert.ok(Object.values(ICON).some(icon => label.startsWith(`${icon} `)), label);
    assert.ok(Object.values(states).at(-1).label.startsWith(ICON.ok), `${name}: the best state must be last`);
  }
  assert.deepEqual(codes(TABLE_STATE), [0, 1, 2, 3, 4, 5]);
  assert.match(tableLabelStage, /\| extend State=case\(Code == 0,'❌ Expected, no data',Code == 1,'❌ No data in the window',Code == 2,'⚠️ No recent data',Code == 3,'⚠️ Volume drop',Code == 4,'🆕 New','✅ Receiving'\)/);
});

test('tables are read from Usage once, tolerate expected tables that never sent data, and share one state definition with the connectors', () => {
  assert.match(tablesPreamble, /let UsageByTable = materialize\(Usage\n\s+\| where TimeGenerated \{TimeRange\}/);
  assert.equal((tablesPreamble.match(/\(Usage\n/g) ?? []).length, 1, 'Usage is read once and reused');
  assert.ok(tablesPreamble.includes(variables));
  assert.match(variables, /WindowDays = \{Window\}/);
  assert.match(variables, /FreshnessHours = \{Freshness\}/);
  assert.match(variables, /DropPct = \{VolumeDrop\}/);
  assert.ok(tablesPreamble.includes(statesLet));
  assert.ok(connectorsPreamble.includes(statesLet), 'connectors must use the same table states');
  assert.match(tablesPreamble, /let Tables = union\n\s+\(TableStates\),\n\s+\(ExpectedTables/);
  assert.match(tablesPreamble, /join kind=leftanti \(UsageByTable \| project Key=tolower\(TableName\)\) on Key/);
  assert.match(tablesPreamble, new RegExp(`project TableName,Code=${TABLE_STATE.missing.cod}\\)`));
  assert.ok(tablesPreamble.includes(expectedLet));
  assert.match(expectedLet, /print Text='\{ExpectedTables\}'/);
  assert.match(expectedLet, /where Text !contains '\{'/);
  assert.match(expectedLet, /replace_regex\(Text,@'\[\^A-Za-z0-9_\]\+',','\)/);
});

test('classification: silent beats stale beats new beats volume drop; tolerance grows with the table cadence', () => {
  const cod = /\| extend Code=case\((.*)\)\n/.exec(tableStage)[1];
  const order = ['HoursSince > SilentLimit', 'HoursSince > Tolerance', 'FirstSeen >= ago(2 * WindowDays * 1d)', 'MBPrevious >= '];
  const positions = order.map(p => cod.indexOf(p));
  assert.ok(positions.every(p => p >= 0), 'every rule must be present');
  assert.deepEqual(positions, [...positions].sort((a, b) => a - b));
  assert.match(cod, new RegExp(`HoursSince > SilentLimit,${TABLE_STATE.silent.cod},HoursSince > Tolerance,${TABLE_STATE.stale.cod},FirstSeen >= ago\\(2 \\* WindowDays \\* 1d\\),${TABLE_STATE.fresh.cod},MBPrevious >= ${MIN_COMPARABLE_MB} and MBWindow < MBPrevious \\* \\(1 - DropPct / 100\\.0\\),${TABLE_STATE.drop.cod},${TABLE_STATE.ok.cod}$`));
  assert.match(tableStage, new RegExp(`Cadence=iff\\(ActiveHours >= ${MIN_ACTIVE_HOURS_FOR_CADENCE},\\(LastSeen - FirstSeen\\) / 1h / \\(ActiveHours - 1\\),0\\.0\\)`));
  assert.match(tableStage, new RegExp(`Tolerance=max_of\\(todouble\\(FreshnessHours\\),${CADENCE_FACTOR} \\* Cadence\\), SilentLimit=max_of\\(todouble\\(WindowDays \\* 24\\),${CADENCE_FACTOR} \\* Cadence\\)`));
  assert.match(tableStage, /HoursSince=max_of\(tolong\(\(now\(\) - \(LastSeen \+ 1h\)\) \/ 1h\),tolong\(0\)\)/);
  assert.ok(!/\bfloor\(/.test(tablesPreamble + connectorsPreamble + agentsPreamble), 'floor() is an alias of bin() and needs two arguments in KQL');
  assert.match(tablesPreamble, /MBWindow=sumif\(Quantity,StartTime >= ago\(WindowDays \* 1d\)\)/);
  assert.match(tablesPreamble, /MBPrevious=sumif\(Quantity,StartTime >= ago\(2 \* WindowDays \* 1d\) and StartTime < ago\(WindowDays \* 1d\)\)/);
  assert.equal(CADENCE_FACTOR, 2.5);
});

test('origin: custom tables first, anchored patterns in priority order, everything else is "Other"', () => {
  assert.match(originStage, /^\| extend Origin=case\(TableName endswith '_CL','Custom \(_CL\)',/);
  assert.match(originStage, /,\n\s+'Other'\)$/);
  assert.equal(new Set(ORIGINS.map(o => o.label)).size, ORIGINS.length);
  for (const { label, pattern } of ORIGINS) {
    assert.ok(pattern.startsWith('^'), `${label} must be anchored`);
    assert.ok(originStage.includes(`TableName matches regex @'${pattern}','${label}'`), label);
  }
  assert.equal(CUSTOM_ORIGIN, 'Custom (_CL)');
  assert.equal(OTHER_ORIGIN, 'Other');
  // Same rule as the query: the pattern syntax used is common to JavaScript and RE2
  const originOf = name => (/_cl$/i.test(name) ? CUSTOM_ORIGIN : (ORIGINS.find(o => new RegExp(o.pattern).test(name))?.label ?? OTHER_ORIGIN));
  for (const [name, expected] of originCases) assert.equal(originOf(name), expected, name);
  for (const label of [...ORIGINS.map(o => o.label), CUSTOM_ORIGIN, OTHER_ORIGIN]) assert.ok(originCases.some(([, origin]) => origin === label), `no scenario for ${label}`);
});

test('the table list is capped after sorting by severity and shows every column the user needs', () => {
  const { query, gridSettings } = definition('tables');
  assert.match(query, new RegExp(`\\| where '\\{Show\\}' == 'All' or Code <= ${TABLE_STATE.drop.cod}\\n\\| order by Code asc, HoursSince desc, TableName asc\\n\\| take ${ROW_LIMIT}\\n\\| project `));
  for (const column of ['State', 'TableName', 'Origin', 'LastData', 'HoursSince', 'Frequency', 'MBWindow', 'MBPrevious', 'ChangePct', 'FirstData', 'Note']) {
    assert.ok(new RegExp(`(^|[ ,])${column}([,=]|$)`).test(query.split('| project ').at(-1)), column);
  }
  assert.equal(gridSettings.filter, true);
  assert.deepEqual(gridSettings.formatters.find(f => f.columnMatch === 'State').formatOptions.thresholdsGrid.map(t => t.thresholdValue), [ICON.ok, ICON.warn, ICON.off, ICON.fresh, null]);
  for (const id of ['LastData', 'HoursSince', 'MBWindow', 'MBPrevious', 'ChangePct', 'FirstData']) assert.ok(gridSettings.labelSettings.some(l => l.columnId === id), id);
  for (const name of ['table-kpis', 'by-origin', 'daily']) assert.ok(!/\| take \d+/.test(definition(name).query), name);
});

test('connectors: SentinelHealth data connectors checked against their destination table, with an empty branch when the table does not exist', () => {
  assert.ok(connectorsPreamble.includes(connectorStage.replaceAll('\n', '\n    ')));
  assert.match(connectorsPreamble, /let Connectors = union isfuzzy=true\n\s+\(SentinelHealth\n\s+\| where TimeGenerated \{TimeRange\} and SentinelResourceType =~ 'Data connector'/);
  assert.match(connectorsPreamble, /datatable\(Connector:string, ConnectorKind:string, Destination:string, Checks:long, Failures:long, LastEvent:datetime, LastSuccess:datetime, LastFailure:datetime, FailureTime:datetime, Description:string\)\[\]/);
  assert.match(connectorsPreamble, /Destination=tostring\(ExtendedProperties\.DestinationTable\)/);
  assert.match(connectorsPreamble, /lookup kind=leftouter \(TableStates \| project Key=tolower\(TableName\), DestinationCode=Code, DestinationHoursSince=HoursSince, DestinationMB=MBWindow\) on Key/);
  assert.ok(!/tolong\(null\)|toint\(null\)/.test(connectorsPreamble), 'typed null literals such as datetime(null) are valid, tolong(null) is not');
  const C = CONNECTOR_STATE;
  assert.match(connectorStage, new RegExp(`Code=case\\(Failures > 0 and \\(isnull\\(LastSuccess\\) or LastSuccess < LastFailure\\),${C.failing.cod},Failures > 0,${C.intermittent.cod},HoursSinceEvent > FreshnessHours,${C.silent.cod},DestinationNoData,${C.noData.cod},${C.ok.cod}\\)`));
  assert.match(connectorStage, new RegExp(`DestinationNoData=isnotempty\\(Destination\\) and \\(isnull\\(DestinationCode\\) or DestinationCode in \\(${TABLE_STATE.silent.cod},${TABLE_STATE.stale.cod}\\)\\)`));
  const { query, gridSettings } = definition('connectors');
  assert.match(query, new RegExp(`\\| where '\\{Show\\}' == 'All' or Code <= ${C.noData.cod}\\n\\| order by Code asc, Failures desc, Connector asc\\n\\| take ${ROW_LIMIT}\\n\\| project `));
  for (const column of ['State', 'Connector', 'ConnectorKind', 'Destination', 'Checks', 'Failures', 'LastSuccess', 'LastFailure', 'DestinationHoursSince', 'DestinationMB', 'Message']) {
    assert.ok(new RegExp(`(^|[ ,])${column}([,=]|$)`).test(query.split('| project ').at(-1)), column);
  }
  assert.equal(gridSettings.filter, true);
  assert.ok(gridSettings.formatters.some(f => f.columnMatch === 'Failures' && f.formatter === 18));
  assert.match(definition('connectors').noDataMessage, /Auditing and health monitoring/);
});

test('agents: last heartbeat per computer with the freshness threshold as the limit between delayed and down', () => {
  assert.ok(agentsPreamble.includes(agentStage.replaceAll('\n', '\n    ')));
  assert.match(agentsPreamble, /let FreshnessHours = \{Freshness\};/);
  assert.match(agentsPreamble, /union isfuzzy=true\n\s+\(Heartbeat\n\s+\| where TimeGenerated \{TimeRange\}\n\s+\| summarize arg_max\(TimeGenerated,Category,OSType,Version\), Heartbeats=count\(\) by Machine=Computer/);
  assert.match(agentsPreamble, /datatable\(Machine:string, LastHeartbeat:datetime, Agent:string, OS:string, Version:string, Heartbeats:long\)\[\]/);
  const A = AGENT_STATE;
  assert.match(agentStage, new RegExp(`Code=case\\(MinutesSince <= ${AGENT_ACTIVE_MINUTES},${A.ok.cod},MinutesSince <= FreshnessHours \\* 60,${A.late.cod},${A.down.cod}\\)`));
  const { query, gridSettings } = definition('agents');
  assert.match(query, new RegExp(`\\| where '\\{Show\\}' == 'All' or Code <= ${A.late.cod}\\n\\| order by Code asc, MinutesSince desc, Machine asc\\n\\| take ${ROW_LIMIT}\\n\\| project `));
  assert.equal(gridSettings.filter, true);
  assert.match(definition('agents').noDataMessage, /Heartbeat/);
});

test('charts and tiles: the three tile sets share the Metric/Value shape and their groups partition every state', () => {
  for (const name of ['table-kpis', 'connector-kpis', 'agent-kpis']) {
    const { query, visualization } = definition(name);
    assert.equal(visualization, 'tiles', name);
    assert.match(query, /project Metric=tostring\(Tiles\.Metric\), Value=toreal\(Tiles\.Value\)$/, name);
  }
  assert.equal(definition('table-kpis').tileSettings, tileSettings);
  assert.equal((definition('table-kpis').query.match(/pack\('Metric'/g) ?? []).length, 5);
  assert.equal((definition('connector-kpis').query.match(/pack\('Metric'/g) ?? []).length, 4);
  assert.equal((definition('agent-kpis').query.match(/pack\('Metric'/g) ?? []).length, 4);
  const partition = (query, states) => {
    const groups = groupedCodes(query).flat().sort((a, b) => a - b);
    assert.deepEqual(groups, codes(states).sort((a, b) => a - b));
  };
  partition(definition('table-kpis').query, TABLE_STATE);
  partition(definition('by-origin').query, TABLE_STATE);
  partition(definition('connector-kpis').query, CONNECTOR_STATE);
  partition(definition('agent-kpis').query, AGENT_STATE);

  const byOrigin = definition('by-origin');
  assert.equal(byOrigin.visualization, 'barchart');
  assert.equal(byOrigin.chartSettings.xAxis, 'Origin');
  assert.deepEqual(byOrigin.chartSettings.yAxis, Object.keys(ORIGIN_SERIES));
  assert.match(byOrigin.query, /\| project Origin, Receiving, WithWarnings, NoData, NewTables$/);
  for (const series of byOrigin.chartSettings.yAxis) assert.ok(byOrigin.chartSettings.seriesLabelSettings.some(s => s.seriesName === series && s.color), series);
  assert.equal(byOrigin.customWidth, '50');

  const daily = definition('daily');
  assert.equal(daily.visualization, 'timechart');
  assert.equal(daily.customWidth, '50');
  assert.match(daily.query, /\| summarize Tables=dcount\(TableName\) by Day=bin\(StartTime,1d\), Origin\n\| order by Day asc$/);
  assert.ok(daily.query.includes(originStage));
  assert.equal(daily.chartSettings.ymin, 0);
});

test('edge-case scenarios cover every boundary and run the same stages as the panels', () => {
  assert.deepEqual(PARAMS, { WindowDays: Number(DEFAULT_WINDOW), FreshnessHours: Number(DEFAULT_FRESHNESS), DropPct: Number(DEFAULT_DROP) });
  for (const [name, list] of [['tables', tableCases], ['connectors', connectorCases], ['agents', agentCases], ['expected', expectedCases]]) {
    assert.equal(new Set(list.map(c => c.id)).size, list.length, name);
  }
  assert.equal(new Set(originCases.map(([name]) => name)).size, originCases.length);
  assert.ok(edgeCaseQueries.tables.includes(tableStage));
  assert.ok(edgeCaseQueries.origins.includes(originStage));
  assert.ok(edgeCaseQueries.connectors.includes(connectorStage));
  assert.ok(edgeCaseQueries.agents.includes(agentStage));
  assert.ok(edgeCaseQueries.expected.includes(expectedLet.split('\n').slice(1).join('\n')));
  assert.ok(edgeCaseQueries.workspaces.includes(workspaceQuery.replace(/^resources\n/, '')));
  const sentinelIds = new Set(workspaceResources.filter(r => r[1].startsWith('SecurityInsights(')).map(r => r[4].workspaceResourceId.toLowerCase()));
  assert.ok(workspaceResources.some(r => r[1].startsWith('Updates(')), 'a solution that is not Sentinel');
  assert.ok(workspaceResources.some(r => r[1] === 'SecurityInsights(ghost)' && !workspaceResources.some(w => w[2].toLowerCase() === r[4].workspaceResourceId.toLowerCase())), 'a Sentinel solution whose workspace is not visible');
  assert.deepEqual(workspaceExpected.map(e => e.selected), [true, true, false, false, false]);
  for (const { value, selected } of workspaceExpected) assert.equal(sentinelIds.has(value.toLowerCase()), selected, value);
  for (const query of Object.values(edgeCaseQueries)) assert.match(query, /\| summarize Cases=count\(\), Failures=countif\(not\(Passed\)\), Details=strcat_array\(make_list_if\(/);
  const hours = new Set(tableCases.flatMap(c => (c.expect.hoursSince !== undefined ? [c.expect.hoursSince] : [])));
  for (const boundary of [24, 25, 168, 169]) assert.ok(hours.has(boundary), `missing freshness boundary ${boundary}`);
  assert.ok(tableCases.some(c => c.id === 'new-limit-336') && tableCases.some(c => c.id === 'not-new-337'), 'new-table boundary of two windows');
  assert.ok(tableCases.some(c => c.mbWindow === 50 && c.mbPrevious === 100) && tableCases.some(c => c.mbWindow === 49.9), 'volume-drop boundary');
  assert.ok(tableCases.some(c => c.mbPrevious === MIN_COMPARABLE_MB) && tableCases.some(c => c.mbPrevious < MIN_COMPARABLE_MB && c.mbPrevious > 0), 'minimum comparable volume boundary');
  for (const cod of codes(TABLE_STATE).filter(c => c !== TABLE_STATE.missing.cod)) assert.ok(tableCases.some(c => c.expect.cod === cod), `no table scenario for state ${cod}`);
  for (const cod of codes(CONNECTOR_STATE)) assert.ok(connectorCases.some(c => c.expect === cod), `no connector scenario for state ${cod}`);
  for (const cod of codes(AGENT_STATE)) assert.ok(agentCases.some(c => c.expect === cod), `no agent scenario for state ${cod}`);
  for (const minutes of [AGENT_ACTIVE_MINUTES, AGENT_ACTIVE_MINUTES + 1, Number(DEFAULT_FRESHNESS) * 60, Number(DEFAULT_FRESHNESS) * 60 + 1]) assert.ok(agentCases.some(c => c.minutes === minutes), `agent boundary ${minutes}`);
});

test('the guide explains how to read the result and the limits', () => {
  const { items } = buildWorkbook();
  const header = items.find(i => i.name === 'header').content.json;
  const notes = items.find(i => i.name === 'notes').content.json;
  for (const icon of Object.values(ICON)) assert.ok(header.includes(icon), icon);
  for (const topic of ['Usage', 'SentinelHealth', 'Heartbeat',   '7 days', '24 h', '50 %', 'required tables']) assert.ok(header.includes(topic), topic);
    for (const topic of ['Usage', '1 and 3 hours', 'Cadence', 'Daily', 'Weekly', 'Volume', 'required tables', 'Source', 'Connectors', 'health monitoring', 'Agents', 'Notifications', 'Data collection health monitoring', 'UTC', String(ROW_LIMIT), `${Math.round(MIN_COMPARABLE_MB * 1000)} KB`, String(CADENCE_FACTOR)]) {
    assert.ok(notes.includes(topic), topic);
  }
  assert.deepEqual(items.map(i => i.name), ['header', 'parameters', 'section-tables', 'table-kpis', 'by-origin', 'daily', 'tables', 'section-connectors', 'connector-kpis', 'connectors', 'section-agents', 'agent-kpis', 'agents', 'notes']);
  assert.equal(buildWorkbook().isLocked, true);
  assert.deepEqual(buildWorkbook().fallbackResourceIds, ['Azure Monitor']);
  for (const { content } of panels()) assert.ok(content.noDataMessage.length > 20);
});

test('panel() keeps the extra settings of each definition', () => {
  const built = panel({ name: 'x', title: 'T', query: 'Q {TimeRange}', visualization: 'table', customWidth: '50', gridSettings: { filter: true } });
  assert.equal(built.customWidth, '50');
  assert.equal(built.content.gridSettings.filter, true);
  assert.equal(panel({ name: 'y', title: 'T', query: 'Q', visualization: 'table' }).customWidth, undefined);
});

test('generated deliverables are current and identical', () => {
  const workbook = readFileSync(new URL('./SentinelHealthCheck.workbook', import.meta.url), 'utf8');
  const json = readFileSync(new URL('./SentinelHealthCheck.json', import.meta.url), 'utf8');
  assert.equal(workbook, json);
  assert.deepEqual(JSON.parse(workbook), buildWorkbook());
});
