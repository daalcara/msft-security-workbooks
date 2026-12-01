import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { buildWorkbook, queryDefinitions, slotsQuery, workloads, ICON, STATE } from './build-workloads.mjs';

const panels = () => buildWorkbook().items.filter(i => i.type === 3);
const query = name => queryDefinitions.find(q => q.name === name).query;

test('every panel is a read-only Resource Graph query scoped by the subscription picker', () => {
  assert.equal(panels().length, queryDefinitions.length);
  for (const panel of panels()) {
    assert.equal(panel.content.queryType, 1, panel.name);
    assert.equal(panel.content.resourceType, 'microsoft.resourcegraph/resources');
    assert.deepEqual(panel.content.crossComponentResources, ['{Subscriptions}'], panel.name);
    assert.ok(!/SecurityAlert\b|SecurityRecommendation\b|workspace\(/i.test(panel.content.query), panel.name);
    assert.ok(!/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i.test(panel.content.query), panel.name);
    assert.ok(!/\{[A-Za-z]+\}/.test(panel.content.query), `${panel.name} has an unresolved parameter`);
  }
});

test('Resource Graph table combinations stay within the supported limits', () => {
  for (const { name, query: text } of queryDefinitions) {
    assert.ok(!(text.includes('awsresources') && text.includes('securityresources')), name);
    for (const table of ['securityresources', 'resources', 'resourcecontainers']) {
      const references = [...text.matchAll(new RegExp(`(^|\\(\\s*)${table}\\b`, 'gm'))].length;
      const leading = text.startsWith(table) ? 1 : 0;
      assert.ok(references - leading <= 1, `${name}: ${table} is referenced ${references} times`);
    }
  }
});

test('the matrix has one column per workload and a color rule for each of them', () => {
  const matrix = queryDefinitions.find(q => q.name === 'matrix');
  assert.equal(new Set(workloads.map(w => w.column)).size, workloads.length);
  for (const workload of workloads) {
    assert.ok(matrix.query.includes(`${workload.column}=iff(`), workload.id);
    assert.ok(matrix.gridSettings.formatters.some(f => f.columnMatch === workload.column && f.formatter === 18), workload.id);
    assert.ok(matrix.gridSettings.labelSettings.some(l => l.columnId === workload.column), workload.id);
  }
});

test('every Defender plan listed in the workbook is mapped once and unknown plans are not invented', () => {
  const plans = workloads.filter(w => w.plan).map(w => w.plan);
  assert.equal(new Set(plans).size, plans.length);
  for (const plan of plans) assert.ok(slotsQuery.includes(`'${plan}'`), plan);
  for (const deprecated of ['KubernetesService', 'ContainerRegistry', 'Dns']) assert.ok(!slotsQuery.includes(deprecated));
});

test('connectors cover every offering family and absent offerings become "No plan"', () => {
  for (const family of ['DefenderForServers', 'DefenderForContainers', 'DefenderForDatabases', 'DefenderForDevOps', 'DefenderCspm']) {
    assert.ok(slotsQuery.includes(family), family);
  }
  assert.match(slotsQuery, /dynamic\(\['Servers','Containers','Open-source DBs','CSPM'\]\)/);
  assert.match(slotsQuery, new RegExp(`isempty\\(Level\\)( and Workload != 'DevOps')?,'${STATE.off}'`));
});

test('DevOps connectors are never reported as "No plan" because DevOps security has no paid plan of its own', () => {
  assert.match(slotsQuery, new RegExp(`isempty\\(Level\\) and Workload != 'DevOps','${STATE.off}'`));
  assert.match(slotsQuery, /iff\(Workload in \('CSPM','DevOps'\),'Foundational','Off'\)/);
});

test('DevOps never shows an unknown marker for Azure subscriptions', () => {
  const matrix = query('matrix');
  assert.match(matrix, new RegExp(`DevOps=iff\\(isempty\\(tostring\\(Plan\\['DevOps'\\]\\)\\),'${ICON.na}'`));
  assert.match(matrix, new RegExp(`Servers=iff\\(isempty\\(tostring\\(Plan\\['Servers'\\]\\)\\),iff\\(Cloud =~ 'Azure','${ICON.unknown} n/a'`));
});

test('exposure only counts resources of the plans that have assets and never reports unknown plans as covered', () => {
  const exposure = query('exposure');
  const filter = exposure.match(/where name in~ \(([^)]*)\)/)[1];
  for (const workload of workloads.filter(w => w.plan)) {
    assert.equal(filter.includes(`'${workload.plan}'`), !workload.noAssets, workload.id);
  }
  assert.match(exposure, /NoData=iff\(PlanPublished == 0,Resources,0\)/);
  assert.match(exposure, /min_of\(Excluded,Resources\)/);
  assert.match(exposure, /bag_keys\(tags\)\) !contains 'aks-managed-'/);
  assert.match(exposure, /k !contains 'functionapp'/);
});

test('charts use consistent state colors and the legend explains every icon', () => {
  const donut = queryDefinitions.find(q => q.name === 'donut');
  assert.deepEqual(donut.chartSettings.seriesLabelSettings.map(s => s.seriesName), [STATE.active, STATE.partial, STATE.off]);
  const header = buildWorkbook().items.find(i => i.name === 'header').content.json;
  for (const icon of Object.values(ICON)) assert.ok(header.includes(icon), icon);
});

test('stacked bar charts declare their axes so no series is dropped', () => {
  for (const name of ['by-workload', 'exposure']) {
    const { visualization, chartSettings, query: text } = queryDefinitions.find(q => q.name === name);
    assert.equal(visualization, 'barchart', name);
    assert.equal(chartSettings.xAxis, 'Workload', name);
    for (const series of chartSettings.yAxis) {
      assert.ok(text.includes(series), `${name}: ${series}`);
      assert.ok(chartSettings.seriesLabelSettings.some(s => s.seriesName === series), `${name}: ${series}`);
    }
  }
});

test('empty data is never described as protected without qualification', () => {
  for (const panel of panels()) {
    const message = panel.content.noDataMessage;
    assert.ok(/does not mean you are protected|according to Defender|No resource-level plan exceptions/.test(message), panel.name);
  }
});

test('generated deliverables are current and identical', () => {
  const workbook = readFileSync(new URL('./DefenderForCloud-Workloads.workbook', import.meta.url), 'utf8');
  const json = readFileSync(new URL('./DefenderForCloud-Workloads.json', import.meta.url), 'utf8');
  assert.equal(workbook, json);
  assert.deepEqual(JSON.parse(workbook), buildWorkbook());
});
