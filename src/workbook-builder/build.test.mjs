import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { buildWorkbook, queryDefinitions, workloads, workloadExpression } from './build.mjs';

function flatten(items) {
  return items.flatMap(item => [item, ...flatten(item.content?.items ?? [])]);
}

test('all queries use ARG and the selected subscription scope', () => {
  const panels = flatten(buildWorkbook().items).filter(i => i.type === 3);
  assert.equal(panels.length, queryDefinitions.length);
  for (const panel of panels) {
    assert.equal(panel.content.queryType, 1, panel.name);
    assert.deepEqual(panel.content.crossComponentResources, ['{Subscriptions}'], panel.name);
    assert.equal(panel.content.resourceType, 'microsoft.resourcegraph/resources');
    assert.ok(!/SecurityAlert\b|SecurityRecommendation\b|workspace\(/i.test(panel.content.query));
    assert.ok(!/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i.test(panel.content.query));
  }
});

test('all tabs are reachable and queries have unique names', () => {
  const workbook = buildWorkbook();
  const groups = workbook.items.filter(i => i.type === 12);
  const tabs = workbook.items.find(i => i.name === 'tabs').content.links;
  assert.deepEqual(groups.map(g => g.conditionalVisibility.value), tabs.map(t => t.subTarget));
  assert.equal(new Set(flatten(workbook.items).map(i => i.name)).size, flatten(workbook.items).length);
});

test('parameter substitution is complete and all values are constrained', () => {
  const workbook = buildWorkbook();
  const parameters = workbook.items.find(i => i.type === 9).content.parameters;
  const names = new Set(parameters.map(p => p.name));
  for (const definition of queryDefinitions) {
    for (const match of definition.query.matchAll(/\{([A-Za-z]+)\}/g)) {
      assert.ok(names.has(match[1]), `${definition.name}: ${match[1]}`);
    }
  }
  assert.deepEqual(parameters.find(p => p.name === 'Subscriptions').value, ['value::all']);
  assert.deepEqual(JSON.parse(parameters.find(p => p.name === 'Workload').jsonData).map(v => v.value),
    ['All', ...workloads]);
});

test('only alerts use the period; current posture is not time-filtered', () => {
  for (const definition of queryDefinitions) {
    assert.equal(definition.query.includes('{Days}'), definition.tab === 'alerts', definition.name);
  }
});

test('unclassified assets survive and AWS identifiers retain case', () => {
  assert.ok(workloadExpression().endsWith("'Other')"));
  const inventory = queryDefinitions.find(q => q.name === 'inventory-detail').query;
  assert.match(inventory, /Cloud='AWS', AssetKey=NativeId/);
  assert.ok(!inventory.includes('tolower(NativeId)'));
  assert.match(inventory, /AWS assessments/);
  assert.match(inventory, /by Cloud, AssetKey, subscriptionId/);
  assert.ok(!inventory.includes('awsresources'));
  const native = queryDefinitions.find(q => q.name === 'aws-native-detail').query;
  assert.match(native, /awsresources/);
  assert.ok(!native.includes('securityresources'));
});

test('queries never cross incompatible AWSResources and SecurityResources tables', () => {
  for (const { name, query } of queryDefinitions) {
    assert.ok(!(query.includes('awsresources') && query.includes('securityresources')), name);
  }
});

test('compliance does not assign subscription aggregates to a specific cloud', () => {
  const query = queryDefinitions.find(q => q.name === 'compliance').query;
  assert.ok(!query.includes('{Cloud}'));
  assert.match(query, /Subscription \(may aggregate several clouds\)/);
  assert.match(query, /join kind=leftouter/);
});

test('empty data is never described as secure or protected', () => {
  for (const item of flatten(buildWorkbook().items).filter(i => i.type === 3)) {
    assert.match(item.content.noDataMessage, /does not mean protection/);
  }
});

test('generated deliverables are current and identical', () => {
  const workbook = readFileSync(new URL('./DefenderForCloud-Multicloud.workbook', import.meta.url), 'utf8');
  const json = readFileSync(new URL('./DefenderForCloud-Multicloud.json', import.meta.url), 'utf8');
  assert.equal(workbook, json);
  assert.deepEqual(JSON.parse(workbook), buildWorkbook());
});
