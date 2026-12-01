import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  ICON, STATE, WORKLOADS, CSPM_FEATURES, DB_FEATURES, AZURE_PENDING, PRIORITY, PRIORITY_LABEL, ROW_LIMIT, TOP_RECOMMENDATIONS,
  coreCodes, planList, assetCase, deriveStage, factsQuery, pendingTail, pendingStage, featureCells, tilesTail,
  SERIES, STORAGE_SERIES, RISK_SERIES, SEVERITY_SERIES, priorityThresholds, featureThresholds, TABS, queryDefinitions, parameters, buildWorkbook,
} from './build-data-workloads.mjs';
import { edgeCases, featureCases, edgeCaseQueries, compareEdgeCases } from './edge-cases-data-workloads.mjs';

const GUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;
const flatten = items => items.flatMap(i => [i, ...(i.content?.items ? flatten(i.content.items) : [])]);
const panels = () => flatten(buildWorkbook().items).filter(i => i.type === 3);
const definition = name => queryDefinitions.find(q => q.name === name);
const databaseCodes = DB_FEATURES.map(f => f.code);
const pendingCatalog = ['PLAN', 'OPTIONAL', ...coreCodes, ...databaseCodes, ...AZURE_PENDING.map(f => f.code)];
const stackedCharts = [
  ['by-workload', 'Workload', SERIES], ['by-environment', 'Environment', SERIES], ['storage-chart', 'Subscription', STORAGE_SERIES],
  ['attack-chart', 'Workload', RISK_SERIES], ['recommendations-chart', 'Workload', SEVERITY_SERIES],
];

test('every panel is a read-only Resource Graph query scoped by the subscription picker', () => {
  assert.equal(panels().length, queryDefinitions.length);
  for (const { name, content } of panels()) {
    assert.equal(content.queryType, 1, name);
    assert.equal(content.resourceType, 'microsoft.resourcegraph/resources', name);
    assert.deepEqual(content.crossComponentResources, ['{Subscriptions}'], name);
    assert.ok(!('tab' in content), `${name} leaks the tab property into the item`);
    assert.ok(!/SecurityAlert\b|SecurityRecommendation\b|workspace\(/i.test(content.query), name);
    assert.ok(!GUID.test(content.query), name);
    assert.ok(!/\{[A-Za-z]+\}/.test(content.query), `${name} has an unresolved parameter`);
  }
  const picker = parameters.content.parameters.find(p => p.name === 'Subscriptions');
  assert.equal(picker.type, 6);
  assert.deepEqual(picker.value, ['value::all']);
});

test('Resource Graph constructs and table combinations stay within the supported limits', () => {
  for (const { name, query } of queryDefinitions) {
    for (const unsupported of [/^\s*let\s/m, /\bmaterialize\s*\(/, /\bdatatable\s*\(/, /^\s*print\s/m, /\bmv-apply\b/]) assert.ok(!unsupported.test(query), `${name}: ${unsupported}`);
    assert.ok(!(query.includes('awsresources') && query.includes('securityresources')), name);
    assert.ok(query.length < 16000, `${name} is ${query.length} characters long`);
    for (const table of ['securityresources', 'resources', 'resourcecontainers']) {
      const references = [...query.matchAll(new RegExp(`(^|\\(\\s*)${table}\\b`, 'gm'))].length;
      const leading = query.startsWith(table) ? 1 : 0;
      assert.ok(references - leading <= 1, `${name}: ${table} is referenced ${references} times`);
    }
  }
});

test('tabs are reachable, every panel sits in its own tab group and item names are unique', () => {
  const workbook = buildWorkbook();
  const links = workbook.items.find(i => i.name === 'tabs').content.links;
  const groups = workbook.items.filter(i => i.type === 12);
  assert.deepEqual(links.map(l => l.subTarget), TABS.map(([id]) => id));
  assert.deepEqual(groups.map(g => g.conditionalVisibility.value), links.map(l => l.subTarget));
  for (const link of links) {
    assert.equal(link.cellValue, 'Tab');
    assert.equal(link.linkTarget, 'parameter');
  }
  const tab = parameters.content.parameters.find(p => p.name === 'Tab');
  assert.equal(tab.value, TABS[0][0]);
  assert.equal(tab.isHiddenWhenLocked, true);
  for (const group of groups) {
    assert.equal(group.conditionalVisibility.parameterName, 'Tab');
    const names = group.content.items.filter(i => i.type === 3).map(i => i.name);
    assert.ok(names.length > 0, group.name);
    assert.deepEqual(names, queryDefinitions.filter(d => `group-${d.tab}` === group.name).map(d => d.name), group.name);
    assert.equal(group.content.items[0].name, `${group.name.replace('group-', '')}-intro`);
    const widths = group.content.items.filter(i => i.customWidth).map(i => Number(i.customWidth));
    assert.equal(widths.reduce((a, b) => a + b, 0) % 100, 0, `${group.name}: widths ${widths}`);
  }
  assert.deepEqual([...new Set(queryDefinitions.map(d => d.tab))], TABS.map(([id]) => id));
  const names = flatten(workbook.items).map(i => i.name);
  assert.equal(new Set(names).size, names.length);
});

test('the scope is exactly Defender CSPM, databases, Storage and Key Vault', () => {
  assert.deepEqual(WORKLOADS.map(w => w.plan), ['CloudPosture', 'SqlServers', 'SqlServerVirtualMachines', 'OpenSourceRelationalDatabases', 'CosmosDbs', 'StorageAccounts', 'KeyVaults']);
  assert.equal(new Set(WORKLOADS.map(w => w.id)).size, WORKLOADS.length);
  assert.equal(new Set(WORKLOADS.map(w => w.column)).size, WORKLOADS.length);
  assert.equal(planList, WORKLOADS.map(w => `'${w.plan}'`).join(','));
  for (const workload of WORKLOADS) assert.ok(factsQuery.includes(`name =~ '${workload.plan}','${workload.id}'`), workload.id);
  for (const other of ['VirtualMachines', 'AppServices', 'Containers', 'Arm', 'Dns', 'Api', 'AI', 'KubernetesService', 'ContainerRegistry']) assert.ok(!factsQuery.includes(`'${other}'`), other);
  for (const excluded of ['DevOps', 'DockerHub', 'JFrog', 'GitHub', 'GitLab']) assert.ok(!factsQuery.includes(excluded), excluded);
});

test('azure resources are counted by their primary resource type only', () => {
  const pairs = [...assetCase.matchAll(/t (?:in \(([^)]*)\)|== '([^']+)'),'([^']+)'/g)].map(m => ({ types: m[1] ? m[1].split(',').map(t => t.trim().replaceAll("'", '')) : [m[2]], workload: m[3] }));
  const classify = type => pairs.find(p => p.types.includes(type))?.workload ?? '';
  const expected = {
    'microsoft.sql/servers': 'SQL', 'microsoft.sql/managedinstances': 'SQL',
    'microsoft.sqlvirtualmachine/sqlvirtualmachines': 'SQL on machines', 'microsoft.azurearcdata/sqlserverinstances': 'SQL on machines',
    'microsoft.dbforpostgresql/flexibleservers': 'Open-source DBs', 'microsoft.dbformysql/servers': 'Open-source DBs', 'microsoft.dbformariadb/servers': 'Open-source DBs',
    'microsoft.documentdb/databaseaccounts': 'Cosmos DB', 'microsoft.storage/storageaccounts': 'Storage', 'microsoft.keyvault/vaults': 'Key Vault',
    'microsoft.sql/servers/databases': '', 'microsoft.keyvault/managedhsms': '', 'microsoft.compute/virtualmachines': '', 'microsoft.web/sites': '', 'microsoft.storage/storageaccounts/blobservices': '',
  };
  for (const [type, workload] of Object.entries(expected)) assert.equal(classify(type), workload, type);
  assert.ok(factsQuery.includes(assetCase));
  assert.ok(factsQuery.includes('| extend t=tolower(type)'));
  assert.ok(factsQuery.includes('EnvKey=tolower(subscriptionId), Workload'));
});

test('plans come from subscription-level pricings and connectors are keyed by their resource id', () => {
  assert.ok(factsQuery.includes("tolower(id) matches regex '^/subscriptions/[^/]+/providers/microsoft.security/pricings/[^/]+$'"));
  assert.ok(factsQuery.includes('EnvKey=tolower(subscriptionId), Workload'));
  assert.ok(factsQuery.includes('by EnvKey=tolower(id), Environment=name, Identifier=Account, Env'));
  assert.ok(factsQuery.includes("Env in~ ('AWS','GCP')"));
  assert.ok(factsQuery.includes("mv-expand Workload=pack_array('CSPM','Open-source DBs') to typeof(string)"));
  assert.ok(factsQuery.includes("take_anyif(Offering,OT startswith 'DefenderCspm')"));
  assert.ok(factsQuery.includes("take_anyif(Offering,OT startswith 'DefenderForDatabases')"));
  assert.ok(factsQuery.includes('on $left.EnvKey == $right.subscriptionId'));
});

test('connector flags read the same features as the Azure extensions', () => {
  for (const feature of CSPM_FEATURES.filter(f => f.connector)) assert.ok(factsQuery.includes(`'${feature.code}',${feature.connector}`), feature.code);
  for (const feature of DB_FEATURES) assert.ok(factsQuery.includes(`'${feature.code}',${feature.connector}`), feature.code);
  assert.equal(CSPM_FEATURES.find(f => f.code === 'ApiPosture').connector, null);
  assert.deepEqual(CSPM_FEATURES.filter(f => f.core).map(f => f.code), ['SensitiveDataDiscovery', 'AgentlessVmScanning', 'ContainerRegistriesVulnerabilityAssessments', 'AgentlessDiscoveryForKubernetes', 'EntraPermissionsManagement']);
  assert.ok(CSPM_FEATURES.filter(f => !f.core).every(f => f.short));
});

test('protection rules: Free protects nothing, unpublished plans are unknown and accounts are counted per resource', () => {
  const line = name => deriveStage.split('\n').find(l => l.startsWith(`| extend ${name}=`));
  assert.ok(deriveStage.includes(`PlanState=iff(IsAzure,case(isempty(Tier),'${STATE.unknown}',Tier =~ 'Free','${STATE.off}','${STATE.active}'),BaseState)`));
  assert.ok(deriveStage.includes("Countable=IsAzure and Workload != 'CSPM'"));
  assert.ok(line('NoData').includes(`PlanState == '${STATE.unknown}',Total,tolong(0))`));
  assert.ok(line('Unprot').includes(`PlanState == '${STATE.unknown}',tolong(0),PlanState == '${STATE.off}',Total,`));
  assert.ok(line('Unprot').includes("Workload == 'Storage',min_of(coalesce(StDef,tolong(0)),Total),Workload == 'Cosmos DB',min_of(coalesce(CosmosOff,tolong(0)),Total)"));
  assert.ok(line('Partial').includes(`PlanState == '${STATE.active}' and Workload == 'Storage',min_of(coalesce(StPartial,tolong(0)),Total - Unprot)`));
  assert.ok(line('Prot').includes('Total - Unprot - Partial - NoData'));
  assert.ok(factsQuery.includes("StDef=countif(Fact == 'storage' and not(En))"));
  assert.ok(factsQuery.includes("StPartial=countif(Fact == 'storage' and En and not(Mw and Sd))"));
  assert.ok(factsQuery.includes("CosmosOff=countif(Fact == 'cosmos' and not(En))"));
  assert.ok(factsQuery.includes("tolower(id) contains '/providers/microsoft.documentdb/databaseaccounts/'"));
});

test('the plan state only depends on key features: optional CSPM features never downgrade it', () => {
  const estado = deriveStage.split('\n').find(l => l.startsWith('| extend State='));
  assert.ok(estado.includes('array_length(OffCore) > 0'));
  assert.ok(!estado.includes('OffOpt'));
  assert.ok(deriveStage.includes(`OffOpt=iff(PlanState == '${STATE.active}' and Workload == 'CSPM'`));
  assert.ok(deriveStage.includes("PartialCov=PlanState == 'Plan enabled' and Coverage in~ ('PartiallyCovered','NotCovered')"));
  assert.ok(deriveStage.includes("ClassicStorage=Workload == 'Storage' and Level == 'Classic'"));
  assert.ok(deriveStage.includes("Workload == 'Storage' and SubPlan =~ 'DefenderForStorageV2','V2'"));
});

test('percentages are truncated so 100 % is only shown when every resource is protected', () => {
  const { query } = definition('matrix');
  assert.ok(query.includes('iff(isnull(Resources) or Resources - NoData <= 0,real(null),bin(100.0 * Protected / (Resources - NoData),1))'));
  assert.ok(!/round\(100\.0/.test(query));
  assert.ok(query.includes("Countables=countif(isnotnull(Total))"));
});

test('the matrix has one column per workload with a color rule and a label, plus the resource totals', () => {
  const matrix = definition('matrix');
  const cells = WORKLOADS.map(w => `${w.column}=iff(isempty(tostring(Plan['${w.id}'])),'${ICON.na}',tostring(Plan['${w.id}']))`).join(', ');
  assert.ok(matrix.query.endsWith(`| project Cloud, Environment, Resources, Protected, WithPending, Unprotected, Protection, ${cells}, Identifier`));
  for (const workload of WORKLOADS) {
    assert.ok(matrix.gridSettings.formatters.some(f => f.columnMatch === workload.column && f.formatter === 18), workload.id);
    assert.ok(matrix.gridSettings.labelSettings.some(l => l.columnId === workload.column && l.label === workload.label), workload.id);
  }
  for (const column of ['Protection', 'Unprotected', 'WithPending']) assert.ok(matrix.gridSettings.formatters.some(f => f.columnMatch === column), column);
});

test('the summary tiles and the donut add up the same states', () => {
  const kpis = definition('kpis').query;
  for (const state of [STATE.active, STATE.partial, STATE.off]) assert.ok(kpis.includes(`State == '${state}'`), state);
  assert.ok(kpis.includes('Protected=coalesce(sum(Prot),tolong(0)), WithPending=coalesce(sum(Partial),tolong(0)), Unprotected=coalesce(sum(Unprot),tolong(0))'));
  const donut = definition('donut');
  assert.deepEqual(donut.chartSettings.seriesLabelSettings, Object.values(SERIES).map(({ label, color }) => ({ seriesName: label, color })));
  for (const { label } of Object.values(SERIES)) assert.ok(donut.query.includes(`'State','${label}'`), label);
  assert.ok(donut.query.includes('Protected=sum(Prot), WithPending=sum(Partial), Unprotected=sum(Unprot), PlanNotPublished=sum(NoData)'));
});

test('tiles and donut slices keep the order of the query because Resource Graph does not preserve it after mv-expand', () => {
  for (const name of ['kpis', 'storage-kpis']) {
    const { query } = definition(name);
    assert.ok(query.endsWith(tilesTail), name);
    assert.ok(query.includes('| mv-expand with_itemindex=SortOrder Tiles\n| order by SortOrder asc\n| project Metric='), name);
  }
  assert.match(definition('donut').query, /\| mv-expand with_itemindex=SortOrder States\n(\| where [^\n]+\n)?\| order by SortOrder asc\n\| project State=/);
  for (const { name, query } of queryDefinitions) {
    const lastExpand = query.lastIndexOf('| mv-expand');
    if (lastExpand < 0) continue;
    const afterwards = query.slice(lastExpand);
    assert.ok(/\| order by /.test(afterwards), `${name} has no explicit order after the last mv-expand`);
  }
});

test('every pending code has a text, a destination and a priority', () => {
  const offCore = deriveStage.split('\n').find(l => l.startsWith('| extend OffCore='));
  const produced = new Set([...`${offCore}\n${pendingTail}`.matchAll(/pack_array\('([A-Za-z_]+)'\)/g)].map(m => m[1]));
  assert.deepEqual([...produced].sort(), [...new Set(pendingCatalog)].sort());
  for (const code of pendingCatalog) assert.ok(pendingStage.includes(`Pend == '${code}'`), code);
  for (const feature of [...CSPM_FEATURES.filter(f => f.core), ...DB_FEATURES, ...AZURE_PENDING]) assert.ok(feature.pending.length > 10, feature.code);
  assert.ok(pendingTail.includes(`Priority=case(Pend == 'PLAN',${PRIORITY.plan},Pend == 'OPTIONAL',${PRIORITY.optional},${PRIORITY.feature})`));
  assert.ok(PRIORITY_LABEL[PRIORITY.plan].startsWith(ICON.off) && PRIORITY_LABEL[PRIORITY.feature].startsWith(ICON.partial) && PRIORITY_LABEL[PRIORITY.optional].startsWith(ICON.opt));
  for (const label of Object.values(PRIORITY_LABEL)) assert.ok(pendingTail.includes(`'${label}'`), label);
  assert.ok(pendingTail.includes("Pend startswith 'ST_ACC' or Pend == 'COSMOS_ATP',strcat(tostring(Affected),' of ',tostring(Total),' accounts')"));
  assert.ok(pendingTail.includes('State in (\'Plan enabled\',\'Features pending\') and coalesce(StDef,tolong(0)) > 0'));
});

test('the pending list and chart are ordered by importance and keep every item', () => {
  const list = definition('pending');
  assert.match(list.query, /\| order by Priority asc, CloudOrder asc, Environment asc, SortOrder asc, PendingItem asc\n\| take 500\n\| project Priority=PriorityIcon, Cloud, Environment, Workload, PendingItem, Scope, HowTo$/);
  assert.ok(list.gridSettings.formatters.some(f => f.columnMatch === 'Priority' && f.formatOptions.thresholdsGrid === priorityThresholds.thresholdsGrid));
  const chart = definition('pending-chart');
  assert.deepEqual(chart.chartSettings.yAxis, ['High', 'Medium', 'Low']);
  assert.ok(chart.query.includes(`High=countif(Priority == ${PRIORITY.plan}), Medium=countif(Priority == ${PRIORITY.feature}), Low=countif(Priority == ${PRIORITY.optional})`));
});

test('the CSPM feature matrix has a cell, a color rule and a label for every feature', () => {
  const { query, gridSettings } = definition('cspm-features');
  assert.ok(query.includes(featureCells));
  assert.ok(query.includes(`project Cloud, Environment, Plan=Cell, ${CSPM_FEATURES.map(f => f.column).join(', ')}, Identifier`));
  for (const feature of CSPM_FEATURES) {
    assert.ok(featureCells.includes(`${feature.column}=iff(Level != 'Defender CSPM' or isempty(tostring(Feat['${feature.code}'])),'${ICON.na}'`), feature.code);
    assert.ok(featureCells.includes(`'${feature.core ? ICON.off : ICON.opt} Off'`), feature.code);
    assert.ok(gridSettings.formatters.some(f => f.columnMatch === feature.column && f.formatOptions.thresholdsGrid === featureThresholds.thresholdsGrid), feature.code);
    assert.ok(gridSettings.labelSettings.some(l => l.columnId === feature.column && l.label === feature.label), feature.code);
  }
  assert.deepEqual(featureThresholds.thresholdsGrid.slice(0, 3).map(t => [t.thresholdValue, t.representation]), [[ICON.active, 'green'], [ICON.off, 'redBright'], [ICON.opt, 'gray']]);
  assert.ok(query.includes("| where Workload == 'CSPM'"));
});

test('edge-case scenarios cover every state, workload and pending code and match the calculation stages', () => {
  assert.equal(new Set(edgeCases.map(c => c.id)).size, edgeCases.length);
  const states = new Set(edgeCases.map(c => c.out.State));
  for (const state of Object.values(STATE)) assert.ok(states.has(state), state);
  const covered = new Set(edgeCases.flatMap(c => c.items.map(i => i.code)));
  for (const code of pendingCatalog) assert.ok(covered.has(code), code);
  for (const workload of WORKLOADS) assert.ok(edgeCases.some(c => c.in.Workload === workload.id), workload.id);
  for (const cloud of ['AWS', 'GCP']) assert.ok(edgeCases.some(c => c.in.Cloud === cloud), cloud);
  assert.ok(edgeCaseQueries.derive.includes(deriveStage));
  assert.ok(edgeCaseQueries.pending.includes(pendingTail));
  assert.ok(edgeCaseQueries.features.includes(featureCells));
  assert.equal(new Set(featureCases.map(c => c.id)).size, featureCases.length);
});

test('the comparison accepts the expected results and detects any deviation', () => {
  const observed = {
    derived: edgeCases.map(c => ({ EnvKey: c.id, ...c.out })),
    pending: edgeCases.flatMap(c => c.items.map(i => ({ EnvKey: c.id, Pend: i.code, Priority: i.priority, PendingItem: i.text, Scope: i.scope, HowTo: i.howTo }))),
    features: featureCases.map(c => ({ EnvKey: c.id, ...c.out })),
  };
  assert.deepEqual(compareEdgeCases(observed), []);
  assert.equal(compareEdgeCases({ ...observed, derived: observed.derived.map((r, i) => (i === 0 ? { ...r, Prot: 99 } : r)) }).length, 1);
  assert.equal(compareEdgeCases({ ...observed, derived: observed.derived.slice(1) }).length, 1);
  assert.equal(compareEdgeCases({ ...observed, pending: observed.pending.slice(1) }).length, 1);
  assert.equal(compareEdgeCases({ ...observed, pending: observed.pending.map((r, i) => (i === 0 ? { ...r, Priority: 9 } : r)) }).length, 1);
  assert.equal(compareEdgeCases({ ...observed, features: observed.features.map((r, i) => (i === 0 ? { ...r, [CSPM_FEATURES[0].column]: '?' } : r)) }).length, 1);
  assert.equal(compareEdgeCases({ ...observed, features: observed.features.slice(1) }).length, 1);
});

test('charts use consistent colors and declare the axes so no series is dropped', () => {
  for (const [name, axis, series] of stackedCharts) {
    const { visualization, chartSettings, query } = definition(name);
    assert.equal(visualization, 'barchart', name);
    assert.equal(chartSettings.xAxis, axis, name);
    assert.deepEqual(chartSettings.yAxis, Object.keys(series), name);
    assert.ok(query.endsWith(`| project ${[axis, ...Object.keys(series)].join(', ')}`), name);
    assert.deepEqual(chartSettings.seriesLabelSettings, Object.entries(series).map(([seriesName, v]) => ({ seriesName, ...v })), name);
  }
  const pending = definition('pending-chart');
  assert.ok(pending.query.endsWith('| project Workload, High, Medium, Low'));
  for (const series of pending.chartSettings.yAxis) assert.ok(pending.chartSettings.seriesLabelSettings.some(s => s.seriesName === series), series);
  const allowed = new Set(['green', 'orange', 'redBright', 'red', 'yellow', 'gray', 'lightBlue']);
  const colors = JSON.stringify(buildWorkbook()).match(/"(?:color|representation)":"([^"]+)"/g).map(m => m.split(':')[1].replaceAll('"', ''));
  for (const color of colors) assert.ok(allowed.has(color), color);
});

test('storage accounts are classified once and shared by the tiles, the chart and the detail', () => {
  const situation = "Config=case(not(Def),'Disabled',Mw and Sd,'Complete',Sd,'NoMalware',Mw,'NoSensitiveData','NoBoth')";
  for (const name of ['storage-kpis', 'storage-chart', 'storage-detail']) {
    assert.ok(definition(name).query.includes("type =~ 'microsoft.security/defenderforstoragesettings'"), name);
    assert.ok(definition(name).query.includes(situation), name);
  }
  for (const key of Object.keys(STORAGE_SERIES)) assert.ok(definition('storage-chart').query.includes(`'${key}'`), key);
  assert.ok(definition('storage-detail').query.includes("| where Config != 'Complete'"));
  assert.ok(definition('storage-kpis').query.includes('GB scanned this month (malware)'));
  assert.ok(definition('storage-kpis').query.includes("FullyEnabled=countif(Config == 'Complete'), Pending=countif(Def and Config != 'Complete'), DisabledCount=countif(not(Def))"));
});

test('attack paths, recommendations and alerts only look at the data workloads', () => {
  const attack = definition('attack-list').query;
  for (const target of ["TT contains 'keyvault'", "TT contains 'storage'", "TT contains 'sql'", "TT contains 'cosmos'", "TT contains 'postgres'", "TT contains 'mysql'"]) assert.ok(attack.includes(target), target);
  assert.ok(attack.includes('| where isnotempty(Workload)'));
  const recommendations = definition('recommendations-chart').query;
  assert.ok(recommendations.includes("tostring(properties.status.code) =~ 'Unhealthy'"));
  for (const provider of ['microsoft.storage/storageaccounts', 'microsoft.keyvault/vaults', 'microsoft.sql/', 'microsoft.sqlvirtualmachine/', 'microsoft.documentdb/']) assert.ok(recommendations.includes(`/providers/${provider}`), provider);
  assert.ok(definition('recommendations-top').query.includes(`| take ${TOP_RECOMMENDATIONS}`));
  const alerts = definition('alerts').query;
  assert.ok(alerts.includes("State in~ ('Active','InProgress')"));
  for (const prefix of ["AlertType startswith 'Storage'", "AlertType startswith 'KV_'", "AlertType startswith 'SQL'", "AlertType startswith 'CosmosDB'", "AlertType startswith 'PostgreSQL'", "AlertType startswith 'MySQL'"]) assert.ok(alerts.includes(prefix), prefix);
});

test('severity and priority colors follow the same convention in every table', () => {
  for (const name of ['attack-list', 'recommendations-top', 'alerts']) {
    const formatter = definition(name).gridSettings.formatters.find(f => f.columnMatch === 'Risk' || f.columnMatch === 'Severity');
    const colors = Object.fromEntries(formatter.formatOptions.thresholdsGrid.filter(t => t.operator === '==').map(t => [t.thresholdValue, t.representation]));
    assert.deepEqual(colors, { Critical: 'red', High: 'redBright', Medium: 'orange', Low: 'yellow', Informational: 'lightBlue' }, name);
  }
  assert.deepEqual(priorityThresholds.thresholdsGrid.map(t => t.representation), ['redBright', 'orange', 'gray']);
});

test('detail tables are capped after sorting so the most important rows survive and totals are not affected', () => {
  assert.equal(ROW_LIMIT, 500);
  for (const name of ['pending', 'storage-detail', 'attack-list', 'alerts']) assert.match(definition(name).query, /\| order by [^\n]+\n\| take 500\n\| project /, name);
  assert.match(definition('recommendations-top').query, /\| order by [^\n]+\n\| take 30\n\| project /);
  for (const name of ['kpis', 'matrix', 'donut', 'by-workload', 'by-environment', 'pending-chart', 'storage-kpis', 'storage-chart', 'cspm-features', 'attack-chart', 'recommendations-chart']) {
    assert.ok(!/\| take \d+/.test(definition(name).query), name);
  }
  assert.ok(buildWorkbook().items.find(i => i.name === 'notes').content.json.includes(`${ROW_LIMIT} rows`));
});

test('the legend explains every icon and the notes document the counting rules and limits', () => {
  const { items } = buildWorkbook();
  const header = items.find(i => i.name === 'header').content.json;
  const notes = items.find(i => i.name === 'notes').content.json;
  for (const icon of Object.values(ICON)) assert.ok(header.includes(icon), icon);
  for (const [, label] of TABS) assert.ok(header.includes(`**${label}**`), label);
  for (const topic of ['AWS', 'GCP', 'Storage', 'Cosmos DB', 'Attack paths', 'Alerts', 'snapshot', 'sensors are not checked']) assert.ok(notes.includes(topic), topic);
  assert.ok(notes.includes('GitHub, Azure DevOps, Docker Hub and JFrog are not included'));
  for (const [tab] of TABS) assert.ok(flatten(items).some(i => i.name === `${tab}-intro`), tab);
});

test('empty results are never described as protected without qualification', () => {
  for (const { name, content } of panels()) {
    const message = content.noDataMessage;
    assert.ok(message.length > 40, name);
    if (message.startsWith(ICON.active)) assert.match(message, /according to Defender|with published settings|Azure workloads|does not mean/, name);
    else assert.match(message, /does not mean you are protected|Defender does not publish|only generated with Defender CSPM/, name);
  }
});

test('generated deliverables are current and identical', () => {
  const workbook = readFileSync(new URL('./DefenderForCloud-DataWorkloads.workbook', import.meta.url), 'utf8');
  const json = readFileSync(new URL('./DefenderForCloud-DataWorkloads.json', import.meta.url), 'utf8');
  assert.equal(workbook, json);
  assert.deepEqual(JSON.parse(workbook), buildWorkbook());
});
