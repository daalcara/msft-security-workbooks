import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { ICON, STATE, workloads } from './build-workloads.mjs';
import {
  buildWorkbook, queryDefinitions, factsQuery, deriveStage, cloudAssetTypes, cloudAssetCase,
  uncountedPlatforms, uncountedWorkloads, SERIES, UNKNOWN, NO_RESOURCES, DETAIL_LIMIT,
} from './build-workloads-resources.mjs';
import { edgeCases, edgeCaseQuery, compareEdgeCases } from './edge-cases-resources.mjs';

const panels = () => buildWorkbook().items.filter(i => i.type === 3);
const definition = name => queryDefinitions.find(q => q.name === name);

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
  for (const { name, query } of queryDefinitions) {
    assert.ok(!(query.includes('awsresources') && query.includes('securityresources')), name);
    assert.ok(query.length < 12000, `${name} is ${query.length} characters long`);
    for (const table of ['securityresources', 'resources', 'resourcecontainers']) {
      const references = [...query.matchAll(new RegExp(`(^|\\(\\s*)${table}\\b`, 'gm'))].length;
      const leading = query.startsWith(table) ? 1 : 0;
      assert.ok(references - leading <= 1, `${name}: ${table} is referenced ${references} times`);
    }
  }
});

test('the matrix has one column per workload, a color rule for each and the resource totals', () => {
  const matrix = definition('matrix');
  assert.equal(new Set(workloads.map(w => w.column)).size, workloads.length);
  for (const workload of workloads) {
    assert.ok(matrix.query.includes(`${workload.column}=iff(`), workload.id);
    assert.ok(matrix.gridSettings.formatters.some(f => f.columnMatch === workload.column && f.formatter === 18), workload.id);
    assert.ok(matrix.gridSettings.labelSettings.some(l => l.columnId === workload.column), workload.id);
  }
  for (const column of ['Resources', 'Protected', 'Unprotected', 'Protection']) assert.ok(matrix.query.includes(`${column}=`), column);
  assert.match(matrix.query, /project Cloud, Environment, Resources, Protected, Unprotected, Protection, Servers=/);
  assert.ok(matrix.gridSettings.labelSettings.some(l => l.columnId === 'DevOps' && /repos/.test(l.label)));
});

test('azure resources are classified like the base workbook and AKS nodes are not servers', () => {
  assert.match(factsQuery, /bag_keys\(tags\)\) !contains 'aks-managed-'/);
  assert.match(factsQuery, /k !contains 'functionapp'/);
  assert.match(factsQuery, /summarize Resources=count\(\) by EnvKey=subscriptionId, Workload/);
});

test('protection rules: plan in Free protects only enabled resources, active plans only exclude the overrides', () => {
  assert.match(deriveStage, /IsAzure and PlanTier =~ 'Free',min_of\(coalesce\(Included,tolong\(0\)\),Total\)/);
  assert.match(deriveStage, /IsAzure,Total - min_of\(coalesce\(Excluded,tolong\(0\)\),Total\)/);
  assert.match(deriveStage, new RegExp(`IsAzure and State == '${UNKNOWN}',tolong\\(0\\)`));
  assert.match(deriveStage, new RegExp(`NoData=iff\\(IsAzure and State == '${UNKNOWN}',Total`));
  assert.match(deriveStage, new RegExp(`State == '${STATE.off}',tolong\\(0\\),Total\\)`));
  assert.match(deriveStage, new RegExp(`Total == 0,'${NO_RESOURCES}'`));
  assert.match(factsQuery, /Excluded=countif\(Fact == 'exception' and Tier =~ 'Free'\)/);
  assert.match(factsQuery, /Included=countif\(Fact == 'exception' and Tier =~ 'Standard'\)/);
});

test('plans are read once from securityresources for every workload and the connectors are keyed by resource id', () => {
  for (const workload of workloads.filter(w => w.plan)) assert.ok(factsQuery.includes(`'${workload.plan}'`), workload.id);
  for (const deprecated of ['KubernetesService', 'ContainerRegistry', 'Dns']) assert.ok(!factsQuery.includes(deprecated));
  assert.match(factsQuery, /EnvKey=tolower\(EnvironmentId\)/);
  const key = id => id.match(/^(.*?\/securityconnectors\/[^/]+)/i)[1].toLowerCase();
  const connector = '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Security/securityConnectors/FabrikamAWS';
  assert.equal(key(`${connector}/securityentitydata/aws-stack-infra`), connector.toLowerCase());
  assert.equal(key(`${connector.replace('FabrikamAWS', 'fabrikamgithub')}/devops/default/gitHubOwners/contoso/repos/inventory`), connector.replace('FabrikamAWS', 'fabrikamgithub').toLowerCase());
  assert.ok(factsQuery.includes("extract('(?i)^(.*?/securityconnectors/[^/]+)',1"));
});

test('AWS and GCP assets are counted by their primary resource type only', () => {
  const classify = type => cloudAssetTypes.find(t => (t.exact ? t.exact.includes(type) : new RegExp(t.pattern).test(type)))?.workload ?? '';
  const expected = {
    ec2instance: 'Servers', computeinstances: 'Servers',
    ekscluster: 'Containers', ecrrepository: 'Containers', artifactregistryrepository: 'Containers',
    rdsdbinstance: 'Open-source DBs', rdsinstance: 'Open-source DBs', rdscluster: 'Open-source DBs', cloudsqlinstances: 'Open-source DBs',
    '.containerimage': '', 'k8s-container': '', 'ecs.container': '', ecsservice: '', ec2volumes: '', 'rdscluster-snapshot': '',
    lambdafunction: '', s3bucket: '', storagebuckets: '', cloudrunservices: '', computefirewalls: '', computedisks: '', iamkeys: '',
  };
  for (const [type, workload] of Object.entries(expected)) assert.equal(classify(type), workload, type);
  assert.ok(factsQuery.includes(cloudAssetCase));
  assert.match(factsQuery, /Assets=dcountif\(tostring\(RD\.Id\),Fact == 'asset'\)/);
  assert.match(factsQuery, /tostring\(RD\.Source\) in~ \('AWS','GCP'\)/);
});

test('DevOps repositories are protected only when onboarded with agentless scanning', () => {
  assert.match(factsQuery, /devops\/githubowners\/repos/);
  assert.match(factsQuery, /devops\/azuredevopsorgs\/projects\/repos/);
  assert.match(factsQuery, /Scanned=countif\(Fact == 'repo' and tostring\(properties\.onboardingState\) =~ 'onboarded' and tobool\(properties\.isAgentlessScanningEnabled\)\)/);
  assert.match(deriveStage, /Workload == 'DevOps',coalesce\(Scanned,tolong\(0\)\)/);
  for (const name of ['by-workload', 'detail', 'review']) assert.match(definition(name).query, /Workload=iff\(Workload == 'DevOps','DevOps \(repos\)',Workload\)/, name);
});

test('percentages are truncated so 100 % is only shown when every resource is protected', () => {
  for (const name of ['kpis', 'matrix', 'detail']) {
    assert.match(definition(name).query, /bin\(100\.0 \*/, name);
    assert.ok(!/round\(100\.0/.test(definition(name).query), name);
  }
});

test('workloads and platforms without a resource count are marked n/a instead of 0', () => {
  assert.deepEqual(uncountedWorkloads, ['Resource Manager', 'CSPM']);
  assert.deepEqual(uncountedPlatforms, ['Docker Hub', 'JFrog', 'GitLab']);
  assert.match(deriveStage, /Cloud in~ \('Docker Hub','JFrog','GitLab'\)/);
  assert.match(deriveStage, /iff\(Workload in \('Resource Manager','CSPM'\),'',' · n\/a'\)/);
});

test('edge-case scenarios cover every protection state and match the calculation stage', () => {
  assert.equal(new Set(edgeCases.map(c => c.id)).size, edgeCases.length);
  const states = new Set(edgeCases.map(c => c.out.State));
  for (const state of [STATE.active, STATE.partial, STATE.off, UNKNOWN, NO_RESOURCES]) assert.ok(states.has(state), state);
  assert.ok(edgeCaseQuery.includes(deriveStage));
  const observed = edgeCases.map(c => ({ EnvKey: c.id, ...c.out }));
  assert.deepEqual(compareEdgeCases(observed), []);
  assert.equal(compareEdgeCases(observed.map((r, i) => (i === 0 ? { ...r, Prot: 99 } : r))).length, 1);
});

test('charts use consistent colors and declare the axes so no series is dropped', () => {
  for (const [name, axis] of [['by-workload', 'Workload'], ['by-cloud', 'Cloud'], ['by-environment', 'Environment']]) {
    const { visualization, chartSettings, query } = definition(name);
    assert.equal(visualization, 'barchart', name);
    assert.equal(chartSettings.xAxis, axis, name);
    assert.deepEqual(chartSettings.yAxis, Object.keys(SERIES), name);
    assert.match(query, new RegExp(`project ${axis}, Protected, Unprotected, PlanNotPublished$`), name);
    for (const series of chartSettings.yAxis) assert.ok(chartSettings.seriesLabelSettings.some(s => s.seriesName === series), `${name}: ${series}`);
  }
  const donut = definition('donut');
  assert.deepEqual(donut.chartSettings.seriesLabelSettings.map(s => s.seriesName), Object.values(SERIES).map(s => s.label));
});

test('the review list only shows resources that are exposed or whose plan state is uncertain', () => {
  const { query } = definition('review');
  assert.match(query, /where isnotnull\(Total\)/);
  assert.match(query, new RegExp(`State !in \\('${STATE.active}','${NO_RESOURCES}'\\) or Unprot > 0`));
});

test('detail tables are capped after sorting so the most exposed rows survive and totals are not affected', () => {
  assert.equal(DETAIL_LIMIT, 500);
  for (const name of ['detail', 'review']) assert.match(definition(name).query, /\| order by [^\n]+\n\| take 500\n\| project /, name);
  for (const name of ['kpis', 'matrix', 'donut', 'by-workload', 'by-cloud', 'by-environment']) assert.ok(!/\| take \d+/.test(definition(name).query), name);
  assert.ok(buildWorkbook().items.find(i => i.name === 'notes').content.json.includes(`${DETAIL_LIMIT} rows`));
});

test('the legend explains every icon and the notes document counting rules and limits', () => {
  const { items } = buildWorkbook();
  const header = items.find(i => i.name === 'header').content.json;
  const notes = items.find(i => i.name === 'notes').content.json;
  for (const icon of Object.values(ICON)) assert.ok(header.includes(icon), icon);
  assert.match(header, /no resources/);
  assert.match(header, /does not check agents, sensors or deployed extensions/);
  for (const topic of ['Arc', 'Docker Hub', 'JFrog', 'GitLab', 'agentless', 'Resource Manager', 'snapshot']) assert.ok(notes.includes(topic), topic);
});

test('empty data is never described as protected without qualification', () => {
  for (const panel of panels()) {
    const message = panel.content.noDataMessage;
    assert.ok(/does not mean you are protected|according to Defender|No resource-level plan exceptions/.test(message), panel.name);
  }
});

test('generated deliverables are current and identical', () => {
  const workbook = readFileSync(new URL('./DefenderForCloud-WorkloadsResources.workbook', import.meta.url), 'utf8');
  const json = readFileSync(new URL('./DefenderForCloud-WorkloadsResources.json', import.meta.url), 'utf8');
  assert.equal(workbook, json);
  assert.deepEqual(JSON.parse(workbook), buildWorkbook());
});
