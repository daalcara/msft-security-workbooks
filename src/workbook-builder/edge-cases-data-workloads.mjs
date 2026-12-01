import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { deriveStage, pendingTail, featureCells, CSPM_FEATURES } from './build-data-workloads.mjs';

const CORE_ON = { SensitiveDataDiscovery: true, AgentlessVmScanning: true, ContainerRegistriesVulnerabilityAssessments: true, AgentlessDiscoveryForKubernetes: true, EntraPermissionsManagement: true };
const OPTIONAL_ON = { ApiPosture: true, AgentlessServerlessPosture: true, ServerlessContainers: true };
const V2 = 'DefenderForStorageV2';
const SUB_COST = 'Defender CSPM not enabled: Foundational only (no sensitive data, attack paths or agentless scanning)';

const azure = (id, Workload, extra) => ({ EnvKey: id, Workload, Environment: `Sub ${id}`, ...extra });
const connector = (id, Cloud, Workload, Level, BaseState, extra) => ({ EnvKey: id, Cloud, Workload, Level, BaseState, Environment: id, Identifier: `acct-${id}`, ...extra });
const standard = { Tier: 'Standard', Coverage: 'FullyCovered' };

// Scenarios that don't exist in a real tenant (plan Free, not published, exclusions, classic, features not enabled, connectors without an offering...).
// in = row already merged per environment and workload; out = what the derive stage must calculate; items = pending items it must generate
export const edgeCases = [
  { id: 'storage-v2-ok', in: azure('storage-v2-ok', 'Storage', { ...standard, SubPlan: V2, Resources: 10, Feat: { OnUploadMalwareScanning: true, SensitiveDataDiscovery: true }, StDef: 0, StMalware: 0, StSdd: 0, StPartial: 0 }), out: { State: 'Plan enabled', Level: 'V2', Cell: '✅ 10/10 · V2', Total: 10, Prot: 10, Partial: 0, Unprot: 0, NoData: 0, Core: '', Opt: '' }, items: [] },
  {
    id: 'storage-partial-and-disabled', in: azure('storage-partial-and-disabled', 'Storage', { ...standard, SubPlan: V2, Resources: 10, StDef: 2, StMalware: 3, StSdd: 1, StPartial: 3 }),
    out: { State: 'Features pending', Level: 'V2', Cell: '⚠️ 5/10 · V2', Total: 10, Prot: 5, Partial: 3, Unprot: 2, NoData: 0, Core: '', Opt: '' },
    items: [
      { code: 'ST_ACC_DEF', priority: 2, text: 'Defender for Storage disabled on accounts', scope: '2 of 10 accounts' },
      { code: 'ST_ACC_MALWARE', priority: 2, text: 'On-upload malware scanning not enabled on accounts', scope: '3 of 10 accounts' },
      { code: 'ST_ACC_SDD', priority: 2, text: 'Sensitive data discovery not enabled on accounts', scope: '1 of 10 accounts' },
    ],
  },
  {
    id: 'storage-extension-off', in: azure('storage-extension-off', 'Storage', { ...standard, SubPlan: V2, Resources: 4, Feat: { OnUploadMalwareScanning: false, SensitiveDataDiscovery: true } }),
    out: { State: 'Features pending', Level: 'V2', Cell: '⚠️ 4/4 · V2', Total: 4, Prot: 4, Partial: 0, Unprot: 0, NoData: 0, Core: 'ST_OnUploadMalwareScanning', Opt: '' },
    items: [{ code: 'ST_OnUploadMalwareScanning', priority: 2, text: 'Defender for Storage: on-upload malware scanning disabled on the subscription', scope: 'Whole subscription', howTo: 'Environment settings > subscription > Defender plans > Storage > Settings' }],
  },
  {
    id: 'storage-sdd-extension-off', in: azure('storage-sdd-extension-off', 'Storage', { ...standard, SubPlan: V2, Resources: 4, Feat: { OnUploadMalwareScanning: true, SensitiveDataDiscovery: false } }),
    out: { State: 'Features pending', Level: 'V2', Cell: '⚠️ 4/4 · V2', Total: 4, Prot: 4, Partial: 0, Unprot: 0, NoData: 0, Core: 'ST_SensitiveDataDiscovery', Opt: '' },
    items: [{ code: 'ST_SensitiveDataDiscovery', priority: 2, text: 'Defender for Storage: sensitive data discovery disabled on the subscription', scope: 'Whole subscription', howTo: 'Environment settings > subscription > Defender plans > Storage > Settings' }],
  },
  {
    id: 'storage-classic', in: azure('storage-classic', 'Storage', { ...standard, SubPlan: 'DefenderForStorageV1', Resources: 3 }),
    out: { State: 'Features pending', Level: 'Classic', Cell: '⚠️ 3/3 · Classic', Total: 3, Prot: 3, Partial: 0, Unprot: 0, NoData: 0, Core: '', Opt: '' },
    items: [{ code: 'ST_CLASSIC', priority: 2, text: 'Classic Defender for Storage: migrate to the new plan (malware scanning and sensitive data)' }],
  },
  {
    id: 'storage-free-ignores-accounts', in: azure('storage-free-ignores-accounts', 'Storage', { Tier: 'Free', Resources: 6, StDef: 1, StMalware: 2, StSdd: 2, StPartial: 2 }),
    out: { State: 'No plan', Level: 'Off', Cell: '❌ 0/6 · Off', Total: 6, Prot: 0, Partial: 0, Unprot: 6, NoData: 0, Core: '', Opt: '' },
    items: [{ code: 'PLAN', priority: 1, text: 'Defender for Storage is not enabled', howTo: 'Environment settings > subscription > Defender plans' }],
  },
  { id: 'storage-not-published', in: azure('storage-not-published', 'Storage', { Resources: 5, StDef: 3, StPartial: 2 }), out: { State: 'Plan not published', Level: 'n/a', Cell: '❔ 5 · n/a', Total: 5, Prot: 0, Partial: 0, Unprot: 0, NoData: 5, Core: '', Opt: '' }, items: [] },
  { id: 'storage-clamped', in: azure('storage-clamped', 'Storage', { ...standard, SubPlan: V2, Resources: 2, StDef: 1, StMalware: 5, StPartial: 5 }), out: { State: 'Features pending', Level: 'V2', Cell: '⚠️ 0/2 · V2', Total: 2, Prot: 0, Partial: 1, Unprot: 1, NoData: 0, Core: '', Opt: '' }, items: [{ code: 'ST_ACC_DEF', priority: 2 }, { code: 'ST_ACC_MALWARE', priority: 2 }] },
  { id: 'storage-without-subplan', in: azure('storage-without-subplan', 'Storage', { ...standard, Resources: 2 }), out: { State: 'Plan enabled', Level: 'On', Cell: '✅ 2/2 · On', Total: 2, Prot: 2, Partial: 0, Unprot: 0, NoData: 0, Core: '', Opt: '' }, items: [] },
  {
    id: 'cosmos-protection-off', in: azure('cosmos-protection-off', 'Cosmos DB', { ...standard, Resources: 4, CosmosOff: 1 }),
    out: { State: 'Features pending', Level: 'On', Cell: '⚠️ 3/4 · On', Total: 4, Prot: 3, Partial: 0, Unprot: 1, NoData: 0, Core: '', Opt: '' },
    items: [{ code: 'COSMOS_ATP', priority: 2, text: 'Defender protection disabled on Cosmos DB accounts', scope: '1 of 4 accounts', howTo: 'Cosmos DB account > Microsoft Defender for Cloud' }],
  },
  { id: 'cosmos-clamped', in: azure('cosmos-clamped', 'Cosmos DB', { ...standard, Resources: 1, CosmosOff: 3 }), out: { State: 'Features pending', Level: 'On', Cell: '⚠️ 0/1 · On', Total: 1, Prot: 0, Partial: 0, Unprot: 1, NoData: 0, Core: '', Opt: '' }, items: [{ code: 'COSMOS_ATP', priority: 2 }] },
  { id: 'cosmos-free-ignores-accounts', in: azure('cosmos-free-ignores-accounts', 'Cosmos DB', { Tier: 'Free', Resources: 4, CosmosOff: 2 }), out: { State: 'No plan', Level: 'Off', Cell: '❌ 0/4 · Off', Total: 4, Prot: 0, Partial: 0, Unprot: 4, NoData: 0, Core: '', Opt: '' }, items: [{ code: 'PLAN', priority: 1, text: 'Defender for Azure Cosmos DB is not enabled' }] },
  { id: 'sql-without-resources', in: azure('sql-without-resources', 'SQL', standard), out: { State: 'Plan enabled', Level: 'On', Cell: '✅ 0/0 · On', Total: 0, Prot: 0, Partial: 0, Unprot: 0, NoData: 0, Core: '', Opt: '' }, items: [] },
  { id: 'sql-free', in: azure('sql-free', 'SQL', { Tier: 'Free', Resources: 6 }), out: { State: 'No plan', Level: 'Off', Cell: '❌ 0/6 · Off', Total: 6, Prot: 0, Partial: 0, Unprot: 6, NoData: 0, Core: '', Opt: '' }, items: [{ code: 'PLAN', priority: 1, text: 'Defender for Azure SQL Databases is not enabled' }] },
  { id: 'sql-vms-free', in: azure('sql-vms-free', 'SQL on machines', { Tier: 'Free', Resources: 2 }), out: { State: 'No plan', Level: 'Off', Cell: '❌ 0/2 · Off', Total: 2, Prot: 0, Partial: 0, Unprot: 2, NoData: 0, Core: '', Opt: '' }, items: [{ code: 'PLAN', priority: 1, text: 'Defender for SQL servers on machines is not enabled' }] },
  { id: 'oss-databases-free', in: azure('oss-databases-free', 'Open-source DBs', { Tier: 'Free' }), out: { State: 'No plan', Level: 'Off', Cell: '❌ 0/0 · Off', Total: 0, Prot: 0, Partial: 0, Unprot: 0, NoData: 0, Core: '', Opt: '' }, items: [{ code: 'PLAN', priority: 1, text: 'Defender for open-source relational databases is not enabled' }] },
  { id: 'keyvault-partially-covered', in: azure('keyvault-partially-covered', 'Key Vault', { Tier: 'Standard', Coverage: 'PartiallyCovered', SubPlan: 'PerTransaction', Resources: 5 }), out: { State: 'Features pending', Level: 'On', Cell: '⚠️ 5/5 · On', Total: 5, Prot: 5, Partial: 0, Unprot: 0, NoData: 0, Core: '', Opt: '' }, items: [{ code: 'PARTIAL', priority: 2, text: 'Defender reports partial coverage for this plan' }] },
  { id: 'keyvault-not-published-empty', in: azure('keyvault-not-published-empty', 'Key Vault', {}), out: { State: 'Plan not published', Level: 'n/a', Cell: '❔ 0 · n/a', Total: 0, Prot: 0, Partial: 0, Unprot: 0, NoData: 0, Core: '', Opt: '' }, items: [] },
  { id: 'cspm-all-on', in: azure('cspm-all-on', 'CSPM', { ...standard, Feat: { ...CORE_ON, ...OPTIONAL_ON } }), out: { State: 'Plan enabled', Level: 'Defender CSPM', Cell: '✅ Defender CSPM', Total: null, Prot: null, Partial: null, Unprot: null, NoData: null, Core: '', Opt: '' }, items: [] },
  {
    id: 'cspm-core-off', in: azure('cspm-core-off', 'CSPM', { ...standard, Feat: { ...CORE_ON, ...OPTIONAL_ON, SensitiveDataDiscovery: false, EntraPermissionsManagement: false } }),
    out: { State: 'Features pending', Level: 'Defender CSPM', Cell: '⚠️ Defender CSPM · 2 pending', Total: null, Prot: null, Partial: null, Unprot: null, NoData: null, Core: 'SensitiveDataDiscovery,EntraPermissionsManagement', Opt: '' },
    items: [
      { code: 'EntraPermissionsManagement', priority: 2, text: 'Defender CSPM: permissions management (CIEM) not enabled', scope: 'Whole subscription', howTo: 'Environment settings > subscription > Defender CSPM > Settings' },
      { code: 'SensitiveDataDiscovery', priority: 2, text: 'Defender CSPM: sensitive data discovery not enabled' },
    ],
  },
  {
    id: 'cspm-registries-kubernetes-off', in: azure('cspm-registries-kubernetes-off', 'CSPM', { ...standard, Feat: { ...CORE_ON, ...OPTIONAL_ON, ContainerRegistriesVulnerabilityAssessments: false, AgentlessDiscoveryForKubernetes: false } }),
    out: { State: 'Features pending', Level: 'Defender CSPM', Cell: '⚠️ Defender CSPM · 2 pending', Total: null, Prot: null, Partial: null, Unprot: null, NoData: null, Core: 'ContainerRegistriesVulnerabilityAssessments,AgentlessDiscoveryForKubernetes', Opt: '' },
    items: [
      { code: 'ContainerRegistriesVulnerabilityAssessments', priority: 2, text: 'Defender CSPM: container registry vulnerability assessment not enabled' },
      { code: 'AgentlessDiscoveryForKubernetes', priority: 2, text: 'Defender CSPM: agentless Kubernetes discovery not enabled' },
    ],
  },
  {
    id: 'cspm-optional-only', in: azure('cspm-optional-only', 'CSPM', { ...standard, Feat: { ...CORE_ON, ApiPosture: false, AgentlessServerlessPosture: false, ServerlessContainers: false } }),
    out: { State: 'Plan enabled', Level: 'Defender CSPM', Cell: '✅ Defender CSPM', Total: null, Prot: null, Partial: null, Unprot: null, NoData: null, Core: '', Opt: 'ApiPosture,AgentlessServerlessPosture,ServerlessContainers' },
    items: [{ code: 'OPTIONAL', priority: 3, text: 'Defender CSPM (optional): 3 features not enabled: API posture, serverless posture, serverless containers' }],
  },
  {
    id: 'cspm-one-optional', in: azure('cspm-one-optional', 'CSPM', { ...standard, Feat: { ...CORE_ON, ...OPTIONAL_ON, ServerlessContainers: false } }),
    out: { State: 'Plan enabled', Level: 'Defender CSPM', Cell: '✅ Defender CSPM', Total: null, Prot: null, Partial: null, Unprot: null, NoData: null, Core: '', Opt: 'ServerlessContainers' },
    items: [{ code: 'OPTIONAL', priority: 3, text: 'Defender CSPM (optional): 1 feature not enabled: serverless containers' }],
  },
  {
    id: 'cspm-free-ignores-flags', in: azure('cspm-free-ignores-flags', 'CSPM', { Tier: 'Free', Feat: { SensitiveDataDiscovery: false, ApiPosture: false } }),
    out: { State: 'No plan', Level: 'Foundational', Cell: '❌ Foundational', Total: null, Prot: null, Partial: null, Unprot: null, NoData: null, Core: '', Opt: '' },
    items: [{ code: 'PLAN', priority: 1, text: SUB_COST }],
  },
  { id: 'cspm-empty-bag', in: azure('cspm-empty-bag', 'CSPM', { ...standard, Feat: {} }), out: { State: 'Plan enabled', Level: 'Defender CSPM', Cell: '✅ Defender CSPM', Total: null, Prot: null, Partial: null, Unprot: null, NoData: null, Core: '', Opt: '' }, items: [] },
  {
    id: 'aws-cspm-optional-off', in: connector('aws-cspm-optional-off', 'AWS', 'CSPM', 'Defender CSPM', 'Plan enabled', { Feat: { ...CORE_ON, AgentlessServerlessPosture: false, ServerlessContainers: false } }),
    out: { State: 'Plan enabled', Level: 'Defender CSPM', Cell: '✅ Defender CSPM', Total: null, Prot: null, Partial: null, Unprot: null, NoData: null, Core: '', Opt: 'AgentlessServerlessPosture,ServerlessContainers' },
    items: [{ code: 'OPTIONAL', priority: 3, text: 'Defender CSPM (optional): 2 features not enabled: serverless posture, serverless containers', scope: 'Whole connector' }],
  },
  {
    id: 'aws-cspm-foundational', in: connector('aws-cspm-foundational', 'AWS', 'CSPM', 'Foundational', 'No plan', {}),
    out: { State: 'No plan', Level: 'Foundational', Cell: '❌ Foundational', Total: null, Prot: null, Partial: null, Unprot: null, NoData: null, Core: '', Opt: '' },
    items: [{ code: 'PLAN', priority: 1, text: 'Defender CSPM not enabled on the connector: Foundational only', scope: 'Whole connector', howTo: 'Environment settings > connector > Settings' }],
  },
  {
    id: 'gcp-cspm-core-off', in: connector('gcp-cspm-core-off', 'GCP', 'CSPM', 'Defender CSPM', 'Plan enabled', { Feat: { ...CORE_ON, AgentlessVmScanning: false } }),
    out: { State: 'Features pending', Level: 'Defender CSPM', Cell: '⚠️ Defender CSPM · 1 pending', Total: null, Prot: null, Partial: null, Unprot: null, NoData: null, Core: 'AgentlessVmScanning', Opt: '' },
    items: [{ code: 'AgentlessVmScanning', priority: 2, text: 'Defender CSPM: agentless machine scanning not enabled', scope: 'Whole connector', howTo: 'Environment settings > connector > Defender CSPM > Settings' }],
  },
  { id: 'aws-databases-ok', in: connector('aws-databases-ok', 'AWS', 'Open-source DBs', 'On', 'Plan enabled', { Feat: { DatabasesDspm: true, ArcAutoProvisioning: true, Rds: true } }), out: { State: 'Plan enabled', Level: 'On', Cell: '✅ On', Total: null, Prot: null, Partial: null, Unprot: null, NoData: null, Core: '', Opt: '' }, items: [] },
  {
    id: 'aws-databases-rds-off', in: connector('aws-databases-rds-off', 'AWS', 'Open-source DBs', 'On', 'Plan enabled', { Feat: { DatabasesDspm: true, ArcAutoProvisioning: true, Rds: false } }),
    out: { State: 'Features pending', Level: 'On', Cell: '⚠️ On · 1 pending', Total: null, Prot: null, Partial: null, Unprot: null, NoData: null, Core: 'Rds', Opt: '' },
    items: [{ code: 'Rds', priority: 2, text: 'Defender for Databases: RDS instance protection not enabled', howTo: 'Environment settings > connector > Defender for Databases > Settings' }],
  },
  {
    id: 'aws-databases-dspm-arc-off', in: connector('aws-databases-dspm-arc-off', 'AWS', 'Open-source DBs', 'On', 'Plan enabled', { Feat: { DatabasesDspm: false, ArcAutoProvisioning: false, Rds: true } }),
    out: { State: 'Features pending', Level: 'On', Cell: '⚠️ On · 2 pending', Total: null, Prot: null, Partial: null, Unprot: null, NoData: null, Core: 'DatabasesDspm,ArcAutoProvisioning', Opt: '' },
    items: [
      { code: 'DatabasesDspm', priority: 2, text: 'Defender for Databases: sensitive data discovery in databases not enabled', howTo: 'Environment settings > connector > Defender for Databases > Settings' },
      { code: 'ArcAutoProvisioning', priority: 2, text: 'Defender for Databases: Azure Arc auto-provisioning (SQL on machines) not enabled' },
    ],
  },
  {
    id: 'gcp-databases-missing', in: connector('gcp-databases-missing', 'GCP', 'Open-source DBs', 'Off', 'No plan', {}),
    out: { State: 'No plan', Level: 'Off', Cell: '❌ Off', Total: null, Prot: null, Partial: null, Unprot: null, NoData: null, Core: '', Opt: '' },
    items: [{ code: 'PLAN', priority: 1, text: 'Defender for Databases not enabled on the connector', scope: 'Whole connector' }],
  },
];

// Cases for the CSPM feature matrix cells
export const featureCases = [
  { id: 'mixed', in: { EnvKey: 'mixed', Level: 'Defender CSPM', Feat: { SensitiveDataDiscovery: true, AgentlessVmScanning: false, ApiPosture: false, ServerlessContainers: true } }, out: { SensitiveData: '✅ On', AgentlessScan: '❌ Off', Registries: '➖', Kubernetes: '➖', Permissions: '➖', APIs: '⚪ Off', Serverless: '➖', ServerlessCont: '✅ On' } },
  { id: 'foundational', in: { EnvKey: 'foundational', Level: 'Foundational', Feat: { ...CORE_ON, ...OPTIONAL_ON } }, out: Object.fromEntries(CSPM_FEATURES.map(f => [f.column, '➖'])) },
  { id: 'empty', in: { EnvKey: 'empty', Level: 'Defender CSPM', Feat: {} }, out: Object.fromEntries(CSPM_FEATURES.map(f => [f.column, '➖'])) },
  { id: 'all-on', in: { EnvKey: 'all-on', Level: 'Defender CSPM', Feat: { ...CORE_ON, ...OPTIONAL_ON } }, out: Object.fromEntries(CSPM_FEATURES.map(f => [f.column, '✅ On'])) },
];

const literal = value => JSON.stringify(value).replace(/\\/g, '\\\\').replace(/'/g, "\\'");
const typed = 'EnvKey=tostring(F.EnvKey), Workload=tostring(F.Workload), Cloud=tostring(F.Cloud), Environment=tostring(F.Environment), Identifier=tostring(F.Identifier), Level=tostring(F.Level), BaseState=tostring(F.BaseState), Tier=tostring(F.Tier), SubPlan=tostring(F.SubPlan), Coverage=tostring(F.Coverage), SubscriptionName=tostring(F.SubscriptionName), Feat=F.Feat, Resources=tolong(F.Resources), StDef=tolong(F.StDef), StMalware=tolong(F.StMalware), StSdd=tolong(F.StSdd), StPartial=tolong(F.StPartial), StScanned=toreal(F.StScanned), CosmosOff=tolong(F.CosmosOff)';
const source = cases => `resources
| take 1
| project Rows=dynamic(${literal(cases.map(c => c.in))})
| mv-expand F=Rows`;
const collect = row => `| project Row=tostring(${row})
| summarize N=count(), Out=strcat_array(make_list(Row), '~')`;

// Queries for Resource Graph Explorer: they apply the same stages as the panels to synthetic rows
export const deriveCaseQuery = `${source(edgeCases)}
| extend ${typed}
${deriveStage}
${collect("pack('EnvKey',EnvKey,'State',State,'Level',Level,'Cell',Cell,'Total',Total,'Prot',Prot,'Partial',Partial,'Unprot',Unprot,'NoData',NoData,'Core',strcat_array(OffCore,','),'Opt',strcat_array(OffOpt,','))")}`;

export const pendingCaseQuery = `${source(edgeCases)}
| extend ${typed}
${deriveStage}
${pendingTail}
${collect("pack('EnvKey',EnvKey,'Pend',Pend,'Priority',Priority,'PendingItem',PendingItem,'Scope',Scope,'HowTo',HowTo)")}`;

export const featureCaseQuery = `${source(featureCases)}
| extend EnvKey=tostring(F.EnvKey), Level=tostring(F.Level), Feat=F.Feat
| extend ${featureCells}
${collect(`pack('EnvKey',EnvKey,${CSPM_FEATURES.map(f => `'${f.column}',${f.column}`).join(',')})`)}`;

export const edgeCaseQueries = { derive: deriveCaseQuery, pending: pendingCaseQuery, features: featureCaseQuery };

// Compares what was observed (rows with EnvKey) with what each scenario expects
export function compareEdgeCases({ derived = [], pending = [], features = [] }) {
  const failures = [];
  for (const expected of edgeCases) {
    const row = derived.find(o => o.EnvKey === expected.id);
    if (!row) failures.push(`${expected.id}: no result`);
    else for (const [key, value] of Object.entries(expected.out)) if ((row[key] ?? null) !== value) failures.push(`${expected.id}: ${key}=${JSON.stringify(row[key] ?? null)}, esperado ${JSON.stringify(value)}`);
    const observed = pending.filter(o => o.EnvKey === expected.id).sort((a, b) => a.Pend.localeCompare(b.Pend));
    const wanted = [...expected.items].sort((a, b) => a.code.localeCompare(b.code));
    if (observed.map(o => o.Pend).join() !== wanted.map(w => w.code).join()) failures.push(`${expected.id}: pendientes ${observed.map(o => o.Pend).join() || '(ninguno)'}, esperados ${wanted.map(w => w.code).join() || '(ninguno)'}`);
    else {
      wanted.forEach((w, i) => {
        const o = observed[i];
        if (o.Priority !== w.priority) failures.push(`${expected.id}/${w.code}: prioridad ${o.Priority}, esperada ${w.priority}`);
        for (const [field, key] of [['text', 'PendingItem'], ['scope', 'Scope'], ['howTo', 'HowTo']]) if (w[field] !== undefined && o[key] !== w[field]) failures.push(`${expected.id}/${w.code}: ${key}=${JSON.stringify(o[key])}, esperado ${JSON.stringify(w[field])}`);
      });
    }
  }
  for (const expected of featureCases) {
    const row = features.find(o => o.EnvKey === expected.id);
    if (!row) { failures.push(`features/${expected.id}: no result`); continue; }
    for (const [key, value] of Object.entries(expected.out)) if (row[key] !== value) failures.push(`features/${expected.id}: ${key}=${JSON.stringify(row[key])}, esperado ${JSON.stringify(value)}`);
  }
  return failures;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) console.log(edgeCaseQueries[process.argv[2]] ?? `Uso: node edge-cases-data-workloads.mjs <${Object.keys(edgeCaseQueries).join('|')}>`);
