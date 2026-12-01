import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { deriveStage } from './build-workloads-resources.mjs';

// Scenarios that don't exist in a real tenant (plan Off, plan not published, exclusions, platforms without a count...).
// Input: row already merged per environment and workload; output: what the query must calculate.
export const edgeCases = [
  { id: 'azure-on-full', in: { Workload: 'Servers', Cloud: 'Azure', Resources: 10, PlanTier: 'Standard', PlanSub: 'P2', Coverage: 'FullyCovered', IsAzure: 1 }, out: { Cell: '✅ 10/10 · P2', State: 'Plan enabled', Total: 10, Prot: 10, Unprot: 0, NoData: 0 } },
  { id: 'azure-on-excluded', in: { Workload: 'Servers', Cloud: 'Azure', Resources: 10, PlanTier: 'Standard', PlanSub: 'P2', Coverage: 'PartiallyCovered', Excluded: 2, IsAzure: 1 }, out: { Cell: '⚠️ 8/10 · P2', State: 'Partial coverage', Total: 10, Prot: 8, Unprot: 2, NoData: 0 } },
  { id: 'azure-on-partial-without-detail', in: { Workload: 'Storage', Cloud: 'Azure', Resources: 5, PlanTier: 'Standard', PlanSub: 'DefenderForStorageV2', Coverage: 'PartiallyCovered', IsAzure: 1 }, out: { Cell: '⚠️ 5/5 · V2', State: 'Partial coverage', Total: 5, Prot: 5, Unprot: 0, NoData: 0 } },
  { id: 'azure-off', in: { Workload: 'Containers', Cloud: 'Azure', Resources: 12, PlanTier: 'Free', Coverage: 'NotCovered', IsAzure: 1 }, out: { Cell: '❌ 0/12 · Off', State: 'No plan', Total: 12, Prot: 0, Unprot: 12, NoData: 0 } },
  { id: 'azure-off-with-enabled-resources', in: { Workload: 'SQL', Cloud: 'Azure', Resources: 6, PlanTier: 'Free', Included: 2, IsAzure: 1 }, out: { Cell: '⚠️ 2/6 · Off', State: 'Partial coverage', Total: 6, Prot: 2, Unprot: 4, NoData: 0 } },
  { id: 'azure-plan-not-published', in: { Workload: 'Key Vault', Cloud: 'Azure', Resources: 7, IsAzure: 1 }, out: { Cell: '❔ 7 · n/a', State: 'Plan not published', Total: 7, Prot: 0, Unprot: 0, NoData: 7 } },
  { id: 'azure-off-without-resources', in: { Workload: 'App Service', Cloud: 'Azure', PlanTier: 'Free', IsAzure: 1 }, out: { Cell: '➖ 0 · Off', State: 'No resources', Total: 0, Prot: 0, Unprot: 0, NoData: 0 } },
  { id: 'azure-resource-manager', in: { Workload: 'Resource Manager', Cloud: 'Azure', PlanTier: 'Standard', PlanSub: 'PerApiCall', Coverage: 'FullyCovered', IsAzure: 1 }, out: { Cell: '✅ On', State: 'Plan enabled', Total: null, Prot: null, Unprot: null, NoData: 0 } },
  { id: 'azure-cspm-free', in: { Workload: 'CSPM', Cloud: 'Azure', PlanTier: 'Free', IsAzure: 1 }, out: { Cell: '❌ Foundational', State: 'No plan', Total: null, Prot: null, Unprot: null, NoData: 0 } },
  { id: 'azure-storage-classic', in: { Workload: 'Storage', Cloud: 'Azure', Resources: 3, PlanTier: 'Standard', PlanSub: 'DefenderForStorageV1', Coverage: 'FullyCovered', IsAzure: 1 }, out: { Cell: '✅ 3/3 · Classic', State: 'Plan enabled', Total: 3, Prot: 3, Unprot: 0, NoData: 0 } },
  { id: 'azure-more-exclusions-than-resources', in: { Workload: 'Servers', Cloud: 'Azure', Resources: 10, PlanTier: 'Standard', PlanSub: 'P1', Coverage: 'PartiallyCovered', Excluded: 15, IsAzure: 1 }, out: { Cell: '⚠️ 0/10 · P1', State: 'Partial coverage', Total: 10, Prot: 0, Unprot: 10, NoData: 0 } },
  { id: 'aws-on', in: { Workload: 'Servers', Cloud: 'AWS', Level: 'P2', State: 'Plan enabled', Assets: 4 }, out: { Cell: '✅ 4/4 · P2', State: 'Plan enabled', Total: 4, Prot: 4, Unprot: 0, NoData: 0 } },
  { id: 'aws-offering-missing', in: { Workload: 'Containers', Cloud: 'AWS', Level: 'Off', State: 'No plan', Assets: 3 }, out: { Cell: '❌ 0/3 · Off', State: 'No plan', Total: 3, Prot: 0, Unprot: 3, NoData: 0 } },
  { id: 'aws-offering-missing-without-assets', in: { Workload: 'Open-source DBs', Cloud: 'AWS', Level: 'Off', State: 'No plan' }, out: { Cell: '➖ 0 · Off', State: 'No resources', Total: 0, Prot: 0, Unprot: 0, NoData: 0 } },
  { id: 'aws-cspm', in: { Workload: 'CSPM', Cloud: 'AWS', Level: 'On', State: 'Plan enabled' }, out: { Cell: '✅ On', State: 'Plan enabled', Total: null, Prot: null, Unprot: null, NoData: 0 } },
  { id: 'dockerhub-containers', in: { Workload: 'Containers', Cloud: 'Docker Hub', Level: 'On', State: 'Plan enabled' }, out: { Cell: '✅ On · n/a', State: 'Plan enabled', Total: null, Prot: null, Unprot: null, NoData: 0 } },
  { id: 'jfrog-containers-off', in: { Workload: 'Containers', Cloud: 'JFrog', Level: 'Off', State: 'No plan' }, out: { Cell: '❌ Off · n/a', State: 'No plan', Total: null, Prot: null, Unprot: null, NoData: 0 } },
  { id: 'github-all-scanned', in: { Workload: 'DevOps', Cloud: 'GitHub', Level: 'Foundational', State: 'Plan enabled', Repos: 10, Scanned: 10 }, out: { Cell: '✅ 10/10 · Foundational', State: 'Plan enabled', Total: 10, Prot: 10, Unprot: 0, NoData: 0 } },
  { id: 'github-partially-scanned', in: { Workload: 'DevOps', Cloud: 'GitHub', Level: 'Foundational', State: 'Plan enabled', Repos: 10, Scanned: 7 }, out: { Cell: '⚠️ 7/10 · Foundational', State: 'Partial coverage', Total: 10, Prot: 7, Unprot: 3, NoData: 0 } },
  { id: 'github-without-repos', in: { Workload: 'DevOps', Cloud: 'GitHub', Level: 'Foundational', State: 'Plan enabled' }, out: { Cell: '➖ 0 · Foundational', State: 'No resources', Total: 0, Prot: 0, Unprot: 0, NoData: 0 } },
  { id: 'gitlab-devops', in: { Workload: 'DevOps', Cloud: 'GitLab', Level: 'Foundational', State: 'Plan enabled' }, out: { Cell: '✅ Foundational · n/a', State: 'Plan enabled', Total: null, Prot: null, Unprot: null, NoData: 0 } },
];

const literal = value => JSON.stringify(value).replace(/\\/g, '\\\\').replace(/'/g, "\\'");
const columns = {
  string: ['Environment', 'Identifier', 'Level', 'State', 'PlanTier', 'PlanSub', 'Coverage'],
  long: ['Resources', 'Excluded', 'Included', 'Assets', 'Repos', 'Scanned', 'IsAzure'],
};

// Query for Resource Graph Explorer: applies the same calculation stage as the panels to synthetic rows
export const edgeCaseQuery = `resources
| take 1
| project Rows=dynamic(${literal(edgeCases.map(c => ({ EnvKey: c.id, SubscriptionName: `Sub ${c.id}`, ...c.in })))})
| mv-expand F=Rows
| extend EnvKey=tostring(F.EnvKey), Workload=tostring(F.Workload), Cloud=tostring(F.Cloud), SubscriptionName=tostring(F.SubscriptionName), ${columns.string.map(c => `${c}=tostring(F.${c})`).join(', ')}, ${columns.long.map(c => `${c}=tolong(F.${c})`).join(', ')}
${deriveStage}
| project Row=tostring(pack('EnvKey',EnvKey,'Cell',Cell,'State',State,'Total',Total,'Prot',Prot,'Unprot',Unprot,'NoData',NoData))
| summarize N=count(), Out=strcat_array(make_list(Row), '~')`;

// Compares the observed rows (objects with EnvKey, Cell, State, Total, Prot, Unprot, NoData) with the expected ones
export function compareEdgeCases(observed) {
  const failures = [];
  for (const expected of edgeCases) {
    const row = observed.find(o => o.EnvKey === expected.id);
    if (!row) { failures.push(`${expected.id}: no result`); continue; }
    for (const [key, value] of Object.entries(expected.out)) {
      if ((row[key] ?? null) !== value) failures.push(`${expected.id}: ${key}=${JSON.stringify(row[key] ?? null)}, esperado ${JSON.stringify(value)}`);
    }
  }
  return failures;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) console.log(edgeCaseQuery);
