import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';

const directory = dirname(fileURLToPath(import.meta.url));

export const ICON = { active: '✅', partial: '⚠️', off: '❌', na: '➖', unknown: '❔' };
export const STATE = { active: 'Plan enabled', partial: 'Partial coverage', off: 'No plan' };

// id = name shown in charts; column = matrix column; plan = plan name in Microsoft.Security/pricings
export const workloads = [
  { id: 'Servers', column: 'Servers', label: 'Servers', plan: 'VirtualMachines' },
  { id: 'Containers', column: 'Containers', label: 'Containers', plan: 'Containers' },
  { id: 'Storage', column: 'Storage', label: 'Storage', plan: 'StorageAccounts' },
  { id: 'SQL', column: 'SQL', label: 'SQL', plan: 'SqlServers' },
  { id: 'SQL on machines', column: 'SQL_VMs', label: 'SQL on VMs', plan: 'SqlServerVirtualMachines' },
  { id: 'Open-source DBs', column: 'OSS_DBs', label: 'OSS DBs', plan: 'OpenSourceRelationalDatabases' },
  { id: 'Cosmos DB', column: 'CosmosDB', label: 'Cosmos DB', plan: 'CosmosDbs' },
  { id: 'App Service', column: 'AppService', label: 'App Service', plan: 'AppServices' },
  { id: 'Key Vault', column: 'KeyVault', label: 'Key Vault', plan: 'KeyVaults' },
  { id: 'Resource Manager', column: 'ARM', label: 'Res. Manager', plan: 'Arm', noAssets: true },
  { id: 'APIs', column: 'APIs', label: 'APIs', plan: 'Api' },
  { id: 'AI', column: 'AI', label: 'AI', plan: 'AI' },
  { id: 'CSPM', column: 'CSPM', label: 'CSPM', plan: 'CloudPosture', noAssets: true },
  { id: 'DevOps', column: 'DevOps', label: 'DevOps', plan: null, noAssets: true },
];

export const planWorkloads = workloads.filter(w => w.plan);
export const planList = planWorkloads.map(w => `'${w.plan}'`).join(',');
export const planCase = `case(${planWorkloads.map(w => `name =~ '${w.plan}','${w.id}'`).join(',')},'')`;
export const orderCase = field => `case(${workloads.map((w, i) => `${field} == '${w.id}',${i + 1}`).join(',')},99)`;
export const subscriptionPlan = `tolower(id) matches regex '^/subscriptions/[^/]+/providers/microsoft.security/pricings/[^/]+$'`;

export const subscriptionNames = `resourcecontainers
    | where type =~ 'microsoft.resources/subscriptions'
    | project subscriptionId, Environment=name`;

const azureSlots = `securityresources
| where type =~ 'microsoft.security/pricings'
| where ${subscriptionPlan}
| where name in~ (${planList})
| extend Tier=tostring(properties.pricingTier), SubPlan=tostring(properties.subPlan), Cover=tostring(properties.resourcesCoverageStatus)
| extend Workload=${planCase}
| extend State=case(Tier =~ 'Free','${STATE.off}',Cover in~ ('PartiallyCovered','NotCovered'),'${STATE.partial}','${STATE.active}')
| extend Level=case(Tier =~ 'Free',iff(name =~ 'CloudPosture','Foundational','Off'),name =~ 'StorageAccounts' and SubPlan =~ 'DefenderForStorageV2','V2',name =~ 'StorageAccounts' and isnotempty(SubPlan),'Classic',name in~ ('VirtualMachines','Api') and isnotempty(SubPlan),SubPlan,'On')
| join kind=leftouter (${subscriptionNames}) on subscriptionId
| project Cloud='Azure', Environment=coalesce(Environment,subscriptionId), Identifier=subscriptionId, EnvironmentId=subscriptionId, Workload, Level, State`;

// Every offering present on a connector counts as an enabled plan; missing ones are emitted as "No plan" for the workloads that apply to that connector type
export const connectorSlots = `resources
| where type =~ 'microsoft.security/securityconnectors'
| extend Env=tostring(properties.environmentName), Account=tostring(properties.hierarchyIdentifier)
| extend Offerings=iff(array_length(properties.offerings) > 0,properties.offerings,dynamic([{}]))
| mv-expand Offering=Offerings
| extend OT=tostring(Offering.offeringType)
| extend Workload=case(OT startswith 'DefenderForServers','Servers',OT startswith 'DefenderForContainers','Containers',OT startswith 'DefenderForDatabases','Open-source DBs',OT startswith 'DefenderForDevOps','DevOps',OT startswith 'DefenderCspm','CSPM','other')
| extend Level=iff(Workload == 'Servers' and isnotempty(tostring(Offering.subPlan)),tostring(Offering.subPlan),'On')
| summarize Plan=make_bag(pack(Workload,Level)) by EnvironmentId=id, Environment=name, Identifier=Account, Env
| extend Cloud=case(Env =~ 'AWS','AWS',Env =~ 'GCP','GCP',Env =~ 'Github','GitHub',Env =~ 'AzureDevOps','Azure DevOps',Env =~ 'GitLab','GitLab',Env =~ 'DockerHub','Docker Hub',Env =~ 'JFrog','JFrog',Env)
| extend Applies=case(Env in~ ('AWS','GCP'),dynamic(['Servers','Containers','Open-source DBs','CSPM']),Env in~ ('DockerHub','JFrog'),dynamic(['Containers','CSPM']),Env in~ ('Github','AzureDevOps','GitLab'),dynamic(['DevOps']),dynamic(['CSPM']))
| mv-expand Workload=Applies to typeof(string)
| extend Level=tostring(Plan[Workload])
| extend State=iff(isempty(Level) and Workload != 'DevOps','${STATE.off}','${STATE.active}')
| extend Level=iff(isempty(Level),iff(Workload in ('CSPM','DevOps'),'Foundational','Off'),Level)
| project Cloud, Environment, Identifier, EnvironmentId, Workload, Level, State`;

export const slotsQuery = `${azureSlots}
| union (${connectorSlots})
| extend Icon=case(State == '${STATE.active}','${ICON.active}',State == '${STATE.partial}','${ICON.partial}','${ICON.off}')
| extend Cell=strcat(Icon,' ',Level)`;

const cell = w => `${w.column}=iff(isempty(tostring(Plan['${w.id}'])),${w.plan ? `iff(Cloud =~ 'Azure','${ICON.unknown} n/a','${ICON.na}')` : `'${ICON.na}'`},tostring(Plan['${w.id}']))`;

const matrixQuery = `${slotsQuery}
| summarize Plan=make_bag(pack(Workload,Cell)), Applicable=count(), Assets=countif(State != '${STATE.off}') by Cloud, Environment, Identifier, EnvironmentId
| extend SortOrder=case(Cloud =~ 'Azure',0,Cloud =~ 'AWS',1,Cloud =~ 'GCP',2,3)
| order by SortOrder asc, Cloud asc, Environment asc
| project Cloud, Environment, ${workloads.map(cell).join(', ')}, Protection=iff(Applicable == 0,0.0,round(100.0 * Assets / Applicable,0)), Identifier`;

const kpiQuery = `${slotsQuery}
| summarize Environments=dcount(EnvironmentId), Workloads=count(), WithPlan=countif(State == '${STATE.active}'), Partials=countif(State == '${STATE.partial}'), NoPlan=countif(State == '${STATE.off}')
| extend Percent=iff(Workloads == 0,0.0,round(100.0 * (WithPlan + Partials) / Workloads,0))
| extend Tiles=pack_array(pack('Metric','Environments evaluated','Value',Environments),pack('Metric','Workloads evaluated','Value',Workloads),pack('Metric','${ICON.active} Plan enabled','Value',WithPlan),pack('Metric','${ICON.partial} Partial coverage','Value',Partials),pack('Metric','${ICON.off} No plan','Value',NoPlan),pack('Metric','% workloads with a plan','Value',Percent))
| mv-expand Tiles
| project Metric=tostring(Tiles.Metric), Value=toreal(Tiles.Value)`;

const donutQuery = `${slotsQuery}
| summarize Workloads=count() by State
| order by State asc`;

const byWorkloadQuery = `${slotsQuery}
| summarize PlanEnabled=countif(State == '${STATE.active}'), Partial=countif(State == '${STATE.partial}'), NoPlan=countif(State == '${STATE.off}') by Workload
| extend SortOrder=${orderCase('Workload')}
| order by SortOrder asc
| project Workload, PlanEnabled, Partial, NoPlan`;

const reviewQuery = `${slotsQuery}
| where State != '${STATE.active}'
| extend Reason=case(State == '${STATE.off}' and Cloud =~ 'Azure','Defender plan disabled on the subscription',State == '${STATE.off}','Offering not enabled on the connector','Defender reports partial coverage (e.g. excluded resources or extensions not enabled)')
| extend Priority=iff(State == '${STATE.off}',0,1), StateIcon=strcat(Icon,' ',State)
| order by Priority asc, Cloud asc, Environment asc, Workload asc
| project StateIcon, Cloud, Environment, Workload, Level, Reason, Identifier`;

export const assetCase = `case(
    t in ('microsoft.compute/virtualmachines','microsoft.compute/virtualmachinescalesets','microsoft.hybridcompute/machines') and tostring(bag_keys(tags)) !contains 'aks-managed-','Servers',
    t in ('microsoft.containerservice/managedclusters','microsoft.kubernetes/connectedclusters','microsoft.containerregistry/registries'),'Containers',
    t == 'microsoft.storage/storageaccounts','Storage',
    t in ('microsoft.sql/servers','microsoft.sql/managedinstances'),'SQL',
    t == 'microsoft.sqlvirtualmachine/sqlvirtualmachines','SQL on machines',
    t in ('microsoft.dbforpostgresql/servers','microsoft.dbforpostgresql/flexibleservers','microsoft.dbformysql/servers','microsoft.dbformysql/flexibleservers','microsoft.dbformariadb/servers'),'Open-source DBs',
    t == 'microsoft.documentdb/databaseaccounts','Cosmos DB',
    t == 'microsoft.web/sites' and k !contains 'functionapp' and k !contains 'workflowapp','App Service',
    t == 'microsoft.keyvault/vaults','Key Vault',
    t == 'microsoft.apimanagement/service','APIs',
    t == 'microsoft.cognitiveservices/accounts' and k in ('openai','aiservices'),'AI',
    '')`;

const assetPlans = planWorkloads.filter(w => !w.noAssets).map(w => `'${w.plan}'`).join(',');

// Resources without a plan = every resource of the workload when the subscription plan is Free (minus the ones enabled at resource level)
// or, with the plan on, only the ones explicitly excluded at resource level.
const exposureQuery = `resources
| extend t=tolower(type), k=tolower(tostring(kind))
| extend Workload=${assetCase}
| where isnotempty(Workload)
| summarize Resources=count() by subscriptionId, Workload
| join kind=leftouter (
    securityresources
    | where type =~ 'microsoft.security/pricings'
    | where name in~ (${assetPlans})
    | extend IsSubscription=${subscriptionPlan}, Tier=tostring(properties.pricingTier)
    | extend Workload=${planCase}
    | summarize PlanPublished=countif(IsSubscription), PlanOff=countif(IsSubscription and Tier =~ 'Free'), Excluded=countif(not(IsSubscription) and Tier =~ 'Free'), Included=countif(not(IsSubscription) and Tier =~ 'Standard') by subscriptionId, Workload
) on subscriptionId, Workload
| extend PlanPublished=coalesce(PlanPublished,0), PlanOff=coalesce(PlanOff,0), Excluded=coalesce(Excluded,0), Included=coalesce(Included,0)
| extend NoData=iff(PlanPublished == 0,Resources,0)
| extend NoPlan=case(PlanPublished == 0,0,PlanOff > 0,max_of(Resources - Included,0),min_of(Excluded,Resources))
| extend Covered=Resources - NoData - NoPlan
| summarize Covered=sum(Covered), NoPlan=sum(NoPlan), NoData=sum(NoData) by Workload
| extend SortOrder=${orderCase('Workload')}
| order by SortOrder asc
| project Workload, Covered, NoPlan, NoData`;

export const overridesQuery = `securityresources
| where type =~ 'microsoft.security/pricings'
| where not(${subscriptionPlan})
| extend Tier=tostring(properties.pricingTier)
| extend Workload=${planCase}
| extend Resource=extract('(?i)^(.*)/providers/microsoft.security/pricings/',1,id)
| extend ResourceName=extract('[^/]+$',0,Resource), ResourceType=tolower(extract('(?i)/providers/([^/]+/[^/]+)/[^/]+$',1,Resource))
| join kind=leftouter (${subscriptionNames}) on subscriptionId
| extend Exception=iff(Tier =~ 'Free','${ICON.off} Excluded from plan','${ICON.active} Enabled at resource level')
| order by Exception desc, Environment asc, ResourceName asc
| project Exception, Environment=coalesce(Environment,subscriptionId), Workload, Resource=ResourceName, ResourceType, ResourceId=Resource`;

export const tileSettings = {
  showBorder: false,
  titleContent: { columnMatch: 'Metric', formatter: 1 },
  leftContent: { columnMatch: 'Value', formatter: 12, formatOptions: { palette: 'auto' }, numberFormat: { unit: 17, options: { style: 'decimal', maximumFractionDigits: 0 } } },
};

export const stateThresholds = {
  thresholdsOptions: 'colors',
  thresholdsGrid: [
    { operator: 'startsWith', thresholdValue: ICON.active, representation: 'green', text: '{0}{1}' },
    { operator: 'startsWith', thresholdValue: ICON.partial, representation: 'orange', text: '{0}{1}' },
    { operator: 'startsWith', thresholdValue: ICON.off, representation: 'redBright', text: '{0}{1}' },
    { operator: 'startsWith', thresholdValue: ICON.na, representation: 'gray', text: '{0}{1}' },
    { operator: 'Default', thresholdValue: null, representation: 'yellow', text: '{0}{1}' },
  ],
};

const seriesColors = {
  PlanEnabled: { label: STATE.active, color: 'green' },
  Partial: { label: STATE.partial, color: 'orange' },
  NoPlan: { label: STATE.off, color: 'redBright' },
};

export const queryDefinitions = [
  { name: 'kpis', title: 'Summary', query: kpiQuery, visualization: 'tiles', tileSettings },
  {
    name: 'matrix', title: 'Workloads and plan level per environment (Azure and other clouds)', query: matrixQuery, visualization: 'table',
    gridSettings: {
      filter: true,
      formatters: [
        { columnMatch: 'Cloud', formatter: 1, formatOptions: { customColumnWidthSetting: '13ch' } },
        { columnMatch: 'Environment', formatter: 1, formatOptions: { customColumnWidthSetting: '30ch' } },
        ...workloads.map(w => ({ columnMatch: w.column, formatter: 18, formatOptions: { ...stateThresholds, customColumnWidthSetting: w.id === 'CSPM' ? '17ch' : '14ch' } })),
        { columnMatch: 'Protection', formatter: 4, formatOptions: { min: 0, max: 100, palette: 'redGreen', customColumnWidthSetting: '16ch' }, numberFormat: { unit: 1, options: { style: 'decimal', maximumFractionDigits: 0 } } },
        { columnMatch: 'Identifier', formatter: 1, formatOptions: { customColumnWidthSetting: '38ch' } },
      ],
      labelSettings: [
        { columnId: 'Cloud', label: 'Cloud / platform' },
        ...workloads.map(w => ({ columnId: w.column, label: w.label })),
        { columnId: 'Protection', label: '% workloads with a plan' },
      ],
    },
  },
  {
    name: 'donut', title: 'Protection level: workloads by state', query: donutQuery, visualization: 'piechart', customWidth: '35',
    chartSettings: { showLegend: true, seriesLabelSettings: [STATE.active, STATE.partial, STATE.off].map(name => ({ seriesName: name, color: { [STATE.active]: 'green', [STATE.partial]: 'orange', [STATE.off]: 'redBright' }[name] })) },
  },
  {
    name: 'by-workload', title: 'Protection level per workload: environments with a plan, partial or no plan', query: byWorkloadQuery, visualization: 'barchart', customWidth: '65',
    chartSettings: { xAxis: 'Workload', yAxis: Object.keys(seriesColors), showLegend: true, seriesLabelSettings: Object.entries(seriesColors).map(([seriesName, v]) => ({ seriesName, ...v })) },
  },
  {
    name: 'exposure', title: 'Uncovered exposure: Azure resources per workload (with a plan vs. no plan or excluded)', query: exposureQuery, visualization: 'barchart',
    chartSettings: {
      xAxis: 'Workload',
      yAxis: ['Covered', 'NoPlan', 'NoData'],
      showLegend: true,
      seriesLabelSettings: [
        { seriesName: 'Covered', label: 'With plan enabled', color: 'green' },
        { seriesName: 'NoPlan', label: 'No plan or excluded', color: 'redBright' },
        { seriesName: 'NoData', label: 'Plan not published', color: 'gray' },
      ],
    },
  },
  {
    name: 'review', title: 'What to enable or review', query: reviewQuery, visualization: 'table',
    noDataMessage: `${ICON.active} Every applicable workload has an enabled plan and full coverage according to Defender. This does not check agents or sensors.`,
    gridSettings: {
      filter: true,
      formatters: [
        { columnMatch: 'StateIcon', formatter: 18, formatOptions: { ...stateThresholds, customColumnWidthSetting: '22ch' } },
        { columnMatch: 'Environment', formatter: 1, formatOptions: { customColumnWidthSetting: '30ch' } },
      ],
      labelSettings: [{ columnId: 'StateIcon', label: 'State' }],
    },
  },
  {
    name: 'overrides', title: 'Resource-level plan exceptions (Azure)', query: overridesQuery, visualization: 'table',
    noDataMessage: 'No resource-level plan exceptions in the selected scope.',
    gridSettings: {
      filter: true,
      formatters: [{ columnMatch: 'Exception', formatter: 18, formatOptions: { ...stateThresholds, customColumnWidthSetting: '30ch' } }],
      labelSettings: [{ columnId: 'Exception', label: 'Exception' }],
    },
  },
];

export const text = (name, json) => ({ type: 1, name, content: { json } });

const header = `# Defender for Cloud | Workloads and protection level
### Azure plus connected clouds and platforms (AWS, GCP, GitHub, Azure DevOps, GitLab, Docker Hub, JFrog)
One row per environment (Azure subscription or connector) and one column per workload. Each cell shows the **plan level configured** in Defender for Cloud.

| Icon | Meaning |
|---|---|
| ${ICON.active} | Plan enabled (**On**, **P1/P2** = sub-plan, **V2** = new Defender for Storage, **Classic** = legacy Storage plan). For DevOps, **Foundational** = the free DevOps security features |
| ${ICON.partial} | Plan enabled, but Defender reports **partial** coverage (e.g. excluded resources) |
| ${ICON.off} | **No plan** (Off; for CSPM, **Foundational** = without the paid Defender CSPM plan) |
| ${ICON.na} | Does not apply to that kind of environment |
| ${ICON.unknown} | Plan not published for that subscription |`;

const notes = `## How to read it
- **Environments**: Azure subscriptions (Defender plan per subscription) and Defender for Cloud connectors (an offering present = plan enabled). Connectors show up when their host subscription is selected.
- **DevOps**: GitHub, Azure DevOps and GitLab have no paid plan of their own. The basics (inventory, secret and code scanning) come with CSPM Foundational and the advanced stuff (code-to-cloud, attack paths) with the subscription's Defender CSPM plan. That's why the DevOps column shows **Foundational**.
- **% workloads with a plan** = applicable workloads with an enabled plan (partial included) / applicable workloads. It does not measure agents, sensors or assigned licenses.
- **Exposure (Azure resources)**: counts the resources of each workload (VM, VMSS and Arc, AKS and ACR, Storage, SQL, OSS databases, Cosmos DB, App Service without Functions, Key Vault, APIM, Azure OpenAI/AI Services). **No plan** = resources in a subscription where the plan is Free, except the ones enabled individually, plus the ones explicitly excluded while the plan is on. AKS nodes are not counted as servers.
- **Other clouds**: Resource Graph can't join the native AWS inventory with Defender data in a single query, so for other clouds you get the plan level per connector but not the resource count. For resources, use the Defender for Cloud inventory.
- **Limits**: current snapshot (no history), and only what your account can see. An empty cell or ${ICON.unknown} does not mean protected.`;

export const subscriptionsParameter = {
  type: 9, name: 'parameters',
  content: {
    version: 'KqlParameterItem/1.0', style: 'above',
    parameters: [{
      id: 'subscriptions', version: 'KqlParameterItem/1.0', name: 'Subscriptions', label: 'Subscriptions', type: 6,
      isRequired: true, multiSelect: true, quote: "'", delimiter: ',', value: ['value::all'],
      typeSettings: { additionalResourceOptions: ['value::all'], includeAll: true, showDefault: false },
    }],
  },
};

export const panel = definition => {
  const { name, title, query, visualization, customWidth, ...rest } = definition;
  return {
    type: 3, name,
    ...(customWidth ? { customWidth } : {}),
    content: {
      version: 'KqlItem/1.0', title, query, size: 0, queryType: 1,
      resourceType: 'microsoft.resourcegraph/resources', crossComponentResources: ['{Subscriptions}'],
      visualization,
      noDataMessage: 'No records for the current scope. Check permissions and the selected subscriptions; this does not mean you are protected.',
      ...rest,
    },
  };
};

export function buildWorkbook() {
  const byName = Object.fromEntries(queryDefinitions.map(d => [d.name, panel(d)]));
  return {
    version: 'Notebook/1.0',
    items: [
      text('header', header),
      subscriptionsParameter,
      byName.kpis,
      byName.matrix,
      byName.donut,
      byName['by-workload'],
      byName.exposure,
      byName.review,
      byName.overrides,
      text('notes', notes),
    ],
    isLocked: true,
    fallbackResourceIds: ['Azure Security Center'],
  };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const serialized = `${JSON.stringify(buildWorkbook(), null, 2)}\n`;
  for (const extension of ['workbook', 'json']) {
    writeFileSync(join(directory, `DefenderForCloud-Workloads.${extension}`), serialized);
  }
  console.log(`Generated simple workbook: ${queryDefinitions.length} ARG panels.`);
}
