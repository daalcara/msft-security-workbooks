import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';
import {
  ICON, STATE, workloads, planList, planCase, orderCase, subscriptionPlan,
  assetCase, connectorSlots, overridesQuery, tileSettings, stateThresholds, text, panel, subscriptionsParameter,
} from './build-workloads.mjs';

const directory = dirname(fileURLToPath(import.meta.url));

export const UNKNOWN = 'Plan not published';
export const NO_RESOURCES = 'No resources';
// Detail tables are capped to stay within Resource Graph limits; the most exposed rows go first and totals are computed before the cap
export const DETAIL_LIMIT = 500;
export const SERIES = {
  Protected: { label: 'Protected', color: 'green' },
  Unprotected: { label: 'Unprotected', color: 'redBright' },
  PlanNotPublished: { label: UNKNOWN, color: 'gray' },
};

// Workloads without a resource count: the plan is not tied to a specific resource type
export const uncountedWorkloads = workloads.filter(w => w.noAssets && w.id !== 'DevOps').map(w => w.id);

// Connected platforms whose resources cannot be counted from Resource Graph
export const uncountedPlatforms = ['Docker Hub', 'JFrog', 'GitLab'];

const quoted = values => values.map(v => `'${v}'`).join(',');

// AWS and GCP assets Defender assesses through the connector (securityresources > assessments > resourceDetails.ResourceType).
// Only the main resources of each workload are counted, not sub-items (images, containers, volumes, snapshots...)
export const cloudAssetTypes = [
  { workload: 'Servers', exact: ['ec2instance', 'computeinstances'] },
  { workload: 'Containers', pattern: '^(ekscluster|ecrrepository|gke.*cluster.*|containerclusters?|artifactregistryrepositor.*|containerregistry.*)$' },
  { workload: 'Open-source DBs', pattern: '^(rds(db)?-?(instance|cluster)|cloudsql.*instances?)$' },
];

export const cloudAssetCase = `case(${cloudAssetTypes.map(t => (t.exact ? `AssetType in (${quoted(t.exact)}),'${t.workload}'` : `AssetType matches regex '${t.pattern}','${t.workload}'`)).join(',\n    ')},
    '')`;

const azureAssets = `resources
| extend t=tolower(type), k=tolower(tostring(kind))
| extend Workload=${assetCase}
| where isnotempty(Workload)
| summarize Resources=count() by EnvKey=subscriptionId, Workload
| extend Cloud='Azure'`;

const connectorRows = `${connectorSlots}
| project EnvKey=tolower(EnvironmentId), Cloud, Environment, Identifier, Workload, Level, State`;

// A single securityresources read: subscription plans, per-resource exceptions, AWS/GCP assets and DevOps repositories
const securityFacts = `securityresources
| where type in~ ('microsoft.security/pricings','microsoft.security/assessments','microsoft.security/securityconnectors/devops/githubowners/repos','microsoft.security/securityconnectors/devops/azuredevopsorgs/projects/repos')
| extend RD=properties.resourceDetails
| extend Fact=case(type =~ 'microsoft.security/pricings' and name in~ (${planList}),iff(${subscriptionPlan},'plan','exception'),type =~ 'microsoft.security/assessments' and tostring(RD.Source) in~ ('AWS','GCP'),'asset',type =~ 'microsoft.security/pricings' or type =~ 'microsoft.security/assessments','','repo')
| where isnotempty(Fact)
| extend AssetType=extract('[^/]+$',0,tolower(tostring(RD.ResourceType))), Tier=tostring(properties.pricingTier)
| extend Workload=case(Fact in ('plan','exception'),${planCase},Fact == 'repo','DevOps',${cloudAssetCase})
| where isnotempty(Workload)
| extend EnvKey=iff(Fact in ('plan','exception'),subscriptionId,tolower(extract('(?i)^(.*?/securityconnectors/[^/]+)',1,iff(Fact == 'asset',tostring(RD.Id),id))))
| summarize PlanTier=take_anyif(Tier,Fact == 'plan'), PlanSub=take_anyif(tostring(properties.subPlan),Fact == 'plan'), Coverage=take_anyif(tostring(properties.resourcesCoverageStatus),Fact == 'plan'), Excluded=countif(Fact == 'exception' and Tier =~ 'Free'), Included=countif(Fact == 'exception' and Tier =~ 'Standard'), Assets=dcountif(tostring(RD.Id),Fact == 'asset'), Repos=countif(Fact == 'repo'), Scanned=countif(Fact == 'repo' and tostring(properties.onboardingState) =~ 'onboarded' and tobool(properties.isAgentlessScanningEnabled)), IsAzure=countif(Fact in ('plan','exception')) by EnvKey, Workload`;

const mergeStage = `| summarize Cloud=take_anyif(Cloud,isnotempty(Cloud)), Environment=take_anyif(Environment,isnotempty(Environment)), Identifier=take_anyif(Identifier,isnotempty(Identifier)), Level=take_anyif(Level,isnotempty(Level)), State=take_anyif(State,isnotempty(State)), Resources=max(Resources), PlanTier=take_anyif(PlanTier,isnotempty(PlanTier)), PlanSub=take_anyif(PlanSub,isnotempty(PlanSub)), Coverage=take_anyif(Coverage,isnotempty(Coverage)), Excluded=max(Excluded), Included=max(Included), Assets=max(Assets), Repos=max(Repos), Scanned=max(Scanned), IsAzure=max(IsAzure) by EnvKey, Workload
| join kind=leftouter (resourcecontainers
    | where type =~ 'microsoft.resources/subscriptions'
    | project subscriptionId, SubscriptionName=name) on $left.EnvKey == $right.subscriptionId`;

// Input: one row per EnvKey and Workload with the facts already merged; output: state, resources, protected and unprotected
export const deriveStage = `| extend Cloud=case(isnotempty(Cloud),Cloud,IsAzure > 0,'Azure','')
| where isnotempty(Cloud)
| extend IsAzure=Cloud =~ 'Azure', Environment=coalesce(Environment,SubscriptionName,EnvKey), Identifier=coalesce(Identifier,EnvKey)
| extend State=iff(IsAzure,case(PlanTier =~ 'Free','${STATE.off}',Coverage in~ ('PartiallyCovered','NotCovered'),'${STATE.partial}',isnotempty(PlanTier),'${STATE.active}','${UNKNOWN}'),State)
| extend Level=iff(IsAzure,case(isempty(PlanTier),'n/a',PlanTier =~ 'Free',iff(Workload == 'CSPM','Foundational','Off'),Workload == 'Storage' and PlanSub =~ 'DefenderForStorageV2','V2',Workload == 'Storage' and isnotempty(PlanSub),'Classic',Workload in ('Servers','APIs') and isnotempty(PlanSub),PlanSub,'On'),Level)
| extend Countable=not(Workload in (${quoted(uncountedWorkloads)}) or Cloud in~ (${quoted(uncountedPlatforms)}))
| extend Total=case(not(Countable),long(null),Workload == 'DevOps',coalesce(Repos,tolong(0)),IsAzure,coalesce(Resources,tolong(0)),coalesce(Assets,tolong(0)))
| extend Prot=case(isnull(Total),long(null),Workload == 'DevOps',coalesce(Scanned,tolong(0)),IsAzure and State == '${UNKNOWN}',tolong(0),IsAzure and PlanTier =~ 'Free',min_of(coalesce(Included,tolong(0)),Total),IsAzure,Total - min_of(coalesce(Excluded,tolong(0)),Total),State == '${STATE.off}',tolong(0),Total)
| extend NoData=iff(IsAzure and State == '${UNKNOWN}',Total,tolong(0))
| extend Unprot=iff(isnull(Total),long(null),Total - Prot - NoData)
| extend State=case(Total == 0,'${NO_RESOURCES}',State == '${STATE.active}' and Unprot > 0,'${STATE.partial}',State == '${STATE.off}' and Prot > 0,'${STATE.partial}',State)
| extend Icon=case(State == '${STATE.active}','${ICON.active}',State == '${STATE.partial}','${ICON.partial}',State == '${STATE.off}','${ICON.off}',State == '${NO_RESOURCES}','${ICON.na}','${ICON.unknown}')
| extend Cell=case(isnull(Total),strcat(Icon,' ',Level,iff(Workload in (${quoted(uncountedWorkloads)}),'',' · n/a')),State == '${UNKNOWN}',strcat(Icon,' ',tostring(Total),' · n/a'),State == '${NO_RESOURCES}',strcat(Icon,' 0 · ',Level),strcat(Icon,' ',tostring(Prot),'/',tostring(Total),' · ',Level))
| extend SortOrder=${orderCase('Workload')}
| project Cloud, Environment, Identifier, EnvKey, Workload, Level, State, Icon, Cell, Total, Prot, Unprot, NoData, Excluded, SortOrder`;

// Facts per environment (subscription or connector) and workload: plan, resources, protected and unprotected
export const factsQuery = `${azureAssets}
| union (${connectorRows})
| union (${securityFacts})
${mergeStage}
${deriveStage}`;

const cloudOrder = `case(Cloud =~ 'Azure',0,Cloud =~ 'AWS',1,Cloud =~ 'GCP',2,3)`;
const percentage = (protectedCount, total, noData) => `iff(isnull(${total}) or ${total} - ${noData} <= 0,real(null),bin(100.0 * ${protectedCount} / (${total} - ${noData}),1))`;

const cell = w => `${w.column}=iff(isempty(tostring(Plan['${w.id}'])),${w.plan ? `iff(Cloud =~ 'Azure','${ICON.unknown} n/a','${ICON.na}')` : `'${ICON.na}'`},tostring(Plan['${w.id}']))`;

const matrixQuery = `${factsQuery}
| summarize Plan=make_bag(pack(Workload,Cell)), Countables=countif(isnotnull(Total)), Resources=sum(Total), Protected=sum(Prot), Unprotected=sum(Unprot), NoData=coalesce(sum(NoData),tolong(0)) by Cloud, Environment, Identifier
| extend Resources=iff(Countables == 0,long(null),coalesce(Resources,tolong(0))), Protected=iff(Countables == 0,long(null),coalesce(Protected,tolong(0))), Unprotected=iff(Countables == 0,long(null),coalesce(Unprotected,tolong(0)))
| extend SortOrder=${cloudOrder}, Protection=${percentage('Protected', 'Resources', 'NoData')}
| order by SortOrder asc, Cloud asc, Environment asc
| project Cloud, Environment, Resources, Protected, Unprotected, Protection, ${workloads.map(cell).join(', ')}, Identifier`;

const kpiQuery = `${factsQuery}
| summarize Environments=dcount(EnvKey), Resources=coalesce(sum(Total),tolong(0)), Protected=coalesce(sum(Prot),tolong(0)), Unprotected=coalesce(sum(Unprot),tolong(0)), NoData=coalesce(sum(NoData),tolong(0))
| extend Percent=coalesce(${percentage('Protected', 'Resources', 'NoData')},0.0)
| extend Tiles=pack_array(pack('Metric','Environments evaluated','Value',Environments),pack('Metric','Resources evaluated','Value',Resources),pack('Metric','${ICON.active} Protected','Value',Protected),pack('Metric','${ICON.off} Unprotected','Value',Unprotected),pack('Metric','% resources protected','Value',Percent))
| mv-expand Tiles
| project Metric=tostring(Tiles.Metric), Value=toreal(Tiles.Value)`;

const donutQuery = `${factsQuery}
| summarize Protected=coalesce(sum(Prot),tolong(0)), Unprotected=coalesce(sum(Unprot),tolong(0)), PlanNotPublished=coalesce(sum(NoData),tolong(0))
| extend States=pack_array(pack('State','${SERIES.Protected.label}','Resources',Protected),pack('State','${SERIES.Unprotected.label}','Resources',Unprotected),pack('State','${UNKNOWN}','Resources',PlanNotPublished))
| mv-expand States
| project State=tostring(States.State), Resources=tolong(States.Resources)
| where State != '${UNKNOWN}' or Resources > 0`;

const stackedTotals = by => `| where isnotnull(Total)
| summarize Protected=sum(Prot), Unprotected=sum(Unprot), PlanNotPublished=sum(NoData) by ${by}`;

const byWorkloadQuery = `${factsQuery}
${stackedTotals('Workload, SortOrder')}
| where Protected + Unprotected + PlanNotPublished > 0
| extend Workload=iff(Workload == 'DevOps','DevOps (repos)',Workload)
| order by SortOrder asc
| project Workload, Protected, Unprotected, PlanNotPublished`;

const byCloudQuery = `${factsQuery}
${stackedTotals('Cloud')}
| extend SortOrder=${cloudOrder}
| order by SortOrder asc, Cloud asc
| project Cloud, Protected, Unprotected, PlanNotPublished`;

const byEnvironmentQuery = `${factsQuery}
${stackedTotals('Cloud, Environment')}
| where Protected + Unprotected + PlanNotPublished > 0
| extend SortOrder=${cloudOrder}, Environment=strcat(Cloud,' · ',Environment)
| order by Unprotected desc, SortOrder asc, Environment asc
| project Environment, Protected, Unprotected, PlanNotPublished`;

const detailQuery = `${factsQuery}
| extend StateIcon=strcat(Icon,' ',State), Protection=${percentage('Prot', 'Total', 'NoData')}, CloudOrder=${cloudOrder}, Workload=iff(Workload == 'DevOps','DevOps (repos)',Workload)
| extend RowOrder=case(Unprot > 0,0,State == '${UNKNOWN}',1,State == '${STATE.partial}',2,Total > 0,3,Total == 0,4,5)
| order by RowOrder asc, CloudOrder asc, Environment asc, SortOrder asc
| take ${DETAIL_LIMIT}
| project StateIcon, Cloud, Environment, Workload, Level, Resources=Total, Protected=Prot, Unprotected=Unprot, Protection, Identifier`;

const reviewQuery = `${factsQuery}
| where isnotnull(Total)
| where State !in ('${STATE.active}','${NO_RESOURCES}') or Unprot > 0
| extend Reason=case(State == '${STATE.off}' and Cloud =~ 'Azure','Defender plan disabled on the subscription',State == '${STATE.off}','Offering not enabled on the connector',State == '${UNKNOWN}','Plan not published for the subscription',Workload == 'DevOps','Repositories without agentless scanning enabled',Excluded > 0,'Resources individually excluded from the plan','Defender reports partial coverage (e.g. extensions or components not enabled)')
| extend Priority=iff(State == '${STATE.off}' or State == '${UNKNOWN}',0,1), StateIcon=strcat(Icon,' ',State), CloudOrder=${cloudOrder}, UnprotOrder=coalesce(Unprot,tolong(0)), Workload=iff(Workload == 'DevOps','DevOps (repos)',Workload)
| order by Priority asc, UnprotOrder desc, CloudOrder asc, Environment asc, SortOrder asc
| take ${DETAIL_LIMIT}
| project StateIcon, Cloud, Environment, Workload, Level, Unprotected=Unprot, Resources=Total, Reason, Identifier`;

const countThresholds = {
  thresholdsOptions: 'colors',
  thresholdsGrid: [
    { operator: '>', thresholdValue: '0', representation: 'redBright', text: '{0}{1}' },
    { operator: 'Default', thresholdValue: null, representation: 'green', text: '{0}{1}' },
  ],
};

const percentBar = width => ({ formatter: 4, formatOptions: { min: 0, max: 100, palette: 'redGreen', customColumnWidthSetting: width }, numberFormat: { unit: 1, options: { style: 'decimal', maximumFractionDigits: 0 } } });

const workloadLabel = w => (w.id === 'DevOps' ? 'DevOps (repos)' : w.label);

const stackedChart = xAxis => ({
  chartSettings: {
    xAxis, yAxis: Object.keys(SERIES), showLegend: true,
    seriesLabelSettings: Object.entries(SERIES).map(([seriesName, v]) => ({ seriesName, ...v })),
  },
});

export const queryDefinitions = [
  { name: 'kpis', title: 'Resource summary', query: kpiQuery, visualization: 'tiles', tileSettings },
  {
    name: 'matrix', title: 'Protected / total resources per environment and workload (Azure and other clouds)', query: matrixQuery, visualization: 'table',
    gridSettings: {
      filter: true,
      formatters: [
        { columnMatch: 'Cloud', formatter: 1, formatOptions: { customColumnWidthSetting: '13ch' } },
        { columnMatch: 'Environment', formatter: 1, formatOptions: { customColumnWidthSetting: '30ch' } },
        { columnMatch: 'Unprotected', formatter: 18, formatOptions: { ...countThresholds, customColumnWidthSetting: '11ch' } },
        { columnMatch: 'Protection', ...percentBar('16ch') },
        ...workloads.map(w => ({ columnMatch: w.column, formatter: 18, formatOptions: { ...stateThresholds, customColumnWidthSetting: { CSPM: '17ch', DevOps: '24ch' }[w.id] ?? '15ch' } })),
        { columnMatch: 'Identifier', formatter: 1, formatOptions: { customColumnWidthSetting: '38ch' } },
      ],
      labelSettings: [
        { columnId: 'Cloud', label: 'Cloud / platform' },
        { columnId: 'Unprotected', label: 'Unprotected' },
        { columnId: 'Protection', label: '% protected' },
        ...workloads.map(w => ({ columnId: w.column, label: workloadLabel(w) })),
      ],
    },
  },
  {
    name: 'donut', title: 'Resources by protection state', query: donutQuery, visualization: 'piechart', customWidth: '35',
    chartSettings: { showLegend: true, seriesLabelSettings: Object.values(SERIES).map(({ label, color }) => ({ seriesName: label, color })) },
  },
  {
    name: 'by-workload', title: 'Protected and unprotected resources per workload', query: byWorkloadQuery, visualization: 'barchart', customWidth: '65',
    ...stackedChart('Workload'),
  },
  {
    name: 'by-cloud', title: 'Resources per cloud or platform', query: byCloudQuery, visualization: 'barchart', customWidth: '35',
    ...stackedChart('Cloud'),
  },
  {
    name: 'by-environment', title: 'Resources per subscription or connector', query: byEnvironmentQuery, visualization: 'barchart', customWidth: '65',
    ...stackedChart('Environment'),
  },
  {
    name: 'detail', title: 'Detail: resources per environment and workload', query: detailQuery, visualization: 'table',
    gridSettings: {
      filter: true,
      formatters: [
        { columnMatch: 'StateIcon', formatter: 18, formatOptions: { ...stateThresholds, customColumnWidthSetting: '22ch' } },
        { columnMatch: 'Environment', formatter: 1, formatOptions: { customColumnWidthSetting: '30ch' } },
        { columnMatch: 'Unprotected', formatter: 18, formatOptions: { ...countThresholds, customColumnWidthSetting: '12ch' } },
        { columnMatch: 'Protection', ...percentBar('16ch') },
      ],
      labelSettings: [
        { columnId: 'StateIcon', label: 'State' },
        { columnId: 'Cloud', label: 'Cloud / platform' },
        { columnId: 'Unprotected', label: 'Unprotected' },
        { columnId: 'Protection', label: '% protected' },
      ],
    },
  },
  {
    name: 'review', title: 'What to enable or review', query: reviewQuery, visualization: 'table',
    noDataMessage: `${ICON.active} Every counted resource is inside an enabled plan according to Defender. This does not check agents or sensors.`,
    gridSettings: {
      filter: true,
      formatters: [
        { columnMatch: 'StateIcon', formatter: 18, formatOptions: { ...stateThresholds, customColumnWidthSetting: '22ch' } },
        { columnMatch: 'Environment', formatter: 1, formatOptions: { customColumnWidthSetting: '30ch' } },
        { columnMatch: 'Unprotected', formatter: 18, formatOptions: { ...countThresholds, customColumnWidthSetting: '12ch' } },
      ],
      labelSettings: [{ columnId: 'StateIcon', label: 'State' }, { columnId: 'Unprotected', label: 'Unprotected' }],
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

const header = `# Defender for Cloud | Protected and unprotected resources per workload
### Azure plus connected clouds and platforms (AWS, GCP, GitHub, Azure DevOps, GitLab, Docker Hub, JFrog)
One row per environment (Azure subscription or connector) and one column per workload. Each cell shows **protected resources / total resources** and the **plan level** (for example, ${ICON.active} 19/19 · P2).

| Icon | Meaning |
|---|---|
| ${ICON.active} | Plan enabled and every resource inside the plan scope. For DevOps, **Foundational** = the free DevOps security features |
| ${ICON.partial} | Some resources are unprotected: excluded from the plan, or Defender reports **partial** coverage |
| ${ICON.off} | **No plan**: no protected resources (except the ones enabled individually). For CSPM, **Foundational** = without the paid Defender CSPM plan |
| ${ICON.na} | Does not apply to that kind of environment, or **no resources** of that workload (the plan is still shown) |
| ${ICON.unknown} | Plan not published for that subscription, or no count available (**n/a**) |

**Protected** = the resource is inside the scope of an enabled Defender plan and is not excluded (for DevOps, a repository with agentless scanning enabled). It does not check agents, sensors or deployed extensions.`;

const notes = `## How to read it
- **What counts as a resource**: Azure: VMs, VMSS and Arc servers (AKS nodes excluded), AKS and Arc Kubernetes clusters, ACR registries, Storage accounts, SQL, SQL on machines, OSS databases, Cosmos DB, App Service (Functions excluded), Key Vault, APIM and Azure OpenAI/AI Services. AWS and GCP: assets Defender assesses through the connector (EC2 and Compute instances, EKS/GKE clusters, ECR/Artifact Registry repositories, RDS/Cloud SQL databases). GitHub and Azure DevOps: onboarded repositories.
- **Azure**: with the plan on, only explicitly excluded resources count as unprotected; with the plan on Free, everything except the resources enabled individually. ${ICON.unknown} means Defender doesn't publish the plan for that subscription, so those resources are not counted as protected.
- **AWS and GCP**: the count is the assets Defender detected (with assessments) in each account or project; an account with no assets of those types shows 0/0. They count as protected if the connector has that workload's offering enabled. Only the asset types verified in Resource Graph are counted; other asset types are not.
- **DevOps**: GitHub, Azure DevOps and GitLab have no paid plan of their own; the basic security comes with CSPM Foundational and the advanced stuff with Defender CSPM. Here we count onboarded repositories, and the ones with agentless scanning enabled count as protected. GitLab, Docker Hub and JFrog don't expose a count in Resource Graph (n/a).
- **Overlaps**: Arc resources (servers or clusters from other clouds or on-premises) are counted in the Azure subscription they are projected into; if the connector also assesses them (e.g. EKS clusters), they can show up in the connector row too.
- **Resource Manager and CSPM** are not tied to a specific resource: they only show the plan level.
- **% protected** = protected / (resources with a published plan), truncated to an integer: it only shows 100 % if nothing is missing.
- **Limits**: current snapshot (no history), and only what your account can see. The detail and review lists show at most ${DETAIL_LIMIT} rows, most exposed first; totals and charts are calculated before that limit. Connectors show up when their host subscription is selected. An empty cell or ${ICON.unknown} does not mean protected.`;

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
      byName['by-cloud'],
      byName['by-environment'],
      byName.detail,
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
    writeFileSync(join(directory, `DefenderForCloud-WorkloadsResources.${extension}`), serialized);
  }
  console.log(`Generated resources workbook: ${queryDefinitions.length} ARG panels.`);
}
