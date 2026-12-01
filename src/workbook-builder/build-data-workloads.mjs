import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';
import { ICON as BASE_ICON, subscriptionPlan, tileSettings, stateThresholds, text, panel, subscriptionsParameter } from './build-workloads.mjs';

const directory = dirname(fileURLToPath(import.meta.url));

export const ICON = { ...BASE_ICON, opt: '⚪' };
export const STATE = { active: 'Plan enabled', partial: 'Features pending', off: 'No plan', unknown: 'Plan not published' };

// id = name shown in charts; column = matrix column; plan = name in Microsoft.Security/pricings; countable = Azure resources are counted
export const WORKLOADS = [
  { id: 'CSPM', column: 'CSPM', label: 'Defender CSPM', plan: 'CloudPosture', product: 'Defender CSPM', countable: false },
  { id: 'SQL', column: 'SQL', label: 'SQL', plan: 'SqlServers', product: 'Defender for Azure SQL Databases', countable: true },
  { id: 'SQL on machines', column: 'SQL_VMs', label: 'SQL on VMs', plan: 'SqlServerVirtualMachines', product: 'Defender for SQL servers on machines', countable: true },
  { id: 'Open-source DBs', column: 'OSS_DBs', label: 'OSS DBs & AWS/GCP', plan: 'OpenSourceRelationalDatabases', product: 'Defender for open-source relational databases', countable: true },
  { id: 'Cosmos DB', column: 'CosmosDB', label: 'Cosmos DB', plan: 'CosmosDbs', product: 'Defender for Azure Cosmos DB', countable: true },
  { id: 'Storage', column: 'Storage', label: 'Storage', plan: 'StorageAccounts', product: 'Defender for Storage', countable: true },
  { id: 'Key Vault', column: 'KeyVault', label: 'Key Vault', plan: 'KeyVaults', product: 'Defender for Key Vault', countable: true },
];

// Defender CSPM features. core = part of the plan value; the rest are optional and do not change the plan state.
// connector = how the same setting is read from the DefenderCspm offering of an AWS or GCP connector (no value = not available on connectors)
export const CSPM_FEATURES = [
  { code: 'SensitiveDataDiscovery', column: 'SensitiveData', label: 'Sensitive data', core: true, pending: 'Defender CSPM: sensitive data discovery not enabled', connector: 'tobool(Offering.dataSensitivityDiscovery.enabled)' },
  { code: 'AgentlessVmScanning', column: 'AgentlessScan', label: 'Agentless scanning', core: true, pending: 'Defender CSPM: agentless machine scanning not enabled', connector: 'tobool(Offering.vmScanners.enabled)' },
  { code: 'ContainerRegistriesVulnerabilityAssessments', column: 'Registries', label: 'Container registries', core: true, pending: 'Defender CSPM: container registry vulnerability assessment not enabled', connector: 'tobool(Offering.mdcContainersImageAssessment.enabled)' },
  { code: 'AgentlessDiscoveryForKubernetes', column: 'Kubernetes', label: 'Kubernetes', core: true, pending: 'Defender CSPM: agentless Kubernetes discovery not enabled', connector: 'tobool(Offering.mdcContainersAgentlessDiscoveryK8s.enabled)' },
  { code: 'EntraPermissionsManagement', column: 'Permissions', label: 'Permissions (CIEM)', core: true, pending: 'Defender CSPM: permissions management (CIEM) not enabled', connector: '(isnotempty(tostring(Offering.ciem.ciemOidc)) or isnotempty(tostring(Offering.ciemDiscovery)))' },
  { code: 'ApiPosture', column: 'APIs', label: 'APIs (optional)', core: false, short: 'API posture', connector: null },
  { code: 'AgentlessServerlessPosture', column: 'Serverless', label: 'Serverless (optional)', core: false, short: 'serverless posture', connector: 'tobool(Offering.mdcServerlessPostureAgentless.enabled)' },
  { code: 'ServerlessContainers', column: 'ServerlessCont', label: 'Serverless cont. (optional)', core: false, short: 'serverless containers', connector: 'tobool(Offering.serverlessContainers.enabled)' },
];

// Features of the Defender for Databases offering on an AWS or GCP connector
export const DB_FEATURES = [
  { code: 'DatabasesDspm', pending: 'Defender for Databases: sensitive data discovery in databases not enabled', connector: 'tobool(Offering.databasesDspm.enabled)' },
  { code: 'ArcAutoProvisioning', pending: 'Defender for Databases: Azure Arc auto-provisioning (SQL on machines) not enabled', connector: 'tobool(Offering.arcAutoProvisioning.enabled)' },
  { code: 'Rds', pending: 'Defender for Databases: RDS instance protection not enabled', connector: 'tobool(Offering.rds.enabled)' },
];

// Pending items calculated per Azure plan or resource
export const AZURE_PENDING = [
  { code: 'ST_OnUploadMalwareScanning', pending: 'Defender for Storage: on-upload malware scanning disabled on the subscription' },
  { code: 'ST_SensitiveDataDiscovery', pending: 'Defender for Storage: sensitive data discovery disabled on the subscription' },
  { code: 'ST_CLASSIC', pending: 'Classic Defender for Storage: migrate to the new plan (malware scanning and sensitive data)' },
  { code: 'ST_ACC_DEF', pending: 'Defender for Storage disabled on accounts' },
  { code: 'ST_ACC_MALWARE', pending: 'On-upload malware scanning not enabled on accounts' },
  { code: 'ST_ACC_SDD', pending: 'Sensitive data discovery not enabled on accounts' },
  { code: 'COSMOS_ATP', pending: 'Defender protection disabled on Cosmos DB accounts' },
  { code: 'PARTIAL', pending: 'Defender reports partial coverage for this plan' },
];

export const PRIORITY = { plan: 1, feature: 2, optional: 3 };
export const PRIORITY_LABEL = { [PRIORITY.plan]: `${ICON.off} High`, [PRIORITY.feature]: `${ICON.partial} Medium`, [PRIORITY.optional]: `${ICON.opt} Low` };
export const ROW_LIMIT = 500;
export const TOP_RECOMMENDATIONS = 30;

const quoted = values => values.map(v => `'${v}'`).join(',');
const optionalCodes = CSPM_FEATURES.filter(f => !f.core).map(f => f.code);
export const coreCodes = CSPM_FEATURES.filter(f => f.core).map(f => f.code);
const databaseCodes = DB_FEATURES.map(f => f.code);

export const planWorkloads = WORKLOADS;
export const planList = WORKLOADS.map(w => `'${w.plan}'`).join(',');
export const planCase = `case(${WORKLOADS.map(w => `name =~ '${w.plan}','${w.id}'`).join(',')},'')`;
export const orderCase = field => `case(${WORKLOADS.map((w, i) => `${field} == '${w.id}',${i + 1}`).join(',')},99)`;
const productCase = `case(${WORKLOADS.map(w => `Workload == '${w.id}','${w.product}'`).join(',')},'')`;

export const assetCase = `case(
    t in ('microsoft.sql/servers','microsoft.sql/managedinstances'),'SQL',
    t in ('microsoft.sqlvirtualmachine/sqlvirtualmachines','microsoft.azurearcdata/sqlserverinstances'),'SQL on machines',
    t in ('microsoft.dbforpostgresql/servers','microsoft.dbforpostgresql/flexibleservers','microsoft.dbformysql/servers','microsoft.dbformysql/flexibleservers','microsoft.dbformariadb/servers'),'Open-source DBs',
    t == 'microsoft.documentdb/databaseaccounts','Cosmos DB',
    t == 'microsoft.storage/storageaccounts','Storage',
    t == 'microsoft.keyvault/vaults','Key Vault',
    '')`;

// array_concat of one code per feature whose value is false in the feature bag
const offArray = codes => `array_concat(${codes.map(c => `iff(tostring(Feat['${c}']) == 'false',pack_array('${c}'),dynamic([]))`).join(',')})`;

// Azure resources of these workloads, counted per subscription
const azureAssets = `resources
| extend t=tolower(type)
| extend Workload=${assetCase}
| where isnotempty(Workload)
| summarize Resources=count() by EnvKey=tolower(subscriptionId), Workload`;

// One row per AWS or GCP connector and workload. Offering present = plan enabled; missing = no plan. Feat keeps the state of each offering feature
const cspmFlags = `bag_pack(${CSPM_FEATURES.filter(f => f.connector).map(f => `'${f.code}',${f.connector}`).join(',')})`;
const databaseFlags = `bag_pack(${DB_FEATURES.map(f => `'${f.code}',${f.connector}`).join(',')})`;

const connectorRows = `resources
| where type =~ 'microsoft.security/securityconnectors'
| extend Env=tostring(properties.environmentName)
| where Env in~ ('AWS','GCP')
| extend Account=tostring(properties.hierarchyIdentifier), Offerings=iff(array_length(properties.offerings) > 0,properties.offerings,dynamic([{}]))
| mv-expand Offering=Offerings
| extend OT=tostring(Offering.offeringType)
| summarize Cspm=take_anyif(Offering,OT startswith 'DefenderCspm'), Db=take_anyif(Offering,OT startswith 'DefenderForDatabases') by EnvKey=tolower(id), Environment=name, Identifier=Account, Env
| extend Cloud=iff(Env =~ 'AWS','AWS','GCP')
| mv-expand Workload=pack_array('CSPM','Open-source DBs') to typeof(string)
| extend Offering=iff(Workload == 'CSPM',Cspm,Db)
| extend Present=isnotnull(Offering)
| extend Level=case(Present and Workload == 'CSPM','Defender CSPM',Present,'On',Workload == 'CSPM','Foundational','Off')
| extend Feat=case(Present and Workload == 'CSPM',${cspmFlags},Present,${databaseFlags},dynamic({}))
| project EnvKey, Cloud, Environment, Identifier, Workload, Level, BaseState=iff(Present,'${STATE.active}','${STATE.off}'), Feat`;

// A single securityresources read: plans with their extensions, per-account Defender for Storage settings and Cosmos DB account protection
const securityFacts = `securityresources
| where type in~ ('microsoft.security/pricings','microsoft.security/defenderforstoragesettings','microsoft.security/advancedthreatprotectionsettings')
| extend Fact=case(type =~ 'microsoft.security/pricings' and ${subscriptionPlan} and name in~ (${planList}),'plan',type =~ 'microsoft.security/defenderforstoragesettings','storage',type =~ 'microsoft.security/advancedthreatprotectionsettings' and tolower(id) contains '/providers/microsoft.documentdb/databaseaccounts/','cosmos','')
| where isnotempty(Fact)
| extend Workload=case(Fact == 'plan',${planCase},Fact == 'storage','Storage','Cosmos DB')
| extend Exts=iff(Fact == 'plan' and array_length(properties.extensions) > 0,properties.extensions,dynamic([{}]))
| mv-expand Ext=Exts
| extend ExtName=tostring(Ext.name), ExtOn=tolower(tostring(Ext.isEnabled)) == 'true'
| extend En=coalesce(tobool(properties.isEnabled),false), Mw=coalesce(tobool(properties.malwareScanning.onUpload.isEnabled),false), Sd=coalesce(tobool(properties.sensitiveDataDiscovery.isEnabled),false)
| summarize Tier=take_anyif(tostring(properties.pricingTier),Fact == 'plan'), SubPlan=take_anyif(tostring(properties.subPlan),Fact == 'plan'), Coverage=take_anyif(tostring(properties.resourcesCoverageStatus),Fact == 'plan'), Feat=make_bag_if(pack(ExtName,ExtOn),Fact == 'plan' and isnotempty(ExtName)), StDef=countif(Fact == 'storage' and not(En)), StMalware=countif(Fact == 'storage' and En and not(Mw)), StSdd=countif(Fact == 'storage' and En and not(Sd)), StPartial=countif(Fact == 'storage' and En and not(Mw and Sd)), StScanned=sumif(toreal(properties.malwareScanning.onUpload.scannedGBThisMonth),Fact == 'storage'), CosmosOff=countif(Fact == 'cosmos' and not(En)) by EnvKey=tolower(subscriptionId), Workload`;

const mergeStage = `| summarize Cloud=take_anyif(Cloud,isnotempty(Cloud)), Environment=take_anyif(Environment,isnotempty(Environment)), Identifier=take_anyif(Identifier,isnotempty(Identifier)), Level=take_anyif(Level,isnotempty(Level)), BaseState=take_anyif(BaseState,isnotempty(BaseState)), Resources=max(Resources), Tier=take_anyif(Tier,isnotempty(Tier)), SubPlan=take_anyif(SubPlan,isnotempty(SubPlan)), Coverage=take_anyif(Coverage,isnotempty(Coverage)), Feat=take_anyif(Feat,isnotnull(Feat)), StDef=max(StDef), StMalware=max(StMalware), StSdd=max(StSdd), StPartial=max(StPartial), StScanned=max(StScanned), CosmosOff=max(CosmosOff) by EnvKey, Workload
| join kind=leftouter (resourcecontainers
    | where type =~ 'microsoft.resources/subscriptions'
    | project subscriptionId, SubscriptionName=name) on $left.EnvKey == $right.subscriptionId`;

// Input: one row per environment and workload with the facts merged; output: state, level, protected resources, resources with pending features and unprotected ones
export const deriveStage = `| extend IsAzure=isempty(Cloud)
| extend Cloud=iff(IsAzure,'Azure',Cloud), Environment=coalesce(Environment,SubscriptionName,EnvKey), Identifier=coalesce(Identifier,EnvKey)
| extend Countable=IsAzure and Workload != 'CSPM'
| extend Level=iff(IsAzure,case(isempty(Tier),'n/a',Tier =~ 'Free',iff(Workload == 'CSPM','Foundational','Off'),Workload == 'CSPM','Defender CSPM',Workload == 'Storage' and SubPlan =~ 'DefenderForStorageV2','V2',Workload == 'Storage' and isnotempty(SubPlan),'Classic','On'),Level)
| extend PlanState=iff(IsAzure,case(isempty(Tier),'${STATE.unknown}',Tier =~ 'Free','${STATE.off}','${STATE.active}'),BaseState)
| extend OffCore=case(PlanState != '${STATE.active}',dynamic([]),Workload == 'CSPM',${offArray(coreCodes)},Workload == 'Storage' and IsAzure,array_concat(iff(tostring(Feat['OnUploadMalwareScanning']) == 'false',pack_array('ST_OnUploadMalwareScanning'),dynamic([])),iff(tostring(Feat['SensitiveDataDiscovery']) == 'false',pack_array('ST_SensitiveDataDiscovery'),dynamic([]))),Workload == 'Open-source DBs' and not(IsAzure),${offArray(databaseCodes)},dynamic([]))
| extend OffOpt=iff(PlanState == '${STATE.active}' and Workload == 'CSPM',${offArray(optionalCodes)},dynamic([]))
| extend ClassicStorage=Workload == 'Storage' and Level == 'Classic'
| extend PartialCov=PlanState == '${STATE.active}' and Coverage in~ ('PartiallyCovered','NotCovered')
| extend Total=iff(Countable,coalesce(Resources,tolong(0)),long(null))
| extend NoData=case(not(Countable),long(null),PlanState == '${STATE.unknown}',Total,tolong(0))
| extend Unprot=case(not(Countable),long(null),PlanState == '${STATE.unknown}',tolong(0),PlanState == '${STATE.off}',Total,Workload == 'Storage',min_of(coalesce(StDef,tolong(0)),Total),Workload == 'Cosmos DB',min_of(coalesce(CosmosOff,tolong(0)),Total),tolong(0))
| extend Partial=case(not(Countable),long(null),PlanState == '${STATE.active}' and Workload == 'Storage',min_of(coalesce(StPartial,tolong(0)),Total - Unprot),tolong(0))
| extend Prot=iff(Countable,Total - Unprot - Partial - NoData,long(null))
| extend State=case(PlanState != '${STATE.active}',PlanState,array_length(OffCore) > 0 or coalesce(Partial,tolong(0)) > 0 or coalesce(Unprot,tolong(0)) > 0 or ClassicStorage or PartialCov,'${STATE.partial}','${STATE.active}')
| extend Icon=case(State == '${STATE.active}','${ICON.active}',State == '${STATE.partial}','${ICON.partial}',State == '${STATE.off}','${ICON.off}','${ICON.unknown}')
| extend Cell=case(PlanState == '${STATE.unknown}' and Countable,strcat(Icon,' ',tostring(Total),' · n/a'),PlanState == '${STATE.unknown}',strcat(Icon,' n/a'),Countable,strcat(Icon,' ',tostring(Prot),'/',tostring(Total),' · ',Level),array_length(OffCore) > 0,strcat(Icon,' ',Level,' · ',tostring(array_length(OffCore)),' pending'),strcat(Icon,' ',Level))
| extend SortOrder=${orderCase('Workload')}, CloudOrder=case(Cloud == 'Azure',0,Cloud == 'AWS',1,2)
| project EnvKey, Cloud, Environment, Identifier, Workload, Level, State, Icon, Cell, Total, Prot, Partial, Unprot, NoData, OffCore, OffOpt, Feat, StDef, StMalware, StSdd, StScanned, CosmosOff, ClassicStorage, PartialCov, SortOrder, CloudOrder`;

// Facts per environment (Azure subscription, AWS account or GCP project) and workload
export const factsQuery = `${azureAssets}
| union (${connectorRows})
| union (${securityFacts})
${mergeStage}
${deriveStage}`;

const percentage = (protectedCount, total, noData) => `iff(isnull(${total}) or ${total} - ${noData} <= 0,real(null),bin(100.0 * ${protectedCount} / (${total} - ${noData}),1))`;
const cell = w => `${w.column}=iff(isempty(tostring(Plan['${w.id}'])),'${ICON.na}',tostring(Plan['${w.id}']))`;

const matrixQuery = `${factsQuery}
| summarize Plan=make_bag(pack(Workload,Cell)), Countables=countif(isnotnull(Total)), Resources=sum(Total), Protected=sum(Prot), WithPending=sum(Partial), Unprotected=sum(Unprot), NoData=coalesce(sum(NoData),tolong(0)) by Cloud, Environment, Identifier, CloudOrder
| extend Resources=iff(Countables == 0,long(null),coalesce(Resources,tolong(0))), Protected=iff(Countables == 0,long(null),coalesce(Protected,tolong(0))), WithPending=iff(Countables == 0,long(null),coalesce(WithPending,tolong(0))), Unprotected=iff(Countables == 0,long(null),coalesce(Unprotected,tolong(0)))
| extend Protection=${percentage('Protected', 'Resources', 'NoData')}
| order by CloudOrder asc, Cloud asc, Environment asc
| project Cloud, Environment, Resources, Protected, WithPending, Unprotected, Protection, ${WORKLOADS.map(cell).join(', ')}, Identifier`;

// Resource Graph does not keep row order after mv-expand: the item index pins the tile order
export const tilesTail = `| mv-expand with_itemindex=SortOrder Tiles
| order by SortOrder asc
| project Metric=tostring(Tiles.Metric), Value=toreal(Tiles.Value)`;

const kpiQuery = `${factsQuery}
| summarize Environments=dcount(EnvKey), FullyEnabled=countif(State == '${STATE.active}'), Pending=countif(State == '${STATE.partial}'), NoPlan=countif(State == '${STATE.off}'), Protected=coalesce(sum(Prot),tolong(0)), WithPending=coalesce(sum(Partial),tolong(0)), Unprotected=coalesce(sum(Unprot),tolong(0))
| extend Tiles=pack_array(pack('Metric','Environments evaluated','Value',Environments),pack('Metric','${ICON.active} Workloads with plan and all features','Value',FullyEnabled),pack('Metric','${ICON.partial} Workloads with pending features','Value',Pending),pack('Metric','${ICON.off} Workloads without a plan','Value',NoPlan),pack('Metric','${ICON.active} Protected Azure resources','Value',Protected),pack('Metric','${ICON.partial} Resources with pending features','Value',WithPending),pack('Metric','${ICON.off} Unprotected resources','Value',Unprotected))
${tilesTail}`;

export const SERIES = {
  Protected: { label: 'Protected', color: 'green' },
  WithPending: { label: 'With pending features', color: 'orange' },
  Unprotected: { label: 'Unprotected', color: 'redBright' },
  PlanNotPublished: { label: STATE.unknown, color: 'gray' },
};

const donutQuery = `${factsQuery}
| where isnotnull(Total)
| summarize Protected=sum(Prot), WithPending=sum(Partial), Unprotected=sum(Unprot), PlanNotPublished=sum(NoData)
| extend States=pack_array(pack('State','${SERIES.Protected.label}','Resources',Protected),pack('State','${SERIES.WithPending.label}','Resources',WithPending),pack('State','${SERIES.Unprotected.label}','Resources',Unprotected),pack('State','${SERIES.PlanNotPublished.label}','Resources',PlanNotPublished))
| mv-expand with_itemindex=SortOrder States
| where tostring(States.State) != '${SERIES.PlanNotPublished.label}' or tolong(States.Resources) > 0
| order by SortOrder asc
| project State=tostring(States.State), Resources=tolong(States.Resources)`;

const byWorkloadQuery = `${factsQuery}
| where isnotnull(Total)
| summarize Protected=sum(Prot), WithPending=sum(Partial), Unprotected=sum(Unprot), PlanNotPublished=sum(NoData) by Workload, SortOrder
| where Protected + WithPending + Unprotected + PlanNotPublished > 0
| order by SortOrder asc
| project Workload, Protected, WithPending, Unprotected, PlanNotPublished`;

const byEnvironmentQuery = `${factsQuery}
| where isnotnull(Total)
| summarize Protected=sum(Prot), WithPending=sum(Partial), Unprotected=sum(Unprot), PlanNotPublished=sum(NoData) by Environment
| where Protected + WithPending + Unprotected + PlanNotPublished > 0
| order by Unprotected desc, WithPending desc, Environment asc
| project Environment, Protected, WithPending, Unprotected, PlanNotPublished`;

// Pending activation: one row per environment, workload and pending item. PLAN = plan disabled; OPTIONAL groups the optional CSPM features into one row
const pendingTexts = [
  ...CSPM_FEATURES.filter(f => f.core).map(f => [f.code, f.pending]),
  ...DB_FEATURES.map(f => [f.code, f.pending]),
  ...AZURE_PENDING.map(f => [f.code, f.pending]),
];
const optionalLabels = `array_concat(${CSPM_FEATURES.filter(f => !f.core).map(f => `iff(tostring(Feat['${f.code}']) == 'false',pack_array('${f.short}'),dynamic([]))`).join(',')})`;
const pendingCase = `case(
    Pend == 'PLAN',case(Workload == 'CSPM',iff(Cloud == 'Azure','Defender CSPM not enabled: Foundational only (no sensitive data, attack paths or agentless scanning)','Defender CSPM not enabled on the connector: Foundational only'),Cloud == 'Azure',strcat(Product,' is not enabled'),'Defender for Databases not enabled on the connector'),
    Pend == 'OPTIONAL',strcat('Defender CSPM (optional): ',tostring(array_length(OffOpt)),iff(array_length(OffOpt) == 1,' feature not enabled: ',' features not enabled: '),strcat_array(${optionalLabels},', ')),
    ${pendingTexts.map(([code, label]) => `Pend == '${code}','${label}'`).join(',\n    ')},
    Pend)`;

const howCase = `case(
    Pend == 'PLAN',iff(Cloud == 'Azure','Environment settings > subscription > Defender plans','Environment settings > connector > Settings'),
    Pend in ('OPTIONAL',${quoted(coreCodes)}),iff(Cloud == 'Azure','Environment settings > subscription > Defender CSPM > Settings','Environment settings > connector > Defender CSPM > Settings'),
    Pend in (${quoted(databaseCodes)}),'Environment settings > connector > Defender for Databases > Settings',
    Pend in ('ST_OnUploadMalwareScanning','ST_SensitiveDataDiscovery','ST_CLASSIC'),'Environment settings > subscription > Defender plans > Storage > Settings',
    Pend startswith 'ST_ACC','Storage account > Microsoft Defender for Cloud',
    Pend == 'COSMOS_ATP','Cosmos DB account > Microsoft Defender for Cloud',
    'Environment settings > subscription > Defender plans')`;

// Shared pending logic: applied to the fact rows and also to the synthetic test rows
const activeStates = `('${STATE.active}','${STATE.partial}')`;
export const pendingTail = `| extend Items=array_concat(iff(State == '${STATE.off}',pack_array('PLAN'),dynamic([])),OffCore,iff(array_length(OffOpt) > 0,pack_array('OPTIONAL'),dynamic([])),iff(State in ${activeStates} and coalesce(StDef,tolong(0)) > 0,pack_array('ST_ACC_DEF'),dynamic([])),iff(State in ${activeStates} and coalesce(StMalware,tolong(0)) > 0,pack_array('ST_ACC_MALWARE'),dynamic([])),iff(State in ${activeStates} and coalesce(StSdd,tolong(0)) > 0,pack_array('ST_ACC_SDD'),dynamic([])),iff(State in ${activeStates} and coalesce(CosmosOff,tolong(0)) > 0,pack_array('COSMOS_ATP'),dynamic([])),iff(ClassicStorage,pack_array('ST_CLASSIC'),dynamic([])),iff(PartialCov,pack_array('PARTIAL'),dynamic([])))
| mv-expand Pend=Items to typeof(string)
| where isnotempty(Pend)
| extend Product=${productCase}
| extend Priority=case(Pend == 'PLAN',${PRIORITY.plan},Pend == 'OPTIONAL',${PRIORITY.optional},${PRIORITY.feature})
| extend PriorityIcon=case(Priority == ${PRIORITY.plan},'${PRIORITY_LABEL[PRIORITY.plan]}',Priority == ${PRIORITY.feature},'${PRIORITY_LABEL[PRIORITY.feature]}','${PRIORITY_LABEL[PRIORITY.optional]}')
| extend Affected=case(Pend == 'ST_ACC_DEF',StDef,Pend == 'ST_ACC_MALWARE',StMalware,Pend == 'ST_ACC_SDD',StSdd,Pend == 'COSMOS_ATP',CosmosOff,tolong(1))
| extend Scope=case(Pend startswith 'ST_ACC' or Pend == 'COSMOS_ATP',strcat(tostring(Affected),' of ',tostring(Total),' accounts'),Cloud == 'Azure','Whole subscription','Whole connector')
| extend PendingItem=${pendingCase}
| extend HowTo=${howCase}`;

export const pendingStage = `${factsQuery}
${pendingTail}`;

const pendingChartQuery = `${pendingStage}
| summarize High=countif(Priority == ${PRIORITY.plan}), Medium=countif(Priority == ${PRIORITY.feature}), Low=countif(Priority == ${PRIORITY.optional}) by Workload, SortOrder
| order by SortOrder asc
| project Workload, High, Medium, Low`;

const pendingQuery = `${pendingStage}
| order by Priority asc, CloudOrder asc, Environment asc, SortOrder asc, PendingItem asc
| take ${ROW_LIMIT}
| project Priority=PriorityIcon, Cloud, Environment, Workload, PendingItem, Scope, HowTo`;

// Defender CSPM: state of each feature per environment (✅ On, ❌ Off for a key feature, ⚪ Off for an optional feature, ➖ not applicable)
const featureCell = f => `${f.column}=iff(Level != 'Defender CSPM' or isempty(tostring(Feat['${f.code}'])),'${ICON.na}',iff(tostring(Feat['${f.code}']) == 'true','${ICON.active} On','${f.core ? ICON.off : ICON.opt} Off'))`;

export const featureCells = CSPM_FEATURES.map(featureCell).join(', ');

const cspmFeaturesQuery = `${factsQuery}
| where Workload == 'CSPM'
| extend ${featureCells}
| order by CloudOrder asc, Cloud asc, Environment asc
| project Cloud, Environment, Plan=Cell, ${CSPM_FEATURES.map(f => f.column).join(', ')}, Identifier`;

// Defender for Storage: one row per account with its effective configuration
const storageAccounts = `securityresources
| where type =~ 'microsoft.security/defenderforstoragesettings'
| extend Account=extract('(?i)/storageaccounts/([^/]+)/providers/',1,id), ResourceGroupName=extract('(?i)/resourcegroups/([^/]+)/',1,id), ResourceId=extract('(?i)^(.*)/providers/microsoft.security/',1,id)
| extend Def=coalesce(tobool(properties.isEnabled),false), Mw=coalesce(tobool(properties.malwareScanning.onUpload.isEnabled),false), Sd=coalesce(tobool(properties.sensitiveDataDiscovery.isEnabled),false), AccountOverride=coalesce(tobool(properties.overrideSubscriptionLevelSettings),false)
| extend Scanned=toreal(properties.malwareScanning.onUpload.scannedGBThisMonth), Limit=toreal(properties.malwareScanning.onUpload.capGBPerMonth)
| extend Config=case(not(Def),'Disabled',Mw and Sd,'Complete',Sd,'NoMalware',Mw,'NoSensitiveData','NoBoth')`;

const storageNames = `| join kind=leftouter (resourcecontainers
    | where type =~ 'microsoft.resources/subscriptions'
    | project subscriptionId, Subscription=name) on subscriptionId
| extend Subscription=coalesce(Subscription,subscriptionId)`;

const storageKpiQuery = `${storageAccounts}
| summarize Accounts=count(), FullyEnabled=countif(Config == 'Complete'), Pending=countif(Def and Config != 'Complete'), DisabledCount=countif(not(Def)), Scanned=coalesce(sum(Scanned),0.0)
| extend Tiles=pack_array(pack('Metric','Accounts with Defender settings','Value',Accounts),pack('Metric','${ICON.active} Defender fully on (malware and sensitive data)','Value',FullyEnabled),pack('Metric','${ICON.partial} With pending features','Value',Pending),pack('Metric','${ICON.off} Defender disabled','Value',DisabledCount),pack('Metric','GB scanned this month (malware)','Value',round(Scanned,1)))
${tilesTail}`;

export const STORAGE_SERIES = {
  Complete: { label: 'Defender fully on', color: 'green' },
  NoMalware: { label: 'No malware scanning', color: 'orange' },
  NoSensitiveData: { label: 'No sensitive data discovery', color: 'yellow' },
  NoBoth: { label: 'No malware or sensitive data', color: 'red' },
  Disabled: { label: 'Defender disabled', color: 'redBright' },
};

const storageChartQuery = `${storageAccounts}
${storageNames}
| summarize Complete=countif(Config == 'Complete'), NoMalware=countif(Config == 'NoMalware'), NoSensitiveData=countif(Config == 'NoSensitiveData'), NoBoth=countif(Config == 'NoBoth'), Disabled=countif(Config == 'Disabled') by Subscription
| extend Pending=NoMalware + NoSensitiveData + NoBoth + Disabled
| order by Pending desc, Subscription asc
| project Subscription, Complete, NoMalware, NoSensitiveData, NoBoth, Disabled`;

const storageDetailQuery = `${storageAccounts}
${storageNames}
| where Config != 'Complete'
| extend SortOrder=case(Config == 'Disabled',0,Config == 'NoBoth',1,Config == 'NoMalware',2,3)
| extend State=case(Config == 'Disabled','${ICON.off} Defender disabled',Config == 'NoBoth','${ICON.partial} No malware or sensitive data',Config == 'NoMalware','${ICON.partial} No malware scanning','${ICON.partial} No sensitive data discovery')
| order by SortOrder asc, Subscription asc, Account asc
| take ${ROW_LIMIT}
| project State, Account, Subscription, ResourceGroupName, Malware=iff(Mw,'${ICON.active} On','${ICON.off} Off'), SensitiveData=iff(Sd,'${ICON.active} On','${ICON.off} Off'), AccountOverride=iff(AccountOverride,'Yes','No'), LimitGB=iff(Limit > 0,Limit,real(null)), ScannedGB=iff(Mw,Scanned,real(null)), ResourceId`;

// Attack paths whose target is one of these workloads (they only exist with Defender CSPM)
const attackPathsBase = `securityresources
| where type =~ 'microsoft.security/attackpaths'
| extend Risk=tostring(properties.riskLevel), TT=tolower(tostring(properties.target.entityType)), PathName=tostring(properties.displayName), Target=tostring(properties.target.entityName), EntryPoint=tostring(properties.entryPoint.entityName), DataSource=tostring(properties.target.dataSource)
| extend Workload=case(TT contains 'keyvault','Key Vault',TT contains 'sql' or TT contains 'documentdb' or TT contains 'cosmos' or TT contains 'dbfor' or TT contains 'rds' or TT contains 'postgres' or TT contains 'mysql','Databases',TT contains 'storage' or TT contains 'blobcontainer' or TT contains 'bucket','Storage','')
| where isnotempty(Workload)`;

export const RISK_SERIES = {
  Critical: { label: 'Critical', color: 'red' },
  High: { label: 'High', color: 'redBright' },
  Medium: { label: 'Medium', color: 'orange' },
  Low: { label: 'Low', color: 'yellow' },
};

const attackChartQuery = `${attackPathsBase}
| summarize Critical=countif(Risk =~ 'Critical'), High=countif(Risk =~ 'High'), Medium=countif(Risk =~ 'Medium'), Low=countif(Risk =~ 'Low') by Workload
| order by Critical + High + Medium + Low desc, Workload asc
| project Workload, Critical, High, Medium, Low`;

const attackListQuery = `${attackPathsBase}
| join kind=leftouter (resourcecontainers
    | where type =~ 'microsoft.resources/subscriptions'
    | project subscriptionId, Subscription=name) on subscriptionId
| extend SortOrder=case(Risk =~ 'Critical',1,Risk =~ 'High',2,Risk =~ 'Medium',3,4)
| order by SortOrder asc, Workload asc, PathName asc, Target asc
| take ${ROW_LIMIT}
| project Risk, Workload, AttackPath=PathName, Target, TargetType=TT, EntryPoint, Origin=DataSource, Subscription=coalesce(Subscription,subscriptionId)`;

// Open recommendations (Unhealthy resource-recommendation assessments) for Azure resources of these workloads
const assessmentsBase = `securityresources
| where type =~ 'microsoft.security/assessments'
| where tostring(properties.status.code) =~ 'Unhealthy'
| extend rid=tolower(tostring(properties.resourceDetails.Id))
| extend Workload=case(rid contains '/providers/microsoft.storage/storageaccounts/','Storage',rid contains '/providers/microsoft.keyvault/vaults/','Key Vault',rid contains '/providers/microsoft.sql/','SQL',rid contains '/providers/microsoft.sqlvirtualmachine/','SQL on machines',rid contains '/providers/microsoft.documentdb/','Cosmos DB',rid matches regex '/providers/microsoft.db(forpostgresql|formysql|formariadb)/','Open-source DBs','')
| where isnotempty(Workload)
| extend Severity=tostring(properties.metadata.severity), Recommendation=tostring(properties.displayName)`;

export const SEVERITY_SERIES = {
  High: { label: 'High', color: 'redBright' },
  Medium: { label: 'Medium', color: 'orange' },
  Low: { label: 'Low', color: 'yellow' },
};

const recommendationsChartQuery = `${assessmentsBase}
| summarize High=countif(Severity =~ 'High'), Medium=countif(Severity =~ 'Medium'), Low=countif(Severity =~ 'Low') by Workload
| extend SortOrder=${orderCase('Workload')}
| order by SortOrder asc
| project Workload, High, Medium, Low`;

const recommendationsTopQuery = `${assessmentsBase}
| summarize Resources=dcount(rid), Subscriptions=dcount(subscriptionId) by Recommendation, Severity, Workload
| extend SortOrder=case(Severity =~ 'High',1,Severity =~ 'Medium',2,3)
| order by SortOrder asc, Resources desc, Recommendation asc
| take ${TOP_RECOMMENDATIONS}
| project Severity, Workload, Recommendation, Resources, Subscriptions`;

// Open alerts for these workloads; the workload is inferred from the product component and the alert type prefix
const alertsQuery = `securityresources
| where type =~ 'microsoft.security/locations/alerts'
| extend State=tostring(properties.Status), Severity=tostring(properties.Severity), Component=tostring(properties.ProductComponentName), AlertType=tostring(properties.AlertType), Alert=tostring(properties.AlertDisplayName), StartTime=todatetime(properties.StartTimeUtc)
| where State in~ ('Active','InProgress')
| extend Workload=case(Component =~ 'Storage' or AlertType startswith 'Storage','Storage',Component matches regex '(?i)key ?vault' or AlertType startswith 'KV_' or AlertType startswith 'KeyVault','Key Vault',Component matches regex '(?i)(sql|cosmos|postgre|mysql|maria|database)' or AlertType startswith 'SQL' or AlertType startswith 'CosmosDB' or AlertType startswith 'PostgreSQL' or AlertType startswith 'MySQL' or AlertType startswith 'MariaDB','Databases','')
| where isnotempty(Workload)
| summarize Alerts=count(), LastSeen=max(StartTime) by Workload, Alert, Severity
| extend SortOrder=case(Severity =~ 'High',1,Severity =~ 'Medium',2,Severity =~ 'Low',3,4)
| order by SortOrder asc, Alerts desc, Alert asc
| take ${ROW_LIMIT}
| project Severity, Workload, Alert, Alerts, LastAlert=format_datetime(LastSeen,'yyyy-MM-dd HH:mm')`;

export const countThresholds = {
  thresholdsOptions: 'colors',
  thresholdsGrid: [
    { operator: '>', thresholdValue: '0', representation: 'redBright', text: '{0}{1}' },
    { operator: 'Default', thresholdValue: null, representation: 'green', text: '{0}{1}' },
  ],
};

const pendingCountThresholds = {
  thresholdsOptions: 'colors',
  thresholdsGrid: [
    { operator: '>', thresholdValue: '0', representation: 'orange', text: '{0}{1}' },
    { operator: 'Default', thresholdValue: null, representation: 'green', text: '{0}{1}' },
  ],
};

export const featureThresholds = {
  thresholdsOptions: 'colors',
  thresholdsGrid: [
    { operator: 'startsWith', thresholdValue: ICON.active, representation: 'green', text: '{0}{1}' },
    { operator: 'startsWith', thresholdValue: ICON.off, representation: 'redBright', text: '{0}{1}' },
    { operator: 'startsWith', thresholdValue: ICON.opt, representation: 'gray', text: '{0}{1}' },
    { operator: 'startsWith', thresholdValue: ICON.na, representation: 'gray', text: '{0}{1}' },
    { operator: 'Default', thresholdValue: null, representation: 'gray', text: '{0}{1}' },
  ],
};

export const priorityThresholds = {
  thresholdsOptions: 'colors',
  thresholdsGrid: [
    { operator: 'startsWith', thresholdValue: ICON.off, representation: 'redBright', text: '{0}{1}' },
    { operator: 'startsWith', thresholdValue: ICON.partial, representation: 'orange', text: '{0}{1}' },
    { operator: 'Default', thresholdValue: null, representation: 'gray', text: '{0}{1}' },
  ],
};

const severityThresholds = {
  thresholdsOptions: 'colors',
  thresholdsGrid: [
    { operator: '==', thresholdValue: 'Critical', representation: 'red', text: '{0}{1}' },
    { operator: '==', thresholdValue: 'High', representation: 'redBright', text: '{0}{1}' },
    { operator: '==', thresholdValue: 'Medium', representation: 'orange', text: '{0}{1}' },
    { operator: '==', thresholdValue: 'Low', representation: 'yellow', text: '{0}{1}' },
    { operator: '==', thresholdValue: 'Informational', representation: 'lightBlue', text: '{0}{1}' },
    { operator: 'Default', thresholdValue: null, representation: 'gray', text: '{0}{1}' },
  ],
};

const percentBar = width => ({ formatter: 4, formatOptions: { min: 0, max: 100, palette: 'redGreen', customColumnWidthSetting: width }, numberFormat: { unit: 1, options: { style: 'decimal', maximumFractionDigits: 0 } } });
const stacked = (xAxis, series) => ({ chartSettings: { xAxis, yAxis: Object.keys(series), showLegend: true, seriesLabelSettings: Object.entries(series).map(([seriesName, v]) => ({ seriesName, ...v })) } });

export const TABS = [
  ['overview', 'Overview'],
  ['pending', 'To enable'],
  ['storage', 'Storage'],
  ['cspm', 'CSPM and attack paths'],
  ['recommendations', 'Recommendations and alerts'],
];

export const queryDefinitions = [
  { name: 'kpis', tab: 'overview', title: 'Summary', query: kpiQuery, visualization: 'tiles', tileSettings },
  {
    name: 'matrix', tab: 'overview', title: 'Workloads per environment: protected / total resources and plan level', query: matrixQuery, visualization: 'table',
    gridSettings: {
      filter: true,
      formatters: [
        { columnMatch: 'Cloud', formatter: 1, formatOptions: { customColumnWidthSetting: '13ch' } },
        { columnMatch: 'Environment', formatter: 1, formatOptions: { customColumnWidthSetting: '30ch' } },
        { columnMatch: 'WithPending', formatter: 18, formatOptions: { ...pendingCountThresholds, customColumnWidthSetting: '13ch' } },
        { columnMatch: 'Unprotected', formatter: 18, formatOptions: { ...countThresholds, customColumnWidthSetting: '11ch' } },
        { columnMatch: 'Protection', ...percentBar('16ch') },
        ...WORKLOADS.map(w => ({ columnMatch: w.column, formatter: 18, formatOptions: { ...stateThresholds, customColumnWidthSetting: w.id === 'CSPM' ? '24ch' : '17ch' } })),
        { columnMatch: 'Identifier', formatter: 1, formatOptions: { customColumnWidthSetting: '38ch' } },
      ],
      labelSettings: [
        { columnId: 'Cloud', label: 'Cloud / platform' },
        { columnId: 'WithPending', label: 'With pending features' },
        { columnId: 'Unprotected', label: 'Unprotected' },
        { columnId: 'Protection', label: '% protected' },
        ...WORKLOADS.map(w => ({ columnId: w.column, label: w.label })),
      ],
    },
  },
  {
    name: 'donut', tab: 'overview', title: 'Azure resources by protection state', query: donutQuery, visualization: 'piechart', customWidth: '35',
    chartSettings: { showLegend: true, seriesLabelSettings: Object.values(SERIES).map(({ label, color }) => ({ seriesName: label, color })) },
  },
  {
    name: 'by-workload', tab: 'overview', title: 'Resources per workload: protected, pending features and unprotected', query: byWorkloadQuery, visualization: 'barchart', customWidth: '65',
    ...stacked('Workload', SERIES),
  },
  {
    name: 'by-environment', tab: 'overview', title: 'Resources per subscription: where the pending stuff is', query: byEnvironmentQuery, visualization: 'barchart',
    ...stacked('Environment', SERIES),
  },
  {
    name: 'pending-chart', tab: 'pending', title: 'Pending items per workload (count)', query: pendingChartQuery, visualization: 'barchart', customWidth: '40',
    ...stacked('Workload', {
      High: { label: 'Plan disabled', color: 'redBright' },
      Medium: { label: 'Feature or resources pending', color: 'orange' },
      Low: { label: 'Optional', color: 'gray' },
    }),
  },
  {
    name: 'pending', tab: 'pending', title: 'What to enable or review (most important first)', query: pendingQuery, visualization: 'table', customWidth: '60',
    noDataMessage: `${ICON.active} Nothing left to enable on these workloads according to Defender. This does not check agents or sensors.`,
    gridSettings: {
      filter: true,
      formatters: [
        { columnMatch: 'Priority', formatter: 18, formatOptions: { ...priorityThresholds, customColumnWidthSetting: '12ch' } },
        { columnMatch: 'Cloud', formatter: 1, formatOptions: { customColumnWidthSetting: '10ch' } },
        { columnMatch: 'Environment', formatter: 1, formatOptions: { customColumnWidthSetting: '24ch' } },
        { columnMatch: 'Workload', formatter: 1, formatOptions: { customColumnWidthSetting: '18ch' } },
        { columnMatch: 'PendingItem', formatter: 1, formatOptions: { customColumnWidthSetting: '72ch' } },
        { columnMatch: 'Scope', formatter: 1, formatOptions: { customColumnWidthSetting: '22ch' } },
        { columnMatch: 'HowTo', formatter: 1, formatOptions: { customColumnWidthSetting: '62ch' } },
      ],
      labelSettings: [{ columnId: 'HowTo', label: 'Where to enable it' }],
    },
  },
  { name: 'storage-kpis', tab: 'storage', title: 'Defender for Storage per account', query: storageKpiQuery, visualization: 'tiles', tileSettings },
  {
    name: 'storage-chart', tab: 'storage', title: 'Storage accounts by Defender configuration and subscription', query: storageChartQuery, visualization: 'barchart',
    noDataMessage: 'Defender does not publish per-account Storage settings in the selected scope (classic plan or no plan).',
    ...stacked('Subscription', STORAGE_SERIES),
  },
  {
    name: 'storage-detail', tab: 'storage', title: 'Storage accounts with incomplete Defender', query: storageDetailQuery, visualization: 'table',
    noDataMessage: `${ICON.active} Every account with published settings has Defender for Storage fully on.`,
    gridSettings: {
      filter: true,
      formatters: [
        { columnMatch: 'State', formatter: 18, formatOptions: { ...stateThresholds, customColumnWidthSetting: '34ch' } },
        { columnMatch: 'Account', formatter: 1, formatOptions: { customColumnWidthSetting: '28ch' } },
        { columnMatch: 'Subscription', formatter: 1, formatOptions: { customColumnWidthSetting: '22ch' } },
        { columnMatch: 'ResourceGroupName', formatter: 1, formatOptions: { customColumnWidthSetting: '30ch' } },
        { columnMatch: 'Malware', formatter: 18, formatOptions: { ...stateThresholds, customColumnWidthSetting: '11ch' } },
        { columnMatch: 'SensitiveData', formatter: 18, formatOptions: { ...stateThresholds, customColumnWidthSetting: '13ch' } },
        { columnMatch: 'ResourceId', formatter: 1, formatOptions: { customColumnWidthSetting: '60ch' } },
      ],
      labelSettings: [
        { columnId: 'Subscription', label: 'Subscription' },
        { columnId: 'Malware', label: 'Malware scanning' },
        { columnId: 'SensitiveData', label: 'Sensitive data' },
        { columnId: 'AccountOverride', label: 'Account-level override' },
        { columnId: 'LimitGB', label: 'Cap GB/month' },
        { columnId: 'ScannedGB', label: 'GB scanned (month)' },
      ],
    },
  },
  {
    name: 'cspm-features', tab: 'cspm', title: 'Defender CSPM: enabled features per environment', query: cspmFeaturesQuery, visualization: 'table',
    gridSettings: {
      filter: true,
      formatters: [
        { columnMatch: 'Cloud', formatter: 1, formatOptions: { customColumnWidthSetting: '10ch' } },
        { columnMatch: 'Environment', formatter: 1, formatOptions: { customColumnWidthSetting: '28ch' } },
        { columnMatch: 'Plan', formatter: 18, formatOptions: { ...stateThresholds, customColumnWidthSetting: '24ch' } },
        ...CSPM_FEATURES.map(f => ({ columnMatch: f.column, formatter: 18, formatOptions: { ...featureThresholds, customColumnWidthSetting: '15ch' } })),
        { columnMatch: 'Identifier', formatter: 1, formatOptions: { customColumnWidthSetting: '38ch' } },
      ],
      labelSettings: [
        { columnId: 'Cloud', label: 'Cloud / platform' },
        ...CSPM_FEATURES.map(f => ({ columnId: f.column, label: f.label })),
      ],
    },
  },
  {
    name: 'attack-chart', tab: 'cspm', title: 'Attack paths to these workloads, by risk', query: attackChartQuery, visualization: 'barchart', customWidth: '35',
    noDataMessage: 'No attack paths to Storage, Key Vault or databases. They are only generated with Defender CSPM enabled.',
    ...stacked('Workload', RISK_SERIES),
  },
  {
    name: 'attack-list', tab: 'cspm', title: 'Attack paths whose target is Storage, Key Vault or a database', query: attackListQuery, visualization: 'table', customWidth: '65',
    noDataMessage: 'No attack paths to Storage, Key Vault or databases. They are only generated with Defender CSPM enabled.',
    gridSettings: {
      filter: true,
      formatters: [
        { columnMatch: 'Risk', formatter: 18, formatOptions: { ...severityThresholds, customColumnWidthSetting: '11ch' } },
        { columnMatch: 'AttackPath', formatter: 1, formatOptions: { customColumnWidthSetting: '70ch' } },
        { columnMatch: 'Target', formatter: 1, formatOptions: { customColumnWidthSetting: '26ch' } },
        { columnMatch: 'TargetType', formatter: 1, formatOptions: { customColumnWidthSetting: '30ch' } },
        { columnMatch: 'EntryPoint', formatter: 1, formatOptions: { customColumnWidthSetting: '26ch' } },
      ],
      labelSettings: [
        { columnId: 'AttackPath', label: 'Attack path' },
        { columnId: 'TargetType', label: 'Target type' },
        { columnId: 'EntryPoint', label: 'Entry point' },
        { columnId: 'Subscription', label: 'Subscription' },
      ],
    },
  },
  {
    name: 'recommendations-chart', tab: 'recommendations', title: 'Open recommendations per workload and severity (resource-recommendation)', query: recommendationsChartQuery, visualization: 'barchart', customWidth: '40',
    noDataMessage: `${ICON.active} No open recommendations on these Azure workloads.`,
    ...stacked('Workload', SEVERITY_SERIES),
  },
  {
    name: 'recommendations-top', tab: 'recommendations', title: `Top ${TOP_RECOMMENDATIONS} open recommendations`, query: recommendationsTopQuery, visualization: 'table', customWidth: '60',
    noDataMessage: `${ICON.active} No open recommendations on these Azure workloads.`,
    gridSettings: {
      filter: true,
      formatters: [
        { columnMatch: 'Severity', formatter: 18, formatOptions: { ...severityThresholds, customColumnWidthSetting: '11ch' } },
        { columnMatch: 'Workload', formatter: 1, formatOptions: { customColumnWidthSetting: '17ch' } },
        { columnMatch: 'Recommendation', formatter: 1, formatOptions: { customColumnWidthSetting: '80ch' } },
      ],
      labelSettings: [
        { columnId: 'Recommendation', label: 'Recommendation' },
        { columnId: 'Resources', label: 'Affected resources' },
        { columnId: 'Subscriptions', label: 'Subscriptions' },
      ],
    },
  },
  {
    name: 'alerts', tab: 'recommendations', title: 'Open alerts on these workloads', query: alertsQuery, visualization: 'table',
    noDataMessage: `${ICON.active} No open Storage, Key Vault or database alerts. No rows does not mean no attacks: check the scope and that Defender publishes the alerts to Resource Graph.`,
    gridSettings: {
      filter: true,
      formatters: [
        { columnMatch: 'Severity', formatter: 18, formatOptions: { ...severityThresholds, customColumnWidthSetting: '12ch' } },
        { columnMatch: 'Workload', formatter: 1, formatOptions: { customColumnWidthSetting: '16ch' } },
        { columnMatch: 'Alert', formatter: 1, formatOptions: { customColumnWidthSetting: '80ch' } },
        { columnMatch: 'Alerts', formatter: 18, formatOptions: { ...countThresholds, customColumnWidthSetting: '9ch' } },
      ],
      labelSettings: [{ columnId: 'LastAlert', label: 'Last alert (UTC)' }],
    },
  },
];

const header = `# Defender for Cloud | CSPM, databases, Storage and Key Vault
### Coverage, features still to enable and risk for your data workloads (Azure, AWS and GCP)
Five tabs: **Overview** (workloads per environment and protected resources), **To enable** (what's missing and where to turn it on), **Storage** (Defender for Storage account by account), **CSPM and attack paths** and **Recommendations and alerts**. Each matrix cell shows **protected / total resources** and the **plan level**.

| Icon | Meaning |
|---|---|
| ${ICON.active} | Plan enabled with all its features and every resource in scope (**On**, **V2** = new Defender for Storage, **Defender CSPM** = paid plan) |
| ${ICON.partial} | Plan enabled, but with **features or resources pending**: extensions not enabled, incomplete Storage accounts, or Defender reports partial coverage |
| ${ICON.off} | **No plan** (for CSPM, **Foundational** = without the paid plan) or, in the features view, a key feature turned off |
| ${ICON.opt} | Optional feature turned off (APIs, serverless): doesn't change the plan state |
| ${ICON.na} | Does not apply to that kind of environment |
| ${ICON.unknown} | Plan not published for that subscription |`;

const tabIntro = {
  overview: '## Overview\nState of each workload per Azure subscription, AWS account and GCP project. Resources are counted in Azure; for AWS and GCP you get the connector plan level.',
  pending: '## To enable\nOne row per disabled plan, feature not enabled or group of pending resources, sorted from most to least important. **High** = plan disabled; **Medium** = key feature or uncovered resources; **Low** = optional feature.',
  storage: '## Defender for Storage\nEffective state of each account from Microsoft.Security/defenderForStorageSettings: Defender on, on-upload malware scanning and sensitive data discovery. If the plan is on at subscription level but an account does not inherit the features, it shows up here.',
  cspm: '## Defender CSPM and attack paths\nDefender CSPM features per environment, and attack paths that end in Storage, Key Vault or databases (they only exist with Defender CSPM enabled).',
  recommendations: '## Recommendations and alerts\nOpen work on the resources of these workloads: open Defender for Cloud recommendations and active security alerts.',
};

const notes = `## How to read it
- **What counts as a resource**: Azure: SQL servers and managed instances, SQL on machines (VMs and Arc-enabled SQL Server), PostgreSQL, MySQL and MariaDB, Cosmos DB accounts, Storage accounts and Key Vaults. AWS and GCP: only the connector plan level is shown (Defender CSPM and Defender for Databases); in the OSS DBs column the connector offering shows up with its level.
- **Protected** = resource inside the scope of an enabled plan and not excluded. **Storage**: an account counts as protected when Defender is on with on-upload malware scanning and sensitive data discovery; other accounts with Defender on are *pending features* and the disabled ones are *unprotected*. **Cosmos DB**: accounts with protection turned off at resource level are subtracted. SQL, SQL on machines, OSS DBs and Key Vault are evaluated only by the subscription plan. Agents, SQL extensions and sensors are not checked.
- **Features**: Defender CSPM (sensitive data, agentless scanning, container registries, Kubernetes, permissions) and Defender for Storage (malware and sensitive data) are read from the plan extensions. For AWS and GCP they come from the connector offering. APIs and serverless are optional and don't change the state.
- **Storage**: if Defender doesn't publish the settings for an account, it counts as covered by the plan. With the classic plan there's no per-account evaluation.
- **Attack paths and recommendations**: open resource-recommendation assessments (Unhealthy) and attack paths whose target is one of these workloads. Attack paths only exist with Defender CSPM. Recommendations are Azure resources only.
- **Alerts**: open ones (active or in progress) for Storage, Key Vault and databases; the workload is inferred from the alert component and type.
- **Limits**: current snapshot (no history), and only what your account can see. Connectors show up when their host subscription is selected. Lists show at most ${ROW_LIMIT} rows. GitHub, Azure DevOps, Docker Hub and JFrog are not included. An empty cell or ${ICON.unknown} does not mean protected.`;

export const parameters = {
  type: 9, name: 'parameters',
  content: {
    version: 'KqlParameterItem/1.0', style: 'above',
    parameters: [
      ...subscriptionsParameter.content.parameters,
      { id: 'tab', version: 'KqlParameterItem/1.0', name: 'Tab', type: 1, isHiddenWhenLocked: true, value: TABS[0][0] },
    ],
  },
};

// panel() copies the remaining properties into the item content, so the tab is stripped first
const withoutTab = ({ tab, ...definition }) => definition;

export function buildWorkbook() {
  const byTab = tab => queryDefinitions.filter(d => d.tab === tab).map(d => panel(withoutTab(d)));
  return {
    version: 'Notebook/1.0',
    items: [
      text('header', header),
      parameters,
      {
        type: 11, name: 'tabs',
        content: {
          version: 'LinkItem/1.0', style: 'tabs',
          links: TABS.map(([value, label]) => ({ id: `tab-${value}`, cellValue: 'Tab', linkTarget: 'parameter', linkLabel: label, subTarget: value, style: 'link' })),
        },
      },
      ...TABS.map(([tab]) => ({
        type: 12, name: `group-${tab}`,
        conditionalVisibility: { parameterName: 'Tab', comparison: 'isEqualTo', value: tab },
        content: { version: 'NotebookGroup/1.0', groupType: 'editable', items: [text(`${tab}-intro`, tabIntro[tab]), ...byTab(tab)] },
      })),
      text('notes', notes),
    ],
    isLocked: true,
    fallbackResourceIds: ['Azure Security Center'],
  };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const serialized = `${JSON.stringify(buildWorkbook(), null, 2)}\n`;
  for (const extension of ['workbook', 'json']) {
    writeFileSync(join(directory, `DefenderForCloud-DataWorkloads.${extension}`), serialized);
  }
  console.log(`Generated data workloads workbook: ${queryDefinitions.length} ARG panels, ${TABS.length} tabs.`);
}
