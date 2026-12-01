import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';

const directory = dirname(fileURLToPath(import.meta.url));
export const workloads = [
  'Servers', 'Containers', 'Storage', 'Databases', 'App Service',
  'Key Vault & secrets', 'Resource Manager', 'APIs', 'AI', 'DevOps',
  'Identities', 'Networking', 'Messaging & integration', 'Monitoring', 'CSPM', 'Other',
];

export function workloadExpression(type = 'ResourceType', service = 'AwsService') {
  return `case(
    ${type} in~ ('microsoft.compute/virtualmachines','microsoft.hybridcompute/machines','microsoft.compute/virtualmachinescalesets') or ${type} contains 'ec2instance' or ${type} contains 'autoscaling', 'Servers',
    ${type} contains 'kubernetes' or ${type} contains 'containerservice' or ${type} contains 'containerregistry' or ${type} contains 'containerinstance' or ${type} contains 'containerapp' or ${type} contains 'ekscluster' or ${service} in~ ('eks','ecs','ecr'), 'Containers',
    ${type} startswith 'microsoft.storage/' or ${type} contains 's3bucket' or ${type} contains 'ec2volume' or ${type} contains 'ec2snapshot' or ${service} in~ ('s3','efs','fsx'), 'Storage',
    ${type} startswith 'microsoft.sql/' or ${type} startswith 'microsoft.sqlvirtualmachine/' or ${type} startswith 'microsoft.dbfor' or ${type} startswith 'microsoft.documentdb/' or ${type} startswith 'microsoft.synapse/' or ${type} contains 'rds' or ${type} contains 'keyspaces' or ${type} contains 'athena' or ${service} in~ ('rds','dynamodb','redshift','docdb','neptune','elasticache','cassandra','athena'), 'Databases',
    ${type} startswith 'microsoft.web/' or ${service} in~ ('lambda','elasticbeanstalk','apprunner','amplify'), 'App Service',
    ${type} startswith 'microsoft.keyvault/' or ${service} in~ ('kms','secretsmanager','acm'), 'Key Vault & secrets',
    ${type} startswith 'microsoft.apimanagement/' or ${service} =~ 'apigateway', 'APIs',
    ${type} startswith 'microsoft.cognitiveservices/' or ${type} startswith 'microsoft.machinelearningservices/' or ${type} startswith 'microsoft.search/' or ${service} in~ ('bedrock','sagemaker','qbusiness'), 'AI',
    ${type} contains 'devops' or ${type} contains 'github' or ${type} contains 'gitlab' or ${service} in~ ('codebuild','codecommit','codepipeline'), 'DevOps',
    ${type} startswith 'microsoft.managedidentity/' or ${type} contains 'azureiam' or ${type} contains 'awsiam' or ${type} contains '/iam' or ${service} =~ 'iam', 'Identities',
    ${type} startswith 'microsoft.network/' or ${service} in~ ('elasticloadbalancing','route53','cloudfront','wafv2','network-firewall') or ${type} contains 'securitygroup' or ${type} contains 'vpc' or ${type} contains 'subnet' or ${type} contains 'routetable' or ${type} contains 'network-acl', 'Networking',
    ${type} startswith 'microsoft.servicebus/' or ${type} startswith 'microsoft.eventhub/' or ${type} startswith 'microsoft.eventgrid/' or ${type} startswith 'microsoft.logic/' or ${type} startswith 'microsoft.datafactory/' or ${type} contains 'eventbridge' or ${type} contains 'sqsqueue' or ${service} in~ ('sqs','sns','events','kinesis','mq','states'), 'Messaging & integration',
    ${type} startswith 'microsoft.insights/' or ${type} startswith 'microsoft.operationalinsights/' or ${type} contains 'cloudtrail' or ${service} in~ ('cloudtrail','logs','monitoring'), 'Monitoring',
    ${type} =~ 'microsoft.resources/subscriptions' or ${type} contains '/stsaccount' or ${service} =~ 'cloudformation', 'Resource Manager',
    'Other')`;
}

function planWorkload(plan = 'Plan') {
  return `case(
    ${plan} =~ 'VirtualMachines', 'Servers',
    ${plan} in~ ('Containers','ContainerRegistry','KubernetesService'), 'Containers',
    ${plan} =~ 'StorageAccounts', 'Storage',
    ${plan} in~ ('SqlServers','SqlServerVirtualMachines','OpenSourceRelationalDatabases','CosmosDbs'), 'Databases',
    ${plan} =~ 'AppServices', 'App Service',
    ${plan} =~ 'KeyVaults', 'Key Vault & secrets',
    ${plan} =~ 'Arm', 'Resource Manager',
    ${plan} =~ 'Api', 'APIs',
    ${plan} =~ 'AI', 'AI',
    ${plan} in~ ('CloudPosture','FoundationalCspm','Discovery','SecurityPosture'), 'CSPM',
    ${plan} =~ 'Dns', 'Networking',
    'Other')`;
}

const cloudFilter = `| where '{Cloud}' == 'All' or Cloud == '{Cloud}'`;
const workloadFilter = `| where '{Workload}' == 'All' or Workload == '{Workload}'`;
const azureOnly = `| where '{Cloud}' in ('All','Azure')`;
const awsOnly = `| where '{Cloud}' in ('All','AWS')`;

const azureAssets = `resources
| where type !startswith 'microsoft.awsconnector/' and type !startswith 'microsoft.gcpconnector/'
| project Cloud='Azure', AssetKey=tolower(id), ResourceId=id, ResourceName=name,
    ResourceType=tolower(type), subscriptionId, ResourceGroupName=resourceGroup, Region=location,
    Account='', NativeId=id, DataSource='Azure ARM', AwsService=''`;

const awsNativeAssets = `awsresources
| extend NativeId=tostring(coalesce(properties.arn,id))
| project Cloud='AWS', AssetKey=NativeId, ResourceId=id,
    ResourceName=tostring(coalesce(properties.publicCloudResourceName,properties.awsProperties.instanceId,properties.awsProperties.clusterName,name)),
    ResourceType=tolower(type), subscriptionId, ResourceGroupName=resourceGroup,
    Region=tostring(coalesce(properties.awsRegion,location)),
    Account=tostring(coalesce(properties.awsAccountId,extract('^arn:[^:]+:[^:]*:[^:]*:([^:]*):',1,NativeId))),
    NativeId, DataSource='AWSResources',
    AwsService=tostring(extract('^arn:[^:]+:([^:]+):',1,NativeId))`;

const awsAssessedAssets = `securityresources
| where type =~ 'microsoft.security/assessments'
| where properties.resourceDetails.Source =~ 'Aws'
| extend NativeId=tostring(coalesce(properties.resourceDetails.NativeCloudUniqueIdentifier,
    properties.resourceDetails.NativeResourceId,properties.resourceDetails.Id,
    properties.resourceDetails.ResourceId))
| where isnotempty(NativeId)
| project Cloud='AWS', AssetKey=NativeId,
    ResourceId=tostring(coalesce(properties.resourceDetails.Id,properties.resourceDetails.ResourceId)),
    ResourceName=tostring(coalesce(properties.resourceDetails.ResourceName,NativeId)),
    ResourceType=tolower(tostring(properties.resourceDetails.ResourceType)), subscriptionId,
    ResourceGroupName=resourceGroup,
    Region=tostring(extract('^arn:[^:]+:[^:]*:([^:]*):',1,NativeId)),
    Account=tostring(coalesce(properties.resourceDetails.AwsAccountId,properties.resourceDetails.AccountId,
        extract('^arn:[^:]+:[^:]*:[^:]*:([^:]*):',1,NativeId))),
    NativeId, DataSource='AWS assessments',
    AwsService=tostring(extract('^arn:[^:]+:([^:]+):',1,NativeId))`;

export const inventoryBase = `${awsAssessedAssets}
| union (${azureAssets})
| extend Workload=${workloadExpression()}
| summarize ResourceName=take_any(ResourceName), ResourceId=take_any(ResourceId), ResourceTypes=make_set(ResourceType),
    ResourceGroupName=take_any(ResourceGroupName), Region=take_any(Region), Account=take_any(Account),
    NativeId=take_any(NativeId), DataSources=make_set(DataSource), Workloads=make_set(Workload)
    by Cloud, AssetKey, subscriptionId
| extend Workload=iif(array_length(Workloads)==1,tostring(Workloads[0]),
    iif(array_length(set_difference(Workloads,dynamic(['Other'])))==1,
        tostring(set_difference(Workloads,dynamic(['Other']))[0]),'Other'))
${cloudFilter}
${workloadFilter}`;

export const assessmentsBase = `securityresources
| where type =~ 'microsoft.security/assessments'
| extend Cloud=case(properties.resourceDetails.Source =~ 'Aws','AWS',
    properties.resourceDetails.Source =~ 'Azure','Azure','Other')
| where Cloud in ('Azure','AWS')
| extend NativeId=tostring(coalesce(properties.resourceDetails.NativeCloudUniqueIdentifier,
    properties.resourceDetails.NativeResourceId,properties.resourceDetails.Id,properties.resourceDetails.ResourceId)),
    ResourceId=tostring(coalesce(properties.resourceDetails.Id,properties.resourceDetails.ResourceId,
        extract('(?i)(.*)/providers/microsoft.security/assessments/',1,id))),
    State=tostring(properties.status.code), Severity=tostring(properties.metadata.severity),
    Recommendation=tostring(coalesce(properties.displayName,properties.metadata.displayName)),
    ResourceType=tolower(tostring(coalesce(properties.resourceDetails.ResourceType,
        extract('(?i)/providers/([^/]+/[^/]+)',1,tostring(properties.resourceDetails.Id))))),
    Assessment=id, AssessmentKey=name,
    PortalLink=tostring(properties.links.azurePortal),
    RiskLevel=tostring(properties.risk.level)
| extend AssetKey=iif(Cloud=='Azure',tolower(ResourceId),NativeId),
    AwsService=iif(Cloud=='AWS',tostring(extract('^arn:[^:]+:([^:]+):',1,NativeId)),''),
    Account=iif(Cloud=='AWS',tostring(coalesce(properties.resourceDetails.AwsAccountId,
        properties.resourceDetails.AccountId,extract('^arn:[^:]+:[^:]*:[^:]*:([^:]*):',1,NativeId))),'')
| extend Workload=${workloadExpression()}
${cloudFilter}
${workloadFilter}`;

const subscriptions = `resourcecontainers
| where type =~ 'microsoft.resources/subscriptions'
| project subscriptionId, Subscription=name`;

const subscriptionPlans = `securityresources
| where type =~ 'microsoft.security/pricings'
| where tolower(id) matches regex '^/subscriptions/[^/]+/providers/microsoft.security/pricings/[^/]+$'
| extend Plan=name, Level=tostring(properties.pricingTier),
    Subplan=tostring(properties.subPlan),
    DeclaredCoverage=tostring(properties.resourcesCoverageStatus),
    Deprecated=tobool(properties.deprecated), ReplacedBy=properties.replacedBy,
    Inherited=tostring(properties.inherited), Extensions=properties.extensions
| extend Workload=${planWorkload()}
${azureOnly}
${workloadFilter}`;

export const alertsBase = `securityresources
| where type =~ 'microsoft.security/locations/alerts'
| extend Alert=tostring(properties.AlertDisplayName), AlertType=tostring(properties.AlertType),
    Severity=tostring(properties.Severity), State=tostring(properties.Status),
    StartTime=todatetime(properties.StartTimeUtc),
    Cloud=case(tostring(properties.ResourceIdentifiers) contains 'arn:aws:'
        or tostring(properties.ResourceIdentifiers) contains 'Aws'
        or tostring(properties.ResourceIdentifiers) contains 'AWS','AWS',
        tostring(properties.ResourceIdentifiers) contains 'Azure','Azure','Other'),
    Entity=tostring(properties.CompromisedEntity), AlertId=id
| where StartTime >= ago({Days}d)
| extend Workload=case(
    AlertType startswith 'VM_' or AlertType startswith 'Linux_' or AlertType startswith 'Windows_' or AlertType startswith 'SSH_','Servers',
    AlertType startswith 'K8S_' or AlertType startswith 'Container','Containers',
    AlertType startswith 'Storage_','Storage',
    AlertType startswith 'SQL' or AlertType startswith 'PostgreSQL' or AlertType startswith 'CosmosDB' or AlertType startswith 'MYSQL','Databases',
    AlertType startswith 'AppServices_','App Service',
    AlertType startswith 'KeyVault_','Key Vault & secrets',
    AlertType startswith 'ARM_','Resource Manager',
    AlertType startswith 'API_','APIs',
    AlertType startswith 'AI_' or AlertType startswith 'AzureAI_' or AlertType startswith 'AI.','AI',
    'Other')
${cloudFilter}
${workloadFilter}`;

export const queryDefinitions = [
  {
    name: 'scope', tab: 'overview', title: 'Visible subscriptions and Azure plan evidence',
    query: `${subscriptions}
| join kind=leftouter (
    securityresources
    | where type =~ 'microsoft.security/pricings'
    | where tolower(id) matches regex '^/subscriptions/[^/]+/providers/microsoft.security/pricings/[^/]+$'
    | summarize VisiblePlans=count(), StandardPlans=countif(properties.pricingTier =~ 'Standard')
        by subscriptionId
) on subscriptionId
| extend Evidence=iif(isnull(VisiblePlans),'No plan records: check RBAC and ARG','Plans readable')
| project Subscription, subscriptionId, VisiblePlans, StandardPlans, Evidence
| order by Subscription asc`,
  },
  {
    name: 'inventory-summary', tab: 'overview', title: 'Visible inventory per cloud and workload (not coverage)',
    query: `${inventoryBase}
| summarize Assets=count() by Cloud, Workload
| order by Cloud asc, Assets desc`,
    visualization: 'barchart',
  },
  {
    name: 'posture-summary', tab: 'overview', title: 'Current assessments per cloud and workload',
    query: `${assessmentsBase}
| summarize Assessments=count(), Healthy=countif(State =~ 'Healthy'),
    Unhealthy=countif(State =~ 'Unhealthy'), NotApplicable=countif(State =~ 'NotApplicable'),
    OpenHighCritical=countif(State =~ 'Unhealthy' and Severity in~ ('High','Critical'))
    by Cloud, Workload
| order by OpenHighCritical desc, Unhealthy desc`,
  },
  {
    name: 'plans', tab: 'coverage', title: 'All Azure plans: tier, sub-plan and declared coverage',
    query: `${subscriptionPlans}
| join kind=leftouter (${subscriptions}) on subscriptionId
| project Subscription, subscriptionId, Plan, Workload, Level, Subplan,
    DeclaredCoverage, Deprecated, ReplacedBy, Inherited
| order by Subscription asc, Workload asc, Plan asc`,
  },
  {
    name: 'plan-extensions', tab: 'coverage', title: 'Published Azure plan extensions',
    query: `${subscriptionPlans}
| mv-expand Extension=Extensions
| project subscriptionId, Plan, Workload, Extension=tostring(Extension.name),
    Enabled=tostring(Extension.isEnabled)
| order by subscriptionId asc, Plan asc`,
  },
  {
    name: 'resource-pricing', tab: 'coverage', title: 'Resource-level configuration published to ARG',
    query: `securityresources
| where type =~ 'microsoft.security/pricings'
| where not(tolower(id) matches regex '^/subscriptions/[^/]+/providers/microsoft.security/pricings/[^/]+$')
| extend Plan=name
| extend Workload=${planWorkload()}
${azureOnly}
${workloadFilter}
| project subscriptionId, Workload, Plan, Configuration=id,
    Level=tostring(properties.pricingTier), Subplan=tostring(properties.subPlan),
    Inherited=tostring(properties.inherited), DeclaredCoverage=tostring(properties.resourcesCoverageStatus)
| order by subscriptionId asc
| take 500`,
  },
  {
    name: 'evaluated-assets', tab: 'coverage', title: 'Azure assets with/without a matching assessment (does not measure protection)',
    query: `${azureAssets}
| extend Workload=${workloadExpression()}
${azureOnly}
${workloadFilter}
| join kind=leftouter (
    ${assessmentsBase}
    | where isnotempty(AssetKey)
    | summarize Assessments=count(), OpenCount=countif(State =~ 'Unhealthy')
        by Cloud, AssetKey, subscriptionId
) on Cloud, AssetKey, subscriptionId
| summarize Assets=count(), WithAssessment=countif(isnotnull(Assessments)),
    NoMatchingAssessment=countif(isnull(Assessments)),
    WithFindings=countif(OpenCount > 0) by Cloud, Workload
| order by Cloud asc, Workload asc`,
  },
  {
    name: 'inventory-types', tab: 'inventory', title: 'Full inventory aggregated by type and source',
    query: `${inventoryBase}
| extend ResourceTypes=tostring(ResourceTypes), DataSources=tostring(DataSources)
| summarize Assets=count() by Cloud, Workload, ResourceTypes, DataSources
| order by Cloud asc, Workload asc, Assets desc`,
  },
  {
    name: 'inventory-detail', tab: 'inventory', title: 'Asset detail (first 500; full totals above)',
    query: `${inventoryBase}
| project Cloud, Workload, ResourceName, subscriptionId, Account, Region, ResourceTypes, DataSources, ResourceId, NativeId
| order by Cloud asc, Workload asc, ResourceName asc, NativeId asc
| take 500`,
  },
  {
    name: 'recommendations-top', tab: 'posture', title: 'Open recommendations grouped (resource-recommendation assessments)',
    query: `${assessmentsBase}
| where State =~ 'Unhealthy'
| summarize OpenAssessments=count() by Cloud, Workload, Recommendation, Severity
| extend Priority=case(Severity =~ 'Critical',0,Severity =~ 'High',1,
    Severity =~ 'Medium',2,Severity =~ 'Low',3,4)
| order by Priority asc, OpenAssessments desc
| project-away Priority
| take 500`,
  },
  {
    name: 'recommendations-detail', tab: 'posture', title: 'Open findings per asset (first 500)',
    query: `${assessmentsBase}
| where State =~ 'Unhealthy'
| extend Priority=case(RiskLevel =~ 'Critical',0,Severity =~ 'Critical',0,
    Severity =~ 'High',1,Severity =~ 'Medium',2,Severity =~ 'Low',3,4)
| order by Priority asc, Recommendation asc, Assessment asc
| project Cloud, Workload, Recommendation, Severity, RiskLevel, State, subscriptionId,
    Account, ResourceType, ResourceId, NativeId, PortalLink
| take 500`,
  },
  {
    name: 'secure-score', tab: 'posture', title: 'Published Secure Score per subscription (percentages not averaged)',
    query: `securityresources
| where type =~ 'microsoft.security/securescores' and name =~ 'ascScore'
| where tolower(id) matches regex '^/subscriptions/[^/]+/providers/microsoft.security/securescores/ascscore$'
${azureOnly}
| join kind=leftouter (${subscriptions}) on subscriptionId
| project Subscription, subscriptionId, CurrentScore=todouble(properties.score.current),
    MaxScore=todouble(properties.score.max), Percent=todouble(properties.score.percentage)*100.0,
    Weight=todouble(properties.weight)
| order by Percent asc`,
  },
  {
    name: 'alerts-summary', tab: 'alerts', title: 'Alerts published to ARG: status, cloud and severity',
    query: `${alertsBase}
| summarize Alerts=count() by Cloud, Workload, Severity, State
| order by Cloud asc, Alerts desc`,
  },
  {
    name: 'alerts-detail', tab: 'alerts', title: 'Alerts in the time range (first 500)',
    query: `${alertsBase}
| project StartTime, Cloud, Workload, Alert, AlertType, Severity, State, Entity, subscriptionId, AlertId
| order by StartTime desc, AlertId asc
| take 500`,
  },
  {
    name: 'aws-connectors', tab: 'aws', title: 'AWS connectors: account and configured offerings',
    query: `resources
| where type =~ 'microsoft.security/securityconnectors'
| where properties.environmentName =~ 'Aws'
${awsOnly}
| extend Offerings=iif(array_length(properties.offerings)>0,properties.offerings,dynamic([{}]))
| mv-expand Offering=Offerings
| project Connector=name, subscriptionId, Account=tostring(properties.hierarchyIdentifier),
    Environment=tostring(properties.environmentData.environmentType),
    Offering=tostring(Offering.offeringType),
    ProvisioningState=tostring(properties.provisioningState), ResourceId=id
| order by Connector asc, Offering asc`,
  },
  {
    name: 'aws-assets', tab: 'aws', title: 'AWS: assessed assets per account and workload',
    query: `${inventoryBase}
| where Cloud=='AWS'
| extend DataSources=tostring(DataSources)
| summarize Assets=count() by Account, Workload, Region, DataSources
| order by Account asc, Workload asc, Assets desc`,
  },
  {
    name: 'aws-native-summary', tab: 'aws', title: 'AWSResources: complementary native inventory (do not add to assessed)',
    query: `${awsNativeAssets}
| extend Workload=${workloadExpression()}
${cloudFilter}
${workloadFilter}
| summarize Assets=count() by Account, Workload, ResourceType, Region
| order by Account asc, Workload asc, Assets desc`,
  },
  {
    name: 'aws-native-detail', tab: 'aws', title: 'AWSResources: native detail (first 500; may overlap with assessed)',
    query: `${awsNativeAssets}
| extend Workload=${workloadExpression()}
${cloudFilter}
${workloadFilter}
| project Workload, ResourceName, Account, Region, ResourceType, subscriptionId, ResourceId, NativeId
| order by Account asc, Workload asc, NativeId asc
| take 500`,
  },
  {
    name: 'aws-findings', tab: 'aws', title: 'AWS: open assessments per account and service',
    query: `${assessmentsBase}
| where Cloud=='AWS' and State =~ 'Unhealthy'
| summarize OpenCount=count(), HighOrCritical=countif(Severity in~ ('High','Critical'))
    by Account, AwsService, Workload
| order by HighOrCritical desc, OpenCount desc`,
  },
  {
    name: 'compliance', tab: 'compliance', title: 'Compliance standards published in scope',
    query: `securityresources
| where type =~ 'microsoft.security/regulatorycompliancestandards'
| extend ConnectorId=tolower(extract('(?i)(.*?/providers/microsoft.security/securityconnectors/[^/]+)',1,id))
| join kind=leftouter (
    resources
    | where type =~ 'microsoft.security/securityconnectors'
    | project ConnectorId=tolower(id), ConnectorCloud=tostring(properties.environmentName)
) on ConnectorId
| project subscriptionId, ComplianceStandard=name,
    Scope=iif(isempty(ConnectorId),'Subscription (may aggregate several clouds)',
        tostring(coalesce(ConnectorCloud,'Connector without published provider'))),
    State=tostring(properties.state), PassedControls=toint(properties.passedControls),
    FailedControls=toint(properties.failedControls),
    SkippedControls=toint(properties.skippedControls),
    UnsupportedControls=toint(properties.unsupportedControls), ResourceId=id
| order by ComplianceStandard asc, subscriptionId asc`,
  },
];

const tabs = [
  ['overview', 'Overview'], ['coverage', 'Plans and coverage'], ['inventory', 'Workloads and inventory'],
  ['posture', 'CSPM and recommendations'], ['alerts', 'Alerts'], ['aws', 'Connected AWS'],
  ['compliance', 'Compliance'], ['guide', 'Guide and limits'],
];

const notes = {
  overview: '## Multi-subscription overview\nThe real scope depends on the subscriptions you select and on your RBAC. The first table shows the visible subscriptions without the Cloud/Workload filters, so you can spot gaps. The other panels apply the filters shown. ARG is a snapshot, not a history.',
  coverage: '## Plans, configuration and evidence\n**Standard does not mean every asset is protected.** DeclaredCoverage is the literal value from Microsoft.Security/pricings, not something the workbook calculates. An empty field means unknown. Extensions, per-resource exceptions, eligibility, agents and connectors must be checked before claiming effective protection.\n\nAzure plans are hidden when you select AWS. The asset/assessment correlation is calculated for Azure; it measures observed posture, not licensing or sensor health. The AWS assets in the main view come from assessments and are not an independent coverage denominator. Resource-level records and extensions may not be published to ARG.',
  inventory: '## Every visible workload\nIncludes Servers, Containers, Storage, Databases (SQL, PostgreSQL, MySQL, Cosmos DB, RDS...), App Service/Functions, Key Vault/secrets, Resource Manager, APIs, AI, DevOps, Identities and Networking. **Other keeps new or unclassified types** instead of dropping them.\n\nAzure means ARM resources, including registered Arc machines. AWS shows here the assets that appear in Defender assessments. The AWS tab also shows the native AWSResources inventory separately: ARG does not allow joining it with SecurityResources. Don\'t add both AWS views together. An Arc asset can also be an AWS machine: don\'t add both clouds up as unique physical machines. Resources outside ARG/RBAC or outside the connectors cannot be discovered by this workbook.',
  posture: '## Posture and prioritization\nWe count resource-recommendation assessments, not unique vulnerabilities. Only Unhealthy goes into the open lists; Healthy and NotApplicable are split out in the summary. Severity and risk are different fields. The days range does not filter the current posture or Secure Score; Cloud/Workload do not change the official per-subscription Secure Score.',
  alerts: '## Defender for Cloud alerts\nUses Microsoft.Security/locations/alerts, no Sentinel and no Log Analytics export. Days only filters these alerts. ARG does not guarantee a full history. The cloud is derived from ResourceIdentifiers; without evidence it stays as Other. The workload is classified by AlertType prefix; unknown ones stay in Other. Selecting All avoids hiding them.\n\nNo rows does not mean no attacks: check the time range, filters, RBAC and whether alerts are published to ARG.',
  aws: '## AWS connected to Defender for Cloud\nThe selected subscription is the one hosting the connector. Only connected AWS accounts visible to the reader show up. A configured offering does not guarantee that CloudFormation, permissions, discovery or agents are working. An empty ProvisioningState means not exposed.\n\nAssessed assets are de-duplicated by ARN/native identifier and subscription. The native AWSResources inventory is shown separately: ARG refuses to join it with SecurityResources. Both views can be partial and overlap; do NOT add them up. No connector/rows does not mean an account with zero risk.',
  compliance: '## Compliance\nAggregated data published by Defender for Cloud. Only the Subscriptions filter applies: Cloud, Workload and Days do not filter this panel. A subscription-level standard can aggregate several clouds; it is not attributed to Azure or AWS without evidence. If the path belongs to a connector, its correlated provider is shown.',
};

function text(name, json) {
  return { type: 1, name, content: { json } };
}

export function buildWorkbook() {
  const dropdown = (name, label, values, value) => ({
    id: name.toLowerCase(), version: 'KqlParameterItem/1.0', name, label,
    type: 2, isRequired: true, value,
    typeSettings: { additionalResourceOptions: [], showDefault: false },
    jsonData: JSON.stringify(values.map(v => ({ value: v, label: v }))),
  });
  const parameters = {
    type: 9, name: 'parameters',
    content: {
      version: 'KqlParameterItem/1.0', style: 'above',
      parameters: [
        {
          id: 'subscriptions', version: 'KqlParameterItem/1.0', name: 'Subscriptions',
          label: 'Subscriptions', type: 6, isRequired: true, multiSelect: true,
          quote: "'", delimiter: ',', value: ['value::all'],
          typeSettings: { additionalResourceOptions: ['value::all'], includeAll: true, showDefault: false },
        },
        dropdown('Cloud', 'Cloud (inventory, assessments and alerts)', ['All', 'Azure', 'AWS'], 'All'),
        dropdown('Workload', 'Workload (does not filter Secure Score or compliance)', ['All', ...workloads], 'All'),
        dropdown('Days', 'Alert days', ['1', '7', '30', '90', '365'], '90'),
        {
          id: 'tab', version: 'KqlParameterItem/1.0', name: 'Tab', type: 1,
          isHiddenWhenLocked: true, value: 'overview',
        },
      ],
    },
  };
  const items = [
    text('header', '# Defender for Cloud | Azure + AWS\n### Multi-subscription, per-workload assessment\nPortable, read-only workbook built on Azure Resource Graph. No Sentinel, no workspace, no hard-coded IDs. **Inventory, purchased plan, assessment and effective protection are different things.**'),
    parameters,
    {
      type: 11, name: 'tabs',
      content: {
        version: 'LinkItem/1.0', style: 'tabs',
        links: tabs.map(([value, label]) => ({
          id: `tab-${value}`, cellValue: 'Tab', linkTarget: 'parameter',
          linkLabel: label, subTarget: value, style: 'link',
        })),
      },
    },
  ];
  for (const [tab] of tabs) {
    const children = [text(`${tab}-notes`, notes[tab] ?? guide)];
    for (const definition of queryDefinitions.filter(q => q.tab === tab)) {
      children.push({
        type: 3, name: definition.name,
        content: {
          version: 'KqlItem/1.0', title: definition.title, query: definition.query,
          size: 0, queryType: 1, resourceType: 'microsoft.resourcegraph/resources',
          crossComponentResources: ['{Subscriptions}'],
          visualization: definition.visualization ?? 'table',
          noDataMessage: 'No records for the current scope/filters. This does not mean protection or absence of risk; check permissions, sources and availability.',
          ...(definition.visualization ? {} : { gridSettings: { filter: true } }),
        },
      });
    }
    items.push({
      type: 12, name: `group-${tab}`,
      conditionalVisibility: { parameterName: 'Tab', comparison: 'isEqualTo', value: tab },
      content: { version: 'NotebookGroup/1.0', groupType: 'editable', items: children },
    });
  }
  return { version: 'Notebook/1.0', items, isLocked: true, fallbackResourceIds: ['Azure Security Center'] };
}

const guide = `## How to use it and limits
1. Open **Defender for Cloud > Workbooks > New > Edit > Advanced Editor**.
2. Pick **Gallery Template**, paste the content of DefenderForCloud-Multicloud.workbook and click Apply.
3. Select the subscriptions you can access. To cover a whole tenant, keep All in the picker and check the first table.
4. Change Cloud and Workload to dig in. Days only applies to alerts. AWS uses the subscription hosting the connector.
5. If you want to keep it, save a new copy with your own name and resource group; this file does not deploy or enable any plan.

### Interpretation
| Concept | Source | What it does NOT prove |
|---|---|---|
| Azure plan | SecurityResources / pricings | Effective protection of every resource |
| Extension | pricings.extensions | Sensor installed and working |
| Azure inventory | Resources | Resources hidden by RBAC or outside ARM |
| AWS inventory | AWS assessments and a separate AWSResources view | The whole AWS account without full discovery |
| Assessment | SecurityResources / assessments | Licensing, CWP coverage or a healthy sensor |
| Alerts | locations/alerts | Full history or absence of attacks |
| Secure Score / compliance | SecurityResources | Compliance certification |

### Permissions, scale and portability
- Reader on the resources/subscriptions and Security Reader for Defender data; effective assignments must allow each operation. The workbook never elevates permissions.
- Each import queries the reader's tenant and subscriptions. It does not cross tenants automatically; Azure Lighthouse needs delegation first.
- Detail tables are explicitly capped at 500 rows. Aggregates are calculated before the cap; ARG/Workbooks can also impose row/time limits. For big tenants use subsets of subscriptions and paginated exports.
- Data has refresh latency. Empty fields and missing rows are unknown, not healthy states.
- The classification is operational; it does not define commercial eligibility. New types stay in Other. A single resource can have several assessments and an Arc server can also exist in AWS.
- GCP is not included in inventory/assessments. It does not connect new accounts or change billing.

### References
- [Resource Graph for Defender for Cloud](https://learn.microsoft.com/azure/defender-for-cloud/resource-graph-samples)
- [Multicloud inventory](https://learn.microsoft.com/azure/defender-for-cloud/asset-inventory)
- [Official coverage workbook for reference](https://github.com/microsoft/Application-Insights-Workbooks/tree/master/Workbooks/Azure%20Security%20Center/Coverage)
`;

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const serialized = `${JSON.stringify(buildWorkbook(), null, 2)}\n`;
  for (const extension of ['workbook', 'json']) {
    writeFileSync(join(directory, `DefenderForCloud-Multicloud.${extension}`), serialized);
  }
  console.log(`Generated portable workbook: ${queryDefinitions.length} ARG panels, ${tabs.length} tabs.`);
}
