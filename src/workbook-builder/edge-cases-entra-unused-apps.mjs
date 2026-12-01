import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { aggregateStage, classifyStage, ownerPredicate, MICROSOFT_TENANTS } from './build-entra-unused-apps.mjs';

const OWN = '11111111-1111-1111-1111-111111111111';
const OTHER = '22222222-2222-2222-2222-222222222222';
const [MS_SERVICES, MS_CORP] = MICROSOFT_TENANTS;
export const THRESHOLD = 90;

const row = (Role, SignInType, LastAgo, extra = {}) => ({ AppName: 'App', OwnerTenant: OWN, Role, SignInType, LastAgo, FirstAgo: LastAgo + 30, SignIns: 4, Succeeded: 4, ...extra });
const owners = { FAll: true, FNoMs: true, FOwn: true, FThirdParty: false, FMicrosoft: false };

// Scenarios covering the edges of every bucket, both roles of an app (client and resource), the activity types and the owners.
// Each row is activity already summarized per table; the query applies the same aggregation and classification stages as the panels with a 90-day threshold.
export const edgeCases = [
  { id: 'own-active', rows: [row('Client', 'Interactive user', 5, { SignIns: 10, Succeeded: 9 })], expect: { Owner: 'Own', DaysIdle: 5, Inactive: false, I30: false, I365: false, State: '🟢 Active', AgeBucket: '< 30 days', BucketOrder: 1, SignInType: 'Interactive user', Role: 'Client', SignIns: 10, Succeeded: 9, SignInTypes: 'Interactive user', ...owners } },
  { id: 'edge-29', rows: [row('Client', 'Interactive user', 29)], expect: { DaysIdle: 29, Inactive: false, I30: false, State: '🟢 Active', AgeBucket: '< 30 days', BucketOrder: 1 } },
  { id: 'edge-30', rows: [row('Client', 'Interactive user', 30)], expect: { DaysIdle: 30, Inactive: false, I30: true, State: '🟢 Active', AgeBucket: '30-89 days', BucketOrder: 2 } },
  { id: 'edge-89', rows: [row('Client', 'Interactive user', 89)], expect: { DaysIdle: 89, Inactive: false, AgeBucket: '30-89 days', BucketOrder: 2 } },
  { id: 'edge-90', rows: [row('Client', 'Interactive user', 90)], expect: { DaysIdle: 90, Inactive: true, State: '🟡 Inactive < 6 months', AgeBucket: '90-179 days', BucketOrder: 3 } },
  { id: 'edge-179', rows: [row('Client', 'Interactive user', 179)], expect: { DaysIdle: 179, Inactive: true, State: '🟡 Inactive < 6 months', AgeBucket: '90-179 days', BucketOrder: 3 } },
  { id: 'edge-180', rows: [row('Client', 'Interactive user', 180)], expect: { DaysIdle: 180, Inactive: true, State: '🟠 Inactive 6-12 months', AgeBucket: '180-364 days', BucketOrder: 4 } },
  { id: 'edge-364', rows: [row('Client', 'Non-interactive user', 364)], expect: { DaysIdle: 364, Inactive: true, I365: false, State: '🟠 Inactive 6-12 months', AgeBucket: '180-364 days', BucketOrder: 4 } },
  { id: 'edge-365', rows: [row('Client', 'Non-interactive user', 365)], expect: { DaysIdle: 365, Inactive: true, I365: true, State: '🔴 Inactive ≥ 1 year', AgeBucket: '≥ 365 days', BucketOrder: 5 } },
  { id: 'edge-366', rows: [row('Client', 'Non-interactive user', 366)], expect: { DaysIdle: 366, Inactive: true, I365: true, State: '🔴 Inactive ≥ 1 year', AgeBucket: '≥ 365 days', BucketOrder: 5 } },
  {
    id: 'recent-resource',
    rows: [row('Client', 'Service principal', 400, { AppName: '', FirstAgo: 500, SignIns: 3, Succeeded: 3 }), row('Resource', 'Non-interactive user', 10, { AppName: 'Internal API', SignIns: 7, Succeeded: 6 })],
    expect: { Owner: 'Own', DaysIdle: 10, Inactive: false, SignInType: 'Non-interactive user', Role: 'Resource', SignIns: 10, Succeeded: 9, SignInTypes: 'Non-interactive user, Service principal', AppName: 'Internal API' },
  },
  { id: 'service-principal-only', rows: [row('Client', 'Service principal', 2)], expect: { DaysIdle: 2, Inactive: false, SignInType: 'Service principal', SignInTypes: 'Service principal', State: '🟢 Active' } },
  { id: 'managed-identity-only', rows: [row('Client', 'Managed identity', 400)], expect: { Inactive: true, SignInType: 'Managed identity', State: '🔴 Inactive ≥ 1 year' } },
  { id: 'failures-only', rows: [row('Client', 'Interactive user', 3, { SignIns: 5, Succeeded: 0 })], expect: { DaysIdle: 3, Inactive: false, SignIns: 5, Succeeded: 0 } },
  { id: 'microsoft-services', rows: [row('Client', 'Interactive user', 400, { OwnerTenant: MS_SERVICES })], expect: { Owner: 'Microsoft', Inactive: true, FAll: true, FNoMs: false, FOwn: false, FThirdParty: false, FMicrosoft: true } },
  { id: 'microsoft-corp', rows: [row('Resource', 'Interactive user', 10, { OwnerTenant: MS_CORP })], expect: { Owner: 'Microsoft', Inactive: false, FNoMs: false, FMicrosoft: true } },
  { id: 'third-party', rows: [row('Client', 'Interactive user', 200, { OwnerTenant: OTHER })], expect: { Owner: 'Third-party', DaysIdle: 200, Inactive: true, State: '🟠 Inactive 6-12 months', FAll: true, FNoMs: true, FOwn: false, FThirdParty: true, FMicrosoft: false } },
  { id: 'no-owner', rows: [row('Client', 'Managed identity', 20, { OwnerTenant: '' })], expect: { Owner: 'Unknown', FAll: true, FNoMs: true, FOwn: false, FThirdParty: false, FMicrosoft: false } },
  { id: 'resource-name', rows: [row('Client', 'Interactive user', 20, { AppName: '' }), row('Resource', 'Interactive user', 40, { AppName: 'Resource name' })], expect: { AppName: 'Resource name', Role: 'Client', DaysIdle: 20 } },
];

const literal = value => (typeof value === 'string' ? `'${value.replaceAll("'", "\\'")}'` : String(value));

const flatRows = edgeCases.flatMap(c => c.rows.map(r => ({ Id: c.id, AppName: r.AppName, OwnerTenant: r.OwnerTenant, Tenant: OWN, Role: r.Role, SignInType: r.SignInType, LastAgo: r.LastAgo, FirstAgo: r.FirstAgo, SignIns: r.SignIns, Succeeded: r.Succeeded })));
const columns = ['Id:string', 'AppName:string', 'OwnerTenant:string', 'Tenant:string', 'Role:string', 'SignInType:string', 'LastAgo:long', 'FirstAgo:long', 'SignIns:long', 'Succeeded:long'];

const ownerFlags = [['FAll', 'All'], ['FNoMs', 'Own and third-party'], ['FOwn', 'Own'], ['FThirdParty', 'Third-party'], ['FMicrosoft', 'Microsoft']]
  .map(([name, value]) => `${name}=${ownerPredicate(`'${value}'`)}`).join(', ');

// Query to run in Log Analytics: applies to synthetic rows the same aggregation and classification the panels use
export const edgeCaseQuery = `datatable(${columns.join(', ')})[
    ${flatRows.map(r => Object.values(r).map(literal).join(',')).join(',\n    ')}
]
| extend LastSeen=ago(LastAgo * 1d), FirstSeen=ago(FirstAgo * 1d)
${aggregateStage}
${classifyStage.replaceAll('{Days}', String(THRESHOLD))}
| extend I30=DaysIdle >= 30, I365=DaysIdle >= 365
| extend ${ownerFlags}
| project Row=tostring(pack('Id',Id,'Owner',Owner,'DaysIdle',DaysIdle,'Inactive',Inactive,'I30',I30,'I365',I365,'State',State,'AgeBucket',AgeBucket,'BucketOrder',BucketOrder,'SignInType',SignInType,'Role',Role,'SignIns',SignIns,'Succeeded',Succeeded,'SignInTypes',strcat_array(array_sort_asc(SignInTypes),', '),'AppName',coalesce(AppName,''),'FAll',FAll,'FNoMs',FNoMs,'FOwn',FOwn,'FThirdParty',FThirdParty,'FMicrosoft',FMicrosoft))
| summarize N=count(), Out=strcat_array(make_list(Row), '~')`;

// Compares the observed rows (objects with Id and the computed fields) with the expected ones
export function compareEdgeCases(observed) {
  const failures = [];
  for (const expected of edgeCases) {
    const row = observed.find(o => o.Id === expected.id);
    if (!row) { failures.push(`${expected.id}: no result`); continue; }
    for (const [key, value] of Object.entries(expected.expect)) {
      if ((row[key] ?? null) !== value) failures.push(`${expected.id}: ${key}=${JSON.stringify(row[key] ?? null)}, expected ${JSON.stringify(value)}`);
    }
  }
  return failures;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) console.log(edgeCaseQuery);
