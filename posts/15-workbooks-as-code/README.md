# Stop hand-editing workbook JSON: workbooks as code (with tests!)

> **TL;DR** — Seven of the workbooks in this repo aren't written by hand. Each one is a small Node.js script that *generates* the workbook JSON, plus a test file that checks the stuff I kept getting wrong: undeclared parameters, hard-coded IDs, charts that silently drop series, "0 resources" showing up as "100 % protected". 102 tests, no dependencies, runs in under half a second.

## Why I built this

A workbook JSON is a few thousand lines of nested `items`, escaped KQL inside strings, and parameter names that only fail when someone opens the workbook. My first versions were the usual loop: edit in the portal, *Advanced editor*, copy, paste into a file, diff, swear. Then:

- I renamed a parameter and three panels kept using the old name. They showed "no results", not an error.
- The same `case()` that maps resource types to workloads lived in five queries, and they drifted apart.
- A tile happily said **100 % protected** when the query returned nothing.
- I pasted a query from my lab with a real subscription ID in it. Oops.

So I moved the source of truth to code. The portal is now just where I *look* at the result.

## What you get

`src/workbook-builder/` has one generator per workbook:

| Generator | Workbook | Post |
|---|---|---|
| `build-workloads.mjs` | Defender for Cloud workload matrix | [01](../01-defender-for-cloud-workloads-matrix/) |
| `build-workloads-resources.mjs` | Protected vs. unprotected resources | [02](../02-defender-for-cloud-protected-vs-unprotected/) |
| `build-data-workloads.mjs` | Data workloads | [03](../03-defender-for-cloud-data-workloads/) |
| `build.mjs` | Multicloud | [04](../04-defender-for-cloud-multicloud/) |
| `build-sentinel-health.mjs` | Sentinel health check | [05](../05-sentinel-health-check/) |
| `build-sentinel-ingestion.mjs` | Ingestion vs. detection | [06](../06-sentinel-ingestion-vs-detection/) |
| `build-entra-unused-apps.mjs` | Unused Entra apps | [13](../13-entra-unused-apps/) |

Each one comes with a `*.test.mjs` file, and most have an `edge-cases-*.mjs` file too (more on that below).

![node --test output](images/15-tests.png)

## How it works

### 1. KQL as constants, shared between panels

Anything used in more than one place is a plain JS constant or function: the workload `case()`, the owner classification, the filter lines. Panels get built from those pieces, so if I fix the mapping, every panel gets the fix.

```js
const cloudFilter = `| where '{Cloud}' == 'All' or Cloud == '{Cloud}'`;

export function workloadExpression(type = 'ResourceType', service = 'AwsService') {
  return `case(
    ${type} in~ ('microsoft.compute/virtualmachines', ...), 'Servers',
    ${type} contains 'kubernetes' or ..., 'Containers',
    ...
    'Other')`;
}
```

### 2. `buildWorkbook()` returns an object, the CLI writes the file

Every generator exports `buildWorkbook()`. If you run the script directly, it writes the JSON (and a `.workbook` copy with the same content, for the gallery import). Tests import the same function, so they check exactly what you deploy.

```js
export function buildWorkbook() { /* ...returns { version: 'Notebook/1.0', items: [...] } */ }

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  writeFileSync(join(directory, 'EntraID-UnusedApps.json'), serialized);
}
```

### 3. Tests for the boring-but-deadly stuff

Plain `node:test` and `node:assert`, no framework. Things they check, across all the workbooks:

- **Every `{Parameter}` used in a query is declared**, and every dropdown only allows known values.
- **No GUIDs in queries**: no hard-coded subscription, tenant or workspace ID ever leaks into a published workbook.
- **Every panel is read-only and scoped** to the subscription or workspace picker and the time range.
- **Every tab is reachable** and every item name is unique (duplicate names make the portal behave weirdly).
- **Charts stay under the 10-series limit** and declare their axes, so nothing gets dropped silently.
- **Empty data is never described as secure or protected.** This is my favorite one.
- **Resource Graph limits**: no table combinations ARG doesn't support (e.g. joining `awsresources` with `securityresources`).
- **The committed JSON is current**: if you change the generator and forget to rebuild, a test fails.

### 4. Edge cases you can replay in the real engine

Unit tests only prove the *JS* is right. The KQL still runs somewhere else. So the trickier workbooks export their classification logic as a separate stage (`aggregateStage`, `classifyStage`) that's used both by the panels and by an `edge-cases-*.mjs` file.

That file has synthetic scenarios for every boundary:

```js
{ id: 'edge-89',  rows: [row('Client', 'Interactive user', 89)],  expect: { Inactive: false, AgeBucket: '30-89 days' } },
{ id: 'edge-90',  rows: [row('Client', 'Interactive user', 90)],  expect: { Inactive: true,  State: '🟡 Inactive < 6 months' } },
{ id: 'edge-365', rows: [row('Client', 'Non-interactive user', 365)], expect: { I365: true, State: '🔴 Inactive ≥ 1 year' } },
```

and it generates an `edgeCaseQuery`: a `datatable(...)` with those rows piped through **the exact same stages** the panels use. Paste it into Log Analytics (or Resource Graph Explorer for the Defender for Cloud ones) and you see the real engine's answer next to the expected one. No lab data needed, and you can hit cases your tenant will never have, like an app idle for exactly 364 days.

## Try it

You only need Node.js 20+.

```powershell
cd src\workbook-builder
node --test                       # run all 102 tests
node build-entra-unused-apps.mjs  # regenerate one workbook JSON
```

Then paste the JSON into **Workbooks > New > Edit > Advanced editor** like in the other posts.

To start your own: copy one generator, keep the `buildWorkbook()` + CLI pattern, and copy the generic tests (parameters declared, no GUIDs, unique names, file is current). Those four catch most of the pain for free.

## Gotchas / limits

- **Tests don't run KQL.** They check structure and the strings that go into the queries. The edge-case queries are how I validate the logic against the real engine, and that step is manual.
- **The portal can still "fix" things.** If you edit in the portal and save, your changes live only there. Copy them back into the generator, or they're gone on the next rebuild.
- **The posts' JSON files are copies.** The generators write next to themselves in `src/workbook-builder/`. I copied the results into each post folder so you can grab a workbook without touching code.
- The generators are intentionally boring: string templates, no DSL, no dependencies. Easy to read, easy to fork.

## Files

| File | What it is |
|---|---|
| [`src/workbook-builder/build*.mjs`](../../src/workbook-builder/) | The generators |
| [`src/workbook-builder/*.test.mjs`](../../src/workbook-builder/) | Tests (`node --test`) |
| [`src/workbook-builder/edge-cases-*.mjs`](../../src/workbook-builder/) | Synthetic scenarios and the queries to replay them |
| `images/` | Screenshots |

---

← Back to [all posts](../../README.md)
