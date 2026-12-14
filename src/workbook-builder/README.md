# Workbook builder (optional)

**You don't need anything in this folder to use the workbooks.** To deploy one, grab the `.json` from its post folder and paste it into the workbook Advanced Editor. That's it.

This folder is only for people who want to change a workbook and rebuild it. Seven of the workbooks aren't written by hand: a Node.js script generates the JSON and a test file checks it. The full story is in [post 15](../../posts/15-workbooks-as-code/).

## What's here

| Workbook (what you import) | Generator | Tests | Edge cases | Post |
|---|---|---|---|---|
| `DefenderForCloud-Workloads.json` | `build-workloads.mjs` | `build-workloads.test.mjs` | – | [01](../../posts/01-defender-for-cloud-workloads-matrix/) |
| `DefenderForCloud-WorkloadsResources.json` | `build-workloads-resources.mjs` | `build-workloads-resources.test.mjs` | `edge-cases-resources.mjs` | [02](../../posts/02-defender-for-cloud-protected-vs-unprotected/) |
| `DefenderForCloud-DataWorkloads.json` | `build-data-workloads.mjs` | `build-data-workloads.test.mjs` | `edge-cases-data-workloads.mjs` | [03](../../posts/03-defender-for-cloud-data-workloads/) |
| `DefenderForCloud-Multicloud.json` | `build.mjs` | `build.test.mjs` | – | [04](../../posts/04-defender-for-cloud-multicloud/) |
| `SentinelHealthCheck.json` | `build-sentinel-health.mjs` | `build-sentinel-health.test.mjs` | `edge-cases-sentinel-health.mjs` | [05](../../posts/05-sentinel-health-check/) |
| `SentinelIngestionDetection.json` | `build-sentinel-ingestion.mjs` | `build-sentinel-ingestion.test.mjs` | `edge-cases-sentinel-ingestion.mjs` | [06](../../posts/06-sentinel-ingestion-vs-detection/) |
| `EntraID-UnusedApps.json` | `build-entra-unused-apps.mjs` | `build-entra-unused-apps.test.mjs` | `edge-cases-entra-unused-apps.mjs` | [13](../../posts/13-entra-unused-apps/) |

- `*.json` / `*.workbook`: generated output, same content as the `.workbook.json` in each post folder.
- `build-*.mjs`: generators. `node build-workloads.mjs` rewrites the JSON.
- `*.test.mjs`: tests. `node --test` runs them all (Node 18+, no dependencies).
- `edge-cases-*.mjs`: synthetic scenarios the tests (and Resource Graph Explorer) replay through the same KQL as the panels.

If you edit a generator, rebuild, run the tests, then copy the new JSON into the post folder.
