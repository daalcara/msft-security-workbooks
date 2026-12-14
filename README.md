# Microsoft security workbooks & notes

Stuff I built while helping teams get more out of **Microsoft Sentinel**, **Defender for Cloud** and **Entra ID**: workbooks, analytics rules, hunting queries and a couple of tools. Each post explains why I built it, what it shows (with screenshots) and how to deploy it.

All screenshots come from a demo tenant, and names/IDs are replaced with `contoso`-style placeholders.

## Posts

| # | Post | Product | Where you open it |
|---|---|---|---|
| 01 | [Defender for Cloud workload matrix](posts/01-defender-for-cloud-workloads-matrix/) | Defender for Cloud | Azure portal |
| 02 | [Protected vs. unprotected resources](posts/02-defender-for-cloud-protected-vs-unprotected/) | Defender for Cloud | Azure portal |
| 03 | [Data workloads: databases, Storage and Key Vault](posts/03-defender-for-cloud-data-workloads/) | Defender for Cloud | Azure portal |
| 04 | [Multicloud: subscriptions, Azure and AWS](posts/04-defender-for-cloud-multicloud/) | Defender for Cloud | Azure portal |
| 05 | [Sentinel health check](posts/05-sentinel-health-check/) | Sentinel | Defender portal |
| 06 | [Ingestion vs. detection](posts/06-sentinel-ingestion-vs-detection/) | Sentinel | Defender portal |
| 07 | [Workload identity visibility + 4 detections](posts/07-entra-workload-identity-detections/) | Entra ID + Sentinel | Entra admin center |
| 08 | [Security for AI agents (Agent 365)](posts/08-ai-agents-security-agent365/) | Sentinel | Defender portal |
| 09 | [Defender for AI: alerts + posture](posts/09-defender-for-ai-posture/) | Defender for Cloud | Azure portal |
| 10 | [Hunting shadow AI](posts/10-shadow-ai-detection/) | Sentinel | Defender portal |
| 11 | [OT visibility quick start](posts/11-ot-visibility/) | Sentinel | Defender portal |
| 12 | [108 use cases for new data sources](posts/12-new-data-sources-use-cases/) | Sentinel | Local HTML catalog |
| 13 | [Unused Entra apps](posts/13-entra-unused-apps/) | Entra ID | Entra admin center |
| 15 | [Workbooks as code (with tests)](posts/15-workbooks-as-code/) | All | Node.js |
| 16 | [Fabric as a SOC analytics playground](posts/16-fabric-soc-analytics/) | Fabric + Sentinel | Fabric portal |
| 17 | [Protecting Fabric with Sentinel: 6 detections](posts/17-protect-fabric-with-sentinel/) | Sentinel + Entra + Power BI | Defender portal |
| 18 | [42 Fabric + Sentinel use cases (catalogue)](posts/18-fabric-sentinel-use-cases/) | Fabric + Sentinel | HTML |

## Repo layout

```
posts/<nn>-<name>/       README + workbook/rule JSON + images/   <- everything you need to deploy
src/workbook-builder/    Optional: Node.js generators and tests for posts 01-06 and 13
```

To use a workbook or rule you only need the `.json` in its post folder. The `.mjs` files in `src/workbook-builder/` are only for rebuilding the JSON (see its [README](src/workbook-builder/README.md)).

## Disclaimer

Personal project, not an official Microsoft product. Provided as-is, with no warranty: test in a non-production workspace first and review every query before you use it.

## License

[MIT](LICENSE)
