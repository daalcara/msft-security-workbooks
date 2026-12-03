# Microsoft Fabric + Microsoft Sentinel: 42 use cases (catalogue)

> **TL;DR** — After posts 16 and 17 I kept a long list of "what else could I do with Fabric and Sentinel together?". This is that list, cleaned up: **42 use cases in 8 themes**, each with what it is, how to build it, what to watch out for, and links to the public sources. It all lives in one offline HTML file with filters (theme, works on a Fabric trial, effort, value, recommended only, free-text search). **11 are marked as recommended** for a first demo or pilot.

![Catalogue overview](images/18-catalogue.png)

## Why I built this

Fabric and Sentinel keep getting closer: the Sentinel data lake, mirroring into Fabric, federation, Activator, graphs, MCP servers, data agents... Every week there's a new preview, and every blog post covers one piece. I wanted a single place that answers three questions for each idea:

1. **Can I build it today?** Is it GA, preview, or community-only?
2. **Can I build it on a Fabric trial capacity?** A lot of the AI features can't.
3. **Is it worth it?** A rough effort / value / confidence estimate.

So I went through Microsoft Learn, Tech Community, GitHub and community blogs, and wrote one card per idea. Anything I couldn't verify went to its own "not verified" list instead of being dressed up as fact.

## What you get

| File | What it is |
|---|---|
| `fabric-sentinel-use-cases.html` | The catalogue. Self-contained (inline CSS/JS, no CDN), opens offline from disk |
| `generator/use_cases.json` | The data: 42 cases, the 8 themes, plus gotchas, retired, not-verified and discarded items |
| `generator/build_catalogue.py` | Rebuilds the HTML from the JSON. Python 3, standard library only |
| `images/` | Screenshots |

Each card has:

| Field | Meaning |
|---|---|
| Status | GA, preview, community or custom build (and which part is which) |
| Works on a Fabric trial capacity | **Yes** / **Partial** (part of it, or not confirmed) / **No** (needs F2/P1+, Copilot, or more than one tenant) |
| Effort / Value | My rough estimate (Low, Medium, High) for a demo or lab |
| Confidence | High = official docs; Medium = official + community; Low = mostly one community source |
| What it is / How / Watch out | The idea, the steps, and the traps |
| Sources | Public links only (Learn, Tech Community, GitHub, blogs) |

## The 8 themes

**A. Closing the Fabric ↔ Sentinel loop (5).** The usual flow is one-way: Sentinel → Fabric. These close the loop: write detections back to Sentinel, federate business data (HR, CMDB, vulnerabilities) into the Sentinel lake, and let Activator run notebooks as playbooks.

**B. Data and telemetry (5).** Getting more data, and more kinds of data, into Fabric: more mirrored tables, streaming, KQL straight over the workspace, historical exports and retro-hunting in the lake.

**C. Real-time and dashboards (3).** Things to show: real-time dashboards for the CISO on your own Eventhouse, SOC KPIs, and detection and cost health.

**D. Detection, ML and hunting (6).** Scheduled detections as pipelines, anomalies with KQL and ML, vector search, and synthetic data to rehearse with.

**E. Graphs (3).** Three ways to look at relationships between identities, IPs and apps, and you can compare them: Fabric Graph (GQL), KQL graph semantics and Sentinel custom graphs.

**F. AI, agents and MCP (11).** The biggest theme. Agents that query security data (MCP servers, data agents, Security Copilot) and agents you need to watch (agent identities, sign-ins, observability). Most need a paid capacity, so on a trial they're for design or a recorded video, not a live demo.

**G. Fabric as an asset to protect (6).** The biggest gap. Most projects use Fabric to watch other systems; here you watch Fabric itself: who exports, shares or changes things. There are no official analytics rules for this yet.

**H. Governance and multi-tenant (3).** Access control on the data (OneLake security), the Purview and Defender layer, and the MSSP model.

### The 11 recommended cases

| ID | Theme | Use case | Fabric trial | Effort | Value |
|---|---|---|---|---|---|
| UC-01 | A | Send Fabric detections back to Sentinel (write-back) | Yes | Medium | High |
| UC-02 | A | Federate a Fabric lakehouse (HR, CMDB, vulnerabilities) into the Sentinel lake | Partial | Medium | High |
| UC-03 | A | Activator runs a notebook, pipeline, UDF or Power Automate flow (notebooks as playbooks) | Yes | Low–Medium | High |
| UC-11 | C | Real-time dashboards for the CISO on your own Eventhouse + PBIP report | Yes | Medium | High |
| UC-20 | E | Fabric Graph (GQL) over identities, IPs and apps | Yes | Medium | High |
| UC-22 | E | Sentinel custom graphs and graph MCP tools | Yes | Medium | High |
| UC-23 | F | One MCP client, three layers: Sentinel triage, data exploration and Fabric RTI | Partial | Low | High |
| UC-34 | G | Ingest Fabric and Power BI activity into Sentinel (close the audit gap) | Yes | Medium | High |
| UC-35 | G | Rules for Fabric exfiltration, external exposure and control-plane changes | Yes | Medium | High |
| UC-36 | G | Entra audit: Fabric Administrator role, PIM, consents and service principal credentials | Yes | Low | High |
| UC-37 | G | AiTM and token theft: Conditional Access gaps for Fabric | Yes | Medium | High |

### Where the other posts fit

- **[Post 16](../16-fabric-soc-analytics/)** is the base for most of themes A–D: Sentinel mirrored into Fabric, notebook detections and a Power BI report. Several cards here extend that build: write-back of the notebook's detections (UC-01), notebooks as playbooks on the IOC-matches table (UC-03) and retro-hunting in the lake (UC-10).
- **[Post 17](../17-protect-fabric-with-sentinel/)** implements theme G: **UC-34** (the Power BI / Fabric connector), **UC-35** (exfiltration, external sharing and tenant-setting rules), **UC-36** (Fabric admin role and app credentials) and **UC-37** (Conditional Access gaps for Fabric), deployable as one ARM template.

At the end of the catalogue there's also a short section with **gotchas**, features that are **retired or being retired**, things I **couldn't verify**, and ideas I **discarded**.

## How to use it

1. Download or clone the repo and open `fabric-sentinel-use-cases.html` in any browser. No server, no internet needed (only the source links go online).
2. Filter by theme, "works on a Fabric trial", effort, value, or tick **★ Recommended only**. The search box matches IDs, titles, table names, operations and products (try `PowerBIActivity`, `Activator` or `MCP`).
3. Click a card to expand it, or use **Expand all**. You can link to a card directly with `#UC-34`.

![A recommended card expanded](images/18-card.png)

Want to add your own cases or fix one? Edit `generator/use_cases.json` and rebuild:

```bash
cd generator
python build_catalogue.py
```

The JSON supports `` `code` `` and `**bold**` inside the text fields.

## Lessons learned

- **Trial capacities hide a lot.** Copilot, data agents, AI functions, the Operations agent, Trusted Workspace Access, Private Link and CMK don't run on a Fabric trial. Check that before you promise a demo.
- **Watching Fabric itself is the real gap.** There's plenty of content on using Fabric for the SOC and almost none on protecting Fabric. That's why post 17 exists.
- **The mirror isn't the lake.** Mirrored tables have no backfill, are read-only, miss some columns (`_ResourceId`, `Type`...) and don't inherit Log Analytics RBAC. Plan OneLake security separately.
- **Things retire fast.** In a few months the DCR "send to Fabric" destination, the RTI Anomaly Detection item and the Foundry "Fabric data agent" tool were retired or deprecated. Always check the date on the doc.
- **Community repos are inspiration, not truth.** Several use columns that don't exist in the real tables. Run every query before you trust it.
- **Write down what you couldn't verify.** A "not verified" list is more useful than a confident guess.

## Disclaimer

Research snapshot from public sources (Microsoft Learn, Tech Community, GitHub and community blogs) as of **November 2026**. Many features are in preview and change fast; dates, names and limits may already be out of date. Effort, value and confidence are my personal estimates for a demo or lab, not guidance for production. Not an official Microsoft artifact.

Back to the [index](../../README.md).
